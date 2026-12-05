//! `https://` upstream: DNS over HTTPS (RFC 8484) on HTTP/2.
//!
//! - **Bootstrap IPs only.** The hostname is used for SNI and certificate
//!   verification, never resolved. Connections go to the configured IPs, which
//!   are tried in rotation (see [`crate::bootstrap`]), each under a per-IP
//!   attempt timeout, so a blackholed IP delays a connect by at most that.
//! - **One persistent connection**, shared by concurrent queries through
//!   `SendRequest` clones (HTTP/2 multiplexes). The connection driver is a task
//!   on the current runtime. A closed or failed connection is replaced lazily
//!   by the next query. A mutex held across the connect makes the replacement
//!   single-flight: concurrent queries wait for it, each bounded by its own
//!   timeout, and the connect itself is bounded by the attempt timeout per IP.
//! - **POST** with `application/dns-message` both ways. The DNS ID on the wire
//!   is 0 (RFC 8484 section 4.1); the caller's ID is restored on the answer.
//!   The answer is matched on opcode and question.
//! - **ECS is never forwarded.**

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http2::SendRequest;
use hyper::{Method, Request, StatusCode, Uri, header};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use crate::bootstrap::Bootstrap;
use crate::wire::{DNS_MESSAGE, matches_query};
use crate::{BuildError, QueryFuture, Upstream, UpstreamError};

/// Response body cap: the largest DNS message.
const MAX_BODY: usize = crate::wire::MAX_MESSAGE;

/// HTTP/2 PING interval that detects a silently dead connection.
///
/// Unlike the DoT stall timeout, these are not derived from the attempt
/// timeout: a PING that goes unanswered says the peer does not answer at all,
/// which is a property of the peer and not of how long a caller is willing to
/// wait. They are kept well above [`crate::DEFAULT_TIMEOUT`] so that an
/// ordinary slow query never races them.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

type Sender = SendRequest<Full<Bytes>>;

/// The shared connection and its generation, which lets a failed query drop
/// exactly the connection it used and not a newer replacement.
struct Conn {
    generation: u64,
    sender: Option<Sender>,
}

/// A DoH upstream over one persistent HTTP/2 connection.
pub struct HttpsUpstream {
    label: Arc<str>,
    uri: Uri,
    bootstrap: Bootstrap,
    conn: Mutex<Conn>,
}

impl fmt::Debug for HttpsUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsUpstream")
            .field("label", &self.label)
            .field("ips", &self.bootstrap.ips())
            .finish_non_exhaustive()
    }
}

impl HttpsUpstream {
    /// `host` is used for SNI, certificate verification and the `:authority`.
    /// Connections go to `ips` (which must not be empty) on `port`. ALPN is
    /// forced to `h2`. A bad host, path or empty `ips` is an error here.
    pub fn new(
        host: &str,
        port: u16,
        path: &str,
        ips: Vec<IpAddr>,
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Result<HttpsUpstream, BuildError> {
        let path = if path.is_empty() { "/" } else { path };
        let authority = if port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let label = format!("https://{authority}{path}");
        if ips.is_empty() {
            return Err(BuildError(format!("{label}: no bootstrap IPs")));
        }
        let uri: Uri = label
            .parse()
            .map_err(|e| BuildError(format!("{label}: invalid URL: {e}")))?;
        let server_name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
            .map_err(|e| BuildError(format!("{label}: invalid host name: {e}")))?;
        let mut config = (*tls_config).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Ok(HttpsUpstream {
            label: Arc::from(label),
            uri,
            bootstrap: Bootstrap::new(
                server_name,
                port,
                ips,
                TlsConnector::from(Arc::new(config)),
                Some(b"h2"),
            ),
            conn: Mutex::new(Conn {
                generation: 0,
                sender: None,
            }),
        })
    }

    /// A usable sender: the live connection, or a fresh one. Returns the
    /// connection generation and whether the connection was reused.
    async fn sender(&self) -> Result<(u64, Sender, bool), UpstreamError> {
        let mut conn = self.conn.lock().await;
        if let Some(sender) = &conn.sender {
            if !sender.is_closed() {
                return Ok((conn.generation, sender.clone(), true));
            }
            conn.sender = None;
        }
        let sender = self.connect().await?;
        conn.generation += 1;
        conn.sender = Some(sender.clone());
        Ok((conn.generation, sender, false))
    }

    async fn invalidate(&self, generation: u64) {
        let mut conn = self.conn.lock().await;
        if conn.generation == generation {
            conn.sender = None;
        }
    }

    /// Connect through the shared bootstrap rotation, then run the h2
    /// handshake on the TLS stream.
    async fn connect(&self) -> Result<Sender, UpstreamError> {
        let tls = self.bootstrap.connect().await.inspect_err(
            |e| tracing::debug!(upstream = %self.label, error = %e, "connect failed"),
        )?;
        let (sender, driver) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(KEEP_ALIVE_INTERVAL)
            .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
            .keep_alive_while_idle(true)
            .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .map_err(io::Error::other)?;
        let label = self.label.clone();
        tokio::spawn(async move {
            if let Err(e) = driver.await {
                tracing::debug!(upstream = %label, error = %e, "h2 connection ended");
            }
        });
        Ok(sender)
    }

    async fn exchange(&self, request: &Message) -> Result<Message, UpstreamError> {
        let uri = self.uri.clone();
        let wire = outgoing_query(request)
            .to_vec()
            .map_err(|e| UpstreamError::Encode(e.to_string()))?;

        // A reused connection may have died since its last use without the
        // driver having noticed yet. DNS queries are idempotent, so retrying
        // on a fresh connection is safe. A fresh connection never retries, so
        // the loop runs at most twice.
        loop {
            let (generation, mut sender, reused) = self.sender().await?;
            match self.send(&mut sender, &uri, &wire, request).await {
                Ok(response) => return Ok(response),
                Err(Failed::Transport(e)) => {
                    self.invalidate(generation).await;
                    if !reused {
                        return Err(e.into());
                    }
                    tracing::debug!(upstream = %self.label, error = %e, "reused connection failed; reconnecting");
                }
                Err(Failed::Other(e)) => return Err(e),
            }
        }
    }

    async fn send(
        &self,
        sender: &mut Sender,
        uri: &Uri,
        wire: &[u8],
        request: &Message,
    ) -> Result<Message, Failed> {
        let http_request = Request::builder()
            .method(Method::POST)
            .uri(uri.clone())
            .header(header::CONTENT_TYPE, DNS_MESSAGE)
            .header(header::ACCEPT, DNS_MESSAGE)
            .body(Full::new(Bytes::copy_from_slice(wire)))
            .map_err(|e| Failed::Other(UpstreamError::Encode(e.to_string())))?;
        let response = sender
            .send_request(http_request)
            .await
            .map_err(|e| Failed::Transport(io::Error::other(e)))?;

        let (parts, body) = response.into_parts();
        if parts.status != StatusCode::OK {
            return Err(Failed::Other(
                io_err(format!("HTTP status {}", parts.status)).into(),
            ));
        }
        let content_type_ok = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case(DNS_MESSAGE))
            });
        if !content_type_ok {
            return Err(Failed::Other(io_err("unexpected content-type").into()));
        }
        let bytes = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| Failed::Transport(io::Error::other(e)))?
            .to_bytes();
        let mut message = Message::from_vec(&bytes)
            .map_err(|e| Failed::Other(io_err(format!("undecodable response: {e}")).into()))?;
        // The ID is 0 on the wire, so the match is on type, opcode and question.
        if !matches_query(&message, request) {
            return Err(Failed::Other(
                io_err("response does not match query").into(),
            ));
        }
        message.metadata.id = request.metadata.id;
        Ok(message)
    }
}

/// Why one send attempt failed: a transport error invalidates the connection.
enum Failed {
    Transport(io::Error),
    Other(UpstreamError),
}

fn io_err(msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl Upstream for HttpsUpstream {
    fn label(&self) -> &Arc<str> {
        &self.label
    }

    fn query<'a>(&'a self, request: &'a Message, timeout: Duration) -> QueryFuture<'a> {
        Box::pin(async move {
            match tokio::time::timeout(timeout, self.exchange(request)).await {
                Ok(result) => result,
                Err(_) => Err(UpstreamError::Timeout),
            }
        })
    }
}

/// The message sent upstream: the client's question and query flags under ID 0
/// (RFC 8484 section 4.1). Answer, authority and additional records and any
/// TSIG are not forwarded, and neither is any client EDNS option. The query
/// carries only the server's own EDNS (payload size and the client's DO bit)
/// and is padded to a multiple of 128 bytes (RFC 7830).
fn outgoing_query(request: &Message) -> Message {
    crate::wire::outgoing_query_padded(request, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::op::{Edns, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use hyper::Response;
    use hyper::service::service_fn;
    use tokio::net::TcpListener;
    use tokio::task::JoinSet;
    use tokio_rustls::TlsAcceptor;

    const HOST: &str = "dns.test";
    const T: Duration = Duration::from_secs(5);

    #[derive(Clone, Copy)]
    enum Mode {
        Normal,
        Status(u16),
        Delay(Duration),
        /// Drop the connection shortly after the first response.
        CloseAfterFirst,
    }

    #[derive(Debug, Clone)]
    struct Seen {
        method: Method,
        content_type: Option<String>,
        accept: Option<String>,
        wire: Message,
        wire_len: usize,
    }

    struct Server {
        port: u16,
        accepts: Arc<AtomicUsize>,
        seen: Arc<StdMutex<Vec<Seen>>>,
        client_config: Arc<rustls::ClientConfig>,
    }

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn header_str(h: &header::HeaderMap, name: header::HeaderName) -> Option<String> {
        h.get(name).and_then(|v| v.to_str().ok()).map(String::from)
    }

    async fn server(mode: Mode) -> Server {
        server_on(mode, TcpListener::bind("127.0.0.1:0").await.unwrap()).await
    }

    /// [`server`] on a listener already bound (say beside a blackhole on the same port).
    async fn server_on(mode: Mode, listener: TcpListener) -> Server {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![HOST.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = cert.der().clone();

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der.clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let (accepts2, seen2) = (accepts.clone(), seen.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                accepts2.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let seen = seen2.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
                    let close_tx = Arc::new(StdMutex::new(Some(close_tx)));
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let seen = seen.clone();
                        let close_tx = close_tx.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = body.collect().await.unwrap().to_bytes();
                            let wire = Message::from_vec(&bytes).unwrap();
                            seen.lock().unwrap().push(Seen {
                                method: parts.method.clone(),
                                content_type: header_str(&parts.headers, header::CONTENT_TYPE),
                                accept: header_str(&parts.headers, header::ACCEPT),
                                wire: wire.clone(),
                                wire_len: bytes.len(),
                            });
                            match mode {
                                Mode::Delay(d) => tokio::time::sleep(d).await,
                                Mode::CloseAfterFirst => {
                                    if let Some(tx) = close_tx.lock().unwrap().take() {
                                        tokio::spawn(async move {
                                            tokio::time::sleep(Duration::from_millis(50)).await;
                                            let _ = tx.send(());
                                        });
                                    }
                                }
                                _ => {}
                            }
                            let status = match mode {
                                Mode::Status(s) => s,
                                _ => 200,
                            };
                            let mut resp = Response::new(Full::new(Bytes::from(
                                answer_for(&wire).to_vec().unwrap(),
                            )));
                            *resp.status_mut() = StatusCode::from_u16(status).unwrap();
                            resp.headers_mut().insert(
                                header::CONTENT_TYPE,
                                header::HeaderValue::from_static(DNS_MESSAGE),
                            );
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc);
                    tokio::select! {
                        _ = conn => {}
                        _ = close_rx => {}
                    }
                });
            }
        });
        Server {
            port,
            accepts,
            seen,
            client_config: Arc::new(client_config),
        }
    }

    fn request(name: &str, id: u16) -> Message {
        let mut m = Message::new(id, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m
    }

    fn answer_for(query: &Message) -> Message {
        let mut r = Message::response(query.metadata.id, query.metadata.op_code);
        r.add_queries(query.queries.iter().cloned());
        r.add_answer(Record::from_rdata(
            query.queries[0].name().clone(),
            60,
            RData::A(A::from(Ipv4Addr::new(1, 2, 3, 4))),
        ));
        r
    }

    fn upstream(s: &Server, host: &str, ips: Vec<IpAddr>) -> HttpsUpstream {
        HttpsUpstream::new(host, s.port, "/dns-query", ips, s.client_config.clone()).unwrap()
    }

    fn loopback() -> Vec<IpAddr> {
        vec![Ipv4Addr::LOCALHOST.into()]
    }

    #[tokio::test]
    async fn https_answer_restores_id_and_sends_wire_id_zero() {
        let s = server(Mode::Normal).await;
        let up = upstream(&s, HOST, loopback());
        let mut req = request("example.com.", 0x1234);
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                Ipv4Addr::new(192, 0, 2, 0).into(),
                24,
                0,
            )));
        req.edns = Some(edns);

        let resp = up.query(&req, T).await.unwrap();
        assert_eq!(resp.metadata.id, 0x1234);
        assert!(matches!(&resp.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(1, 2, 3, 4)));

        let seen = s.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, Method::POST);
        assert_eq!(seen[0].content_type.as_deref(), Some(DNS_MESSAGE));
        assert_eq!(seen[0].accept.as_deref(), Some(DNS_MESSAGE));
        assert_eq!(seen[0].wire.metadata.id, 0);
        let edns = seen[0].wire.edns.as_ref().unwrap();
        assert!(
            edns.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet)
                .is_none(),
            "ECS forwarded"
        );
        assert_eq!(
            &**up.label(),
            format!("https://dns.test:{}/dns-query", s.port)
        );
    }

    #[tokio::test]
    async fn https_fifty_concurrent_queries_share_one_connection() {
        let s = server(Mode::Delay(Duration::from_millis(100))).await;
        let up = Arc::new(upstream(&s, HOST, loopback()));
        let mut set = JoinSet::new();
        for i in 0..50u16 {
            let up = up.clone();
            set.spawn(async move {
                let req = request("example.com.", 1000 + i);
                let resp = up.query(&req, T).await.unwrap();
                assert_eq!(resp.metadata.id, 1000 + i);
            });
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
        assert_eq!(s.accepts.load(Ordering::SeqCst), 1);
        assert_eq!(s.seen.lock().unwrap().len(), 50);
    }

    #[tokio::test]
    async fn padding_https_body_is_multiple_of_128() {
        let s = server(Mode::Normal).await;
        let up = upstream(&s, HOST, loopback());
        for name in ["a.", "example.com.", "some-longer-name.example.org."] {
            up.query(&request(name, 5), T).await.unwrap();
        }
        let seen = s.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        for q in seen.iter() {
            assert_eq!(q.wire_len % 128, 0, "{}", q.wire_len);
            assert!(q.wire.edns.is_some());
        }
    }

    #[tokio::test]
    async fn https_reconnects_after_server_closes_connection() {
        let s = server(Mode::CloseAfterFirst).await;
        let up = upstream(&s, HOST, loopback());
        up.query(&request("example.com.", 1), T).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let resp = up.query(&request("example.com.", 2), T).await.unwrap();
        assert_eq!(resp.metadata.id, 2);
        assert_eq!(s.accepts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn https_non_200_is_an_error() {
        let s = server(Mode::Status(503)).await;
        let up = upstream(&s, HOST, loopback());
        let err = up.query(&request("example.com.", 1), T).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Io(_)), "{err}");
        assert!(err.to_string().contains("503"), "{err}");
    }

    #[tokio::test]
    async fn https_times_out() {
        let s = server(Mode::Delay(Duration::from_secs(3))).await;
        let up = upstream(&s, HOST, loopback());
        let started = std::time::Instant::now();
        let err = up
            .query(&request("example.com.", 1), Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn https_wrong_hostname_fails_verification() {
        let s = server(Mode::Normal).await;
        let up = upstream(&s, "other.test", loopback());
        let err = up.query(&request("example.com.", 1), T).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Io(_)), "{err}");
        assert!(err.to_string().contains("certificate"), "{err}");
        assert!(s.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn https_rotates_past_dead_bootstrap_ip() {
        // Nothing listens on 127.0.0.2:port, so connects there are refused; the
        // port is held there (bound, not listening) so no other socket can take
        // it. The server is bound to 127.0.0.1.
        let (listener, _refuser) =
            crate::bootstrap::listener_beside_refuser(Ipv4Addr::new(127, 0, 0, 2).into());
        let s = server_on(Mode::Normal, listener).await;
        let ips = vec![
            Ipv4Addr::new(127, 0, 0, 2).into(),
            Ipv4Addr::LOCALHOST.into(),
        ];
        let up = upstream(&s, HOST, ips);
        let resp = up.query(&request("example.com.", 9), T).await.unwrap();
        assert_eq!(resp.metadata.id, 9);
        assert_eq!(s.accepts.load(Ordering::SeqCst), 1);
    }

    const DEAD: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    #[tokio::test]
    async fn https_blackholed_first_ip_rotates_within_timeout_and_is_remembered() {
        let (listener, _hole) = crate::bootstrap::listener_beside_blackhole(DEAD).await;
        let s = server_on(Mode::Normal, listener).await;
        let up = upstream(&s, HOST, vec![DEAD, Ipv4Addr::LOCALHOST.into()]);

        // The dead IP burns one attempt timeout; the query still fits in 2 s.
        let started = std::time::Instant::now();
        let resp = up
            .query(&request("example.com.", 1), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 1);
        assert!(started.elapsed() >= crate::bootstrap::ATTEMPT_TIMEOUT);

        // The good IP is remembered: a new connection skips the dead one.
        up.invalidate(1).await;
        let started = std::time::Instant::now();
        up.query(&request("example.com.", 2), Duration::from_secs(2))
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(s.accepts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn https_cancelled_connect_still_rotates_to_the_good_ip() {
        let (listener, _hole) = crate::bootstrap::listener_beside_blackhole(DEAD).await;
        let s = server_on(Mode::Normal, listener).await;
        let up = upstream(&s, HOST, vec![DEAD, Ipv4Addr::LOCALHOST.into()]);

        // The caller gives up while the dead IP is still being tried.
        let err = up
            .query(&request("example.com.", 1), Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err}");

        // The next query starts on the good IP.
        let started = std::time::Instant::now();
        let resp = up
            .query(&request("example.com.", 2), Duration::from_millis(1000))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 2);
        assert!(started.elapsed() < Duration::from_millis(900));
    }

    /// Concurrent queries during a dead connect are not unbounded: they queue
    /// on the single-flight connect mutex, which is bounded by the attempt
    /// timeout per IP, and all succeed on one shared connection.
    #[tokio::test]
    async fn https_concurrent_queries_during_dead_connect_are_bounded_by_attempt_timeout() {
        let (listener, _hole) = crate::bootstrap::listener_beside_blackhole(DEAD).await;
        let s = server_on(Mode::Normal, listener).await;
        let up = Arc::new(upstream(&s, HOST, vec![DEAD, Ipv4Addr::LOCALHOST.into()]));
        let started = std::time::Instant::now();
        let mut set = JoinSet::new();
        for i in 0..10u16 {
            let up = up.clone();
            set.spawn(async move {
                let resp = up
                    .query(&request("example.com.", i), Duration::from_secs(3))
                    .await
                    .unwrap();
                assert_eq!(resp.metadata.id, i);
            });
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
        assert!(started.elapsed() < Duration::from_millis(2500));
        assert_eq!(s.accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn https_new_rejects_bad_input() {
        let cfg = crate::default_client_config();
        let ip: Vec<IpAddr> = vec![Ipv4Addr::LOCALHOST.into()];
        let new = |host: &str, path: &str, ips: Vec<IpAddr>| {
            HttpsUpstream::new(host, 443, path, ips, cfg.clone())
        };
        assert!(new("dns.test", "/dns-query", ip.clone()).is_ok());
        assert!(new("not a host!", "/dns-query", ip.clone()).is_err());
        assert!(new("dns.test", "/bad path", ip.clone()).is_err());
        assert!(new("dns.test", "/dns-query", Vec::new()).is_err());
    }
}
