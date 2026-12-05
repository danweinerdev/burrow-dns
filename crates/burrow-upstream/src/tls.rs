//! `tls://` upstream: DNS over TLS (RFC 7858).
//!
//! # Connection reuse
//!
//! One persistent TLS connection serves all callers. A **connection task**
//! owns the stream. Callers send it `(query, oneshot)` jobs over an mpsc
//! channel and wait on the oneshot. The task:
//!
//! - assigns each job a random 16-bit wire ID that is unique among the
//!   queries in flight on this connection, and writes the query with the
//!   RFC 1035 §4.2.2 two-byte length prefix. Queries are pipelined, and
//!   responses may come back in any order;
//! - matches each response to its job by ID, then by opcode and question
//!   ([`is_response_to`]). Anything else is dropped;
//! - exits when the connection dies, when nothing has been *read* for
//!   [`IDLE_TIMEOUT`], when the peer has gone silent (see below), or when the
//!   upstream is dropped.
//!
//! A peer that vanishes without a RST (router reboot, conntrack flush) still
//! accepts writes into the socket buffer, so writes say nothing about
//! liveness. The idle timer is reset only by reads. The task also remembers
//! when the oldest unanswered query was sent; if that is older than
//! [`STALL_TIMEOUT`] and nothing has been read since, the connection is torn
//! down and the next query reconnects through the bootstrap.
//!
//! The task runs on whatever runtime polls the first query. It uses no thread
//! of its own and no blocking pool: `TcpStream::connect` takes a `SocketAddr`,
//! and the hostname is never resolved.
//!
//! The upstream keeps only the channel's sender. A new connection (and task)
//! is made lazily when a query finds the sender closed.
//!
//! # Failure
//!
//! - When a connection dies, every waiting caller fails; none hang.
//! - A server may close an idle connection at any time. A query that was in
//!   flight on a connection that had already served a response is retried
//!   once on a fresh connection, so the caller never sees the stale close.
//!   A connection that dies before serving anything is reported as an error.
//! - A caller that is cancelled or times out only drops its oneshot. The task
//!   discards the entry and the connection carries on.
//!
//! # Bootstrap and verification
//!
//! The connection goes to one of the bootstrap IPs, starting from the last
//! one that worked and moving to the next on any connect or handshake failure
//! or after the per-IP attempt timeout (see [`crate::bootstrap`]).
//! The hostname is used only as SNI and for certificate verification.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::Message;
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::bootstrap::Bootstrap;
use crate::wire::{is_response_to, outgoing_query_padded};
use crate::{BuildError, QueryFuture, Upstream, UpstreamError};

/// Close a connection after this long without any traffic.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Tear the connection down when the oldest unanswered query was sent this
/// long ago and nothing at all has been read since, so a peer that went silent
/// without a RST is dropped as soon as callers give up on it.
///
/// Derived from the attempt timeout rather than set beside it: a stall timeout
/// below the attempt timeout would close a shared connection while callers
/// were still within their budget, and all of them would retry for nothing.
const STALL_TIMEOUT: Duration = crate::DEFAULT_TIMEOUT;
/// A write that makes no progress this long kills the connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Queries in flight on one connection. Also keeps wire-ID picking cheap.
const MAX_IN_FLIGHT: usize = 4096;
/// Jobs queued to the connection task.
const QUEUE: usize = 256;

type Reply = Result<Message, UpstreamError>;

struct Job {
    request: Message,
    reply: oneshot::Sender<Reply>,
}

struct Pending {
    request: Message,
    reply: oneshot::Sender<Reply>,
}

/// The shared TLS client configuration for upstreams: the Mozilla public
/// roots (`webpki-roots`), TLS 1.2 and 1.3, `ring` as the crypto provider.
///
/// Build it once and share it; `https://` upstreams reuse it.
pub fn default_client_config() -> Arc<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    client_config_with_roots(roots)
}

/// A client configuration that trusts exactly `roots`.
pub fn client_config_with_roots(roots: RootCertStore) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// A DNS-over-TLS upstream.
pub struct TlsUpstream {
    label: Arc<str>,
    connector: Arc<Bootstrap>,
    /// Sender to the live connection task, if any.
    conn: Mutex<Option<mpsc::Sender<Job>>>,
    timings: Timings,
}

#[derive(Clone, Copy)]
struct Timings {
    idle: Duration,
    stall: Duration,
}

impl fmt::Debug for TlsUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsUpstream")
            .field("label", &self.label)
            .field("ips", &self.connector.ips())
            .finish_non_exhaustive()
    }
}

impl TlsUpstream {
    /// `host` is the SNI and certificate name and is never resolved; `ips`
    /// are the bootstrap addresses and must not be empty.
    pub fn new(
        host: &str,
        port: u16,
        ips: Vec<IpAddr>,
        tls_config: Arc<ClientConfig>,
    ) -> Result<TlsUpstream, BuildError> {
        if ips.is_empty() {
            return Err(BuildError(format!("tls://{host}:{port}: no bootstrap IPs")));
        }
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|e| BuildError(format!("tls://{host}:{port}: invalid host name: {e}")))?;
        Ok(TlsUpstream {
            label: Arc::from(format!("tls://{host}:{port}")),
            connector: Arc::new(Bootstrap::new(
                server_name,
                port,
                ips,
                TlsConnector::from(tls_config),
                None,
            )),
            conn: Mutex::new(None),
            timings: Timings {
                idle: IDLE_TIMEOUT,
                stall: STALL_TIMEOUT,
            },
        })
    }

    /// Sender for the live connection, starting a new connection task if
    /// there is none. Must run inside a tokio runtime.
    fn sender(&self) -> mpsc::Sender<Job> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = conn.as_ref().filter(|tx| !tx.is_closed()) {
            return tx.clone();
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(run(
            self.connector.clone(),
            rx,
            self.label.clone(),
            self.timings,
        ));
        *conn = Some(tx.clone());
        tx
    }

    async fn submit(&self, mut job: Job) {
        // A closed sender means the task just exited; `sender` replaces it.
        for _ in 0..2 {
            match self.sender().send(job).await {
                Ok(()) => return,
                Err(mpsc::error::SendError(back)) => job = back,
            }
        }
        // Dropping `job` here makes the caller's oneshot error, which it
        // reports as a closed connection.
    }

    async fn exchange(&self, request: &Message) -> Reply {
        let mut attempt = 0;
        loop {
            let (reply, rx) = oneshot::channel();
            self.submit(Job {
                request: request.clone(),
                reply,
            })
            .await;
            match rx.await {
                Ok(result) => return result,
                // The connection went away under an established session.
                Err(_) if attempt == 0 => attempt += 1,
                Err(_) => {
                    return Err(UpstreamError::Io(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "connection closed",
                    )));
                }
            }
        }
    }
}

impl Upstream for TlsUpstream {
    fn label(&self) -> &Arc<str> {
        &self.label
    }

    fn query<'a>(&'a self, request: &'a Message, timeout_: Duration) -> QueryFuture<'a> {
        Box::pin(async move {
            match timeout(timeout_, self.exchange(request)).await {
                Ok(result) => result,
                Err(_) => Err(UpstreamError::Timeout),
            }
        })
    }
}

fn copy_err(e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), e.to_string())
}

/// The connection task: connect, then serve jobs until the connection ends.
async fn run(
    connector: Arc<Bootstrap>,
    mut rx: mpsc::Receiver<Job>,
    label: Arc<str>,
    timings: Timings,
) {
    let Some(first) = rx.recv().await else {
        return;
    };
    let stream = match connector.connect().await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(upstream = %label, error = %e, "connect failed");
            rx.close();
            send_err(first.reply, &e);
            while let Ok(job) = rx.try_recv() {
                send_err(job.reply, &e);
            }
            return;
        }
    };

    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut pending: HashMap<u16, Pending> = HashMap::new();
    let mut inbuf: Vec<u8> = Vec::with_capacity(4096);
    let mut served = false;
    let mut incoming = Some(first);
    let idle = sleep(timings.idle);
    tokio::pin!(idle);
    // When the oldest unanswered query went out, if nothing was read since.
    let mut awaiting: Option<Instant> = None;

    // `Some(e)`: the connection failed. `None`: a clean exit.
    let failure: Option<io::Error> = loop {
        if let Some(job) = incoming.take() {
            pending.retain(|_, p| !p.reply.is_closed());
            if job.reply.is_closed() {
                continue;
            }
            if pending.len() >= MAX_IN_FLIGHT {
                let _ = job.reply.send(Err(UpstreamError::Io(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "too many queries in flight",
                ))));
                continue;
            }
            let id = loop {
                let id: u16 = rand::random();
                if !pending.contains_key(&id) {
                    break id;
                }
            };
            let frame = match frame_query(&job.request, id) {
                Ok(f) => f,
                Err(e) => {
                    let _ = job.reply.send(Err(e));
                    continue;
                }
            };
            pending.insert(
                id,
                Pending {
                    request: job.request,
                    reply: job.reply,
                },
            );
            let written = match timeout(WRITE_TIMEOUT, async {
                wr.write_all(&frame).await?;
                wr.flush().await
            })
            .await
            {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timed out")),
            };
            if let Err(e) = written {
                break Some(e);
            }
            // Writes say nothing about liveness; only reads reset the idle timer.
            awaiting.get_or_insert_with(Instant::now);
            continue;
        }

        tokio::select! {
            job = rx.recv() => match job {
                Some(job) => incoming = Some(job),
                None => break None,
            },
            read = rd.read_buf(&mut inbuf) => match read {
                Ok(0) => break Some(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => {
                    drain_frames(&mut inbuf, &mut pending, &mut served, &label);
                    let now = Instant::now();
                    idle.as_mut().reset(now + timings.idle);
                    // Whatever is still unanswered was sent before this read.
                    pending.retain(|_, p| !p.reply.is_closed());
                    awaiting = (!pending.is_empty()).then_some(now);
                }
                Err(e) => break Some(e),
            },
            () = async {
                match awaiting {
                    Some(t) => tokio::time::sleep_until(t + timings.stall).await,
                    None => std::future::pending().await,
                }
            } => {
                break Some(io::Error::new(io::ErrorKind::TimedOut, "upstream stopped answering"));
            }
            () = &mut idle => break None,
        }
    };

    // Fail every waiting caller. After a connection that had served a response
    // the dying connection is most likely a server-side idle close, so the
    // callers are dropped without an answer and retry once on a new
    // connection. Otherwise they get the error.
    rx.close();
    let err = failure
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed"));
    tracing::debug!(upstream = %label, error = %err, served, "connection ended");
    if served {
        return;
    }
    for (_, p) in pending {
        send_err(p.reply, &err);
    }
    if let Some(job) = incoming {
        send_err(job.reply, &err);
    }
    while let Ok(job) = rx.try_recv() {
        send_err(job.reply, &err);
    }
}

fn send_err(reply: oneshot::Sender<Reply>, e: &io::Error) {
    let _ = reply.send(Err(UpstreamError::Io(copy_err(e))));
}

/// The length-prefixed wire form of `request` under wire ID `id`.
fn frame_query(request: &Message, id: u16) -> Result<Vec<u8>, UpstreamError> {
    let body = outgoing_query_padded(request, id)
        .to_vec()
        .map_err(|e| UpstreamError::Encode(e.to_string()))?;
    let len = u16::try_from(body.len())
        .map_err(|_| UpstreamError::Encode("query exceeds 65535 bytes".into()))?;
    let mut frame = Vec::with_capacity(2 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Deliver every complete frame in `inbuf` and remove it from the buffer.
fn drain_frames(
    inbuf: &mut Vec<u8>,
    pending: &mut HashMap<u16, Pending>,
    served: &mut bool,
    label: &Arc<str>,
) {
    let mut used = 0;
    while inbuf.len() - used >= 2 {
        let len = usize::from(u16::from_be_bytes([inbuf[used], inbuf[used + 1]]));
        if inbuf.len() - used < 2 + len {
            break;
        }
        let frame = &inbuf[used + 2..used + 2 + len];
        used += 2 + len;
        let Ok(mut response) = Message::from_vec(frame) else {
            tracing::debug!(upstream = %label, "undecodable response ignored");
            continue;
        };
        let id = response.metadata.id;
        match pending.get(&id) {
            Some(p) if is_response_to(&response, id, &p.request) => {}
            _ => {
                tracing::debug!(upstream = %label, "mismatched response ignored");
                continue;
            }
        }
        if let Some(p) = pending.remove(&id) {
            response.metadata.id = p.request.metadata.id;
            *served = true;
            let _ = p.reply.send(Ok(response));
        }
    }
    inbuf.drain(..used);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    const HOST: &str = "dns.test";
    const T: Duration = Duration::from_secs(5);

    type ServerStream = tokio_rustls::server::TlsStream<TcpStream>;

    struct TestPki {
        ca_der: CertificateDer<'static>,
        server: Arc<ServerConfig>,
    }

    fn pki() -> TestPki {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![HOST.to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        TestPki {
            ca_der: ca_cert.der().clone(),
            server: Arc::new(server),
        }
    }

    fn client_config(pki: &TestPki) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca_der.clone()).unwrap();
        client_config_with_roots(roots)
    }

    /// A TLS server on 127.0.0.1. `handler` runs once per accepted
    /// connection, with the connection's index.
    struct TestServer {
        addr: SocketAddr,
        accepts: Arc<AtomicUsize>,
    }

    async fn serve<F, Fut>(pki: &TestPki, handler: F) -> TestServer
    where
        F: Fn(usize, ServerStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        serve_on(listener, pki, handler).await
    }

    /// [`serve`] on a listener already bound (say beside a blackhole on the same port).
    async fn serve_on<F, Fut>(listener: TcpListener, pki: &TestPki, handler: F) -> TestServer
    where
        F: Fn(usize, ServerStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let acceptor = TlsAcceptor::from(pki.server.clone());
        let counter = accepts.clone();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let index = counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(tcp).await {
                        handler(index, stream).await;
                    }
                });
            }
        });
        TestServer { addr, accepts }
    }

    async fn read_frame(s: &mut ServerStream) -> Option<Message> {
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.ok()?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut body).await.ok()?;
        Some(Message::from_vec(&body).unwrap())
    }

    async fn write_raw(s: &mut ServerStream, body: &[u8]) {
        let mut frame = (body.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        s.write_all(&frame).await.unwrap();
        s.flush().await.unwrap();
    }

    async fn write_frame(s: &mut ServerStream, m: &Message) {
        write_raw(s, &m.to_vec().unwrap()).await;
    }

    fn request(name: &str, id: u16) -> Message {
        let mut m = Message::new(id, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m
    }

    fn answer_for(query: &Message, ip: [u8; 4]) -> Message {
        let mut r = Message::response(query.metadata.id, query.metadata.op_code);
        r.add_queries(query.queries.iter().cloned());
        let name = query.queries[0].name().clone();
        r.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A::from(Ipv4Addr::from(ip))),
        ));
        r
    }

    fn first_a(m: &Message) -> Ipv4Addr {
        match &m.answers[0].data {
            RData::A(a) => a.0,
            other => panic!("not an A record: {other:?}"),
        }
    }

    fn upstream(pki: &TestPki, host: &str, ips: &[&str], port: u16) -> TlsUpstream {
        let ips = ips.iter().map(|s| s.parse().unwrap()).collect();
        TlsUpstream::new(host, port, ips, client_config(pki)).unwrap()
    }

    /// Answers every query with 1.2.3.4 until the client closes.
    async fn answer_all(_: usize, mut s: ServerStream) {
        while let Some(q) = read_frame(&mut s).await {
            write_frame(&mut s, &answer_for(&q, [1, 2, 3, 4])).await;
        }
    }

    #[tokio::test]
    async fn padding_tls_frame_is_multiple_of_128() {
        let pki = pki();
        let lens = Arc::new(std::sync::Mutex::new(Vec::new()));
        let lens2 = lens.clone();
        let server = serve(&pki, move |_, mut s| {
            let lens = lens2.clone();
            async move {
                loop {
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let n = usize::from(u16::from_be_bytes(len));
                    let mut body = vec![0u8; n];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    lens.lock().unwrap().push(n);
                    let q = Message::from_vec(&body).unwrap();
                    write_frame(&mut s, &answer_for(&q, [1, 2, 3, 4])).await;
                }
            }
        })
        .await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        for name in ["a.", "example.com.", "some-longer-name.example.org."] {
            up.query(&request(name, 9), T).await.unwrap();
        }
        let lens = lens.lock().unwrap();
        assert_eq!(lens.len(), 3);
        assert!(lens.iter().all(|n| n % 128 == 0), "{lens:?}");
    }

    #[tokio::test]
    async fn tls_basic_answer() {
        let pki = pki();
        let server = serve(&pki, answer_all).await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        assert_eq!(
            &**up.label(),
            format!("tls://{HOST}:{}", server.addr.port())
        );
        let resp = up.query(&request("example.com.", 0x4242), T).await.unwrap();
        assert_eq!(resp.metadata.id, 0x4242);
        assert_eq!(first_a(&resp), Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(resp.queries, request("example.com.", 0).queries);
    }

    #[tokio::test]
    async fn tls_concurrent_queries_share_one_connection() {
        const N: usize = 40;
        let pki = pki();
        // Collect all N queries before answering any, then answer in reverse:
        // proves the queries are pipelined and matched by ID, not by order.
        let server = serve(&pki, |_, mut s| async move {
            let mut queries = Vec::new();
            while queries.len() < N {
                let Some(q) = read_frame(&mut s).await else {
                    return;
                };
                queries.push(q);
            }
            for q in queries.iter().rev() {
                // The last label of the name carries the caller's index.
                let n: u8 = q.queries[0].name().to_string().split('.').next().unwrap()[1..]
                    .parse()
                    .unwrap();
                write_frame(&mut s, &answer_for(q, [10, 0, 0, n])).await;
            }
            while read_frame(&mut s).await.is_some() {}
        })
        .await;
        let up = Arc::new(upstream(&pki, HOST, &["127.0.0.1"], server.addr.port()));
        let mut tasks = Vec::new();
        for i in 0..N {
            let up = up.clone();
            tasks.push(tokio::spawn(async move {
                let id = 1000 + i as u16;
                let resp = up
                    .query(&request(&format!("n{i}.example."), id), T)
                    .await
                    .unwrap();
                assert_eq!(resp.metadata.id, id);
                assert_eq!(first_a(&resp), Ipv4Addr::new(10, 0, 0, i as u8));
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tls_sequential_queries_reuse_the_connection() {
        let pki = pki();
        let server = serve(&pki, answer_all).await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        for i in 0..5 {
            up.query(&request("example.com.", i), T).await.unwrap();
        }
        assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
    }

    /// Connection 0 answers one query and closes; later connections answer
    /// everything.
    async fn close_after_first(index: usize, mut s: ServerStream) {
        if index > 0 {
            return answer_all(index, s).await;
        }
        if let Some(q) = read_frame(&mut s).await {
            write_frame(&mut s, &answer_for(&q, [1, 2, 3, 4])).await;
        }
        let _ = s.shutdown().await;
    }

    #[tokio::test]
    async fn tls_reconnects_after_server_close() {
        let pki = pki();
        let server = serve(&pki, close_after_first).await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        up.query(&request("a.example.", 1), T).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let resp = up.query(&request("b.example.", 2), T).await.unwrap();
        assert_eq!(resp.metadata.id, 2);
        assert_eq!(server.accepts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tls_retries_once_when_close_is_not_yet_noticed() {
        let pki = pki();
        // Connection 0 answers one query, then reads the next and closes
        // without answering: the client wrote to a connection the server had
        // already given up on. The query is retried on a fresh connection.
        let server = serve(&pki, |index, mut s| async move {
            if index > 0 {
                return answer_all(index, s).await;
            }
            if let Some(q) = read_frame(&mut s).await {
                write_frame(&mut s, &answer_for(&q, [1, 2, 3, 4])).await;
            }
            read_frame(&mut s).await;
        })
        .await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        up.query(&request("a.example.", 1), T).await.unwrap();
        let resp = up.query(&request("b.example.", 2), T).await.unwrap();
        assert_eq!(resp.metadata.id, 2);
        assert_eq!(server.accepts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tls_connection_death_fails_all_waiters() {
        let pki = pki();
        // Reads three queries, then drops the connection without answering.
        let server = serve(&pki, |_, mut s| async move {
            for _ in 0..3 {
                read_frame(&mut s).await;
            }
        })
        .await;
        let up = Arc::new(upstream(&pki, HOST, &["127.0.0.1"], server.addr.port()));
        let mut tasks = Vec::new();
        for i in 0..3 {
            let up = up.clone();
            tasks.push(tokio::spawn(async move {
                up.query(&request("example.com.", i), T).await
            }));
        }
        for t in tasks {
            // An error, quickly: not a hang until the 5 s timeout.
            let started = Instant::now();
            let r = t.await.unwrap();
            assert!(matches!(r, Err(UpstreamError::Io(_))), "{r:?}");
            assert!(started.elapsed() < Duration::from_secs(3));
        }
    }

    #[tokio::test]
    async fn tls_wrong_hostname_fails_verification() {
        let pki = pki();
        let server = serve(&pki, answer_all).await;
        let up = upstream(&pki, "other.test", &["127.0.0.1"], server.addr.port());
        let err = up
            .query(&request("example.com.", 1), T)
            .await
            .expect_err("certificate is for dns.test");
        assert!(matches!(err, UpstreamError::Io(_)), "{err:?}");
        assert!(err.to_string().to_lowercase().contains("cert"), "{err}");
    }

    #[tokio::test]
    async fn tls_untrusted_ca_fails_verification() {
        let pki = pki();
        let other = self::pki();
        let server = serve(&pki, answer_all).await;
        let up = upstream(&other, HOST, &["127.0.0.1"], server.addr.port());
        let err = up.query(&request("example.com.", 1), T).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Io(_)), "{err:?}");
    }

    #[tokio::test]
    async fn tls_timeout_when_server_never_answers() {
        let pki = pki();
        let server = serve(&pki, |_, mut s| async move {
            while read_frame(&mut s).await.is_some() {}
        })
        .await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        let started = Instant::now();
        let err = up
            .query(&request("example.com.", 1), Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn tls_cancelled_caller_does_not_break_the_connection() {
        let pki = pki();
        // Never answers "slow."; answers everything else.
        let server = serve(&pki, |_, mut s| async move {
            while let Some(q) = read_frame(&mut s).await {
                if q.queries[0].name().to_string().starts_with("slow.") {
                    continue;
                }
                write_frame(&mut s, &answer_for(&q, [1, 2, 3, 4])).await;
            }
        })
        .await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        let first = request("slow.example.", 1);
        let slow = up.query(&first, Duration::from_millis(100)).await;
        assert!(matches!(slow, Err(UpstreamError::Timeout)));
        let second = request("slow.example.", 2);
        let dropped = tokio::time::timeout(Duration::from_millis(50), up.query(&second, T)).await;
        assert!(dropped.is_err());
        let resp = up.query(&request("ok.example.", 3), T).await.unwrap();
        assert_eq!(resp.metadata.id, 3);
        assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tls_bootstrap_rotates_past_a_refusing_ip() {
        let pki = pki();
        let server = serve(&pki, answer_all).await;
        // Nothing listens on 127.0.0.2:<port>, so the first IP is refused.
        let up = upstream(&pki, HOST, &["127.0.0.2", "127.0.0.1"], server.addr.port());
        let resp = up.query(&request("example.com.", 9), T).await.unwrap();
        assert_eq!(resp.metadata.id, 9);
        // The working IP is remembered; the connection is reused.
        up.query(&request("example.com.", 10), T).await.unwrap();
        assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tls_all_bootstrap_ips_refused_is_an_error() {
        let pki = pki();
        let server = serve(&pki, answer_all).await;
        let port = server.addr.port();
        let up = upstream(&pki, HOST, &["127.0.0.2", "127.0.0.3"], port);
        let err = up.query(&request("example.com.", 1), T).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Io(_)), "{err:?}");
        assert_eq!(server.accepts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn tls_mismatched_responses_are_ignored() {
        let pki = pki();
        let server = serve(&pki, |_, mut s| async move {
            let Some(q) = read_frame(&mut s).await else {
                return;
            };
            // Wrong ID.
            let mut wrong_id = answer_for(&q, [6, 6, 6, 1]);
            wrong_id.metadata.id = q.metadata.id.wrapping_add(1);
            write_frame(&mut s, &wrong_id).await;
            // Right ID, wrong question.
            let other = request("evil.example.", q.metadata.id);
            write_frame(&mut s, &answer_for(&other, [6, 6, 6, 2])).await;
            // Not a response.
            write_frame(&mut s, &q).await;
            // Garbage, and an empty frame.
            write_raw(&mut s, &[0xde, 0xad]).await;
            write_raw(&mut s, &[]).await;
            // The real answer, split across two TCP writes mid-frame.
            let body = answer_for(&q, [1, 1, 1, 1]).to_vec().unwrap();
            let mut frame = (body.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&body);
            let (a, b) = frame.split_at(5);
            s.write_all(a).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            s.write_all(b).await.unwrap();
            s.flush().await.unwrap();
            while read_frame(&mut s).await.is_some() {}
        })
        .await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        let resp = up.query(&request("example.com.", 77), T).await.unwrap();
        assert_eq!(first_a(&resp), Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(resp.metadata.id, 77);
    }

    #[tokio::test]
    async fn tls_only_mismatched_responses_time_out() {
        let pki = pki();
        let server = serve(&pki, |_, mut s| async move {
            while let Some(q) = read_frame(&mut s).await {
                let mut wrong_id = answer_for(&q, [6, 6, 6, 1]);
                wrong_id.metadata.id = q.metadata.id.wrapping_add(1);
                write_frame(&mut s, &wrong_id).await;
            }
        })
        .await;
        let up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        let err = up
            .query(&request("example.com.", 1), Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err:?}");
    }

    #[test]
    fn tls_new_rejects_bad_input() {
        let cfg = default_client_config();
        assert!(TlsUpstream::new(HOST, 853, Vec::new(), cfg.clone()).is_err());
        let ip = vec!["127.0.0.1".parse().unwrap()];
        assert!(TlsUpstream::new("not a host!", 853, ip, cfg).is_err());
    }

    #[tokio::test]
    async fn tls_group_from_config_builds_tls_members() {
        let config = burrow_config::UpstreamGroup {
            servers: vec![burrow_config::UpstreamServer {
                url: burrow_config::UpstreamUrl::Tls {
                    host: "dns.example".into(),
                    port: 853,
                },
                ips: vec!["192.0.2.1".parse().unwrap()],
            }],
        };
        let group = crate::Group::from_config("default", &config, T).unwrap();
        assert_eq!(&**group.members()[0].label(), "tls://dns.example:853");
    }

    const DEAD: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    #[tokio::test]
    async fn tls_blackholed_first_ip_rotates_and_is_remembered() {
        let pki = pki();
        let (listener, _hole) = crate::bootstrap::listener_beside_blackhole(DEAD).await;
        let server = serve_on(listener, &pki, answer_all).await;
        let port = server.addr.port();
        let up = upstream(&pki, HOST, &["127.0.0.2", "127.0.0.1"], port);

        let started = std::time::Instant::now();
        let resp = up
            .query(&request("example.com.", 1), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 1);
        assert!(started.elapsed() >= crate::bootstrap::ATTEMPT_TIMEOUT);
        assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tls_cancelled_connect_still_rotates_to_the_good_ip() {
        let pki = pki();
        let (listener, _hole) = crate::bootstrap::listener_beside_blackhole(DEAD).await;
        let server = serve_on(listener, &pki, answer_all).await;
        let port = server.addr.port();
        let up = upstream(&pki, HOST, &["127.0.0.2", "127.0.0.1"], port);

        // The caller gives up mid-attempt. The connection task keeps running
        // and finishes via the good IP, so the next query is quick.
        let err = up
            .query(&request("example.com.", 1), Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err:?}");
        let started = std::time::Instant::now();
        up.query(&request("example.com.", 2), Duration::from_secs(2))
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(1400));
        assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
    }

    /// The shared helper alone: a cancelled attempt on a dead IP rotates.
    #[tokio::test]
    async fn tls_bootstrap_cancelled_attempt_advances_start() {
        let pki = pki();
        let (listener, _hole) = crate::bootstrap::listener_beside_blackhole(DEAD).await;
        let server = serve_on(listener, &pki, answer_all).await;
        let port = server.addr.port();
        let ips = vec![DEAD, Ipv4Addr::LOCALHOST.into()];
        let b = Bootstrap::new(
            ServerName::try_from(HOST).unwrap(),
            port,
            ips,
            TlsConnector::from(client_config(&pki)),
            None,
        );
        assert!(
            timeout(Duration::from_millis(200), b.connect())
                .await
                .is_err()
        );
        let started = std::time::Instant::now();
        b.connect().await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(1000));
    }

    /// A stall timeout shorter than the attempt timeout would tear a shared
    /// connection down while callers were still within their budget, and all of
    /// them would retry on a fresh connection.
    #[test]
    fn stall_timeout_is_not_shorter_than_the_attempt_timeout() {
        assert!(STALL_TIMEOUT >= crate::DEFAULT_TIMEOUT);
    }

    fn fast(up: &mut TlsUpstream, idle_ms: u64, stall_ms: u64) {
        up.timings = Timings {
            idle: Duration::from_millis(idle_ms),
            stall: Duration::from_millis(stall_ms),
        };
    }

    async fn wait_for(flag: &AtomicBool, limit: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < limit {
            if flag.load(Ordering::SeqCst) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        flag.load(Ordering::SeqCst)
    }

    /// The peer answers once and then goes silent without closing (no RST).
    /// The next query times out; the connection is torn down shortly after
    /// and a following query reconnects.
    #[tokio::test]
    async fn tls_dead_connection_is_torn_down_and_reconnects() {
        let pki = pki();
        let closed = Arc::new(AtomicBool::new(false));
        let closed2 = closed.clone();
        let server = serve(&pki, move |index, mut s| {
            let closed = closed2.clone();
            async move {
                if index > 0 {
                    return answer_all(index, s).await;
                }
                if let Some(q) = read_frame(&mut s).await {
                    write_frame(&mut s, &answer_for(&q, [1, 2, 3, 4])).await;
                }
                // Swallow everything, answer nothing, notice only a close.
                while read_frame(&mut s).await.is_some() {}
                closed.store(true, Ordering::SeqCst);
            }
        })
        .await;
        let mut up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        fast(&mut up, 30_000, 400);
        up.query(&request("a.example.", 1), T).await.unwrap();
        let err = up
            .query(&request("b.example.", 2), Duration::from_millis(150))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err:?}");
        assert!(!closed.load(Ordering::SeqCst), "torn down too early");
        assert!(
            wait_for(&closed, Duration::from_secs(2)).await,
            "dead connection was not torn down"
        );
        let resp = up.query(&request("c.example.", 3), T).await.unwrap();
        assert_eq!(first_a(&resp), Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(server.accepts.load(Ordering::SeqCst), 2);
    }

    /// Writes alone must not keep a silent connection alive: with the idle
    /// timer far away, only the stall rule can close it.
    #[tokio::test]
    async fn tls_dead_connection_writes_do_not_reset_idle() {
        let pki = pki();
        let closed = Arc::new(AtomicBool::new(false));
        let closed2 = closed.clone();
        let server = serve(&pki, move |_, mut s| {
            let closed = closed2.clone();
            async move {
                while read_frame(&mut s).await.is_some() {}
                closed.store(true, Ordering::SeqCst);
            }
        })
        .await;
        let mut up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        fast(&mut up, 600, 30_000);
        // Keep writing every 100ms for longer than idle (600ms); none is
        // answered, so the first connection must be closed along the way.
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(1000) {
            let _ = up
                .query(&request("x.example.", 1), Duration::from_millis(100))
                .await;
        }
        assert!(
            closed.load(Ordering::SeqCst),
            "writes kept the connection alive"
        );
    }

    #[tokio::test]
    async fn tls_idle_connection_is_closed() {
        let pki = pki();
        let closed = Arc::new(AtomicBool::new(false));
        let closed2 = closed.clone();
        let server = serve(&pki, move |_, mut s| {
            let closed = closed2.clone();
            async move {
                while let Some(q) = read_frame(&mut s).await {
                    write_frame(&mut s, &answer_for(&q, [1, 2, 3, 4])).await;
                }
                closed.store(true, Ordering::SeqCst);
            }
        })
        .await;
        let mut up = upstream(&pki, HOST, &["127.0.0.1"], server.addr.port());
        fast(&mut up, 300, 2_000);
        up.query(&request("a.example.", 1), T).await.unwrap();
        assert!(!closed.load(Ordering::SeqCst));
        assert!(
            wait_for(&closed, Duration::from_secs(3)).await,
            "idle connection stayed open"
        );
        up.query(&request("b.example.", 2), T).await.unwrap();
        assert_eq!(server.accepts.load(Ordering::SeqCst), 2);
    }
}
