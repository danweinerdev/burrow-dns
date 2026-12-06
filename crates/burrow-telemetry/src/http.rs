//! Small HTTP(S) client shared by the InfluxDB and Elasticsearch exporters.
//!
//! Built for the control plane's current-thread runtime: it spawns no tasks and no threads, and
//! it never resolves host names itself. Name resolution goes through an injected [`Resolve`];
//! production resolves through the server's own DNS pipeline (`PipelineResolver` in
//! `burrow-server`), so nothing blocks the control plane. IP-literal hosts skip the resolver. Each
//! resolved address gets `CONNECT_TIMEOUT` before the next is tried.
//!
//! Each request opens its own connection (`Connection: close`); exporters call at most every few
//! seconds so pooling is not worth the state. TLS trusts the webpki roots plus an optional extra
//! CA PEM bundle. The whole request (resolve, connect, handshake, send, receive) is bounded by
//! [`REQUEST_TIMEOUT`].

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use burrow_config::{is_non_public_ip, is_private_ip, redacted_location, redacted_url};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::HeaderMap;
use hyper::header::{CONNECTION, CONTENT_LENGTH, HOST, LOCATION};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

/// Upper bound for one whole request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Connect budget per resolved address, so a blackholed first address does not use up the whole
/// request budget before the next is tried.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Responses larger than this are rejected (exporter replies are tiny).
const MAX_RESPONSE_BYTES: usize = 1 << 20;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asynchronous host-name resolution, injected into [`HttpClient`].
pub trait Resolve: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>>;
}

/// Resolver that answers every lookup with a fixed address list and records the hosts asked.
/// For tests, and for wiring where the addresses are already known.
pub struct FixedResolver {
    addrs: Vec<SocketAddr>,
    asked: std::sync::Mutex<Vec<String>>,
}

impl FixedResolver {
    /// The port of each address is replaced by the port the caller asked for.
    pub fn new(addrs: Vec<SocketAddr>) -> Self {
        Self {
            addrs,
            asked: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Hosts passed to `resolve`, in call order.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Resolve for FixedResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        if let Ok(mut g) = self.asked.lock() {
            g.push(host.to_owned());
        }
        let out = self
            .addrs
            .iter()
            .map(|a| SocketAddr::new(a.ip(), port))
            .collect();
        Box::pin(async move { Ok(out) })
    }
}

#[derive(Debug)]
pub enum HttpError {
    /// Bad URL, scheme or CA bundle.
    Config(String),
    Resolve(io::Error),
    Connect(io::Error),
    Tls(io::Error),
    /// Failure before any status arrived (handshake, send, or the connection dying early).
    Http(String),
    /// A status arrived, but the body was larger than the response cap.
    BodyTooLarge {
        status: StatusCode,
    },
    /// A status arrived, but reading the body failed (e.g. the connection dropped).
    Body {
        status: StatusCode,
        source: String,
    },
    Timeout,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::Config(e) => write!(f, "http config: {e}"),
            HttpError::Resolve(e) => write!(f, "resolve: {e}"),
            HttpError::Connect(e) => write!(f, "connect: {e}"),
            HttpError::Tls(e) => write!(f, "tls: {e}"),
            HttpError::Http(e) => write!(f, "http: {e}"),
            HttpError::BodyTooLarge { status } => {
                write!(f, "http: response too large (status {status})")
            }
            HttpError::Body { status, source } => {
                write!(f, "http: reading body failed (status {status}): {source}")
            }
            HttpError::Timeout => write!(f, "request timed out"),
        }
    }
}

impl std::error::Error for HttpError {}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

#[derive(Clone)]
pub struct HttpClient {
    resolver: Arc<dyn Resolve>,
    tls: TlsConnector,
    max_response_bytes: usize,
    timeout: Duration,
    /// Tests that start on a loopback server but model a public first hop.
    #[cfg(test)]
    test_first_hop_public: bool,
    /// Addresses that tests treat as public for later hops (the real predicate
    /// would call them private).
    #[cfg(test)]
    test_public_addrs: Vec<IpAddr>,
}

impl HttpClient {
    /// `extra_ca_pem` is trusted in addition to the system (webpki) roots.
    pub fn new(resolver: Arc<dyn Resolve>, extra_ca_pem: Option<&[u8]>) -> Result<Self, HttpError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = extra_ca_pem {
            let mut added = 0;
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| HttpError::Config(format!("CA bundle: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| HttpError::Config(format!("CA bundle: {e}")))?;
                added += 1;
            }
            if added == 0 {
                return Err(HttpError::Config("CA bundle holds no certificates".into()));
            }
        }
        let config =
            rustls::ClientConfig::builder_with_provider(Arc::new(burrow_config::tls_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| HttpError::Config(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self {
            resolver,
            tls: TlsConnector::from(Arc::new(config)),
            max_response_bytes: MAX_RESPONSE_BYTES,
            timeout: REQUEST_TIMEOUT,
            #[cfg(test)]
            test_first_hop_public: false,
            #[cfg(test)]
            test_public_addrs: Vec::new(),
        })
    }

    /// Treat the first hop as public in tests, where every server binds loopback.
    #[cfg(test)]
    pub(crate) fn with_test_first_hop_public(mut self) -> Self {
        self.test_first_hop_public = true;
        self
    }

    /// Treat these addresses as public for later hops in tests.
    #[cfg(test)]
    pub(crate) fn with_test_public_addrs(mut self, addrs: Vec<IpAddr>) -> Self {
        self.test_public_addrs = addrs;
        self
    }

    /// Raise the response-size cap (default 1 MiB), for bulk downloads such as blocklists.
    pub fn with_max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Replace the whole-request timeout (default [`REQUEST_TIMEOUT`]).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Send one request. `headers` are added as given; `Host`, `Content-Length` and
    /// `Connection: close` are set here.
    pub async fn request(
        &self,
        method: Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<HttpResponse, HttpError> {
        tokio::time::timeout(self.timeout, self.request_inner(method, url, headers, body))
            .await
            .map_err(|_| HttpError::Timeout)?
    }

    /// [`get_following_with`](Self::get_following_with) without `allow_plaintext`: no `http` hop
    /// may go to a public address.
    pub async fn get_following(
        &self,
        url: &Url,
        headers: &[(&str, &str)],
        max_redirects: u32,
    ) -> Result<HttpResponse, HttpError> {
        self.get_following_with(url, headers, max_redirects, false)
            .await
    }

    /// Like [`request`](Self::request) with GET, but follows 301, 302, 303, 307 and 308 up to
    /// `max_redirects` times (0 follows none: any redirect is a failure). A relative `Location` is
    /// resolved against the current URL; every hop's host goes through the injected resolver. One
    /// timeout covers the whole chain. Exporters use [`request`](Self::request), which never
    /// follows redirects.
    ///
    /// Each hop is checked before anything is sent to it (PRD § Blocking, List transport and
    /// Refresh):
    /// - a redirect from `https` to `http` is refused, whatever `allow_plaintext` says;
    /// - once a chain has started at a public address (the first connection's peer is outside
    ///   [`is_private_ip`]), a later hop may only use addresses outside [`is_non_public_ip`], which
    ///   also covers IPv4-mapped forms, the NAT64 prefix, `0.0.0.0/8` and `::`;
    /// - an `http` hop, the first one included, may use a public address (outside
    ///   [`is_private_ip`]) only with `allow_plaintext`, the list's flag.
    ///
    /// A host resolving to a mix keeps only the addresses a hop may use.
    pub async fn get_following_with(
        &self,
        url: &Url,
        headers: &[(&str, &str)],
        max_redirects: u32,
        allow_plaintext: bool,
    ) -> Result<HttpResponse, HttpError> {
        tokio::time::timeout(self.timeout, async {
            let mut current = url.clone();
            let mut previous: Option<Url> = None;
            let mut hops = 0u32;
            // Classified from the address the first request actually connected to.
            let mut start_public: Option<bool> = None;
            loop {
                let mut addrs = self.resolve(&current).await?;
                // Once the chain starts public, every later hop may only use
                // public addresses. Filter rather than trusting the first one,
                // so a host resolving to a mix cannot slip a private address in.
                if start_public == Some(true) {
                    let had_addrs = !addrs.is_empty();
                    addrs.retain(|a| self.is_public_target(a.ip()));
                    if had_addrs && addrs.is_empty() {
                        let from = previous.as_ref().unwrap_or(&current);
                        return Err(HttpError::Http(inward_redirect_error(from, &current)));
                    }
                }
                // Plaintext to a public address needs the list's flag, on
                // every hop, so the request (and any query token) is never
                // sent in the clear without it.
                if current.scheme() == "http" && !allow_plaintext {
                    let had_addrs = !addrs.is_empty();
                    addrs.retain(|a| self.is_private_hop(a.ip()));
                    if had_addrs && addrs.is_empty() {
                        return Err(HttpError::Http(plaintext_error(&current)));
                    }
                }
                let (resp, connected) = self
                    .request_on(&current, addrs, Method::GET, headers, Vec::new())
                    .await?;
                if start_public.is_none() {
                    start_public = Some(self.first_hop_is_public(connected.ip()));
                }
                if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                    tracing::debug!(url = %redacted_url(&current), redirects = hops, "http: final url");
                    return Ok(resp);
                }
                if hops >= max_redirects {
                    return Err(HttpError::Http(format!(
                        "too many redirects: chain of {} exceeds the limit of {max_redirects}",
                        hops + 1
                    )));
                }
                let loc = resp
                    .headers
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        HttpError::Http(format!("redirect {} without a Location", resp.status))
                    })?;
                let next = next_hop(&current, loc)?;
                previous = Some(current);
                hops += 1;
                current = next;
            }
        })
        .await
        .map_err(|_| HttpError::Timeout)?
    }

    /// Classify the first hop from the address it actually connected to. Only the PRD's private
    /// set ([`is_private_ip`]) makes a private start: an address merely in the wider rejection
    /// set (say `64:ff9b::808:808`, a public host behind NAT64) starts a public chain.
    fn first_hop_is_public(&self, ip: IpAddr) -> bool {
        #[cfg(test)]
        if self.test_first_hop_public {
            return true;
        }
        !is_private_ip(ip)
    }

    /// Whether a later hop may connect to `ip` when the chain started public.
    fn is_public_target(&self, ip: IpAddr) -> bool {
        #[cfg(test)]
        if self.test_public_addrs.contains(&ip) {
            return true;
        }
        !is_non_public_ip(ip)
    }

    /// Whether an `http` hop may use `ip` without `allow_plaintext`: only an address in the
    /// PRD's private set, never one that is merely refused as a redirect target.
    fn is_private_hop(&self, ip: IpAddr) -> bool {
        #[cfg(test)]
        if self.test_public_addrs.contains(&ip) {
            return false;
        }
        is_private_ip(ip)
    }

    async fn request_inner(
        &self,
        method: Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<HttpResponse, HttpError> {
        let addrs = self.resolve(url).await?;
        let (resp, _) = self.request_on(url, addrs, method, headers, body).await?;
        Ok(resp)
    }

    /// Resolve a URL's host to the addresses to try, in order. An IP literal
    /// bypasses the injected resolver.
    async fn resolve(&self, url: &Url) -> Result<Vec<SocketAddr>, HttpError> {
        let host = url
            .host_str()
            .ok_or_else(|| HttpError::Config("url has no host".into()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| HttpError::Config("url has no port".into()))?;
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        match bare_host.parse::<IpAddr>() {
            Ok(ip) => Ok(vec![SocketAddr::new(ip, port)]),
            Err(_) => self
                .resolver
                .resolve(bare_host, port)
                .await
                .map_err(HttpError::Resolve),
        }
    }

    /// Connect to one of `addrs` and send the request. Also returns the address
    /// actually connected to.
    async fn request_on(
        &self,
        url: &Url,
        addrs: Vec<SocketAddr>,
        method: Method,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<(HttpResponse, SocketAddr), HttpError> {
        let tls = match url.scheme() {
            "http" => false,
            "https" => true,
            s => return Err(HttpError::Config(format!("unsupported scheme {s:?}"))),
        };
        let host = url
            .host_str()
            .ok_or_else(|| HttpError::Config("url has no host".into()))?;
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let (tcp, connected) = connect_any(&addrs).await?;

        let mut req = Request::builder().method(method).uri(match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        });
        let authority = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        };
        req = req
            .header(HOST, authority)
            .header(CONNECTION, "close")
            .header(CONTENT_LENGTH, body.len());
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        // A header or target the request cannot carry (say a credential with a newline inside)
        // is a configuration problem that retrying cannot fix. The error never holds the value.
        let req = req
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| HttpError::Config(format!("cannot build the request: {e}")))?;

        let resp = if tls {
            let name = ServerName::try_from(bare_host.to_owned())
                .map_err(|e| HttpError::Config(format!("server name: {e}")))?;
            let stream = self.tls.connect(name, tcp).await.map_err(HttpError::Tls)?;
            exchange(TokioIo::new(stream), req, self.max_response_bytes).await?
        } else {
            exchange(TokioIo::new(tcp), req, self.max_response_bytes).await?
        };
        Ok((resp, connected))
    }
}

/// The URL a redirect to `loc` leads to from `current`: a relative `Location` is resolved
/// against `current`, and a move from `https` to `http` is refused.
fn next_hop(current: &Url, loc: &str) -> Result<Url, HttpError> {
    let next = current.join(loc).map_err(|e| {
        HttpError::Http(format!(
            "bad redirect Location {}: {e}",
            redacted_location(loc)
        ))
    })?;
    if current.scheme() == "https" && next.scheme() == "http" {
        return Err(HttpError::Http(downgrade_error(current, &next)));
    }
    Ok(next)
}

/// The error line for an `https` to `http` redirect, with both URLs redacted.
fn downgrade_error(current: &Url, next: &Url) -> String {
    format!(
        "redirect from https to http refused ({} -> {})",
        redacted_url(current),
        redacted_url(next)
    )
}

/// The error line for an `http` hop to a public address without `allow_plaintext`, redacted.
fn plaintext_error(to: &Url) -> String {
    format!(
        "plaintext http to a public address refused ({}); set `allow_plaintext = true` on the \
         list to allow it",
        redacted_url(to)
    )
}

/// The error line for a public chain redirected to a private hop, redacted.
fn inward_redirect_error(from: &Url, to: &Url) -> String {
    format!(
        "redirect from a public address into a private one refused ({} -> {})",
        redacted_url(from),
        redacted_url(to)
    )
}

async fn connect_any(addrs: &[SocketAddr]) -> Result<(TcpStream, SocketAddr), HttpError> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "resolver returned no addresses");
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                let peer = s.peer_addr().unwrap_or(*addr);
                return Ok((s, peer));
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, "connect timed out"),
        }
    }
    Err(HttpError::Connect(last))
}

/// Drive the connection and one request on the current task (no spawn).
async fn exchange<I>(
    io: I,
    req: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<HttpResponse, HttpError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| HttpError::Http(e.to_string()))?;
    let mut conn = std::pin::pin!(conn);
    // Set once headers arrive, so later failures carry the status.
    let got_status = std::sync::atomic::AtomicU16::new(0);
    let work = async {
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| HttpError::Http(e.to_string()))?;
        let status_code = resp.status();
        got_status.store(status_code.as_u16(), std::sync::atomic::Ordering::Relaxed);
        let status = status_code.as_u16();
        let headers = resp.headers().clone();
        let mut body = resp.into_body();
        let mut buf = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| HttpError::Body {
                status: status_code,
                source: e.to_string(),
            })?;
            if let Ok(data) = frame.into_data() {
                if buf.len() + data.len() > max_bytes {
                    return Err(HttpError::BodyTooLarge {
                        status: status_code,
                    });
                }
                buf.extend_from_slice(&data);
            }
        }
        Ok(HttpResponse {
            status,
            headers,
            body: Bytes::from(buf),
        })
    };
    let mut work = std::pin::pin!(work);
    tokio::select! {
        r = &mut work => r,
        c = &mut conn => match c {
            Err(e) => Err(
                match StatusCode::from_u16(got_status.load(std::sync::atomic::Ordering::Relaxed)) {
                    Ok(status) => HttpError::Body { status, source: e.to_string() },
                    Err(_) => HttpError::Http(e.to_string()),
                },
            ),
            // The connection may finish (server closed after replying) just before the response
            // is read from the channel; if no response was delivered, `work` fails by itself.
            Ok(()) => work.await,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Attempts at finding a port free on both addresses of a pair.
    const PAIR_ATTEMPTS: usize = 64;

    /// Two sockets on one port: `bind_first` picks a port (normally by binding port 0) and
    /// `bind_second` takes the same port on another address. Another test or process may already
    /// hold that port on the second address, so a pair that fails with `AddrInUse` is released
    /// (dropping the first socket) and tried again on a fresh port, at most [`PAIR_ATTEMPTS`]
    /// times. Any other error, or running out of attempts, fails the test. Both sockets are held
    /// from the moment they are bound, so nothing can take the port between the two binds.
    fn same_port_pair<A, B>(
        mut bind_first: impl FnMut() -> io::Result<(A, u16)>,
        mut bind_second: impl FnMut(u16) -> io::Result<B>,
    ) -> (A, B, u16) {
        for _ in 0..PAIR_ATTEMPTS {
            let (first, port) = match bind_first() {
                Ok(x) => x,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("binding the first address of a pair: {e}"),
            };
            match bind_second(port) {
                Ok(second) => return (first, second, port),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("binding the second address of a pair on port {port}: {e}"),
            }
        }
        panic!("no port was free on both addresses after {PAIR_ATTEMPTS} attempts");
    }

    /// A listening socket on `ip:port` (port 0 picks one), with the given accept backlog.
    fn bind_v4(ip: Ipv4Addr, port: u16, backlog: u32) -> io::Result<(TcpListener, u16)> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(SocketAddr::new(ip.into(), port))?;
        let listener = socket.listen(backlog)?;
        let port = listener.local_addr()?.port();
        Ok((listener, port))
    }

    /// Listeners on `first` and `second` sharing one port (see [`same_port_pair`]).
    fn listener_pair(first: Ipv4Addr, second: Ipv4Addr) -> (TcpListener, TcpListener, u16) {
        same_port_pair(
            || bind_v4(first, 0, 1024),
            |port| bind_v4(second, port, 1024).map(|(l, _)| l),
        )
    }

    /// Fill `listener`'s accept queue (bound with backlog 0) and never drain it: connects hang.
    /// The fillers are made with blocking std sockets so this works under a paused tokio clock.
    fn blackhole(listener: TcpListener) -> (TcpListener, Vec<std::net::TcpStream>) {
        let addr = listener.local_addr().unwrap();
        let mut fillers = Vec::new();
        while let Ok(s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            fillers.push(s);
            assert!(fillers.len() < 64, "backlog never filled");
        }
        (listener, fillers)
    }

    /// The pair helper retries only `AddrInUse`, on a fresh port each time, and keeps both
    /// sockets of the pair it returns.
    #[test]
    fn same_port_pair_retries_only_addr_in_use_on_a_fresh_port() {
        let mut next_port = 1000u16;
        let mut released = Vec::new();
        let mut busy = 2;
        let (first, second, port) = same_port_pair(
            || {
                next_port += 1;
                Ok((next_port, next_port))
            },
            |port| {
                if busy > 0 {
                    busy -= 1;
                    released.push(port);
                    return Err(io::Error::from(io::ErrorKind::AddrInUse));
                }
                Ok(port)
            },
        );
        assert_eq!((first, second, port), (1003, 1003, 1003));
        assert_eq!(released, [1001, 1002], "each retry used a fresh port");
    }

    #[test]
    #[should_panic(expected = "binding the second address of a pair on port 7")]
    fn same_port_pair_fails_on_any_other_error() {
        same_port_pair(
            || Ok(((), 7)),
            |_| Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied)),
        );
    }

    #[test]
    #[should_panic(expected = "no port was free on both addresses after 64 attempts")]
    fn same_port_pair_gives_up_after_bounded_attempts() {
        same_port_pair(
            || Ok(((), 7)),
            |_| Err::<(), _>(io::Error::from(io::ErrorKind::AddrInUse)),
        );
    }

    /// The real pair holds one port on both loopback addresses at once.
    #[tokio::test]
    async fn listener_pair_binds_both_addresses_on_one_port() {
        for _ in 0..32 {
            let (a, b, port) = listener_pair(Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::LOCALHOST);
            assert_eq!(
                a.local_addr().unwrap(),
                SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), port)
            );
            assert_eq!(
                b.local_addr().unwrap(),
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)
            );
        }
    }

    async fn serve_once(listener: TcpListener, raw: &'static [u8]) {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = tcp.read(&mut buf).await;
        tcp.write_all(raw).await.unwrap();
        // Dropping the socket closes it, cutting off any promised body.
    }

    async fn good_listener() -> (TcpListener, u16) {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    }

    async fn listener_on(ip: Ipv4Addr) -> (TcpListener, u16) {
        let l = TcpListener::bind((ip, 0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    }

    /// Serve one request with a 302 to `location`.
    async fn serve_redirect(listener: TcpListener, location: String) {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = tcp.read(&mut buf).await;
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        tcp.write_all(resp.as_bytes()).await.unwrap();
    }

    #[test]
    fn http_log_url_strips_userinfo_and_query() {
        let u = Url::parse("https://alice:s3cret@lists.example.com:8443/a.txt?token=hunter2#frag")
            .unwrap();
        assert_eq!(redacted_url(&u), "https://lists.example.com:8443/a.txt?…#…");
        let v = Url::parse("https://lists.example.com/a.txt").unwrap();
        assert_eq!(redacted_url(&v), "https://lists.example.com/a.txt");
        let six = Url::parse("https://[::1]:8080/v6.txt?x=1").unwrap();
        assert_eq!(redacted_url(&six), "https://[::1]:8080/v6.txt?…");
    }

    #[test]
    fn http_redirect_errors_strip_userinfo_and_query() {
        let current =
            Url::parse("https://alice:s3cret@lists.example.com/a.txt?token=hunter2").unwrap();
        let next = Url::parse("http://bob:pw@evil.example/b.txt?q=1").unwrap();
        let msg = downgrade_error(&current, &next);
        assert_eq!(
            msg,
            "redirect from https to http refused \
             (https://lists.example.com/a.txt?… -> http://evil.example/b.txt?…)"
        );
        assert!(!msg.contains("s3cret") && !msg.contains("hunter2") && !msg.contains("pw"));

        assert_eq!(
            redacted_location("http://alice:s3cret@evil.example/x?q=1"),
            "http://evil.example/x?…"
        );
    }

    #[tokio::test]
    async fn redirect_from_public_into_private_targets_is_refused() {
        for (target, resolved) in [
            ("http://127.0.0.1:9/next", Ipv4Addr::LOCALHOST),
            ("https://localhost:9/next", Ipv4Addr::LOCALHOST),
            ("https://10.1.2.3/next", Ipv4Addr::LOCALHOST),
            // A host name, resolved to a LAN address.
            ("http://lan.test:9/next", Ipv4Addr::new(192, 168, 1, 5)),
            ("http://192.168.1.5:9/next", Ipv4Addr::LOCALHOST),
            ("http://[fd00::1]:9/next", Ipv4Addr::LOCALHOST),
            ("http://100.64.0.1:9/next", Ipv4Addr::LOCALHOST),
        ] {
            let (start, port) = good_listener().await;
            tokio::spawn(serve_redirect(start, target.to_string()));
            let resolver = Arc::new(FixedResolver::new(vec![SocketAddr::new(
                resolved.into(),
                0,
            )]));
            let client = HttpClient::new(resolver, None)
                .unwrap()
                .with_test_first_hop_public();
            let url = Url::parse(&format!("http://127.0.0.1:{port}/start")).unwrap();
            let err = client.get_following(&url, &[], 3).await.expect_err(target);
            let msg = err.to_string();
            assert!(
                msg.contains("redirect from a public address into a private one refused"),
                "{target}: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn redirect_private_to_private_is_allowed() {
        let (target, target_port) = good_listener().await;
        tokio::spawn(serve_once(
            target,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ));
        let (start, port) = good_listener().await;
        tokio::spawn(serve_redirect(
            start,
            format!("http://127.0.0.1:{target_port}/next"),
        ));
        let client = HttpClient::new(Arc::new(FixedResolver::new(Vec::new())), None).unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/start")).unwrap();
        let resp = client.get_following(&url, &[], 3).await.unwrap();
        assert_eq!(&resp.body[..], b"ok");
    }

    #[tokio::test]
    async fn redirect_public_to_public_is_allowed() {
        let (target, target_port) = good_listener().await;
        tokio::spawn(serve_once(
            target,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ));
        let (start, port) = good_listener().await;
        tokio::spawn(serve_redirect(
            start,
            format!("http://127.0.0.1:{target_port}/next"),
        ));
        let client = HttpClient::new(Arc::new(FixedResolver::new(Vec::new())), None)
            .unwrap()
            .with_test_first_hop_public()
            .with_test_public_addrs(vec![Ipv4Addr::LOCALHOST.into()]);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/start")).unwrap();
        // Both hops are public `http`: the list's `allow_plaintext` is set.
        let resp = client.get_following_with(&url, &[], 3, true).await.unwrap();
        assert_eq!(&resp.body[..], b"ok");
    }

    /// A host that resolves to a private and a public address may only be
    /// reached at the public one, so the private listener's body must not win.
    #[tokio::test]
    async fn redirect_to_mixed_resolution_host_keeps_only_public_addresses() {
        let (public, private, port) =
            listener_pair(Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::LOCALHOST);
        tokio::spawn(serve_once(
            public,
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npublic",
        ));
        tokio::spawn(serve_once(
            private,
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nprivate",
        ));
        let (start, start_port) = good_listener().await;
        tokio::spawn(serve_redirect(
            start,
            format!("http://mixed.test:{port}/next"),
        ));
        let resolver = Arc::new(FixedResolver::new(vec![
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
            SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0),
        ]));
        let client = HttpClient::new(resolver, None)
            .unwrap()
            .with_test_first_hop_public()
            .with_test_public_addrs(vec![Ipv4Addr::new(127, 0, 0, 2).into()]);
        let url = Url::parse(&format!("http://127.0.0.1:{start_port}/start")).unwrap();
        // The hop is public `http`: the list's `allow_plaintext` is set.
        let resp = client.get_following_with(&url, &[], 3, true).await.unwrap();
        assert_eq!(&resp.body[..], b"public");
    }

    /// Serve one request with a 200 `body`; returns how many connections it accepted.
    fn serve_counting(
        listener: TcpListener,
        body: &'static str,
    ) -> Arc<std::sync::atomic::AtomicUsize> {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = tcp.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            }
        });
        hits
    }

    fn hits(h: &std::sync::atomic::AtomicUsize) -> usize {
        h.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// IPv4-mapped forms of a private address, the NAT64 prefix, and
    /// `0.0.0.0/8` and `::`, are private targets too: a public chain may not
    /// reach them, whether as a literal or through the resolver. A live
    /// listener on loopback proves no request got through.
    #[tokio::test]
    async fn redirect_from_public_into_mapped_nat64_and_unspecified_forms_is_refused() {
        let (inner, inner_port) = good_listener().await;
        let inner_hits = serve_counting(inner, "inner");
        let p = inner_port;
        for (target, resolved) in [
            (format!("http://[::ffff:127.0.0.1]:{p}/next"), None),
            (format!("http://[::ffff:7f00:1]:{p}/next"), None),
            (format!("http://[::ffff:10.0.0.1]:{p}/next"), None),
            (format!("http://0.0.0.0:{p}/next"), None),
            (format!("http://0.1.2.3:{p}/next"), None),
            (format!("http://[::]:{p}/next"), None),
            (format!("http://[64:ff9b::7f00:1]:{p}/next"), None),
            (format!("http://[64:ff9b::a00:1]:{p}/next"), None),
            (
                format!("http://mapped.test:{p}/next"),
                Some("::ffff:127.0.0.1".parse::<IpAddr>().unwrap()),
            ),
            (
                format!("http://nat64.test:{p}/next"),
                Some("64:ff9b::7f00:1".parse::<IpAddr>().unwrap()),
            ),
            (
                format!("http://zero.test:{p}/next"),
                Some("0.0.0.0".parse::<IpAddr>().unwrap()),
            ),
        ] {
            let (start, port) = good_listener().await;
            tokio::spawn(serve_redirect(start, target.clone()));
            let resolver = Arc::new(FixedResolver::new(
                resolved
                    .map(|ip| SocketAddr::new(ip, 0))
                    .into_iter()
                    .collect(),
            ));
            let client = HttpClient::new(resolver, None)
                .unwrap()
                .with_test_first_hop_public();
            let url = Url::parse(&format!("http://127.0.0.1:{port}/start")).unwrap();
            let err = client
                .get_following_with(&url, &[], 3, true)
                .await
                .expect_err(&target);
            let msg = err.to_string();
            assert!(
                msg.contains("redirect from a public address into a private one refused"),
                "{target}: {msg}"
            );
        }
        assert_eq!(hits(&inner_hits), 0, "no request reached a private address");
    }

    /// A chain that starts at an address merely in the wider rejection set
    /// (a NAT64 form of a public address, say) is not a private start: it
    /// may not move to loopback either.
    #[tokio::test]
    async fn rejection_set_start_is_not_a_private_start() {
        assert!(is_non_public_ip("64:ff9b::808:808".parse().unwrap()));
        let client = HttpClient::new(Arc::new(FixedResolver::new(Vec::new())), None).unwrap();
        for ip in ["64:ff9b::808:808", "::ffff:10.0.0.1", "0.0.0.0", "::"] {
            assert!(client.first_hop_is_public(ip.parse().unwrap()), "{ip}");
        }
        assert!(!client.first_hop_is_public("10.0.0.1".parse().unwrap()));
    }

    /// The first hop over `http` to a public address needs the list's
    /// `allow_plaintext`; the request is never sent without it.
    #[tokio::test]
    async fn plaintext_first_hop_to_a_public_address_needs_the_flag() {
        let (l, port) = listener_on(Ipv4Addr::new(127, 0, 0, 2)).await;
        let served = serve_counting(l, "ok");
        let public = || {
            HttpClient::new(
                Arc::new(FixedResolver::new(vec![SocketAddr::new(
                    Ipv4Addr::new(127, 0, 0, 2).into(),
                    0,
                )])),
                None,
            )
            .unwrap()
            .with_test_public_addrs(vec![Ipv4Addr::new(127, 0, 0, 2).into()])
        };
        for (done, url) in [
            format!("http://127.0.0.2:{port}/list.txt?token=hunter2"),
            format!("http://lists.test:{port}/list.txt?token=hunter2"),
        ]
        .into_iter()
        .enumerate()
        {
            let url = Url::parse(&url).unwrap();
            // The compatible entry point is the secure default.
            for err in [
                public().get_following(&url, &[], 3).await.unwrap_err(),
                public()
                    .get_following_with(&url, &[], 3, false)
                    .await
                    .unwrap_err(),
            ] {
                let msg = err.to_string();
                assert!(
                    msg.contains("plaintext http to a public address refused"),
                    "{msg}"
                );
                assert!(msg.contains("allow_plaintext"), "{msg}");
                assert!(!msg.contains("hunter2"), "{msg}");
            }
            assert_eq!(hits(&served), done, "nothing sent in plaintext");
            let resp = public()
                .get_following_with(&url, &[], 3, true)
                .await
                .unwrap();
            assert_eq!(&resp.body[..], b"ok");
        }
        assert_eq!(hits(&served), 2);
    }

    /// Every later `http` hop to a public address needs the flag too, also
    /// when the chain started at a private address.
    #[tokio::test]
    async fn plaintext_redirect_hop_to_a_public_address_needs_the_flag() {
        let (l, target_port) = listener_on(Ipv4Addr::new(127, 0, 0, 2)).await;
        let served = serve_counting(l, "public");
        let run = |allow: bool| async move {
            let (start, port) = good_listener().await;
            tokio::spawn(serve_redirect(
                start,
                format!("http://127.0.0.2:{target_port}/next?token=hunter2"),
            ));
            let client = HttpClient::new(Arc::new(FixedResolver::new(Vec::new())), None)
                .unwrap()
                .with_test_public_addrs(vec![Ipv4Addr::new(127, 0, 0, 2).into()]);
            let url = Url::parse(&format!("http://127.0.0.1:{port}/start")).unwrap();
            client.get_following_with(&url, &[], 3, allow).await
        };
        let msg = run(false).await.unwrap_err().to_string();
        assert!(
            msg.contains("plaintext http to a public address refused"),
            "{msg}"
        );
        assert!(!msg.contains("hunter2"), "{msg}");
        assert_eq!(hits(&served), 0);
        assert_eq!(&run(true).await.unwrap().body[..], b"public");
    }

    /// A plaintext hop to a host resolving to a private and a public address
    /// without the flag may only use the private one.
    #[tokio::test]
    async fn plaintext_hop_to_mixed_resolution_host_keeps_only_private_addresses() {
        let (public, private, port) =
            listener_pair(Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::LOCALHOST);
        let public_hits = serve_counting(public, "public");
        let _private_hits = serve_counting(private, "private");
        let resolver = Arc::new(FixedResolver::new(vec![
            SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
        ]));
        let client = HttpClient::new(resolver, None)
            .unwrap()
            .with_test_public_addrs(vec![Ipv4Addr::new(127, 0, 0, 2).into()]);
        let url = Url::parse(&format!("http://mixed.test:{port}/l.txt")).unwrap();
        let resp = client.get_following(&url, &[], 3).await.unwrap();
        assert_eq!(&resp.body[..], b"private");
        assert_eq!(hits(&public_hits), 0);
    }

    /// The `https` to `http` ban holds whatever `allow_plaintext` says.
    #[test]
    fn redirect_from_https_to_http_is_refused_even_with_the_flag() {
        let from = Url::parse("https://lists.example/a.txt?token=hunter2").unwrap();
        for loc in ["http://lists.example/b.txt", "HTTP://lists.example/b.txt"] {
            let msg = next_hop(&from, loc).unwrap_err().to_string();
            assert!(msg.contains("redirect from https to http refused"), "{msg}");
            assert!(!msg.contains("hunter2"), "{msg}");
        }
        assert_eq!(
            next_hop(&from, "/c.txt").unwrap().as_str(),
            "https://lists.example/c.txt"
        );
        let plain = Url::parse("http://10.0.0.1/a.txt").unwrap();
        assert!(next_hop(&plain, "https://lists.example/").is_ok());
    }

    /// A header value the request cannot carry (an API key with a newline
    /// inside) is a configuration error, never retried, and its value is not
    /// echoed.
    #[tokio::test]
    async fn invalid_header_value_is_a_config_error_without_the_value() {
        let (l, port) = good_listener().await;
        let _hits = serve_counting(l, "ok");
        let client = HttpClient::new(Arc::new(FixedResolver::new(Vec::new())), None).unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let err = client
            .request(
                Method::POST,
                &url,
                &[("authorization", "ApiKey s3c\nret")],
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, HttpError::Config(_)), "{err:?}");
        assert!(!err.to_string().contains("s3c"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn http_blackholed_first_address_then_second_succeeds_within_budget() {
        let (good, hole, port) = same_port_pair(
            || bind_v4(Ipv4Addr::LOCALHOST, 0, 1024),
            |port| bind_v4(Ipv4Addr::new(127, 0, 0, 2), port, 0).map(|(l, _)| l),
        );
        let _hole = blackhole(hole);
        tokio::spawn(serve_once(
            good,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ));
        let resolver = Arc::new(FixedResolver::new(vec![
            SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
        ]));
        let client = HttpClient::new(resolver, None).unwrap();
        let url = Url::parse(&format!("http://example.test:{port}/")).unwrap();
        let started = tokio::time::Instant::now();
        let resp = client
            .request(Method::GET, &url, &[], Vec::new())
            .await
            .unwrap();
        assert_eq!(&resp.body[..], b"ok");
        let took = started.elapsed();
        assert!(took >= CONNECT_TIMEOUT, "{took:?}");
        assert!(took < REQUEST_TIMEOUT, "{took:?}");
    }

    #[tokio::test]
    async fn http_body_cut_off_after_status_carries_the_status() {
        let (l, port) = good_listener().await;
        tokio::spawn(serve_once(
            l,
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nabc",
        ));
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let client = HttpClient::new(Arc::new(FixedResolver::new(Vec::new())), None).unwrap();
        let err = client
            .request(Method::GET, &url, &[], Vec::new())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, HttpError::Body { status, .. } if *status == StatusCode::OK),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn http_oversized_body_is_body_too_large_with_status() {
        let (l, port) = good_listener().await;
        tokio::spawn(serve_once(
            l,
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
        ));
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let client = HttpClient::new(Arc::new(FixedResolver::new(Vec::new())), None)
            .unwrap()
            .with_max_response_bytes(4);
        let err = client
            .request(Method::GET, &url, &[], Vec::new())
            .await
            .unwrap_err();
        assert!(
            matches!(err, HttpError::BodyTooLarge { status } if status == StatusCode::OK),
            "{err:?}"
        );
    }
}
