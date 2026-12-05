//! DNS over HTTPS listener (RFC 8484).
//!
//! TLS (ALPN `h2`, `http/1.1`) as for DoT, then hyper's `auto` server, which
//! detects HTTP/2 or HTTP/1.1 per connection. Only the configured path is
//! served:
//!
//! A client outside `server.allow_clients` never gets this far: the shared
//! accept loop closes its connection at accept, before the TLS handshake or
//! any request is read, and counts one refused query (PRD § Listeners, Client
//! ACL).
//!
//! | Request | Response |
//! |---|---|
//! | other path | 404 |
//! | method other than GET or POST | 405 with `Allow: GET, POST` |
//! | GET without a valid `dns` parameter (base64url, padding optional) | 400 |
//! | POST whose `Content-Type` is not `application/dns-message` | 415 |
//! | POST body empty or over 65535 bytes | 400 |
//! | POST body not received within [`DOH_BODY_TIMEOUT`] | 408 |
//! | DNS message shorter than a header, or a response | 400 |
//! | otherwise | 200, `application/dns-message`, `Cache-Control: max-age=<min answer TTL>` |
//!
//! The 200 body is the pipeline's response encoded as for TCP (never cut to a
//! UDP size), with the client's message ID echoed (RFC 8484 says clients
//! SHOULD use 0). A response with an error rcode or no answers has
//! `max-age=0`.
//!
//! Each request takes a permit from the server's shared in-flight semaphore
//! only after its body has been read, so a slow uploader holds no permit.
//! Waiting on upstreams is bounded separately by the pipeline's forwarding
//! budget, as for every listener.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD_INDIFFERENT;
use bytes::Bytes;
use hickory_proto::op::{Message, ResponseCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

use crate::dot::handshake;
use crate::pipeline::Pipeline;
use crate::tcp::{MAX_CONN_INFLIGHT, TcpListener, stopped};
use crate::tls::CertStore;
use crate::wire::encode_tcp;
use crate::{QueryContext, Transport};

/// Media type of DoH request and response bodies, shared with the DoH upstream.
pub use burrow_upstream::DNS_MESSAGE;

/// Largest DNS message accepted in a GET parameter or POST body.
pub const DOH_MAX_MESSAGE: usize = burrow_upstream::MAX_MESSAGE;

/// A connection with no request in progress for this long is closed
/// gracefully (HTTP/2 GOAWAY, or HTTP/1.1 close after the current response).
pub const DOH_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// HTTP/1.1: the request headers must arrive within this long, including the
/// next request on a kept-alive connection.
pub const DOH_H1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/2: the server pings a connection after this long without traffic...
pub const DOH_H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// ...and closes it if the ping is not answered within this long.
pub const DOH_H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/2: concurrent streams per connection, matching the per-connection
/// in-flight bound of TCP and DoT.
pub const DOH_MAX_STREAMS: u32 = MAX_CONN_INFLIGHT as u32;

/// A POST body must be fully received within this long.
pub const DOH_BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// After a graceful close starts (idle or shutdown), a connection still open
/// after this long is dropped, e.g. a peer that stopped reading.
pub const DOH_CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Longest base64url `dns` parameter that can decode to [`DOH_MAX_MESSAGE`].
const MAX_GET_PARAM: usize = DOH_MAX_MESSAGE.div_ceil(3) * 4;

type Body = Full<Bytes>;

pub(crate) struct DohParams {
    pub pipeline: Arc<Pipeline>,
    pub inflight: Arc<Semaphore>,
    pub certs: Arc<CertStore>,
    pub path: String,
    pub handshake: Duration,
    pub idle: Duration,
}

/// What every request on every connection of one listener shares.
struct Shared {
    pipeline: Arc<Pipeline>,
    inflight: Arc<Semaphore>,
    path: String,
    shutdown: watch::Receiver<bool>,
}

pub(crate) async fn serve(
    listener: TcpListener,
    params: DohParams,
    shutdown: watch::Receiver<bool>,
) {
    let shared = Arc::new(Shared {
        pipeline: params.pipeline,
        inflight: params.inflight,
        path: params.path,
        shutdown: shutdown.clone(),
    });
    let acl = Arc::clone(&shared.pipeline);
    let certs = params.certs;
    let (timeout, idle) = (params.handshake, params.idle);
    let rx = shutdown.clone();
    listener
        .accept_loop("doh", Transport::Doh, acl, shutdown, move |stream, peer| {
            // Read the configs at accept: a later reload never touches this
            // connection.
            let config = certs.current().doh();
            let shared = shared.clone();
            let mut shutdown = rx.clone();
            async move {
                let Some(tls) =
                    handshake(stream, peer, config, timeout, &mut shutdown, Transport::Doh).await
                else {
                    return;
                };
                serve_http(tls, peer, shared, shutdown, idle).await;
            }
        })
        .await;
}

/// Requests in progress on one connection, and when the last one ended.
struct Activity {
    base: Instant,
    active: AtomicUsize,
    last_ms: AtomicU64,
}

struct ActiveGuard(Arc<Activity>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        let ms = u64::try_from(self.0.base.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.0.last_ms.store(ms, Ordering::Relaxed);
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Activity {
    fn new() -> Arc<Activity> {
        Arc::new(Activity {
            base: Instant::now(),
            active: AtomicUsize::new(0),
            last_ms: AtomicU64::new(0),
        })
    }

    fn begin(self: &Arc<Self>) -> ActiveGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        ActiveGuard(self.clone())
    }

    /// When the connection becomes idle if nothing else happens. While a
    /// request is in progress, the time of the next check.
    fn idle_deadline(&self, idle: Duration) -> Instant {
        if self.active.load(Ordering::Acquire) > 0 {
            return Instant::now() + idle;
        }
        self.base + Duration::from_millis(self.last_ms.load(Ordering::Relaxed)) + idle
    }
}

async fn serve_http<S>(
    io: S,
    peer: SocketAddr,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
    idle: Duration,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let activity = Activity::new();
    let svc = {
        let activity = activity.clone();
        service_fn(move |req: Request<Incoming>| {
            let guard = activity.begin();
            let shared = shared.clone();
            async move {
                let response = respond(req, &shared, peer).await;
                drop(guard);
                Ok::<_, Infallible>(response)
            }
        })
    };
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(DOH_H1_HEADER_READ_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(DOH_H2_KEEPALIVE_INTERVAL)
        .keep_alive_timeout(DOH_H2_KEEPALIVE_TIMEOUT)
        .max_concurrent_streams(DOH_MAX_STREAMS);
    let conn = builder.serve_connection(TokioIo::new(io), svc);
    tokio::pin!(conn);

    // Set once a graceful close has started: the time to give up on it.
    let mut closing: Option<Instant> = None;
    loop {
        let wake = closing.unwrap_or_else(|| activity.idle_deadline(idle));
        tokio::select! {
            r = conn.as_mut() => {
                if let Err(e) = r {
                    tracing::debug!(client = %peer, error = %e, "doh connection error");
                }
                return;
            }
            _ = stopped(&mut shutdown), if closing.is_none() => {
                conn.as_mut().graceful_shutdown();
                closing = Some(Instant::now() + DOH_CLOSE_GRACE);
            }
            _ = tokio::time::sleep_until(wake) => {
                if closing.is_some() {
                    tracing::debug!(client = %peer, "doh: graceful close timed out; dropping");
                    return;
                }
                if activity.idle_deadline(idle) <= Instant::now() {
                    tracing::debug!(client = %peer, "doh: idle; closing");
                    conn.as_mut().graceful_shutdown();
                    closing = Some(Instant::now() + DOH_CLOSE_GRACE);
                }
            }
        }
    }
}

async fn respond(req: Request<Incoming>, shared: &Shared, peer: SocketAddr) -> Response<Body> {
    let on_path = req.uri().path() == shared.path;
    let method_ok = req.method() == Method::GET || req.method() == Method::POST;

    if !on_path {
        return status(StatusCode::NOT_FOUND);
    }
    if !method_ok {
        let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
        r.headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, POST"));
        return r;
    }
    let wire = match extract(req).await {
        Ok(w) => w,
        Err(code) => return status(code),
    };

    let mut shutdown = shared.shutdown.clone();
    let _permit = tokio::select! {
        p = shared.inflight.clone().acquire_owned() => match p {
            Ok(p) => p,
            Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
        },
        _ = stopped(&mut shutdown) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let ctx = QueryContext::new(peer, Transport::Doh);
    let Some(reply) = shared.pipeline.handle_wire(&ctx, &wire).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some(bytes) = encode_tcp(&reply.response) else {
        return status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut r = Response::new(Full::new(Bytes::from(bytes)));
    let headers = r.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
    let cache = format!("max-age={}", max_age(&reply.response));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_str(&cache).expect("ASCII digits"),
    );
    r
}

/// The DNS query carried by a GET or POST, or the status to answer instead.
async fn extract(req: Request<Incoming>) -> Result<Vec<u8>, StatusCode> {
    if req.method() == Method::GET {
        return get_wire(&req);
    }
    post_wire(req).await
}

/// The DNS query in a GET's `dns` parameter.
fn get_wire(req: &Request<Incoming>) -> Result<Vec<u8>, StatusCode> {
    {
        let param = req
            .uri()
            .query()
            .unwrap_or("")
            .split('&')
            .find_map(|kv| kv.strip_prefix("dns="))
            .ok_or(StatusCode::BAD_REQUEST)?;
        if param.is_empty() || param.len() > MAX_GET_PARAM {
            return Err(StatusCode::BAD_REQUEST);
        }
        let wire = URL_SAFE_NO_PAD_INDIFFERENT
            .decode(param)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if wire.is_empty() || wire.len() > DOH_MAX_MESSAGE {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(wire)
    }
}

/// The DNS query in a POST body.
async fn post_wire(req: Request<Incoming>) -> Result<Vec<u8>, StatusCode> {
    let media_type_ok = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case(DNS_MESSAGE));
    if !media_type_ok {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > DOH_MAX_MESSAGE as u64) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let body = Limited::new(req.into_body(), DOH_MAX_MESSAGE).collect();
    let wire = match tokio::time::timeout(DOH_BODY_TIMEOUT, body).await {
        Ok(Ok(collected)) => collected.to_bytes().to_vec(),
        Ok(Err(_)) => return Err(StatusCode::BAD_REQUEST),
        Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
    };
    if wire.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(wire)
}

/// RFC 8484 § 5.1: the freshness lifetime is the smallest answer TTL. Error
/// rcodes and empty answers are not to be cached.
fn max_age(response: &Message) -> u32 {
    if response.metadata.response_code != ResponseCode::NoError {
        return 0;
    }
    response.answers.iter().map(|r| r.ttl).min().unwrap_or(0)
}

fn status(code: StatusCode) -> Response<Body> {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = code;
    r
}
