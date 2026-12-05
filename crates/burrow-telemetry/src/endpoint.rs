//! Read-only stats endpoint: `GET /metrics` (Prometheus text) and `GET /stats` (JSON).
//!
//! Runs on a current-thread runtime. Connections are handled with `spawn_local`, so `serve` must
//! be awaited inside a `tokio::task::LocalSet`. No threads are spawned and nothing blocks.

use std::cell::RefCell;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{ALLOW, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::counters::{Counters, Snapshot};

/// Handle shared between the control-plane tasks that update counters and this endpoint.
pub type SharedCounters = Rc<RefCell<Counters>>;

/// Most connections served at once. Further clients wait in the kernel's
/// accept backlog until a slot frees up (they are not refused).
const MAX_CONNECTIONS: usize = 16;

/// A client must send a complete request head within this long of connecting
/// (and between requests on a kept-alive connection), or it is closed.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Back-off after an accept error (e.g. `EMFILE`), so the single-threaded
/// control plane does not spin.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

const PROM_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Bind `listen` and serve until `shutdown` completes.
pub async fn serve(
    listen: SocketAddr,
    state: SharedCounters,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    serve_listener(listener, state, shutdown).await
}

/// Like [`serve`] on an already-bound listener (lets callers learn an ephemeral port first).
pub async fn serve_listener(
    listener: TcpListener,
    state: SharedCounters,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    serve_limited(
        listener,
        state,
        shutdown,
        MAX_CONNECTIONS,
        HEADER_READ_TIMEOUT,
    )
    .await
}

async fn serve_limited(
    listener: TcpListener,
    state: SharedCounters,
    shutdown: impl Future<Output = ()>,
    max_conns: usize,
    header_timeout: Duration,
) -> io::Result<()> {
    tokio::pin!(shutdown);
    let conns = Arc::new(Semaphore::new(max_conns));
    loop {
        // Take a slot before accepting, so excess clients wait in the backlog.
        let permit = tokio::select! {
            () = &mut shutdown => return Ok(()),
            p = conns.clone().acquire_owned() => p.expect("never closed"),
        };
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let state = state.clone();
                    tokio::task::spawn_local(async move {
                        let _permit = permit;
                        handle_conn(stream, state, header_timeout).await;
                    });
                }
                // Per-connection accept failures (e.g. aborted handshakes, fd pressure) are not fatal.
                Err(_) => tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await,
            },
        }
    }
}

async fn handle_conn(stream: TcpStream, state: SharedCounters, header_timeout: Duration) {
    let svc = service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(route(&req, &state)) }
    });
    // Connection errors (client hang-ups, malformed requests) only affect that connection.
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .serve_connection(TokioIo::new(stream), svc)
        .await;
}

fn route(req: &Request<Incoming>, state: &SharedCounters) -> Response<Full<Bytes>> {
    if req.method() != Method::GET {
        return respond(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain",
            "method not allowed\n",
        )
        .map_header(ALLOW, "GET");
    }
    match req.uri().path() {
        "/metrics" => {
            let body = render_prometheus(&state.borrow().snapshot());
            respond(StatusCode::OK, PROM_TYPE, body)
        }
        "/stats" => match serde_json::to_string(&state.borrow().snapshot()) {
            Ok(body) => respond(StatusCode::OK, "application/json", body),
            Err(_) => respond(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", "error\n"),
        },
        _ => respond(StatusCode::NOT_FOUND, "text/plain", "not found\n"),
    }
}

trait MapHeader {
    fn map_header(self, name: hyper::header::HeaderName, v: &'static str) -> Self;
}

impl MapHeader for Response<Full<Bytes>> {
    fn map_header(mut self, name: hyper::header::HeaderName, v: &'static str) -> Self {
        self.headers_mut()
            .insert(name, hyper::header::HeaderValue::from_static(v));
        self
    }
}

fn respond(
    status: StatusCode,
    ctype: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, hyper::header::HeaderValue::from_static(ctype));
    r
}

fn esc(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Prom<'a> {
    out: String,
    instance: &'a str,
}

impl Prom<'_> {
    fn head(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.out, "# HELP {name} {help}");
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        let _ = write!(self.out, "{name}{{instance=\"{}\"", esc(self.instance));
        for (k, v) in labels {
            let _ = write!(self.out, ",{k}=\"{}\"", esc(v));
        }
        let _ = writeln!(self.out, "}} {value}");
    }
}

/// Render the snapshot in Prometheus text exposition format 0.0.4.
pub fn render_prometheus(s: &Snapshot) -> String {
    let mut p = Prom {
        out: String::new(),
        instance: &s.instance,
    };
    p.head("burrow_queries_total", "counter", "Queries handled.");
    p.sample("burrow_queries_total", &[], s.queries.total);
    for (name, help, map) in [
        (
            "burrow_queries_by_transport_total",
            "Queries by transport.",
            &s.queries.by_transport,
        ),
        (
            "burrow_queries_by_rcode_total",
            "Queries by response code.",
            &s.queries.by_rcode,
        ),
        (
            "burrow_queries_by_action_total",
            "Queries by pipeline action.",
            &s.queries.by_action,
        ),
    ] {
        let label = match name {
            "burrow_queries_by_transport_total" => "transport",
            "burrow_queries_by_rcode_total" => "rcode",
            _ => "action",
        };
        p.head(name, "counter", help);
        for (k, v) in map {
            p.sample(name, &[(label, k)], v);
        }
    }
    p.head(
        "burrow_events_dropped_total",
        "counter",
        "Query events dropped by the data plane channel.",
    );
    p.sample("burrow_events_dropped_total", &[], s.queries.events_dropped);
    p.head(
        "burrow_refused_suppressed_total",
        "counter",
        "Refused queries counted but given no query event because of the refused-event rate limit.",
    );
    p.sample(
        "burrow_refused_suppressed_total",
        &[],
        s.queries.refused_suppressed,
    );
    p.head(
        "burrow_forward_budget_exhausted_total",
        "counter",
        "Queries answered stale or SERVFAIL without forwarding because the forwarding budget was exhausted.",
    );
    p.sample(
        "burrow_forward_budget_exhausted_total",
        &[],
        s.queries.forward_budget_exhausted,
    );
    p.head(
        "burrow_conn_limited_total",
        "counter",
        "Connections closed by the per-client connection limit.",
    );
    p.sample("burrow_conn_limited_total", &[], s.queries.conn_limited);

    p.head(
        "burrow_cache_hits_total",
        "counter",
        "Queries answered from cache (cached or stale).",
    );
    p.sample("burrow_cache_hits_total", &[], s.cache.hits);
    p.head(
        "burrow_cache_misses_total",
        "counter",
        "Queries whose cache lookup found nothing to serve: forwarded, or answered SERVFAIL with nothing stale.",
    );
    p.sample("burrow_cache_misses_total", &[], s.cache.misses);
    p.head(
        "burrow_cache_entries",
        "gauge",
        "Entries currently in the cache.",
    );
    p.sample("burrow_cache_entries", &[], s.cache.entries);
    p.head(
        "burrow_cache_oversize_total",
        "counter",
        "Answers served but not cached because their DNS wire size exceeds 4 KiB.",
    );
    p.sample("burrow_cache_oversize_total", &[], s.cache.cache_oversize);

    p.head(
        "burrow_upstream_latency_ms",
        "gauge",
        "Upstream latency percentile in milliseconds.",
    );
    for (u, st) in &s.upstreams {
        for (q, v) in [("0.5", st.p50_ms), ("0.95", st.p95_ms), ("0.99", st.p99_ms)] {
            if let Some(v) = v {
                p.sample(
                    "burrow_upstream_latency_ms",
                    &[("upstream", u), ("quantile", q)],
                    v,
                );
            }
        }
    }
    p.head(
        "burrow_upstream_errors_total",
        "counter",
        "Upstream errors.",
    );
    for (u, st) in &s.upstreams {
        p.sample(
            "burrow_upstream_errors_total",
            &[("upstream", u)],
            st.errors,
        );
    }
    p.head(
        "burrow_upstream_healthy",
        "gauge",
        "Upstream health, 1 healthy and 0 unhealthy.",
    );
    for (u, st) in &s.upstreams {
        if let Some(h) = st.healthy {
            p.sample("burrow_upstream_healthy", &[("upstream", u)], u8::from(h));
        }
    }

    p.head(
        "burrow_blocklist_entries",
        "gauge",
        "Blocklist entries per source.",
    );
    for (src, n) in &s.blocklist {
        p.sample("burrow_blocklist_entries", &[("source", src)], n);
    }

    p.head(
        "burrow_export_queue_depth",
        "gauge",
        "Events or points queued per exporter.",
    );
    for (e, st) in &s.export {
        p.sample(
            "burrow_export_queue_depth",
            &[("exporter", e)],
            st.queue_depth,
        );
    }
    p.head(
        "burrow_export_dropped_total",
        "counter",
        "Events or points dropped per exporter.",
    );
    for (e, st) in &s.export {
        p.sample(
            "burrow_export_dropped_total",
            &[("exporter", e)],
            st.dropped,
        );
    }

    p.head(
        "burrow_panics_total",
        "counter",
        "Panics logged since start.",
    );
    p.sample("burrow_panics_total", &[], s.process.panics);
    p.out
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;
    use tokio::task::LocalSet;

    use super::*;
    use crate::counters::tests::ev;
    use crate::event::Action;

    /// Send a raw request, return (status line, headers+body).
    async fn http(addr: SocketAddr, method: &str, path: &str) -> (String, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).await.unwrap();
        let (head, body) = buf.split_once("\r\n\r\n").unwrap();
        let status = head.lines().next().unwrap().to_string();
        (status, format!("{head}\r\n\r\n{body}"))
    }

    fn body(raw: &str) -> &str {
        raw.split_once("\r\n\r\n").unwrap().1
    }

    /// Run `f` against a live endpoint inside a current-thread runtime and a LocalSet.
    fn with_server<F, Fut>(f: F)
    where
        F: FnOnce(SocketAddr) -> Fut,
        Fut: Future<Output = ()>,
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let state: SharedCounters = Rc::new(RefCell::new(Counters::new("dns-a")));
        {
            let mut c = state.borrow_mut();
            let mut e = ev(Action::Forwarded);
            e.upstream = Some("udp://1.1.1.1".into());
            e.latency_ms = 12.0;
            c.record(&e);
            c.record_attempt("udp://1.1.1.1", 12.0, true);
            c.record(&ev(Action::Cached));
            c.set_upstream_health("udp://1.1.1.1", true);
            c.set_blocklist_entries("ads \"x\"", 42);
            c.set_export_queue_depth("elasticsearch", 3);
            c.set_export_dropped("influxdb", 1);
            c.set_refused_suppressed(crate::event::Transport::Udp, 6);
            c.set_forward_budget_exhausted(4);
            c.set_conn_limited(2);
            c.set_panics(3);
        }
        let local = LocalSet::new();
        rt.block_on(local.run_until(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = oneshot::channel::<()>();
            let server = tokio::task::spawn_local(serve_listener(listener, state, async {
                let _ = rx.await;
            }));
            f(addr).await;
            tx.send(()).unwrap();
            server.await.unwrap().unwrap();
        }));
    }

    /// The cache section of `/metrics`, exactly: hits, misses (which include
    /// lookups that ended in SERVFAIL), entries and `cache_oversize`.
    #[test]
    fn metrics_cache_section_exact() {
        let mut c = Counters::new("dns-a");
        c.record(&ev(Action::Cached));
        c.record(&ev(Action::Stale));
        c.record(&ev(Action::Forwarded));
        let mut servfail = ev(Action::Error);
        servfail.rcode = "SERVFAIL".into();
        c.record(&servfail);
        c.set_cache_entries(7);
        c.set_cache_oversize(5);
        let text = render_prometheus(&c.snapshot());
        let want = "\
# HELP burrow_cache_hits_total Queries answered from cache (cached or stale).
# TYPE burrow_cache_hits_total counter
burrow_cache_hits_total{instance=\"dns-a\"} 2
# HELP burrow_cache_misses_total Queries whose cache lookup found nothing to serve: forwarded, or answered SERVFAIL with nothing stale.
# TYPE burrow_cache_misses_total counter
burrow_cache_misses_total{instance=\"dns-a\"} 2
# HELP burrow_cache_entries Entries currently in the cache.
# TYPE burrow_cache_entries gauge
burrow_cache_entries{instance=\"dns-a\"} 7
# HELP burrow_cache_oversize_total Answers served but not cached because their DNS wire size exceeds 4 KiB.
# TYPE burrow_cache_oversize_total counter
burrow_cache_oversize_total{instance=\"dns-a\"} 5
";
        assert!(text.contains(want), "cache section not found in:\n{text}");
    }

    #[test]
    fn metrics_text_parses() {
        with_server(|addr| async move {
            let (status, raw) = http(addr, "GET", "/metrics").await;
            assert_eq!(status, "HTTP/1.1 200 OK");
            assert!(raw.to_lowercase().contains("text/plain; version=0.0.4"));
            let text = body(&raw);
            let mut typed = std::collections::HashSet::new();
            let mut helped = std::collections::HashSet::new();
            let mut samples = 0;
            for line in text.lines() {
                if let Some(r) = line.strip_prefix("# HELP ") {
                    helped.insert(r.split(' ').next().unwrap().to_string());
                } else if let Some(r) = line.strip_prefix("# TYPE ") {
                    let mut it = r.split(' ');
                    typed.insert(it.next().unwrap().to_string());
                    assert!(["counter", "gauge"].contains(&it.next().unwrap()));
                } else {
                    // name{labels} value
                    let (series, val) = line.rsplit_once(' ').unwrap();
                    val.parse::<f64>()
                        .unwrap_or_else(|_| panic!("bad value: {line}"));
                    let (name, labels) = series.split_once('{').expect(line);
                    assert!(labels.ends_with('}'), "{line}");
                    assert!(labels.starts_with("instance=\"dns-a\""), "{line}");
                    assert!(helped.contains(name) && typed.contains(name), "{line}");
                    samples += 1;
                }
            }
            assert_eq!(helped, typed);
            assert!(samples > 10);
            assert!(text.contains(
                "burrow_queries_by_action_total{instance=\"dns-a\",action=\"cached\"} 1"
            ));
            assert!(text.contains("burrow_cache_hits_total{instance=\"dns-a\"} 1"));
            assert!(text.contains(
                "burrow_upstream_healthy{instance=\"dns-a\",upstream=\"udp://1.1.1.1\"} 1"
            ));
            assert!(text.contains("source=\"ads \\\"x\\\"\""));
            assert!(text.contains(
                "burrow_export_dropped_total{instance=\"dns-a\",exporter=\"influxdb\"} 1"
            ));
        });
    }

    #[test]
    fn stats_json_fields() {
        with_server(|addr| async move {
            let (status, raw) = http(addr, "GET", "/stats").await;
            assert_eq!(status, "HTTP/1.1 200 OK");
            assert!(raw.to_lowercase().contains("application/json"));
            let v: serde_json::Value = serde_json::from_str(body(&raw)).unwrap();
            assert_eq!(v["instance"], "dns-a");
            assert_eq!(v["queries"]["total"], 8);
            assert_eq!(v["queries"]["by_action"]["forwarded"], 1);
            assert_eq!(v["queries"]["by_transport"]["doh"], 2);
            assert_eq!(v["cache"]["hits"], 1);
            assert_eq!(v["cache"]["misses"], 1);
            assert_eq!(v["upstreams"]["udp://1.1.1.1"]["healthy"], true);
            assert!(v["upstreams"]["udp://1.1.1.1"]["p50_ms"].as_f64().unwrap() >= 12.0);
            assert_eq!(v["blocklist"]["ads \"x\""], 42);
            assert_eq!(v["export"]["elasticsearch"]["queue_depth"], 3);
        });
    }

    #[test]
    fn not_found_and_method_not_allowed() {
        with_server(|addr| async move {
            assert_eq!(http(addr, "GET", "/nope").await.0, "HTTP/1.1 404 Not Found");
            assert_eq!(http(addr, "GET", "/").await.0, "HTTP/1.1 404 Not Found");
            for m in ["POST", "PUT", "DELETE", "PATCH"] {
                let (st, raw) = http(addr, m, "/stats").await;
                assert_eq!(st, "HTTP/1.1 405 Method Not Allowed", "{m}");
                assert!(raw.to_lowercase().contains("allow: get"));
            }
            // Counters untouched by read-only requests.
            let (_, raw) = http(addr, "GET", "/stats").await;
            assert!(body(&raw).contains("\"total\":8"));
        });
    }

    #[test]
    fn budget_exhausted_in_metrics_and_stats() {
        with_server(|addr| async move {
            let (_, raw) = http(addr, "GET", "/metrics").await;
            assert!(
                body(&raw).contains("burrow_forward_budget_exhausted_total{instance=\"dns-a\"} 4")
            );
            let (_, raw) = http(addr, "GET", "/stats").await;
            let v: serde_json::Value = serde_json::from_str(body(&raw)).unwrap();
            assert_eq!(v["queries"]["forward_budget_exhausted"], 4);
        });
    }

    #[test]
    fn conn_limited_in_metrics_and_stats() {
        with_server(|addr| async move {
            let (_, raw) = http(addr, "GET", "/metrics").await;
            assert!(body(&raw).contains("burrow_conn_limited_total{instance=\"dns-a\"} 2"));
            let (_, raw) = http(addr, "GET", "/stats").await;
            let v: serde_json::Value = serde_json::from_str(body(&raw)).unwrap();
            assert_eq!(v["queries"]["conn_limited"], 2);
        });
    }

    #[test]
    fn panics_in_metrics_and_stats() {
        with_server(|addr| async move {
            let (_, raw) = http(addr, "GET", "/metrics").await;
            assert!(body(&raw).contains("burrow_panics_total{instance=\"dns-a\"} 3"));
            let (_, raw) = http(addr, "GET", "/stats").await;
            let v: serde_json::Value = serde_json::from_str(body(&raw)).unwrap();
            assert_eq!(v["process"]["panics"], 3);
        });
    }

    #[test]
    fn refused_suppressed_in_metrics_and_stats() {
        with_server(|addr| async move {
            let (_, raw) = http(addr, "GET", "/metrics").await;
            let text = body(&raw);
            assert!(text.contains("burrow_refused_suppressed_total{instance=\"dns-a\"} 6"));
            assert!(text.contains(
                "burrow_queries_by_action_total{instance=\"dns-a\",action=\"refused\"} 6"
            ));
            assert!(
                text.contains(
                    "burrow_queries_by_rcode_total{instance=\"dns-a\",rcode=\"REFUSED\"} 6"
                )
            );
            let (_, raw) = http(addr, "GET", "/stats").await;
            let v: serde_json::Value = serde_json::from_str(body(&raw)).unwrap();
            assert_eq!(v["queries"]["refused_suppressed"], 6);
            assert_eq!(v["queries"]["by_action"]["refused"], 6);
            assert_eq!(v["queries"]["by_transport"]["udp"], 6);
        });
    }

    /// Run `f` against an endpoint with the given limits.
    fn with_limits<F, Fut>(max_conns: usize, header_timeout: Duration, f: F)
    where
        F: FnOnce(SocketAddr) -> Fut,
        Fut: Future<Output = ()>,
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let state: SharedCounters = Rc::new(RefCell::new(Counters::new("dns-a")));
        let local = LocalSet::new();
        rt.block_on(local.run_until(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = oneshot::channel::<()>();
            let server = tokio::task::spawn_local(serve_limited(
                listener,
                state,
                async {
                    let _ = rx.await;
                },
                max_conns,
                header_timeout,
            ));
            f(addr).await;
            tx.send(()).unwrap();
            server.await.unwrap().unwrap();
        }));
    }

    #[test]
    fn slow_header_is_closed_after_the_timeout() {
        with_limits(4, Duration::from_millis(200), |addr| async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /stats HTTP/1.1\r\nHost: x\r\n")
                .await
                .unwrap();
            // Never finishes the head.
            let started = std::time::Instant::now();
            let mut buf = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut buf))
                .await
                .expect("closed within 3 s")
                .ok();
            assert!(started.elapsed() >= Duration::from_millis(150));
            assert!(started.elapsed() < Duration::from_secs(2));
        });
    }

    /// With a cap of 2, two idle connections hold both slots; a third is not
    /// served (it waits in the backlog) until one closes.
    #[test]
    fn connection_cap_makes_the_next_client_wait() {
        with_limits(2, Duration::from_secs(30), |addr| async move {
            let a = TcpStream::connect(addr).await.unwrap();
            let b = TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 16];
            let waited = tokio::time::timeout(Duration::from_millis(300), c.read(&mut buf)).await;
            assert!(waited.is_err(), "third client is not served while capped");

            drop(a);
            let n = tokio::time::timeout(Duration::from_secs(3), c.read(&mut buf))
                .await
                .expect("served once a slot frees")
                .unwrap();
            assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
            drop(b);
        });
    }

    #[test]
    fn shutdown_stops_server() {
        // with_server asserts serve returns Ok after the shutdown future resolves.
        with_server(|_| async {});
    }
}
