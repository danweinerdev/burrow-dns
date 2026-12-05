use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use super::*;
use crate::counters::tests::ev;
use crate::event::Action;
use crate::http::FixedResolver;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const STREAM: &str = "logs-dns.queries-home";
const FILTER: &str = "?filter_path=errors,items.*.status,items.*.error";
const OK: &str = r#"{"took":1,"errors":false,"items":[]}"#;

#[derive(Clone, Debug)]
struct Captured {
    method: String,
    uri: String,
    headers: BTreeMap<String, String>,
    body: String,
}

impl Captured {
    fn docs(&self) -> Vec<serde_json::Value> {
        let lines: Vec<&str> = self.body.lines().collect();
        assert!(self.body.ends_with('\n'), "body must end with a newline");
        assert_eq!(lines.len() % 2, 0, "action/document pairs");
        lines
            .chunks(2)
            .map(|p| {
                assert_eq!(p[0], r#"{"create":{}}"#);
                serde_json::from_str(p[1]).unwrap()
            })
            .collect()
    }

    fn names(&self) -> Vec<String> {
        self.docs()
            .iter()
            .map(|d| d["query"]["name"].as_str().unwrap().to_owned())
            .collect()
    }
}

type Log = Arc<Mutex<Vec<Captured>>>;

/// In-process fake Elasticsearch (hyper) answering `script` replies in order (last repeats).
async fn server(
    script: Vec<(u16, &'static str)>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> (u16, Log) {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let count = Arc::new(AtomicUsize::new(0));
    let script = Arc::new(script);
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let (log, count, script, tls) =
                (log2.clone(), count.clone(), script.clone(), tls.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (log, count, script) = (log.clone(), count.clone(), script.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.unwrap().to_bytes();
                        log.lock().unwrap().push(Captured {
                            method: parts.method.to_string(),
                            uri: parts.uri.to_string(),
                            headers: parts
                                .headers
                                .iter()
                                .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
                                .collect(),
                            body: String::from_utf8(body.to_vec()).unwrap(),
                        });
                        let i = count.fetch_add(1, Ordering::SeqCst);
                        let (status, reply) = script[i.min(script.len() - 1)];
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from_static(reply.as_bytes())))
                                .unwrap(),
                        )
                    }
                });
                let conn = hyper::server::conn::http1::Builder::new();
                if let Some(cfg) = tls {
                    let Ok(s) = tokio_rustls::TlsAcceptor::from(cfg).accept(tcp).await else {
                        return;
                    };
                    let _ = conn.serve_connection(TokioIo::new(s), svc).await;
                } else {
                    let _ = conn.serve_connection(TokioIo::new(tcp), svc).await;
                }
            });
        }
    });
    (port, log)
}

fn cfg(url: &str, queue: usize, batch_size: usize, interval: Duration) -> Elasticsearch {
    Elasticsearch {
        url: url.parse().unwrap(),
        data_stream: STREAM.into(),
        queue,
        batch_size,
        batch_interval: interval,
        auth: burrow_config::EsAuth::ApiKeyFile("/k".into()),
        ca: None,
    }
}

fn fixed() -> Arc<FixedResolver> {
    Arc::new(FixedResolver::new(vec![SocketAddr::new(LOCAL, 0)]))
}

fn key() -> EsCredentials {
    EsCredentials::ApiKey("s3cret\n".into())
}

fn exporter(port: u16, queue: usize, batch_size: usize, interval: Duration) -> ElasticExporter {
    ElasticExporter::new(
        &cfg(
            &format!("http://es.test:{port}"),
            queue,
            batch_size,
            interval,
        ),
        key(),
        HttpClient::new(fixed(), None).unwrap(),
    )
    .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
}

/// Event number `i`, recognisable by its query name.
fn event(i: usize) -> QueryEvent {
    let mut e = ev(Action::Forwarded);
    e.qname = format!("host{i}.lan");
    e
}

fn names(range: std::ops::RangeInclusive<usize>) -> Vec<String> {
    range.map(|i| format!("host{i}.lan")).collect()
}

fn assert_only_bulk(log: &Log) {
    for c in log.lock().unwrap().iter() {
        assert_eq!(
            (c.method.as_str(), c.uri.as_str()),
            ("POST", format!("/{STREAM}/_bulk{FILTER}").as_str()),
            "only the bulk endpoint may be called"
        );
    }
}

async fn flush_until_empty(x: &mut ElasticExporter) {
    for _ in 0..200 {
        x.flush().await;
        if x.queue_depth() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("queue never drained");
}

#[test]
fn elastic_base64_known_vectors() {
    for (i, o) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("elastic:pw", "ZWxhc3RpYzpwdw=="),
    ] {
        assert_eq!(base64(i.as_bytes()), o);
    }
}

#[test]
fn elastic_credentials_debug_hides_secrets() {
    let a = format!("{:?}", EsCredentials::ApiKey("topsecret".into()));
    let b = format!(
        "{:?}",
        EsCredentials::Basic {
            user: "u".into(),
            password: "topsecret".into()
        }
    );
    assert!(!a.contains("topsecret") && !b.contains("topsecret"));
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_bulk_request_shape_and_documents() {
    let (port, log) = server(vec![(200, OK)], None).await;
    let mut x = exporter(port, 100, 3, Duration::from_secs(60));
    let mut events = vec![event(1), event(2), event(3)];
    events[1].action = Action::Blocked;
    events[1].block_source = Some("ads".into());
    events[2].client_name = None;
    for e in &events {
        x.push(e.clone());
    }
    assert_eq!(x.queue_depth(), 3);
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));

    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1);
    let c = &log[0];
    assert_eq!(
        (c.method.as_str(), c.uri.as_str()),
        ("POST", format!("/{STREAM}/_bulk{FILTER}").as_str())
    );
    assert_eq!(c.headers["content-type"], "application/x-ndjson");
    assert_eq!(c.headers["authorization"], "ApiKey s3cret");
    assert_eq!(c.headers["host"], format!("es.test:{port}"));
    assert!(c.body.ends_with("}\n"));
    // Exactly: action line, document line, ...; documents are the QueryEvent JSON.
    let want: String = events
        .iter()
        .map(|e| {
            format!(
                "{{\"create\":{{}}}}\n{}\n",
                serde_json::to_string(e).unwrap()
            )
        })
        .collect();
    assert_eq!(c.body, want);
    let docs = c.docs();
    assert_eq!(docs[0], serde_json::to_value(&events[0]).unwrap());
    assert_eq!(docs[0]["@timestamp"], "2026-11-02T21:14:03.120Z");
    assert_eq!(docs[0]["query"]["type"], "AAAA");
    assert_eq!(docs[1]["block_source"], "ads");
    assert_eq!(docs[2]["client"]["name"], serde_json::Value::Null);
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_basic_auth_and_credential_swap() {
    let (port, log) = server(vec![(200, OK)], None).await;
    let url = format!("http://es.test:{port}");
    let mut x = ElasticExporter::new(
        &cfg(&url, 10, 1, Duration::from_secs(60)),
        EsCredentials::Basic {
            user: "elastic".into(),
            password: "pw\n".into(),
        },
        HttpClient::new(fixed(), None).unwrap(),
    );
    x.push(event(1));
    x.flush().await;
    x.set_credentials(EsCredentials::ApiKey(" rotated ".into()));
    x.push(event(2));
    x.flush().await;
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].headers["authorization"], "Basic ZWxhc3RpYzpwdw==");
    assert_eq!(log[1].headers["authorization"], "ApiKey rotated");
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_flush_by_size() {
    let (port, log) = server(vec![(200, OK)], None).await;
    let mut x = exporter(port, 100, 3, Duration::from_secs(3600));
    assert!(x.next_flush_at().is_none());
    x.push(event(1));
    x.push(event(2));
    x.flush().await;
    assert_eq!(
        x.queue_depth(),
        2,
        "below batch_size and interval not elapsed"
    );
    assert!(x.next_flush_at().unwrap() > Instant::now());
    assert!(log.lock().unwrap().is_empty());

    for i in 3..=7 {
        x.push(event(i));
    }
    assert!(x.next_flush_at().unwrap() <= Instant::now());
    x.flush().await;
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 2, "two full batches, the remainder waits");
    assert_eq!(log[0].names(), names(1..=3));
    assert_eq!(log[1].names(), names(4..=6));
    assert_eq!(x.queue_depth(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_flush_by_interval() {
    let (port, log) = server(vec![(200, OK)], None).await;
    let mut x = exporter(port, 100, 1000, Duration::from_secs(5));
    tokio::time::pause();
    x.push(event(1));
    x.push(event(2));
    let due = x.next_flush_at().unwrap();
    assert!(due > Instant::now());
    tokio::time::advance(Duration::from_secs(4)).await;
    x.flush().await;
    assert!(log.lock().unwrap().is_empty(), "interval not yet elapsed");
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(x.next_flush_at().unwrap() <= Instant::now());
    // Real network I/O follows: do not let an idle runtime auto-advance the clock.
    tokio::time::resume();
    x.flush().await;
    assert_eq!(log.lock().unwrap()[0].names(), names(1..=2));
    assert_eq!(x.queue_depth(), 0);
    assert!(x.next_flush_at().is_none());
    // The interval restarts from the flush.
    x.push(event(3));
    assert!(x.next_flush_at().unwrap() > Instant::now());
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_partial_failure_retries_only_retryable_items() {
    let partial = r#"{"took":1,"errors":true,"items":[
        {"create":{"status":201}},
        {"create":{"status":429,"error":{"type":"es_rejected_execution_exception","reason":"queue full"}}},
        {"create":{"status":400,"error":{"type":"document_parsing_exception","reason":"bad mapping"}}}]}"#;
    let (port, log) = server(vec![(200, partial), (200, OK)], None).await;
    let mut x = exporter(port, 100, 3, Duration::from_secs(3600));
    for i in 1..=5 {
        x.push(event(i));
    }
    x.flush().await;
    // host1 delivered, host2 kept, host3 dropped and counted; host4, host5 untouched behind it.
    assert_eq!(x.queue_depth(), 3);
    assert_eq!(x.dropped(), 1);
    assert!(x.retry_at().is_some());
    x.flush().await; // still backing off
    assert_eq!(log.lock().unwrap().len(), 1);

    tokio::time::sleep(Duration::from_millis(30)).await;
    x.flush().await;
    let log2 = log.lock().unwrap().clone();
    assert_eq!(log2.len(), 2);
    assert_eq!(log2[0].names(), names(1..=3));
    assert_eq!(log2[1].names(), vec!["host2.lan", "host4.lan", "host5.lan"]);
    assert_eq!((x.queue_depth(), x.dropped()), (0, 1));
    assert!(x.retry_at().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_retries_500_with_backoff_then_delivers_once() {
    let (port, log) = server(vec![(500, "boom"), (503, "boom"), (200, OK)], None).await;
    let mut x = exporter(port, 100, 2, Duration::from_secs(3600));
    x.push(event(1));
    x.push(event(2));
    x.push(event(3));
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (3, 0), "batch kept");
    assert!(x.retry_at().unwrap() > Instant::now());
    x.flush().await;
    assert_eq!(log.lock().unwrap().len(), 1, "no attempt while backing off");

    flush_until_empty_full(&mut x).await;
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 3, "two failures then one delivery");
    assert_eq!(log[0].body, log[1].body);
    assert_eq!(log[1].body, log[2].body);
    assert_eq!(log[2].names(), names(1..=2));
    assert_eq!((x.dropped(), x.queue_depth()), (0, 1));
    assert!(x.retry_at().is_none());
}

/// Flush until the full batches are gone (the remainder below `batch_size` stays queued).
async fn flush_until_empty_full(x: &mut ElasticExporter) {
    for _ in 0..200 {
        x.flush().await;
        if x.retry_at().is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never recovered");
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_429_and_network_errors_are_retried() {
    let (port, _log) = server(vec![(429, "slow down"), (200, OK)], None).await;
    let mut x = exporter(port, 10, 1, Duration::from_secs(60));
    x.push(event(1));
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (1, 0));
    flush_until_empty(&mut x).await;

    // Nothing listens on this port.
    let dead = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let mut y = exporter(dead_port, 10, 1, Duration::from_secs(60));
    y.push(event(1));
    y.flush().await;
    assert_eq!((y.queue_depth(), y.dropped()), (1, 0));
    assert!(y.retry_at().is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_401_is_permanent_and_does_not_wedge() {
    let (port, log) = server(vec![(401, r#"{"error":"unauthorized"}"#), (200, OK)], None).await;
    let mut x = exporter(port, 100, 2, Duration::from_secs(3600));
    for i in 1..=3 {
        x.push(event(i));
    }
    x.flush().await;
    // The rejected batch of two is dropped; the next (one event) waits for its interval.
    assert_eq!((x.queue_depth(), x.dropped()), (1, 2));
    assert!(x.retry_at().is_none(), "permanent errors do not back off");
    assert_eq!(log.lock().unwrap().len(), 1);
    x.push(event(4));
    x.flush().await;
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[1].names(), names(3..=4));
    assert_eq!((x.queue_depth(), x.dropped()), (0, 2));
}

#[test]
fn elastic_failure_redirects_are_permanent_and_name_the_location() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert(hyper::header::LOCATION, "/logs-dns/_bulk".parse().unwrap());
    for status in [301u16, 302, 307] {
        match classify_failure(status, &headers, b"moved") {
            Failure::Permanent(why) => {
                assert!(why.contains("/logs-dns/_bulk"), "{why}");
                assert!(why.contains("don't follow redirects"), "{why}");
            }
            Failure::Retry(why) => panic!("status {status} must be permanent: {why}"),
        }
    }

    // Without a usable Location the message still says why retrying cannot help.
    match classify_failure(308, &hyper::HeaderMap::new(), b"") {
        Failure::Permanent(why) => {
            assert!(why.starts_with("redirect (status 308)"), "{why}");
            assert!(why.contains("fix the URL"), "{why}");
        }
        Failure::Retry(why) => panic!("308 must be permanent: {why}"),
    }
}

#[test]
fn elastic_redirect_location_is_redacted() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert(
        hyper::header::LOCATION,
        "https://alice:s3cret@es.example:9200/bulk?token=hunter2#frag"
            .parse()
            .unwrap(),
    );
    match classify_failure(301, &headers, b"") {
        Failure::Permanent(why) => {
            assert!(why.contains("https://es.example:9200/bulk?…#…"), "{why}");
            assert!(!why.contains("s3cret") && !why.contains("hunter2"), "{why}");
        }
        Failure::Retry(why) => panic!("301 must be permanent: {why}"),
    }

    // A scheme-relative Location parses only against a base; its userinfo must
    // still be dropped.
    let shown = burrow_config::redacted_location("//alice:s3cret@host/x?t=1");
    assert_eq!(shown, "https://host/x?…");
    assert!(!shown.contains("alice") && !shown.contains("s3cret"));
}

#[test]
fn elastic_failure_body_is_logged_truncated() {
    let body = vec![b'x'; 2048];
    match classify_failure(500, &hyper::HeaderMap::new(), &body) {
        Failure::Retry(why) => {
            assert!(why.starts_with("status 500: "), "{why}");
            assert!(why.contains("… (2048 bytes)"), "{why}");
            assert!(
                why.len() < 600,
                "the body is capped, not logged whole: {}",
                why.len()
            );
        }
        Failure::Permanent(why) => panic!("500 must be retried: {why}"),
    }

    // A multibyte character straddling the cap is not split in half.
    let body = format!("{}é tail", "y".repeat(511));
    match classify_failure(500, &hyper::HeaderMap::new(), body.as_bytes()) {
        Failure::Retry(why) => {
            assert!(why.ends_with(&format!("… ({} bytes)", body.len())), "{why}");
            assert!(!why.contains('é'), "cut before the split character: {why}");
        }
        Failure::Permanent(why) => panic!("500 must be retried: {why}"),
    }

    // A short body is kept whole.
    match classify_failure(503, &hyper::HeaderMap::new(), b"boom") {
        Failure::Retry(why) => assert_eq!(why, "status 503: boom"),
        Failure::Permanent(why) => panic!("503 must be retried: {why}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_3xx_is_permanent_and_does_not_wedge() {
    let (port, log) = server(vec![(301, ""), (302, ""), (307, "")], None).await;
    let mut x = exporter(port, 100, 2, Duration::from_secs(3600));
    for (round, status) in [301u16, 302, 307].into_iter().enumerate() {
        for i in 0..2 {
            x.push(event(round * 2 + i));
        }
        x.flush().await;
        // The exporters never follow redirects, so the bulk URL is wrong: retrying cannot help.
        assert_eq!(
            x.queue_depth(),
            0,
            "status {status} must be dropped and counted"
        );
        assert!(
            x.retry_at().is_none(),
            "status {status} is permanent and does not back off"
        );
        assert_eq!(
            log.lock().unwrap().len(),
            round + 1,
            "status {status}: one attempt, no retry"
        );
    }
    assert_eq!(x.dropped(), 6, "every redirected batch is counted");
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_overflow_drops_oldest_event() {
    let (port, log) = server(vec![(200, OK)], None).await;
    let mut x = exporter(port, 3, 100, Duration::from_millis(1));
    for i in 1..=5 {
        x.push(event(i));
    }
    assert_eq!((x.queue_depth(), x.dropped()), (3, 2));
    tokio::time::sleep(Duration::from_millis(5)).await;
    x.flush().await;
    assert_eq!(log.lock().unwrap()[0].names(), names(3..=5));
    assert_eq!((x.queue_depth(), x.dropped()), (0, 2));
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_overflow_count_survives_partial_failure_requeue() {
    let partial =
        r#"{"errors":true,"items":[{"create":{"status":503}},{"create":{"status":201}}]}"#;
    let (port, _log) = server(vec![(200, partial)], None).await;
    let mut x = exporter(port, 3, 2, Duration::from_secs(3600));
    for i in 1..=4 {
        x.push(event(i));
    }
    assert_eq!(x.dropped(), 1);
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (2, 1));
}

/// Fake Elasticsearch whose first request is recorded and then never answered; later ones get OK.
async fn server_hanging_first() -> (u16, Log) {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let count = Arc::new(AtomicUsize::new(0));
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let (log, count) = (log2.clone(), count.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (log, count) = (log.clone(), count.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.unwrap().to_bytes();
                        log.lock().unwrap().push(Captured {
                            method: parts.method.to_string(),
                            uri: parts.uri.to_string(),
                            headers: BTreeMap::new(),
                            body: String::from_utf8(body.to_vec()).unwrap(),
                        });
                        if count.fetch_add(1, Ordering::SeqCst) == 0 {
                            std::future::pending::<()>().await;
                        }
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(OK.as_bytes())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    (port, log)
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_cancelled_flush_loses_nothing_and_delivers_once() {
    let (port, log) = server_hanging_first().await;
    let mut x = exporter(port, 100, 3, Duration::from_millis(1));
    for i in 1..=5 {
        x.push(event(i));
    }
    let cancelled = tokio::time::timeout(Duration::from_millis(100), x.flush()).await;
    assert!(cancelled.is_err(), "the first request never completes");
    assert_eq!(
        log.lock().unwrap().len(),
        1,
        "the request reached the server"
    );
    assert_eq!((x.queue_depth(), x.dropped()), (5, 0));

    // A cancelled flush is not a failure: no backoff, the next flush sends straight away.
    assert!(x.retry_at().is_none());
    flush_until_empty(&mut x).await;
    let log = log.lock().unwrap().clone();
    // Request 0 hung unanswered; the retry batches carry every event exactly once, in order.
    let delivered: Vec<String> = log[1..].iter().flat_map(Captured::names).collect();
    assert_eq!(delivered, names(1..=5));
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_overflow_after_cancelled_flush_keeps_the_books_balanced() {
    let (port, log) = server_hanging_first().await;
    let mut x = exporter(port, 4, 3, Duration::from_millis(1));
    let mut pushed = 0u64;
    for i in 1..=4 {
        x.push(event(i));
        pushed += 1;
    }
    let _ = tokio::time::timeout(Duration::from_millis(100), x.flush()).await;
    // Overflow evicts events that were part of the abandoned request.
    for i in 5..=7 {
        x.push(event(i));
        pushed += 1;
    }
    assert_eq!((x.queue_depth(), x.dropped()), (4, 3));
    flush_until_empty(&mut x).await;
    let delivered: Vec<String> = log.lock().unwrap()[1..]
        .iter()
        .flat_map(Captured::names)
        .collect();
    assert_eq!(delivered, names(4..=7));
    assert_eq!(
        delivered.len() as u64 + x.dropped() + x.queue_depth(),
        pushed
    );
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_retryable_failure_leaves_queue_untouched() {
    let (port, log) = server(vec![(503, "down"), (200, OK)], None).await;
    let mut x = exporter(port, 10, 3, Duration::from_secs(3600));
    for i in 1..=4 {
        x.push(event(i));
    }
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (4, 0));
    tokio::time::sleep(Duration::from_millis(30)).await;
    x.flush().await;
    let log = log.lock().unwrap().clone();
    assert_eq!(log[0].names(), names(1..=3));
    assert_eq!(log[1].names(), names(1..=3));
    assert_eq!(x.queue_depth(), 1);
}

fn tls_material() -> (String, Arc<rustls::ServerConfig>) {
    let ck = rcgen::generate_simple_self_signed(vec!["es.test".to_string()]).unwrap();
    let ca_pem = ck.cert.pem();
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![ck.cert.der().clone()], key)
    .unwrap();
    (ca_pem, Arc::new(cfg))
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_custom_ca_https() {
    let (ca_pem, server_cfg) = tls_material();
    let (port, log) = server(vec![(200, OK)], Some(server_cfg)).await;
    let c = cfg(
        &format!("https://es.test:{port}"),
        10,
        1,
        Duration::from_secs(60),
    );

    let http = HttpClient::new(fixed(), Some(ca_pem.as_bytes())).unwrap();
    let mut x = ElasticExporter::new(&c, key(), http);
    x.push(event(1));
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
    assert_eq!(log.lock().unwrap().len(), 1);

    // Without the CA the self-signed certificate is rejected, so the event stays queued.
    let mut y = ElasticExporter::new(&c, key(), HttpClient::new(fixed(), None).unwrap());
    y.push(event(1));
    y.flush().await;
    assert_eq!(y.queue_depth(), 1);
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_calls_only_the_bulk_endpoint() {
    let partial =
        r#"{"errors":true,"items":[{"create":{"status":429}},{"create":{"status":409}}]}"#;
    let script = vec![
        (200, OK),
        (500, ""),
        (200, partial),
        (404, "no such data stream"),
        (401, ""),
        (200, OK),
    ];
    let (port, log) = server(script, None).await;
    let mut x = exporter(port, 100, 2, Duration::from_millis(1));
    for round in 0..6 {
        x.push(event(round * 2));
        x.push(event(round * 2 + 1));
        for _ in 0..20 {
            x.flush().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let n = log.lock().unwrap().len();
    assert!(n >= 6, "every scripted reply was exercised ({n})");
    assert_only_bulk(&log);
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_flush_now_sends_partial_batches_before_the_interval() {
    let (port, log) = server(vec![(200, OK)], None).await;
    let mut x = exporter(port, 100, 3, Duration::from_secs(3600));
    for i in 1..=5 {
        x.push(event(i));
    }
    x.flush().await;
    assert_eq!(
        log.lock().unwrap().len(),
        1,
        "flush sends only the full batch"
    );
    x.flush_now().await;
    let log = log.lock().unwrap().clone();
    assert_eq!(log.len(), 2, "flush_now sends the partial remainder");
    let delivered: Vec<String> = log.iter().flat_map(Captured::names).collect();
    assert_eq!(delivered, names(1..=5));
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
    assert_only_bulk(&Arc::new(Mutex::new(log)));
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_flush_now_respects_backoff() {
    let (port, log) = server(vec![(503, "down"), (200, OK)], None).await;
    let mut x = exporter(port, 10, 3, Duration::from_secs(3600));
    x.push(event(1));
    x.flush_now().await;
    assert_eq!(log.lock().unwrap().len(), 1);
    assert!(x.retry_at().is_some(), "503 starts a backoff");
    assert_eq!(x.queue_depth(), 1);
    x.flush_now().await;
    assert_eq!(log.lock().unwrap().len(), 1, "no request while backing off");
    tokio::time::sleep(Duration::from_millis(40)).await;
    x.flush_now().await;
    assert_eq!(log.lock().unwrap().len(), 2);
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_flush_now_cancelled_loses_nothing_and_delivers_once() {
    let (port, log) = server_hanging_first().await;
    let mut x = exporter(port, 100, 3, Duration::from_secs(3600));
    for i in 1..=5 {
        x.push(event(i));
    }
    let cancelled = tokio::time::timeout(Duration::from_millis(100), x.flush_now()).await;
    assert!(cancelled.is_err());
    assert_eq!((x.queue_depth(), x.dropped()), (5, 0));
    assert!(x.retry_at().is_none(), "a cancelled flush is not a failure");
    x.flush_now().await;
    let delivered: Vec<String> = log.lock().unwrap()[1..]
        .iter()
        .flat_map(Captured::names)
        .collect();
    assert_eq!(delivered, names(1..=5));
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_request_url_carries_filter_path() {
    let (port, log) = server(vec![(200, r#"{"errors":false}"#)], None).await;
    let mut x = exporter(port, 10, 1, Duration::from_secs(3600));
    x.push(event(1));
    x.flush().await;
    let log = log.lock().unwrap().clone();
    assert_eq!(log.len(), 1);
    assert_eq!(
        log[0].uri,
        format!("/{STREAM}/_bulk?filter_path=errors,items.*.status,items.*.error")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_filtered_no_errors_reply_is_delivered() {
    let (port, log) = server(vec![(200, r#"{"errors":false}"#)], None).await;
    let mut x = exporter(port, 10, 3, Duration::from_secs(3600));
    for i in 1..=3 {
        x.push(event(i));
    }
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
    assert!(x.retry_at().is_none());
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_filtered_partial_failure_keeps_only_retryable_items() {
    let partial = r#"{"errors":true,"items":[
        {"create":{"status":201}},
        {"create":{"status":429,"error":{"type":"es_rejected_execution_exception"}}},
        {"create":{"status":400,"error":{"type":"document_parsing_exception"}}}]}"#;
    let (port, log) = server(vec![(200, partial), (200, r#"{"errors":false}"#)], None).await;
    let mut x = exporter(port, 100, 3, Duration::from_secs(3600));
    for i in 1..=3 {
        x.push(event(i));
    }
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (1, 1));
    tokio::time::sleep(Duration::from_millis(30)).await;
    x.flush_now().await;
    let log = log.lock().unwrap().clone();
    assert_eq!(log.len(), 2);
    assert_eq!(log[1].names(), vec!["host2.lan"]);
    assert_eq!((x.queue_depth(), x.dropped()), (0, 1));
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_unreadable_2xx_reply_is_delivered_not_resent() {
    // Garbage, and a body over the exporter's 8 MiB cap.
    let big: &'static str = Box::leak(
        format!("{{\"errors\":false,\"pad\":\"{}\"}}", "x".repeat(9 << 20)).into_boxed_str(),
    );
    for reply in ["not json at all", "{\"errors\":tru", big] {
        let (port, log) = server(vec![(200, reply)], None).await;
        let mut x = exporter(port, 10, 2, Duration::from_secs(3600));
        for i in 1..=2 {
            x.push(event(i));
        }
        x.flush().await;
        x.flush().await;
        assert_eq!(
            log.lock().unwrap().len(),
            1,
            "resent after an unreadable 2xx"
        );
        assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
        assert!(x.retry_at().is_none());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn elastic_2xx_body_cut_off_by_connection_drop_is_delivered_not_resent() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = l.accept().await.unwrap();
            hits2.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0u8; 65536];
            let _ = tcp.read(&mut buf).await;
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{\"err")
                .await;
            // Dropped: the body is cut short.
        }
    });
    let mut x = exporter(port, 10, 2, Duration::from_secs(3600));
    for i in 1..=2 {
        x.push(event(i));
    }
    x.flush().await;
    x.flush().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "resent after a cut-off 2xx");
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
    assert!(x.retry_at().is_none());
}

#[test]
fn elastic_unusable_api_key_reason_names_no_secret() {
    for creds in [
        EsCredentials::ApiKey("abc\ndef".into()),
        EsCredentials::ApiKey("abc\r\ndef\n".into()),
        EsCredentials::ApiKey("abc\0def".into()),
    ] {
        let why = auth_header(&creds).unwrap_err();
        assert!(why.contains("API key"), "{why}");
        assert!(why.contains("control character"), "{why}");
        assert!(!why.contains("abc") && !why.contains("def"), "{why}");
    }
    // Only surrounding whitespace (a trailing newline) is trimmed and fine.
    assert_eq!(
        auth_header(&EsCredentials::ApiKey(" abc\n".into())).unwrap(),
        "ApiKey abc"
    );
    // Basic auth is base64-encoded, so any byte is carried.
    auth_header(&EsCredentials::Basic {
        user: "u".into(),
        password: "p\nw".into(),
    })
    .unwrap();
}

/// An API key with a newline inside cannot form a header: every batch is
/// dropped as permanent (no retry loop, no request sent) until the key is
/// replaced.
#[tokio::test(flavor = "current_thread")]
async fn elastic_api_key_with_embedded_newline_is_permanent_and_never_sent() {
    let (port, log) = server(vec![(200, OK)], None).await;
    let mut x = ElasticExporter::new(
        &cfg(
            &format!("http://es.test:{port}"),
            100,
            2,
            Duration::from_secs(3600),
        ),
        EsCredentials::ApiKey("abc\ndef".into()),
        HttpClient::new(fixed(), None).unwrap(),
    );
    for i in 1..=3 {
        x.push(event(i));
    }
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (1, 2));
    assert!(x.retry_at().is_none(), "permanent errors do not back off");
    assert!(log.lock().unwrap().is_empty(), "nothing is sent");
    x.set_credentials(EsCredentials::ApiKey("good".into()));
    x.push(event(4));
    x.flush().await;
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].headers["authorization"], "ApiKey good");
    assert_eq!(log[0].names(), names(3..=4));
}
