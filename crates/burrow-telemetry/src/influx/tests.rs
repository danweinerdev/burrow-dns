use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::counters::tests::ev;
use crate::counters::{
    CacheSnapshot, Counters, ProcessSnapshot, QueriesSnapshot, UpstreamSnapshot,
};
use crate::event::{Action, Transport};
use crate::http::FixedResolver;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[derive(Clone, Debug)]
struct Captured {
    request_line: String,
    headers: String,
    body: String,
}

type Log = Arc<Mutex<Vec<Captured>>>;

async fn read_request<S: AsyncReadExt + Unpin>(s: &mut S) -> Option<Captured> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let len: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap())
        })
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let mut lines = head.lines();
    Some(Captured {
        request_line: lines.next().unwrap().to_owned(),
        headers: lines.collect::<Vec<_>>().join("\n").to_ascii_lowercase(),
        body: String::from_utf8_lossy(&buf[head_end..head_end + len]).to_string(),
    })
}

async fn respond<S: AsyncWriteExt + Unpin>(s: &mut S, status: u16) {
    let msg = format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    let _ = s.write_all(msg.as_bytes()).await;
    let _ = s.shutdown().await;
}

/// Fake server answering with `script` statuses in order (last one repeats).
async fn server(script: Vec<u16>, tls: Option<Arc<rustls::ServerConfig>>) -> (u16, Log) {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let log2 = log.clone();
    tokio::spawn(async move {
        let mut i = 0;
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let status = script[i.min(script.len() - 1)];
            i += 1;
            let log = log2.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                if let Some(cfg) = tls {
                    let Ok(mut s) = tokio_rustls::TlsAcceptor::from(cfg).accept(tcp).await else {
                        return;
                    };
                    if let Some(c) = read_request(&mut s).await {
                        log.lock().unwrap().push(c);
                        respond(&mut s, status).await;
                    }
                } else {
                    let mut s = tcp;
                    if let Some(c) = read_request(&mut s).await {
                        log.lock().unwrap().push(c);
                        respond(&mut s, status).await;
                    }
                }
            });
        }
    });
    (port, log)
}

fn cfg(url: &str, queue: usize) -> Influx {
    Influx {
        url: url.parse().unwrap(),
        org: "home lab".into(),
        bucket: "dns".into(),
        interval: Duration::from_secs(10),
        token_file: "/t".into(),
        ca: None,
        queue,
    }
}

fn client(resolver: Arc<FixedResolver>) -> HttpClient {
    HttpClient::new(resolver, None).unwrap()
}

fn fixed() -> Arc<FixedResolver> {
    Arc::new(FixedResolver::new(vec![SocketAddr::new(LOCAL, 0)]))
}

fn exporter(port: u16, queue: usize) -> InfluxExporter {
    InfluxExporter::new(
        &cfg(&format!("http://influx.test:{port}"), queue),
        "dns-a",
        "s3cret\n".into(),
        client(fixed()),
    )
    .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
}

fn snap() -> Snapshot {
    let mut c = Counters::new("dns-a");
    c.record(&ev(Action::Cached));
    c.snapshot()
}

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(1_793_654_043_120)
}

async fn flush_until_empty(x: &mut InfluxExporter) {
    for _ in 0..200 {
        x.flush().await;
        if x.queue_depth() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("queue never drained");
}

fn known_snapshot() -> Snapshot {
    let m = |kv: &[(&str, u64)]| {
        kv.iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect::<BTreeMap<_, _>>()
    };
    Snapshot {
        instance: "dns a,1=x".into(),
        queries: QueriesSnapshot {
            total: 6,
            by_transport: m(&[("doh", 5), ("udp", 1)]),
            by_rcode: m(&[("NOERROR", 5), ("NXDOMAIN", 1)]),
            by_action: m(&[("blocked", 1), ("cached", 5)]),
            events_dropped: 9,
            refused_suppressed: 4,
            forward_budget_exhausted: 8,
            conn_limited: 3,
        },
        cache: CacheSnapshot {
            hits: 2,
            misses: 3,
            entries: 7,
            cache_oversize: 6,
        },
        upstreams: BTreeMap::from([
            (
                "https://dns.lan/dns-query".to_string(),
                UpstreamSnapshot {
                    samples: 4,
                    p50_ms: Some(12.5),
                    p95_ms: Some(30.0),
                    p99_ms: None,
                    errors: 1,
                    healthy: Some(true),
                },
            ),
            (
                "quiet".to_string(),
                UpstreamSnapshot {
                    samples: 0,
                    p50_ms: None,
                    p95_ms: None,
                    p99_ms: None,
                    errors: 0,
                    healthy: None,
                },
            ),
        ]),
        blocklist: m(&[("ads list", 1000)]),
        export: BTreeMap::from([(
            "influxdb".to_string(),
            ExportSnapshot {
                queue_depth: 2,
                dropped: 3,
            },
        )]),
        process: ProcessSnapshot { panics: 5 },
    }
}

#[test]
fn budget_exhausted_is_a_dns_queries_field() {
    let got = render(&known_snapshot(), 1);
    let line = got.lines().next().unwrap();
    assert!(line.starts_with("dns_queries,"));
    assert!(line.contains(",forward_budget_exhausted=8i,"), "{line}");
}

#[test]
fn cache_oversize_is_a_dns_cache_field() {
    let got = render(&known_snapshot(), 1);
    let line = got
        .lines()
        .find(|l| l.starts_with("dns_cache,"))
        .expect("a dns_cache point");
    assert!(line.ends_with(",cache_oversize=6i 1"), "{line}");
}

#[test]
fn conn_limited_is_a_dns_queries_field() {
    let got = render(&known_snapshot(), 1);
    let line = got.lines().next().unwrap();
    assert!(line.starts_with("dns_queries,"));
    assert!(line.contains(",conn_limited=3i,"), "{line}");
}

#[test]
fn panics_is_a_dns_process_field() {
    let got = render(&known_snapshot(), 1);
    let line = got
        .lines()
        .find(|l| l.starts_with("dns_process,"))
        .expect("a dns_process point");
    assert!(line.ends_with(" panics=5i 1"), "{line}");
}

#[test]
fn influx_line_protocol_exact() {
    let got = render(&known_snapshot(), 1_793_654_043_120);
    let i = r"instance=dns\ a\,1\=x";
    let want = format!(
        "dns_queries,{i} total=6i,events_dropped=9i,refused_suppressed=4i,forward_budget_exhausted=8i,conn_limited=3i,transport_doh=5i,transport_udp=1i,rcode_NOERROR=5i,rcode_NXDOMAIN=1i,action_blocked=1i,action_cached=5i 1793654043120\n\
         dns_cache,{i} hits=2i,misses=3i,entries=7i,cache_oversize=6i 1793654043120\n\
         dns_upstream,{i},upstream=https://dns.lan/dns-query samples=4i,errors=1i,p50_ms=12.5,p95_ms=30,healthy=true 1793654043120\n\
         dns_upstream,{i},upstream=quiet samples=0i,errors=0i 1793654043120\n\
         dns_blocklist,{i},source=ads\\ list entries=1000i 1793654043120\n\
         dns_export,{i},exporter=influxdb queue_depth=2i,dropped=3i 1793654043120\n\
         dns_process,{i} panics=5i 1793654043120\n"
    );
    assert_eq!(got, want);
}

#[test]
fn influx_escapes_special_characters() {
    let mut s = known_snapshot();
    s.upstreams.clear();
    s.upstreams.insert(
        "a b,c=d".into(),
        UpstreamSnapshot {
            samples: 1,
            p50_ms: None,
            p95_ms: None,
            p99_ms: None,
            errors: 0,
            healthy: None,
        },
    );
    s.queries.by_rcode.insert("WEIRD CODE,=".into(), 1);
    let out = render(&s, 1);
    assert!(out.contains(r"upstream=a\ b\,c\=d "), "{out}");
    assert!(out.contains(r"rcode_WEIRD\ CODE\,\==1i"), "{out}");
}

#[test]
fn influx_no_qname_or_client_ip_rendered() {
    let mut c = Counters::new("dns-a");
    for i in 0..50u32 {
        let mut e = ev(if i % 2 == 0 {
            Action::Forwarded
        } else {
            Action::Blocked
        });
        e.qname = format!("secret-host-{i}.example.org");
        e.client_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 3, i as u8 + 1));
        e.client_name = Some(format!("laptop-{i}"));
        e.transport = Transport::Udp;
        e.upstream = Some("udp://1.1.1.1".into());
        c.record(&e);
    }
    let out = render(&c.snapshot(), 1);
    assert!(out.contains("dns_queries"));
    for i in 0..50u32 {
        assert!(!out.contains(&format!("secret-host-{i}")));
        assert!(!out.contains(&format!("10.77.3.{}", i + 1)));
        assert!(!out.contains(&format!("laptop-{i}")));
    }
    assert!(!out.contains("example.org"));
}

#[tokio::test(flavor = "current_thread")]
async fn influx_write_request_shape() {
    let (port, log) = server(vec![204], None).await;
    let mut x = exporter(port, 10);
    x.tick(&snap(), now());
    assert_eq!(x.queue_depth(), 1);
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1);
    let c = &log[0];
    assert_eq!(
        c.request_line,
        "POST /api/v2/write?org=home+lab&bucket=dns&precision=ms HTTP/1.1"
    );
    assert!(
        c.headers.contains("authorization: token s3cret\n")
            || c.headers.ends_with("authorization: token s3cret"),
        "{}",
        c.headers
    );
    assert!(
        c.headers
            .contains("content-type: text/plain; charset=utf-8")
    );
    assert!(c.headers.contains(&format!("host: influx.test:{port}")));
    assert!(
        c.body
            .starts_with("dns_queries,instance=dns-a total=1i,events_dropped=0i,refused_suppressed=0i,forward_budget_exhausted=0i,conn_limited=0i,transport_doh=1i")
    );
    assert!(c.body.contains(
        "dns_export,instance=dns-a,exporter=influxdb queue_depth=0i,dropped=0i 1793654043120\n"
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn influx_retries_after_500() {
    let (port, log) = server(vec![500, 204], None).await;
    let mut x = exporter(port, 10);
    x.tick(&snap(), now());
    x.flush().await;
    assert_eq!(x.queue_depth(), 1, "batch stays queued after 500");
    assert!(x.retry_at().is_some());
    x.flush().await; // still backing off: no second request yet
    assert_eq!(log.lock().unwrap().len(), 1);
    flush_until_empty(&mut x).await;
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].body, log[1].body);
    assert_eq!(x.dropped(), 0);
    assert!(x.retry_at().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn influx_retries_when_unreachable() {
    // Hold the port bound but never accept: the connection opens and the
    // request then times out, a transient failure. Dropping the listener and
    // racing another test for the freed port made the outcome depend on what
    // else was running.
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let http = client(fixed()).with_timeout(Duration::from_millis(100));
    let mut x = InfluxExporter::new(
        &cfg(&format!("http://influx.test:{port}"), 10),
        "dns-a",
        "s3cret\n".into(),
        http,
    )
    .with_backoff(Duration::from_millis(5), Duration::from_millis(20));
    x.tick(&snap(), now());
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (1, 0));
    drop(listener);
}

#[tokio::test(flavor = "current_thread")]
async fn influx_drops_permanent_4xx() {
    let (port, log) = server(vec![401], None).await;
    let mut x = exporter(port, 10);
    x.tick(&snap(), now());
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (0, 1));
    assert!(x.retry_at().is_none());
    assert_eq!(log.lock().unwrap().len(), 1);
    // The next tick reports the drop in dns_export.
    x.tick(&snap(), now());
    assert!(
        x.queue
            .front()
            .unwrap()
            .contains("exporter=influxdb queue_depth=0i,dropped=1i"),
    );
}

#[tokio::test(flavor = "current_thread")]
async fn influx_429_is_retried() {
    let (port, _log) = server(vec![429, 204], None).await;
    let mut x = exporter(port, 10);
    x.tick(&snap(), now());
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (1, 0));
    flush_until_empty(&mut x).await;
}

#[tokio::test(flavor = "current_thread")]
async fn influx_3xx_is_permanent_and_dropped() {
    let (port, log) = server(vec![301, 302, 307], None).await;
    let mut x = exporter(port, 10);
    for (round, status) in [301u16, 302, 307].into_iter().enumerate() {
        x.tick(&snap(), now());
        x.flush().await;
        // The exporters never follow redirects, so the write URL is wrong: retrying cannot help.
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
    assert_eq!(x.dropped(), 3, "every redirected batch is counted");
}

#[tokio::test(flavor = "current_thread")]
async fn influx_queue_overflow_drops_oldest() {
    let (port, log) = server(vec![204], None).await;
    let mut x = exporter(port, 2);
    let mut c = Counters::new("dns-a");
    for i in 0..4u64 {
        c.set_cache_entries(i);
        x.tick(&c.snapshot(), now());
    }
    assert_eq!((x.queue_depth(), x.dropped()), (2, 2));
    x.flush().await;
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert!(log[0].body.contains("entries=2i"));
    assert!(log[1].body.contains("entries=3i"));
}

fn tls_material() -> (String, Arc<rustls::ServerConfig>) {
    let ck = rcgen::generate_simple_self_signed(vec!["influx.test".to_string()]).unwrap();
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
async fn influx_custom_ca_https() {
    let (ca_pem, server_cfg) = tls_material();
    let (port, log) = server(vec![204, 204], Some(server_cfg)).await;
    let url = format!("https://influx.test:{port}");

    // With the extra CA the write succeeds.
    let http = HttpClient::new(fixed(), Some(ca_pem.as_bytes())).unwrap();
    let mut x = InfluxExporter::new(&cfg(&url, 10), "dns-a", "t".into(), http);
    x.tick(&snap(), now());
    x.flush().await;
    assert_eq!((x.queue_depth(), x.dropped()), (0, 0));
    assert_eq!(log.lock().unwrap().len(), 1);

    // Without it the self-signed certificate is rejected, so the batch stays queued.
    let mut y = InfluxExporter::new(&cfg(&url, 10), "dns-a", "t".into(), client(fixed()));
    y.tick(&snap(), now());
    y.flush().await;
    assert_eq!(y.queue_depth(), 1);
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn influx_resolver_used_for_names_not_ip_literals() {
    let (port, log) = server(vec![204], None).await;
    let r = fixed();
    let mk =
        |url: String| InfluxExporter::new(&cfg(&url, 10), "dns-a", "t".into(), client(r.clone()));

    let mut by_name = mk(format!("http://influx.test:{port}"));
    by_name.tick(&snap(), now());
    by_name.flush().await;
    assert_eq!(r.asked(), vec!["influx.test".to_string()]);

    let mut by_ip = mk(format!("http://127.0.0.1:{port}"));
    by_ip.tick(&snap(), now());
    by_ip.flush().await;
    assert_eq!(r.asked().len(), 1, "IP literal must bypass the resolver");
    assert_eq!(log.lock().unwrap().len(), 2);
    assert_eq!((by_name.queue_depth(), by_ip.queue_depth()), (0, 0));
}
