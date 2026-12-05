//! Blocklist recovery (PRD § Blocking › Refresh, › List names): a download with zero valid
//! entries, and the per-list retry backoff for failed lists.
//!
//! Time is never slept on: a retry is driven by passing the instant it is due to
//! [`BlocklistManager::retry_due`], and the schedule is read back with
//! [`BlocklistManager::next_retry`] and compared against instants taken around the refresh.
//!
//! Every test name starts with `blocklist_` so the task check (`cargo test -p burrow-server
//! blocklist`) runs it.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use burrow_config::{Config, ListSource, Url};
use burrow_server::hickory_proto::op::Message;
use burrow_server::hickory_proto::rr::RData;
use burrow_server::{
    BlocklistManager, Pipeline, QueryContext, RefreshReport, Snapshot, SourceStatus, Transport,
    event_channel,
};
use burrow_telemetry::http::{FixedResolver, HttpClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};
use tokio::time::Instant;

use common::{TempDir, fake_upstream, no_cache, query, write};

static SERIAL: Mutex<()> = Mutex::new(());

const MINUTE: Duration = Duration::from_secs(60);

/// Path to (status, body), and how often each path was requested.
#[derive(Default)]
struct Server {
    routes: HashMap<String, (u16, Vec<u8>)>,
    hits: HashMap<String, usize>,
}

struct Rig {
    _serial: MutexGuard<'static, ()>,
    data: Runtime,
    ctl: Runtime,
    pipeline: Arc<Pipeline>,
    server: Arc<Mutex<Server>>,
    port: u16,
    dir: TempDir,
}

impl Rig {
    fn new() -> Rig {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let data = Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let ctl = Builder::new_current_thread().enable_all().build().unwrap();
        let upstream = data.block_on(fake_upstream());
        let config = Config::from_toml_str(&format!(
            r#"
[server]
allow_clients = ["127.0.0.0/8"]

[upstreams.default]
servers = [{{ url = "udp://{upstream}" }}]
"#
        ))
        .unwrap();
        let (sink, _events) = event_channel(1 << 16);
        let snapshot = Snapshot::from_config(&config, Duration::from_secs(2)).unwrap();
        let pipeline = Arc::new(Pipeline::new(snapshot, no_cache(&config), sink));
        let server: Arc<Mutex<Server>> = Arc::default();
        let listener = data.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        data.spawn(serve(listener, server.clone()));
        Rig {
            _serial: serial,
            data,
            ctl,
            pipeline,
            server,
            port,
            dir: TempDir::new("blocklist-recovery"),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://lists.test:{}/{path}", self.port)
    }

    fn src(&self, path: &str) -> ListSource {
        ListSource::url(Url::parse(&self.url(path)).unwrap())
    }

    fn file(&self, name: &str, text: &str) -> ListSource {
        let p = self.dir.0.join(name);
        write(&p, text.as_bytes());
        ListSource::file(p)
    }

    fn serve(&self, path: &str, status: u16, body: &str) {
        self.server
            .lock()
            .unwrap()
            .routes
            .insert(format!("/{path}"), (status, body.as_bytes().to_vec()));
    }

    /// Requests for `path` since the last call.
    fn hits(&self, path: &str) -> usize {
        self.server
            .lock()
            .unwrap()
            .hits
            .remove(&format!("/{path}"))
            .unwrap_or(0)
    }

    fn manager(&self, sources: Vec<ListSource>, refresh: Duration) -> BlocklistManager {
        let resolver = Arc::new(FixedResolver::new(vec![SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))]));
        BlocklistManager::new(
            sources,
            self.pipeline.clone(),
            self.data.handle().clone(),
            HttpClient::new(resolver, None).unwrap(),
        )
        .with_refresh(refresh)
    }

    /// A full refresh, with the instants just before and after it.
    fn refresh(&self, m: &mut BlocklistManager) -> (Instant, RefreshReport, Instant) {
        self.ctl.block_on(async {
            let before = Instant::now();
            let r = m.refresh_all().await;
            (before, r, Instant::now())
        })
    }

    /// The retry that is next due, run as if the clock had reached it.
    fn retry(&self, m: &mut BlocklistManager) -> (Instant, RefreshReport, Instant) {
        let due = m.next_retry().expect("a retry is scheduled");
        self.ctl.block_on(async {
            let before = Instant::now();
            let r = m.retry_due(due).await.expect("something was due");
            (before, r, Instant::now())
        })
    }

    fn blocked(&self, name: &str) -> bool {
        let ctx = QueryContext::new("127.0.0.1:5000".parse().unwrap(), Transport::Udp);
        let wire = query(name, 7).to_vec().unwrap();
        let p = self.pipeline.clone();
        let m: Message = self
            .data
            .block_on(async move { p.handle_wire(&ctx, &wire).await.unwrap().response });
        m.answers
            .iter()
            .any(|r| matches!(&r.data, RData::A(a) if a.0.is_unspecified()))
    }
}

async fn serve(listener: TcpListener, server: Arc<Mutex<Server>>) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let server = server.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let head = String::from_utf8_lossy(&buf).into_owned();
            let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
            let (status, body) = {
                let mut g = server.lock().unwrap();
                *g.hits.entry(path.clone()).or_default() += 1;
                g.routes.get(&path).cloned().unwrap_or((404, Vec::new()))
            };
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(&body).await;
            let _ = s.shutdown().await;
        });
    }
}

fn status<'a>(r: &'a RefreshReport, name: &str) -> &'a SourceStatus {
    &r.sources.iter().find(|s| s.name == name).unwrap().status
}

/// `next_retry` lies `delay` after the refresh that scheduled it.
#[track_caller]
fn assert_due(m: &BlocklistManager, before: Instant, after: Instant, delay: Duration) {
    let due = m.next_retry().expect("a retry is scheduled");
    assert!(
        due >= before + delay && due <= after + delay,
        "due {:?} after the refresh start, expected {delay:?}",
        due - before
    );
}

const HTML: &str = "<!DOCTYPE html>\n<html><head><title>Login</title></head>\n<body><p>Please sign in</p></body></html>\n";

/// A previously loaded list whose download parses to zero valid entries (an HTML error page, an
/// empty body) keeps its previous names, shadowed ones included, and is reported as `no valid
/// entries`.
#[test]
fn blocklist_zero_valid_entries_keeps_previous_names() {
    let rig = Rig::new();
    rig.serve("a.txt", 200, "shared.example\nonly-a.example\n");
    rig.serve(
        "b.txt",
        200,
        "shared.example\nonly-b.example\nmore-b.example\n",
    );
    let mut m = rig.manager(vec![rig.src("a.txt"), rig.src("b.txt")], 24 * 60 * MINUTE);
    rig.refresh(&mut m);
    assert!(rig.blocked("only-b.example"));

    for body in [HTML, "", "# nothing but comments\n\n"] {
        // a drops the shared name, so only b's own (shadowed) copy can keep it.
        rig.serve("a.txt", 200, "only-a.example\n");
        rig.serve("b.txt", 200, body);
        let (_, r, _) = rig.refresh(&mut m);
        assert_eq!(status(&r, &rig.url("a.txt")), &SourceStatus::Fresh(1));
        assert_eq!(
            status(&r, &rig.url("b.txt")),
            &SourceStatus::KeptPrevious(3, "no valid entries".into()),
            "body {body:?}"
        );
        assert_eq!(r.failures().count(), 1);
        for n in ["shared.example", "only-b.example", "more-b.example"] {
            assert!(rig.blocked(n), "{n} kept for body {body:?}");
        }
    }

    // A later good download replaces the kept names.
    rig.serve("b.txt", 200, "new-b.example\n");
    let (_, r, _) = rig.refresh(&mut m);
    assert_eq!(status(&r, &rig.url("b.txt")), &SourceStatus::Fresh(1));
    assert!(!rig.blocked("only-b.example") && !rig.blocked("shared.example"));
    assert!(rig.blocked("new-b.example"));
}

/// No shrink threshold: a download that keeps a single valid entry out of many is a success.
#[test]
fn blocklist_large_shrink_is_not_a_failure() {
    let rig = Rig::new();
    let many: String = (0..1000).map(|i| format!("h{i}.example\n")).collect();
    rig.serve("a.txt", 200, &many);
    let mut m = rig.manager(vec![rig.src("a.txt")], 24 * 60 * MINUTE);
    rig.refresh(&mut m);
    rig.serve("a.txt", 200, &format!("{HTML}last.example\n"));
    let (_, r, _) = rig.refresh(&mut m);
    assert_eq!(r.sources[0].status, SourceStatus::Fresh(1));
    assert!(!rig.blocked("h1.example") && rig.blocked("last.example"));
    assert!(m.next_retry().is_none());
}

/// A never-loaded list whose download yields zero valid entries loads empty (a success, so no
/// retry). Having loaded, it is a previously loaded list: a later download with zero valid
/// entries is a failure that keeps its (empty) previous contents and retries, until a download
/// with names loads them.
#[test]
fn blocklist_never_loaded_zero_valid_entries_loads_empty() {
    let rig = Rig::new();
    rig.serve("html.txt", 200, HTML);
    rig.serve("empty.txt", 200, "");
    rig.serve("good.txt", 200, "good.example\n");
    let mut m = rig.manager(
        vec![
            rig.src("html.txt"),
            rig.src("empty.txt"),
            rig.src("good.txt"),
        ],
        24 * 60 * MINUTE,
    );
    let (_, r, _) = rig.refresh(&mut m);
    assert_eq!(status(&r, &rig.url("html.txt")), &SourceStatus::Fresh(0));
    assert_eq!(status(&r, &rig.url("empty.txt")), &SourceStatus::Fresh(0));
    assert_eq!(r.failures().count(), 0);
    assert!(m.next_retry().is_none(), "loading empty is not a failure");
    assert!(rig.blocked("good.example"));

    // Loaded once (empty), so it is now a previously loaded list: another download with no
    // valid entries is a failure that keeps its (empty) previous contents and is retried.
    let (before, r, after) = rig.refresh(&mut m);
    for p in ["html.txt", "empty.txt"] {
        assert_eq!(
            status(&r, &rig.url(p)),
            &SourceStatus::KeptPrevious(0, "no valid entries".into()),
            "{p}"
        );
    }
    assert_eq!(r.failures().count(), 2);
    assert_due(&m, before, after, MINUTE);
    rig.hits("html.txt");
    rig.hits("empty.txt");
    rig.hits("good.txt");
    let (_, r, _) = rig.retry(&mut m);
    assert_eq!(
        (
            rig.hits("html.txt"),
            rig.hits("empty.txt"),
            rig.hits("good.txt")
        ),
        (1, 1, 0)
    );
    assert!(
        matches!(status(&r, &rig.url("empty.txt")), SourceStatus::KeptPrevious(0, e) if e == "no valid entries")
    );
    assert!(rig.blocked("good.example"));

    // Valid names end the failure and the retries.
    rig.serve("empty.txt", 200, "late.example\n");
    rig.serve("html.txt", 200, "html-late.example\n");
    let (_, r, _) = rig.retry(&mut m);
    assert_eq!(status(&r, &rig.url("empty.txt")), &SourceStatus::Fresh(1));
    assert_eq!(status(&r, &rig.url("html.txt")), &SourceStatus::Fresh(1));
    assert!(m.next_retry().is_none());
    assert!(rig.blocked("late.example") && rig.blocked("html-late.example"));
}

/// An emptied local file is what the operator wrote: it loads empty rather than keeping names.
#[test]
fn blocklist_emptied_local_file_loads_empty() {
    let rig = Rig::new();
    let f = rig.file("local.txt", "mine.example\n");
    let mut m = rig.manager(vec![f.clone()], 24 * 60 * MINUTE);
    rig.refresh(&mut m);
    assert!(rig.blocked("mine.example"));
    rig.file("local.txt", "");
    let (_, r, _) = rig.refresh(&mut m);
    assert_eq!(r.sources[0].status, SourceStatus::Fresh(0));
    assert!(!rig.blocked("mine.example"));
}

/// Failed lists retry on their own backoff, after 1 minute and doubling up to `blocking.refresh`;
/// a retry fetches only the failed lists, and a success rebuilds the set and ends the retries.
#[test]
fn blocklist_failed_lists_retry_alone_with_doubling_backoff() {
    let rig = Rig::new();
    rig.serve("ok.txt", 200, "ok.example\n");
    rig.serve("kept.txt", 200, "kept.example\n");
    rig.serve("never.txt", 500, "");
    let refresh = 5 * MINUTE;
    let mut m = rig.manager(
        vec![rig.src("ok.txt"), rig.src("kept.txt"), rig.src("never.txt")],
        refresh,
    );
    let (before, _, after) = rig.refresh(&mut m);
    assert_due(&m, before, after, MINUTE);
    for p in ["ok.txt", "kept.txt", "never.txt"] {
        assert_eq!(rig.hits(p), 1, "{p}");
    }

    // kept.txt now fails too (keeping its names); a full refresh schedules its first retry.
    rig.serve("kept.txt", 200, HTML);
    let (before, r, after) = rig.refresh(&mut m);
    assert_eq!(
        status(&r, &rig.url("kept.txt")),
        &SourceStatus::KeptPrevious(1, "no valid entries".into())
    );
    // never.txt has failed twice (2 min), kept.txt once (1 min): the earliest is kept.txt's.
    assert_due(&m, before, after, MINUTE);
    for p in ["ok.txt", "kept.txt", "never.txt"] {
        assert_eq!(rig.hits(p), 1, "{p}");
    }

    // The first retry is kept.txt's alone; it fails again (2 min next).
    let (_, r, _) = rig.retry(&mut m);
    assert_eq!(
        (
            rig.hits("ok.txt"),
            rig.hits("kept.txt"),
            rig.hits("never.txt")
        ),
        (0, 1, 0)
    );
    assert_eq!(status(&r, &rig.url("ok.txt")), &SourceStatus::Fresh(1));
    assert!(matches!(
        status(&r, &rig.url("kept.txt")),
        SourceStatus::KeptPrevious(1, _)
    ));
    assert!(
        matches!(status(&r, &rig.url("never.txt")), SourceStatus::NeverLoaded(e) if e.contains("500"))
    );
    assert!(rig.blocked("ok.example") && rig.blocked("kept.example"));

    // Next is never.txt's (2 min after the second refresh), then each doubling, capped at refresh.
    let (_, _, _) = rig.retry(&mut m);
    assert_eq!(
        (
            rig.hits("ok.txt"),
            rig.hits("kept.txt"),
            rig.hits("never.txt")
        ),
        (0, 0, 1)
    );
    // Both lists keep failing: every retry fetches only the failed lists that are due, each at
    // most once, and never the list that loaded.
    for _ in 0..8 {
        rig.retry(&mut m);
        let (k, n) = (rig.hits("kept.txt"), rig.hits("never.txt"));
        assert!((1..=2).contains(&(k + n)) && k <= 1 && n <= 1, "{k} {n}");
        assert_eq!(rig.hits("ok.txt"), 0);
    }
    assert!(rig.blocked("ok.example") && rig.blocked("kept.example"));

    // Success ends the retries and rebuilds the set with the new names.
    rig.serve("kept.txt", 200, "kept-new.example\n");
    rig.serve("never.txt", 200, "never-new.example\n");
    while m.next_retry().is_some() {
        rig.retry(&mut m);
    }
    assert!(rig.blocked("kept-new.example") && rig.blocked("never-new.example"));
    assert!(!rig.blocked("kept.example"));
    assert!(rig.blocked("ok.example"));
}

/// The backoff after each consecutive failure of one list: 1, 2, 4 minutes, then capped at
/// `blocking.refresh` (5 minutes here); never longer than `refresh` even at the first retry.
#[test]
fn blocklist_retry_backoff_doubles_up_to_refresh() {
    let rig = Rig::new();
    rig.serve("bad.txt", 500, "");
    let mut m = rig.manager(vec![rig.src("bad.txt")], 5 * MINUTE);
    let (before, _, after) = rig.refresh(&mut m);
    assert_due(&m, before, after, MINUTE);
    for delay in [2, 4, 5, 5, 5].map(|n| n * MINUTE) {
        let (before, r, after) = rig.retry(&mut m);
        assert!(matches!(r.sources[0].status, SourceStatus::NeverLoaded(_)));
        assert_due(&m, before, after, delay);
    }
    // Each retry fetched the list once: the 5 retries plus the first refresh.
    assert_eq!(rig.hits("bad.txt"), 6);

    // A refresh shorter than a minute caps even the first retry.
    let mut m = rig.manager(vec![rig.src("bad.txt")], Duration::from_secs(20));
    let (before, _, after) = rig.refresh(&mut m);
    assert_due(&m, before, after, Duration::from_secs(20));
}

/// A retry is only taken when due; `retry_due` before that fetches nothing.
#[test]
fn blocklist_retry_before_it_is_due_fetches_nothing() {
    let rig = Rig::new();
    rig.serve("bad.txt", 500, "");
    let mut m = rig.manager(vec![rig.src("bad.txt")], 24 * 60 * MINUTE);
    rig.refresh(&mut m);
    rig.hits("bad.txt");
    let due = m.next_retry().unwrap();
    let early = rig.ctl.block_on(m.retry_due(due - Duration::from_secs(1)));
    assert!(early.is_none());
    assert_eq!(rig.hits("bad.txt"), 0);
}

/// A list's `allow_plaintext` reaches the download: an `http` list at a public address loads only
/// with it. The server listens on loopback; the list host resolves to its IPv4-mapped form
/// `::ffff:127.0.0.1`, which reaches the same listener but is outside the private set the
/// plaintext rule allows (`burrow_config::is_private_ip`), so the client treats it as public.
#[test]
fn blocklist_allow_plaintext_reaches_the_download() {
    let rig = Rig::new();
    rig.serve("pub.txt", 200, "plain.example\n");
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
    assert!(!burrow_config::is_private_ip(mapped.ip()), "precondition");
    let manager = |allow: bool| {
        let resolver = Arc::new(FixedResolver::new(vec![mapped]));
        BlocklistManager::new(
            vec![rig.src("pub.txt").with_allow_plaintext(allow)],
            rig.pipeline.clone(),
            rig.data.handle().clone(),
            HttpClient::new(resolver, None).unwrap(),
        )
    };

    let (_, r, _) = rig.refresh(&mut manager(false));
    match &r.sources[0].status {
        SourceStatus::NeverLoaded(e) => assert!(e.contains("allow_plaintext"), "{e}"),
        other => panic!("without the flag: {other:?}"),
    }
    assert_eq!(rig.hits("pub.txt"), 0, "nothing sent in the clear");
    assert!(!rig.blocked("plain.example"));

    let (_, r, _) = rig.refresh(&mut manager(true));
    assert_eq!(r.sources[0].status, SourceStatus::Fresh(1), "{r:?}");
    assert_eq!(rig.hits("pub.txt"), 1);
    assert!(rig.blocked("plain.example"));
}

/// A reload that removes a failed list drops its retry; one that keeps it keeps the schedule.
#[test]
fn blocklist_reload_drops_retries_of_removed_lists() {
    let rig = Rig::new();
    rig.serve("bad.txt", 500, "");
    rig.serve("ok.txt", 200, "ok.example\n");
    let mut m = rig.manager(
        vec![rig.src("ok.txt"), rig.src("bad.txt")],
        24 * 60 * MINUTE,
    );
    rig.refresh(&mut m);
    let due = m.next_retry().unwrap();
    m.set_sources(vec![rig.src("bad.txt"), rig.src("ok.txt")]);
    assert_eq!(m.next_retry(), Some(due), "reordering keeps the schedule");
    m.set_sources(vec![rig.src("ok.txt")]);
    assert_eq!(m.next_retry(), None);
}
