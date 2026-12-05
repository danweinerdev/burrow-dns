//! Blocklist loading and refresh, as in production: a multi-thread "data plane" runtime with a
//! blocking pool capped at 2, a current-thread "control plane" runtime running the manager, an
//! in-process pipeline, a fake HTTP server on 127.0.0.1, and the list host resolved through the
//! pipeline (a local A record), so the lookup shows up as an `internal` event.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use burrow_config::{Config, ListSource, Url};
use burrow_server::burrow_rules::block::BlockSet;
use burrow_server::hickory_proto::op::Message;
use burrow_server::hickory_proto::rr::RData;
use burrow_server::{
    BlocklistManager, MAX_LIST_BYTES, Pipeline, PipelineResolver, QueryContext, QueryOutcome,
    RefreshReport, Snapshot, SourceStatus, Transport, event_channel,
};
use burrow_telemetry::http::HttpClient;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;

use common::{TempDir, fake_upstream, no_cache, query, write};

/// Tests share one process; the thread-budget test counts threads, so run them one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// Path to (status, extra headers, body).
type Route = (u16, Vec<(String, String)>, Vec<u8>);
type Routes = Arc<Mutex<HashMap<String, Route>>>;

struct Rig {
    // Declared first so it drops last: the lock is held until the runtimes are gone.
    _serial: MutexGuard<'static, ()>,
    data: Runtime,
    ctl: Runtime,
    pipeline: Arc<Pipeline>,
    events: mpsc::Receiver<QueryOutcome>,
    routes: Routes,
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

[[local.records]]
name = "lists.lan"
type = "A"
value = "127.0.0.1"
"#
        ))
        .unwrap();
        let (sink, events) = event_channel(1 << 16);
        let snapshot = Snapshot::from_config(&config, Duration::from_secs(2)).unwrap();
        let pipeline = Arc::new(Pipeline::new(snapshot, no_cache(&config), sink));

        let routes: Routes = Arc::default();
        let listener = data.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        data.spawn(serve(listener, routes.clone()));
        Rig {
            _serial: serial,
            data,
            ctl,
            pipeline,
            events,
            routes,
            port,
            dir: TempDir::new("blocklists"),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://lists.lan:{}/{path}", self.port)
    }

    fn src(&self, path: &str) -> ListSource {
        ListSource::url(Url::parse(&self.url(path)).unwrap())
    }

    fn file(&self, name: &str, text: &str) -> ListSource {
        let p = self.dir.0.join(name);
        write(&p, text.as_bytes());
        ListSource::file(p)
    }

    fn serve(&self, path: &str, status: u16, body: impl Into<Vec<u8>>) {
        self.routes
            .lock()
            .unwrap()
            .insert(format!("/{path}"), (status, Vec::new(), body.into()));
    }

    /// Like `serve` with extra response headers.
    fn serve_with(
        &self,
        path: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
    ) {
        let h = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        self.routes
            .lock()
            .unwrap()
            .insert(format!("/{path}"), (status, h, body.into()));
    }

    fn redirect(&self, path: &str, status: u16, location: &str) {
        self.serve_with(path, status, &[("Location", location)], Vec::new());
    }

    fn manager(&self, sources: Vec<ListSource>) -> BlocklistManager {
        self.manager_ca(sources, None)
    }

    fn manager_ca(&self, sources: Vec<ListSource>, ca_pem: Option<&str>) -> BlocklistManager {
        let resolver = Arc::new(PipelineResolver::new(
            self.pipeline.clone(),
            self.data.handle().clone(),
            "blocklist",
        ));
        BlocklistManager::new(
            sources,
            self.pipeline.clone(),
            self.data.handle().clone(),
            HttpClient::new(resolver, ca_pem.map(str::as_bytes)).unwrap(),
        )
    }

    fn refresh(&self, m: &mut BlocklistManager) -> RefreshReport {
        self.ctl.block_on(m.refresh_all())
    }

    /// One query through the pipeline, on the data plane.
    fn ask(&self, name: &str) -> Message {
        self.data.block_on(ask(self.pipeline.clone(), name.into()))
    }

    fn blocked(&self, name: &str) -> bool {
        is_blocked(&self.ask(name))
    }

    fn drain(&mut self) -> Vec<QueryOutcome> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }
}

async fn ask(pipeline: Arc<Pipeline>, name: String) -> Message {
    let ctx = QueryContext::new("127.0.0.1:5000".parse().unwrap(), Transport::Udp);
    let wire = query(&name, 7).to_vec().unwrap();
    pipeline.handle_wire(&ctx, &wire).await.unwrap().response
}

fn is_blocked(m: &Message) -> bool {
    m.answers
        .iter()
        .any(|r| matches!(&r.data, RData::A(a) if a.0.is_unspecified()))
}

/// A minimal HTTP/1.1 server: `GET <path>` answers from `routes`, 404 otherwise. With an
/// `acceptor` the connections are TLS.
async fn serve(listener: TcpListener, routes: Routes) {
    serve_on(listener, routes, None).await
}

async fn serve_on(listener: TcpListener, routes: Routes, acceptor: Option<TlsAcceptor>) {
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let routes = routes.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match acceptor {
                Some(a) => {
                    if let Ok(s) = a.accept(tcp).await {
                        handle(s, routes).await
                    }
                }
                None => handle(tcp, routes).await,
            }
        });
    }
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, routes: Routes) {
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
    let (status, extra, body) =
        routes
            .lock()
            .unwrap()
            .get(&path)
            .cloned()
            .unwrap_or((404, Vec::new(), Vec::new()));
    let mut out = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    // The client may hang up early (oversized body); that is fine.
    let _ = s.write_all(out.as_bytes()).await;
    let _ = s.write_all(&body).await;
    let _ = s.shutdown().await;
}

fn status<'a>(r: &'a RefreshReport, name: &str) -> &'a SourceStatus {
    &r.sources.iter().find(|s| s.name == name).unwrap().status
}

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

#[test]
fn startup_load_from_url_and_file_with_attribution() {
    let mut rig = Rig::new();
    rig.serve("a.txt", 200, "0.0.0.0 ads.one.example\ntrack.one.example\n");
    let file = rig.file("b.txt", "# local\nbad.two.example\nads.one.example\n");
    let sources = vec![rig.src("a.txt"), file.clone()];
    let mut m = rig.manager(sources);

    assert!(!rig.blocked("ads.one.example"));
    let report = rig.refresh(&mut m);
    let (url_name, file_name) = (rig.url("a.txt"), file.display_name());
    // ads.one.example is in both lists: attributed to the first, so the file has one entry left.
    assert_eq!(status(&report, &url_name), &SourceStatus::Fresh(2));
    assert_eq!(status(&report, &file_name), &SourceStatus::Fresh(1));
    assert_eq!(report.failures().count(), 0);
    let counts: Vec<_> = report.entry_counts().collect();
    assert_eq!(counts, [(url_name.as_str(), 2), (file_name.as_str(), 1)]);

    assert!(rig.blocked("ads.one.example"));
    assert!(rig.blocked("track.one.example"));
    assert!(rig.blocked("bad.two.example"));
    assert!(!rig.blocked("fine.example"));

    let events = rig.drain();
    let src_of = |n: &str| {
        events
            .iter()
            .find(|e| {
                e.block_source.is_some()
                    && e.qname
                        .as_ref()
                        .is_some_and(|q| q.to_ascii() == format!("{n}."))
            })
            .and_then(|e| e.block_source.clone())
    };
    assert_eq!(src_of("ads.one.example"), Some(url_name.clone()));
    assert_eq!(src_of("bad.two.example"), Some(file_name));
    // The list host was resolved through the pipeline.
    assert!(events.iter().any(|e| {
        e.transport == Transport::Internal
            && e.client_name.as_deref() == Some("burrowdns:blocklist")
            && e.qname
                .as_ref()
                .is_some_and(|q| q.to_ascii() == "lists.lan.")
    }));
}

#[test]
fn failed_refresh_keeps_previous_entries() {
    let rig = Rig::new();
    rig.serve("a.txt", 200, "one.example\ntwo.example\n");
    rig.serve("b.txt", 200, "other.example\n");
    let mut m = rig.manager(vec![rig.src("a.txt"), rig.src("b.txt")]);
    rig.refresh(&mut m);
    assert!(rig.blocked("one.example"));

    rig.serve("a.txt", 500, "");
    rig.serve("b.txt", 200, "newer.example\n");
    let report = rig.refresh(&mut m);
    match status(&report, &rig.url("a.txt")) {
        SourceStatus::KeptPrevious(2, e) => assert!(e.contains("500"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(status(&report, &rig.url("b.txt")), &SourceStatus::Fresh(1));
    assert_eq!(report.failures().count(), 1);
    assert!(rig.blocked("one.example") && rig.blocked("two.example"));
    assert!(rig.blocked("newer.example"));
    assert!(
        !rig.blocked("other.example"),
        "b was refreshed, old entry gone"
    );

    // The kept entries survive repeated failures, and recover on success.
    let report = rig.refresh(&mut m);
    assert!(matches!(
        status(&report, &rig.url("a.txt")),
        SourceStatus::KeptPrevious(2, _)
    ));
    rig.serve("a.txt", 200, "three.example\n");
    let report = rig.refresh(&mut m);
    assert_eq!(status(&report, &rig.url("a.txt")), &SourceStatus::Fresh(1));
    assert!(!rig.blocked("one.example") && rig.blocked("three.example"));
}

#[test]
fn never_loaded_source_contributes_nothing() {
    let rig = Rig::new();
    rig.serve("bad.txt", 500, "");
    rig.serve("good.txt", 200, "good.example\n");
    // /missing.txt is a 404.
    let mut m = rig.manager(vec![
        rig.src("bad.txt"),
        rig.src("good.txt"),
        rig.src("missing.txt"),
    ]);
    let report = rig.refresh(&mut m);
    assert!(
        matches!(status(&report, &rig.url("bad.txt")), SourceStatus::NeverLoaded(e) if e.contains("500"))
    );
    assert!(
        matches!(status(&report, &rig.url("missing.txt")), SourceStatus::NeverLoaded(e) if e.contains("404"))
    );
    assert_eq!(
        status(&report, &rig.url("good.txt")),
        &SourceStatus::Fresh(1)
    );
    assert_eq!(report.sources[0].entries(), 0);
    assert!(rig.blocked("good.example"));
    assert_eq!(rig.pipeline.block_set().len(), 1);

    // A missing local file is also NeverLoaded.
    let gone = ListSource::file(rig.dir.0.join("nope.txt"));
    let mut m = rig.manager(vec![gone.clone()]);
    let report = rig.refresh(&mut m);
    assert!(matches!(
        report.sources[0].status,
        SourceStatus::NeverLoaded(_)
    ));
    assert!(rig.pipeline.block_set().is_empty());
}

#[test]
fn oversized_body_is_a_failure() {
    let rig = Rig::new();
    rig.serve("small.txt", 200, "small.example\n");
    let mut m = rig.manager(vec![rig.src("small.txt"), rig.src("huge.txt")]);
    let r = rig.refresh(&mut m);
    assert!(matches!(
        status(&r, &rig.url("huge.txt")),
        SourceStatus::NeverLoaded(_)
    ));

    let huge = b"big.example\n".repeat(MAX_LIST_BYTES / 12 + 2);
    assert!(huge.len() > MAX_LIST_BYTES);
    rig.serve("huge.txt", 200, huge);
    let report = rig.refresh(&mut m);
    match status(&report, &rig.url("huge.txt")) {
        SourceStatus::NeverLoaded(e) => assert!(e.contains("too large"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        status(&report, &rig.url("small.txt")),
        &SourceStatus::Fresh(1)
    );
    assert!(!rig.blocked("big.example"));
    assert!(rig.blocked("small.example"));
}

#[test]
fn swap_during_continuous_queries() {
    let rig = Rig::new();
    let list = |tag: &str| {
        (0..20_000)
            .map(|i| format!("h{i}.{tag}.example\n"))
            .collect::<String>()
    };
    rig.serve("a.txt", 200, list("x"));
    let mut m = rig.manager(vec![rig.src("a.txt")]);

    let stop = Arc::new(AtomicBool::new(false));
    let (count, failures) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let worst = Arc::new(Mutex::new(Duration::ZERO));
    let task = {
        let (pipeline, stop, count, failures, worst) = (
            rig.pipeline.clone(),
            stop.clone(),
            count.clone(),
            failures.clone(),
            worst.clone(),
        );
        rig.data.spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let t = Instant::now();
                let r = ask(pipeline.clone(), "clean.example".into()).await;
                let took = t.elapsed();
                if r.answers.is_empty() || is_blocked(&r) {
                    failures.fetch_add(1, Ordering::Relaxed);
                }
                {
                    let mut w = worst.lock().unwrap();
                    *w = (*w).max(took);
                }
                count.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        })
    };
    for tag in ["x", "y", "z"] {
        rig.serve("a.txt", 200, list(tag));
        let r = rig.refresh(&mut m);
        assert_eq!(r.sources[0].status, SourceStatus::Fresh(20_000));
        assert!(rig.blocked(&format!("h5.{tag}.example")));
    }
    stop.store(true, Ordering::Relaxed);
    rig.data.block_on(task).unwrap();
    assert!(
        count.load(Ordering::Relaxed) > 50,
        "queries ran during refreshes"
    );
    assert_eq!(failures.load(Ordering::Relaxed), 0);
    // Generous against CI scheduling; a stalled swap would be orders of magnitude over.
    let worst = *worst.lock().unwrap();
    assert!(worst < Duration::from_millis(250), "worst query {worst:?}");
}

#[test]
fn set_sources_keeps_previous_by_name() {
    let mut rig = Rig::new();
    rig.serve("a.txt", 200, "from-a.example\nshared.example\n");
    rig.serve("b.txt", 200, "from-b.example\n");
    let mut m = rig.manager(vec![rig.src("a.txt"), rig.src("b.txt")]);
    rig.refresh(&mut m);
    rig.drain();

    // Reorder (SourceIds swap), a fails: it must keep its own entries, not b's.
    rig.serve("a.txt", 500, "");
    rig.serve(
        "b.txt",
        200,
        "from-b.example\nshared.example\nmore-b.example\n",
    );
    m.set_sources(vec![rig.src("b.txt"), rig.src("a.txt")]);
    let r = rig.refresh(&mut m);
    assert_eq!(status(&r, &rig.url("b.txt")), &SourceStatus::Fresh(3));
    // shared.example now belongs to b (first), so a keeps only from-a.
    assert!(matches!(
        status(&r, &rig.url("a.txt")),
        SourceStatus::KeptPrevious(1, _)
    ));
    assert_eq!(r.sources[0].name, rig.url("b.txt"));
    for n in [
        "from-a.example",
        "from-b.example",
        "more-b.example",
        "shared.example",
    ] {
        assert!(rig.blocked(n), "{n}");
    }
    let events = rig.drain();
    let src = |n: &str| {
        events
            .iter()
            .find(|e| {
                e.qname
                    .as_ref()
                    .is_some_and(|q| q.to_ascii() == format!("{n}."))
            })
            .and_then(|e| e.block_source.clone())
    };
    assert_eq!(src("from-a.example"), Some(rig.url("a.txt")));
    assert_eq!(src("shared.example"), Some(rig.url("b.txt")));
    assert_eq!(src("from-b.example"), Some(rig.url("b.txt")));

    // A new source that fails is NeverLoaded; a removed one is dropped.
    m.set_sources(vec![rig.src("b.txt"), rig.src("new.txt")]);
    let r = rig.refresh(&mut m);
    assert!(matches!(
        status(&r, &rig.url("new.txt")),
        SourceStatus::NeverLoaded(_)
    ));
    assert!(!rig.blocked("from-a.example"));
    assert!(rig.blocked("more-b.example"));
}

/// A name that two lists share must survive a refresh in which the later list fails: that list's
/// own previous contents hold it, even though the live set attributes it to the earlier list.
#[test]
fn failed_refresh_keeps_names_shared_with_an_earlier_list() {
    let rig = Rig::new();
    rig.serve("a.txt", 200, "shared.example\nonly-a.example\n");
    rig.serve("b.txt", 200, "shared.example\nonly-b.example\n");
    let mut m = rig.manager(vec![rig.src("a.txt"), rig.src("b.txt")]);
    rig.refresh(&mut m);
    assert!(rig.blocked("shared.example"));

    // A no longer lists shared.example; B fails and keeps its own previous contents.
    rig.serve("a.txt", 200, "only-a.example\n");
    rig.serve("b.txt", 500, "");
    let report = rig.refresh(&mut m);
    assert_eq!(status(&report, &rig.url("a.txt")), &SourceStatus::Fresh(1));
    assert!(
        matches!(
            status(&report, &rig.url("b.txt")),
            SourceStatus::KeptPrevious(2, _)
        ),
        "{report:?}"
    );
    assert!(
        rig.blocked("shared.example"),
        "b's previous contents listed shared.example"
    );
    assert!(rig.blocked("only-b.example"));
    assert!(!rig.blocked("gone.example"));

    // Both lists failing keeps the shared name too: a keeps it as its own entry, b as a shadowed
    // one, and that survives repeated failures.
    rig.serve("a.txt", 500, "");
    for _ in 0..2 {
        let report = rig.refresh(&mut m);
        assert!(
            matches!(
                status(&report, &rig.url("a.txt")),
                SourceStatus::KeptPrevious(_, _)
            ) && matches!(
                status(&report, &rig.url("b.txt")),
                SourceStatus::KeptPrevious(2, _)
            ),
            "{report:?}"
        );
        assert!(rig.blocked("shared.example") && rig.blocked("only-a.example"));
    }
}

/// A list URL may carry a query string (and, defence in depth, userinfo even though `check`
/// rejects it); neither may reach the report, the logs that print it, or telemetry.
#[test]
fn list_url_secrets_do_not_reach_reports_logs_or_events() {
    let mut rig = Rig::new();
    rig.serve("a.txt?token=hunter2", 200, "secret.example\n");
    let url = format!(
        "http://alice:s3cret@lists.lan:{}/a.txt?token=hunter2",
        rig.port
    );
    let mut m = rig.manager(vec![ListSource::url(Url::parse(&url).unwrap())]);
    let report = rig.refresh(&mut m);
    // Redacted to scheme://host/path with the query shown as `?…`: nothing from it is shown.
    let shown = &report.sources[0].name;
    assert_eq!(shown, &format!("http://lists.lan:{}/a.txt?…", rig.port));
    for secret in ["alice", "s3cret", "hunter2", "token"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    // The status line and the block source that reaches telemetry use the same name.
    assert_eq!(status(&report, shown), &SourceStatus::Fresh(1));
    assert_eq!(
        report.entry_counts().collect::<Vec<_>>(),
        [(shown.as_str(), 1)]
    );
    assert!(rig.blocked("secret.example"));
    let events = rig.drain();
    let src = events
        .iter()
        .find(|e| {
            e.qname
                .as_ref()
                .is_some_and(|q| q.to_ascii() == "secret.example.")
        })
        .and_then(|e| e.block_source.clone());
    assert_eq!(src.as_deref(), Some(shown.as_str()));
}

/// Two lists whose URLs differ only in the query string are told apart by their `name`s, which
/// `check` requires of such a pair; the gauge and block attribution keep both apart, and each still
/// keeps its own previous entries when the other changes.
#[test]
fn lists_differing_only_in_the_query_are_told_apart_by_name() {
    let rig = Rig::new();
    rig.serve("q.txt?x=1", 200, "one.example\n");
    rig.serve("q.txt?x=2", 200, "two.example\n");
    let named = |path: &str, name: &str| {
        ListSource::url(Url::parse(&rig.url(path)).unwrap()).with_name(Some(name.into()))
    };
    let mut m = rig.manager(vec![named("q.txt?x=1", "ones"), named("q.txt?x=2", "twos")]);
    let report = rig.refresh(&mut m);
    let shown: Vec<&str> = report.sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(shown, ["ones", "twos"]);

    // The gauge and the per-source counts keep both lists apart.
    assert_eq!(
        report.entry_counts().collect::<Vec<_>>(),
        [("ones", 1), ("twos", 1)]
    );
    assert!(rig.blocked("one.example") && rig.blocked("two.example"));

    // A failed list keeps its own previous entries.
    rig.serve("q.txt?x=1", 500, "");
    rig.serve("q.txt?x=2", 200, "deux.example\n");
    let report = rig.refresh(&mut m);
    assert!(
        matches!(report.sources[0].status, SourceStatus::KeptPrevious(1, _)),
        "{report:?}"
    );
    assert_eq!(report.sources[1].status, SourceStatus::Fresh(1));
    assert_eq!(report.sources[0].name, "ones");
    assert_eq!(report.sources[1].name, "twos");
    assert!(rig.blocked("one.example"));
    assert!(!rig.blocked("two.example") && rig.blocked("deux.example"));
}

#[test]
fn refresh_work_stays_within_the_thread_budget() {
    let rig = Rig::new();
    let body: String = (0..200_000)
        .map(|i| format!("h{i}.big.example\n"))
        .collect();
    assert!(
        body.len() > 1 << 20,
        "larger than the exporters' default response cap"
    );
    rig.serve("big.txt", 200, body);
    let file_body: String = (0..50_000)
        .map(|i| format!("f{i}.file.example\n"))
        .collect();
    let mut m = rig.manager(vec![rig.src("big.txt"), rig.file("f.txt", &file_body)]);

    // Warm the data plane's workers and the upstream path, then let the harness settle.
    assert!(!rig.blocked("warm.example"));
    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (stop, peak) = (stop.clone(), peak.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                peak.fetch_max(threads(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(1));
            }
        })
    };
    std::thread::sleep(Duration::from_millis(200));
    let baseline = threads(); // includes the sampler
    peak.store(baseline, Ordering::Relaxed);

    let report = rig.refresh(&mut m);
    stop.store(true, Ordering::Relaxed);
    sampler.join().unwrap();

    assert_eq!(report.sources[0].status, SourceStatus::Fresh(200_000));
    assert_eq!(report.sources[1].status, SourceStatus::Fresh(50_000));
    assert!(rig.blocked("h199999.big.example") && rig.blocked("f49999.file.example"));
    let increase = peak.load(Ordering::Relaxed) - baseline;
    assert!(
        increase <= 2,
        "baseline {baseline}, peak +{increase}: only the 2 blocking threads"
    );
}

#[test]
fn run_refreshes_on_an_interval_and_stops_on_shutdown() {
    let rig = Rig::new();
    rig.serve("a.txt", 200, "first.example\n");
    let m = rig.manager(vec![rig.src("a.txt")]);
    let (tx, rx) = watch::channel(false);
    let task = rig.ctl.spawn(m.run(Duration::from_millis(100), rx));
    // The control runtime only advances inside block_on.
    let p = rig.pipeline.clone();
    let blocked = |n: &'static str| {
        let p = p.clone();
        async move { is_blocked(&ask(p, n.into()).await) }
    };
    rig.ctl.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !blocked("first.example").await {
            assert!(Instant::now() < deadline, "first.example never blocked");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        rig.serve("a.txt", 200, "second.example\n");
        while !blocked("second.example").await {
            assert!(Instant::now() < deadline, "second.example never blocked");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("run stops on shutdown")
            .unwrap();
    });
    assert!(!rig.blocked("first.example"));
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn failure<'a>(r: &'a RefreshReport, name: &str) -> &'a str {
    match status(r, name) {
        SourceStatus::NeverLoaded(e) | SourceStatus::KeptPrevious(_, e) => e,
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[test]
fn redirect_chain_302_301_200_succeeds() {
    let rig = Rig::new();
    rig.redirect("a.txt", 302, &rig.url("b.txt"));
    rig.redirect("b.txt", 301, &rig.url("c.txt"));
    rig.serve("c.txt", 200, "final.example\n");
    let mut m = rig.manager(vec![rig.src("a.txt")]);
    let r = rig.refresh(&mut m);
    assert_eq!(status(&r, &rig.url("a.txt")), &SourceStatus::Fresh(1));
    assert!(rig.blocked("final.example"));
    // 303, 307 and 308 are followed too.
    for (i, code) in [303u16, 307, 308].into_iter().enumerate() {
        rig.redirect(&format!("r{i}.txt"), code, &rig.url("c.txt"));
    }
    let mut m = rig.manager(vec![
        rig.src("r0.txt"),
        rig.src("r1.txt"),
        rig.src("r2.txt"),
    ]);
    let r = rig.refresh(&mut m);
    assert!(r.failures().next().is_none(), "{r:?}");
}

#[test]
fn relative_location_is_resolved_against_the_current_url() {
    let rig = Rig::new();
    rig.redirect("dir/a.txt", 302, "b.txt");
    rig.redirect("dir/b.txt", 307, "/top.txt");
    rig.serve("top.txt", 200, "rel.example\n");
    let mut m = rig.manager(vec![rig.src("dir/a.txt")]);
    let r = rig.refresh(&mut m);
    assert_eq!(status(&r, &rig.url("dir/a.txt")), &SourceStatus::Fresh(1));
    assert!(rig.blocked("rel.example"));
}

#[test]
fn redirect_limit_is_enforced_and_zero_disables() {
    let rig = Rig::new();
    for i in 0..5 {
        rig.redirect(
            &format!("h{i}.txt"),
            302,
            &rig.url(&format!("h{}.txt", i + 1)),
        );
    }
    rig.serve("h5.txt", 200, "end.example\n");
    // Default 3: h0 -> h1 -> h2 -> h3 -> h4 is a chain of 4.
    let mut m = rig.manager(vec![rig.src("h0.txt")]);
    let r = rig.refresh(&mut m);
    let e = failure(&r, &rig.url("h0.txt"));
    assert!(
        e.contains("too many redirects") && e.contains("chain of 4"),
        "{e}"
    );
    // Exactly at the limit works: h2 -> h3 -> h4 -> h5 is 3 redirects.
    let mut m = rig.manager(vec![rig.src("h2.txt")]);
    assert_eq!(
        status(&rig.refresh(&mut m), &rig.url("h2.txt")),
        &SourceStatus::Fresh(1)
    );
    // Limit 0: any 3xx fails; a plain 200 is unaffected.
    rig.serve("plain.txt", 200, "plain.example\n");
    let mut m = rig
        .manager(vec![rig.src("h4.txt"), rig.src("plain.txt")])
        .with_max_redirects(0);
    let r = rig.refresh(&mut m);
    assert!(failure(&r, &rig.url("h4.txt")).contains("too many redirects"));
    assert_eq!(status(&r, &rig.url("plain.txt")), &SourceStatus::Fresh(1));
}

#[test]
fn redirect_hosts_go_through_the_pipeline() {
    let mut rig = Rig::new();
    rig.redirect("a.txt", 302, &rig.url("b.txt"));
    rig.serve("b.txt", 200, "x.example\n");
    let mut m = rig.manager(vec![rig.src("a.txt")]);
    rig.refresh(&mut m);
    let internal = rig
        .drain()
        .iter()
        .filter(|e| e.client_name.as_deref() == Some("burrowdns:blocklist"))
        .filter(|e| e.qtype == Some(burrow_server::hickory_proto::rr::RecordType::A))
        .count();
    assert_eq!(internal, 2, "one lookup per hop");
}

#[test]
fn https_to_http_redirect_is_refused() {
    let rig = Rig::new();
    let ck = rcgen::generate_simple_self_signed(vec!["lists.lan".to_string()]).unwrap();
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
    let listener = rig.data.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let tls_port = listener.local_addr().unwrap().port();
    rig.data.spawn(serve_on(
        listener,
        rig.routes.clone(),
        Some(TlsAcceptor::from(Arc::new(cfg))),
    ));
    let https = |p: &str| format!("https://lists.lan:{tls_port}/{p}");
    rig.serve("plain.txt", 200, "plain.example\n");
    rig.redirect("down.txt", 302, &rig.url("plain.txt")); // https -> http
    rig.serve("ok.txt", 200, "tls.example\n");
    rig.redirect("same.txt", 302, &https("ok.txt")); // https -> https

    let srcs = ["down.txt", "same.txt"]
        .map(|p| ListSource::url(Url::parse(&https(p)).unwrap()))
        .to_vec();
    let mut m = rig.manager_ca(srcs, Some(&ca_pem));
    let r = rig.refresh(&mut m);
    let e = failure(&r, &https("down.txt"));
    assert!(e.contains("https to http"), "{e}");
    assert_eq!(status(&r, &https("same.txt")), &SourceStatus::Fresh(1));
    assert!(!rig.blocked("plain.example"));
    assert!(rig.blocked("tls.example"));
}

#[test]
fn gzip_body_is_decoded_and_blocking_is_effective() {
    let rig = Rig::new();
    rig.serve_with(
        "gz.txt",
        200,
        &[("Content-Encoding", "gzip")],
        gzip(b"# comment\ngz.example\n0.0.0.0 gz2.example\n"),
    );
    let mut m = rig.manager(vec![rig.src("gz.txt")]);
    let r = rig.refresh(&mut m);
    assert_eq!(status(&r, &rig.url("gz.txt")), &SourceStatus::Fresh(2));
    assert!(rig.blocked("gz.example") && rig.blocked("gz2.example"));
    assert!(!rig.blocked("other.example"));
}

#[test]
fn gzip_requested_and_corrupt_gzip_fails() {
    let rig = Rig::new();
    rig.serve_with(
        "bad.txt",
        200,
        &[("Content-Encoding", "gzip")],
        "not gzip at all",
    );
    let mut m = rig.manager(vec![rig.src("bad.txt")]);
    let r = rig.refresh(&mut m);
    assert!(matches!(
        status(&r, &rig.url("bad.txt")),
        SourceStatus::NeverLoaded(_)
    ));
}

/// Peak resident memory (VmHWM, KiB) since the last reset, and the current RSS.
fn mem_kib() -> (usize, usize) {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let f = |k: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap()
    };
    (f("VmHWM:"), f("VmRSS:"))
}

#[test]
fn gzip_bomb_is_rejected_with_bounded_memory() {
    const CAP: usize = 1 << 20;
    let rig = Rig::new();
    // 100 MiB of zeros: about 100 KiB on the wire.
    let zeros = vec![0u8; 100 << 20];
    let bomb = gzip(&zeros);
    drop(zeros);
    assert!(bomb.len() < 1 << 20, "bomb is {} bytes", bomb.len());
    rig.serve_with("bomb.txt", 200, &[("Content-Encoding", "gzip")], bomb);
    let mut m = rig
        .manager(vec![rig.src("bomb.txt")])
        .with_max_list_bytes(CAP);

    // Reset the peak-RSS watermark (Linux), then measure growth during the refresh.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let (_, before) = mem_kib();
    let r = rig.refresh(&mut m);
    let (peak, _) = mem_kib();

    let e = failure(&r, &rig.url("bomb.txt"));
    assert!(e.contains("too large"), "{e}");
    let grew_kib = peak.saturating_sub(before);
    assert!(
        grew_kib < 32 * 1024,
        "peak grew by {grew_kib} KiB; a 100 MiB expansion must not be buffered"
    );
}

/// A list is displayed by its `name` when it has one: in the report, the per-list gauge and the
/// block source of a query event.
#[test]
fn a_lists_name_is_what_events_metrics_and_the_report_show() {
    let mut rig = Rig::new();
    rig.serve("a.txt?token=1", 200, "named.example\n");
    let src = ListSource::url(Url::parse(&rig.url("a.txt?token=1")).unwrap())
        .with_name(Some("ads list".into()));
    let mut m = rig.manager(vec![src]);
    let report = rig.refresh(&mut m);
    assert_eq!(report.sources[0].name, "ads list");
    assert_eq!(report.entry_counts().collect::<Vec<_>>(), [("ads list", 1)]);
    assert!(rig.blocked("named.example"));
    let events = rig.drain();
    let shown = events
        .iter()
        .find(|e| {
            e.qname
                .as_ref()
                .is_some_and(|q| q.to_ascii() == "named.example.")
        })
        .and_then(|e| e.block_source.clone());
    assert_eq!(shown.as_deref(), Some("ads list"));
}

/// Only the token changes: the redacted display name stays the same, and a failed first fetch of
/// the rotated URL keeps the list's own previous names.
#[test]
fn token_rotation_keeps_the_display_name_and_previous_names() {
    let rig = Rig::new();
    rig.serve("l.php?token=old", 200, "rotated.example\n");
    let mut m = rig.manager(vec![rig.src("l.php?token=old")]);
    let first = rig.refresh(&mut m);
    let shown = first.sources[0].name.clone();
    assert_eq!(shown, format!("{}?…", rig.url("l.php")));
    assert!(rig.blocked("rotated.example"));

    rig.serve("l.php?token=new", 500, "");
    m.set_sources(vec![rig.src("l.php?token=new")]);
    let report = rig.refresh(&mut m);
    assert_eq!(report.sources[0].name, shown, "rotation must not rename it");
    assert!(
        matches!(report.sources[0].status, SourceStatus::KeptPrevious(1, _)),
        "{report:?}"
    );
    assert!(
        rig.blocked("rotated.example"),
        "the list's previous names were kept"
    );
}

/// A refresh rebuilds a failed source from the set the manager last built, even when another
/// writer (a reload that read the live set, then swapped an older snapshot) put a different set
/// into the pipeline in between.
#[test]
fn failed_source_rebuilds_from_the_managers_own_last_set() {
    let rig = Rig::new();
    rig.serve("a.txt", 200, "kept.example\n");
    let mut m = rig.manager(vec![rig.src("a.txt")]);
    rig.refresh(&mut m);
    assert!(rig.blocked("kept.example"));

    // The stale set a reload could install between reading the live set and swapping.
    rig.pipeline.swap_block_set(Arc::new(BlockSet::default()));
    assert!(
        !rig.blocked("kept.example"),
        "precondition: live set is stale"
    );

    rig.serve("a.txt", 500, "");
    let report = rig.refresh(&mut m);
    assert!(
        matches!(
            status(&report, &rig.url("a.txt")),
            SourceStatus::KeptPrevious(1, _)
        ),
        "{report:?}"
    );
    assert!(
        rig.blocked("kept.example"),
        "rebuilt from the manager's own last set"
    );
}
