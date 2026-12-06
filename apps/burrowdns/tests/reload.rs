//! The complete server, run as the real binary: queries, telemetry to fake
//! Elasticsearch and InfluxDB (one through a host-name URL resolved by the
//! server's own pipeline), SIGHUP reload (records, secrets, cache settings,
//! an invalid file), sd_notify, and a clean SIGTERM exit.

#![cfg(target_os = "linux")]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use hickory_proto::op::ResponseCode;
use tokio::net::UnixDatagram;

struct Params<'a> {
    dns: u16,
    stats: u16,
    upstream: std::net::SocketAddr,
    http: std::net::SocketAddr,
    dir: &'a Path,
    nas: &'a str,
    min_ttl: u32,
    /// Changing it rebuilds the Elasticsearch exporter on reload.
    es_batch: u32,
}

fn config(p: &Params) -> String {
    let Params {
        dns,
        stats,
        upstream,
        http,
        dir,
        nas,
        min_ttl,
        es_batch,
    } = p;
    let dir = dir.display();
    let http_port = http.port();
    format!(
        r#"
[server]
instance = "test-a"
listen_udp = ["127.0.0.1:{dns}"]
listen_tcp = []
allow_clients = ["127.0.0.0/8"]

[cache]
min_ttl = {min_ttl}

[upstreams.default]
servers = [{{ url = "udp://{upstream}" }}]

[[local.records]]
name = "nas.lan"
type = "A"
value = "{nas}"

[[local.records]]
name = "influx.test"
type = "A"
value = "127.0.0.1"

[blocking]
lists = ["http://{http}/list.txt"]

[export.elasticsearch]
url = "http://{http}"
batch_size = {es_batch}
batch_interval = "1s"
api_key_file = "{dir}/es.key"

[export.influxdb]
url = "http://influx.test:{http_port}"
# A host name is never assumed private, so plaintext needs the flag.
allow_plaintext = true
org = "home"
bucket = "dns"
interval = "1s"
token_file = "{dir}/influx.token"

[stats]
listen = "127.0.0.1:{stats}"
"#
    )
}

/// The next sd_notify datagram, as text.
async fn next_notify(sock: &UnixDatagram) -> String {
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(15), sock.recv(&mut buf))
        .await
        .expect("no sd_notify message within 15 s")
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Every Elasticsearch document received so far.
fn es_docs(http: &FakeHttp) -> Vec<serde_json::Value> {
    http.requests()
        .iter()
        .filter(|r| r.target.contains("/_bulk"))
        .flat_map(|r| {
            r.body_text()
                .lines()
                .filter(|l| !l.starts_with("{\"create\""))
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn influx_writes(http: &FakeHttp) -> Vec<HttpReq> {
    http.requests()
        .into_iter()
        .filter(|r| r.target.starts_with("/api/v2/write"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_exports_reloads_and_stops_cleanly() {
    let upstream = fake_upstream(Duration::ZERO).await;
    let http = fake_http("0.0.0.0 ads.blocked.test\n").await;
    let dir = temp_dir("reload");
    std::fs::write(dir.join("es.key"), "es-key-1\n").unwrap();
    std::fs::write(dir.join("influx.token"), "tok1\n").unwrap();
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();

    let mut p = Params {
        dns: free_udp_port(),
        stats: free_tcp_port(),
        upstream: upstream.addr,
        http: http.addr,
        dir: &dir,
        nas: "192.168.1.10",
        min_ttl: 30,
        es_batch: 50,
    };
    let cfg_path = dir.join("config.toml");
    std::fs::write(&cfg_path, config(&p)).unwrap();
    let server: std::net::SocketAddr = ([127, 0, 0, 1], p.dns).into();
    let mut proc = Proc::spawn(&dir, &cfg_path, Some(&notify_path));

    // Ready only once the listeners are bound and the control loop runs.
    assert_eq!(next_notify(&notify).await, "READY=1");
    let t = Duration::from_secs(2);

    // Queries: local, forwarded, blocked (once the list has loaded).
    let local = ask(server, "nas.lan.", t).await.unwrap();
    assert_eq!(first_a(&local).as_deref(), Some("192.168.1.10"));
    let fwd = ask(server, "fwd.example.", t).await.unwrap();
    assert_eq!(first_a(&fwd).as_deref(), Some("192.0.2.1"));
    let mut blocked = None;
    for _ in 0..100 {
        let m = ask(server, "ads.blocked.test.", t).await.unwrap();
        if first_a(&m).as_deref() == Some("0.0.0.0") {
            blocked = Some(m);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(blocked.is_some(), "blocklist never applied");

    // A cached answer that must survive the reload.
    ask(server, "cached.example.", t).await.unwrap();
    let upstream_before = upstream.queries.load(Ordering::Relaxed);

    // Influx points arrive with the first token, through the host-name URL.
    eventually("an influx write with tok1", Duration::from_secs(10), || {
        influx_writes(&http).into_iter().find(|r| {
            r.header("authorization") == Some("Token tok1")
                && r.body_text().contains("dns_queries")
                && r.body_text().contains("instance=test-a")
        })
    })
    .await;
    // ES got the internal lookup of influx.test made for that write.
    let internal = eventually("an internal lookup in ES", Duration::from_secs(10), || {
        es_docs(&http)
            .into_iter()
            .find(|d| d["transport"] == "internal" && d["client"]["name"] == "burrowdns:influxdb")
    })
    .await;
    assert_eq!(internal["query"]["name"], "influx.test");
    assert_eq!(internal["client"]["ip"], "127.0.0.1");
    assert_eq!(internal["instance"], "test-a");
    assert_eq!(internal["action"], "local");
    assert_eq!(internal["rcode"], "NOERROR");
    assert!(internal["@timestamp"].as_str().unwrap().ends_with('Z'));
    let blocked_doc = eventually("a blocked doc in ES", Duration::from_secs(10), || {
        es_docs(&http)
            .into_iter()
            .find(|d| d["action"] == "blocked")
    })
    .await;
    assert_eq!(
        blocked_doc["block_source"],
        format!("http://{}/list.txt", http.addr)
    );
    let bulk = http
        .requests()
        .into_iter()
        .find(|r| r.target.contains("/_bulk"))
        .unwrap();
    assert_eq!(bulk.header("authorization"), Some("ApiKey es-key-1"));

    // Stats endpoint.
    let metrics = http_get(p.stats, "/metrics").await;
    assert!(metrics.contains("test-a"), "metrics:\n{metrics}");
    // The forwarded query recorded a latency sample for the upstream.
    let mut samples_before = 0;
    for _ in 0..100 {
        samples_before = upstream_samples(p.stats).await;
        if samples_before > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(samples_before > 0, "no upstream latency sample recorded");

    // --- Reload: new record, new token, new [cache] setting, while a client
    // queries continuously.
    let stop = Arc::new(AtomicBool::new(false));
    let (sent, failed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let querier = {
        let (stop, sent, failed) = (stop.clone(), sent.clone(), failed.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                sent.fetch_add(1, Ordering::Relaxed);
                match ask(server, "nas.lan.", Duration::from_secs(1)).await {
                    Ok(m)
                        if m.metadata.response_code == ResponseCode::NoError
                            && first_a(&m).is_some() => {}
                    other => {
                        eprintln!("query failed during reload: {other:?}");
                        failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    p.nas = "192.168.1.20";
    p.min_ttl = 40;
    p.es_batch = 60;
    std::fs::write(&cfg_path, config(&p)).unwrap();
    std::fs::write(dir.join("influx.token"), "tok2\n").unwrap();
    let reload_at = std::time::Instant::now();
    proc.signal("HUP");
    assert_eq!(next_notify(&notify).await, "RELOADING=1");
    assert_eq!(next_notify(&notify).await, "READY=1");
    // READY=1 follows the commit, so the new record is already served.
    let after = ask(server, "nas.lan.", t).await.unwrap();
    assert_eq!(first_a(&after).as_deref(), Some("192.168.1.20"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.store(true, Ordering::Relaxed);
    querier.await.unwrap();
    let (sent, failed) = (sent.load(Ordering::Relaxed), failed.load(Ordering::Relaxed));
    assert!(sent > 20, "querier barely ran: {sent}");
    assert_eq!(failed, 0, "{failed} of {sent} queries failed during reload");

    // The blocklist set was carried over (the lists did not change, so no
    // refresh runs): still blocked right after the reload.
    let blocked = ask(server, "ads.blocked.test.", t).await.unwrap();
    assert_eq!(first_a(&blocked).as_deref(), Some("0.0.0.0"));

    // The cache kept its contents: answered without asking the upstream.
    let cached = ask(server, "cached.example.", t).await.unwrap();
    assert_eq!(first_a(&cached).as_deref(), Some("192.0.2.1"));
    assert_eq!(
        upstream.queries.load(Ordering::Relaxed),
        upstream_before,
        "the cached answer was re-fetched after reload"
    );

    // `[upstreams]` did not change, so the reload kept the upstream and its
    // stats: the sample count did not reset.
    let samples_after = upstream_samples(p.stats).await;
    assert!(
        samples_after >= samples_before,
        "upstream samples reset by reload: {samples_before} -> {samples_after}"
    );

    // The next Influx write uses the new token (exporter kept, token swapped),
    // and the rebuilt ES exporter delivers the doc for the cached query.
    eventually("an influx write with tok2", Duration::from_secs(10), || {
        influx_writes(&http)
            .into_iter()
            .find(|r| r.at > reload_at && r.header("authorization") == Some("Token tok2"))
    })
    .await;
    eventually("a cached doc in ES", Duration::from_secs(10), || {
        es_docs(&http)
            .into_iter()
            .find(|d| d["query"]["name"] == "cached.example" && d["action"] == "cached")
    })
    .await;

    // --- Invalid config: the old one keeps serving.
    std::fs::write(&cfg_path, "[server\nthis is not toml").unwrap();
    proc.signal("HUP");
    assert_eq!(next_notify(&notify).await, "RELOADING=1");
    assert_eq!(next_notify(&notify).await, "READY=1");
    let still = ask(server, "nas.lan.", t).await.unwrap();
    assert_eq!(first_a(&still).as_deref(), Some("192.168.1.20"));
    assert!(proc.alive(), "process died on an invalid config");
    assert!(
        proc.log().contains("config reload failed"),
        "{}",
        proc.log()
    );

    // --- SIGTERM: STOPPING=1 and a clean exit.
    proc.signal("TERM");
    assert_eq!(next_notify(&notify).await, "STOPPING=1");
    let status = proc.wait_exit(Duration::from_secs(10)).await;
    assert!(status.success(), "unclean exit: {status:?}\n{}", proc.log());
}

/// A reload of the main file, as the control loop does it on SIGHUP: sends it
/// and waits for the cycle to end.
async fn hup(proc: &Proc, notify: &UnixDatagram) {
    proc.signal("HUP");
    assert_eq!(next_notify(notify).await, "RELOADING=1");
    assert_eq!(next_notify(notify).await, "READY=1");
}

fn include_record(name: &str, ip: &str) -> String {
    format!("[[local.records]]\nname = \"{name}\"\ntype = \"A\"\nvalue = \"{ip}\"\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn include_drop_ins_are_picked_up_kept_on_error_and_removed_on_sighup() {
    let upstream = fake_upstream(Duration::ZERO).await;
    let http = fake_http("0.0.0.0 ads.blocked.test\n").await;
    let dir = temp_dir("reload-include");
    std::fs::write(dir.join("es.key"), "es-key-1\n").unwrap();
    std::fs::write(dir.join("influx.token"), "tok1\n").unwrap();
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let p = Params {
        dns: free_udp_port(),
        stats: free_tcp_port(),
        upstream: upstream.addr,
        http: http.addr,
        dir: &dir,
        nas: "192.168.1.10",
        min_ttl: 30,
        es_batch: 50,
    };
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!("include = [\"conf.d/*.toml\"]\n{}", config(&p)),
    )
    .unwrap();
    // No conf.d yet: a glob that matches nothing is fine.
    let server: std::net::SocketAddr = ([127, 0, 0, 1], p.dns).into();
    let mut proc = Proc::spawn(&dir, &cfg_path, Some(&notify_path));
    assert_eq!(next_notify(&notify).await, "READY=1");
    let t = Duration::from_secs(2);
    let a = |name: &'static str| async move { first_a(&ask(server, name, t).await.unwrap()) };

    assert_eq!(a("web.lan.").await, None);

    // A new drop-in (and a new directory) is found by the next reload.
    let conf_d = dir.join("conf.d");
    std::fs::create_dir(&conf_d).unwrap();
    std::fs::write(
        conf_d.join("10-web.toml"),
        include_record("web.lan", "192.168.1.30"),
    )
    .unwrap();
    hup(&proc, &notify).await;
    assert_eq!(a("web.lan.").await.as_deref(), Some("192.168.1.30"));
    assert_eq!(a("nas.lan.").await.as_deref(), Some("192.168.1.10"));

    // A broken drop-in keeps the running config, and the log names its file.
    std::fs::write(
        conf_d.join("20-bad.toml"),
        format!(
            "{}\n[[local.records]]\nname = \"bad.lan\"\ntype = \"A\"\nvalue = \"nope\"\n",
            include_record("new.lan", "192.168.1.31")
        ),
    )
    .unwrap();
    hup(&proc, &notify).await;
    assert!(proc.alive(), "process died on an invalid drop-in");
    assert_eq!(a("web.lan.").await.as_deref(), Some("192.168.1.30"));
    assert_eq!(
        a("new.lan.").await,
        None,
        "a record of the broken drop-in was applied"
    );
    let log = proc.log();
    assert!(log.contains("config reload failed"), "{log}");
    assert!(
        log.contains("20-bad.toml:9: local.records[4].value"),
        "{log}"
    );

    // Fixing it applies it; removing a drop-in removes its record.
    std::fs::write(
        conf_d.join("20-bad.toml"),
        include_record("new.lan", "192.168.1.31"),
    )
    .unwrap();
    hup(&proc, &notify).await;
    assert_eq!(a("new.lan.").await.as_deref(), Some("192.168.1.31"));
    std::fs::remove_file(conf_d.join("10-web.toml")).unwrap();
    hup(&proc, &notify).await;
    assert_eq!(a("web.lan.").await, None);
    assert_eq!(a("new.lan.").await.as_deref(), Some("192.168.1.31"));
    assert_eq!(a("nas.lan.").await.as_deref(), Some("192.168.1.10"));

    proc.signal("TERM");
    assert_eq!(next_notify(&notify).await, "STOPPING=1");
    let status = proc.wait_exit(Duration::from_secs(10)).await;
    assert!(status.success(), "unclean exit: {status:?}\n{}", proc.log());
}

/// PRD § Local Records › TXT size: a reload that brings a TXT value too long
/// for one record (65,280 bytes) is rejected as a whole, naming its file and
/// line, and the running config stays; the longest valid value (65,279
/// bytes) is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_fix_oversized_txt_reload_keeps_the_running_config() {
    let dir = temp_dir("reload-txt-size");
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let dns = free_udp_port();
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "include = [\"conf.d/*.toml\"]\n[server]\nlisten_udp = [\"127.0.0.1:{dns}\"]\n\
             listen_tcp = []\nallow_clients = [\"127.0.0.0/8\"]\n\
             [upstreams.default]\nservers = [{{ url = \"udp://127.0.0.1:9\" }}]\n{}",
            include_record("nas.lan", "192.168.1.10")
        ),
    )
    .unwrap();
    let conf_d = dir.join("conf.d");
    std::fs::create_dir(&conf_d).unwrap();
    let drop_in = |txt_len: usize| {
        format!(
            "{}[[local.records]]\nname = \"t.lan\"\ntype = \"TXT\"\nvalue = \"{}\"\n",
            include_record("new.lan", "192.168.1.31"),
            "x".repeat(txt_len)
        )
    };
    let server: std::net::SocketAddr = ([127, 0, 0, 1], dns).into();
    let mut proc = Proc::spawn(&dir, &cfg_path, Some(&notify_path));
    assert_eq!(next_notify(&notify).await, "READY=1");
    let t = Duration::from_secs(2);
    let a = |name: &'static str| async move { first_a(&ask(server, name, t).await.unwrap()) };
    assert_eq!(a("nas.lan.").await.as_deref(), Some("192.168.1.10"));

    std::fs::write(conf_d.join("20-txt.toml"), drop_in(65_280)).unwrap();
    hup(&proc, &notify).await;
    assert!(proc.alive(), "process died on an oversized TXT value");
    assert_eq!(a("nas.lan.").await.as_deref(), Some("192.168.1.10"));
    assert_eq!(
        a("new.lan.").await,
        None,
        "a record of the rejected drop-in was applied"
    );
    let log = proc.log();
    assert!(log.contains("config reload failed"), "{log}");
    assert!(
        log.contains(
            "20-txt.toml:8: local.records[2].value: TXT value is 65280 bytes; its record \
             data would be 65536 bytes, over the 65535-byte limit for one record \
             (at most 65279 bytes per value)"
        ),
        "{log}"
    );

    std::fs::write(conf_d.join("20-txt.toml"), drop_in(65_279)).unwrap();
    hup(&proc, &notify).await;
    assert_eq!(a("new.lan.").await.as_deref(), Some("192.168.1.31"));
    assert_eq!(a("nas.lan.").await.as_deref(), Some("192.168.1.10"));

    proc.signal("TERM");
    assert_eq!(next_notify(&notify).await, "STOPPING=1");
    let status = proc.wait_exit(Duration::from_secs(10)).await;
    assert!(status.success(), "unclean exit: {status:?}\n{}", proc.log());
}

/// PRD § Configuration and Operation, Format: a glob that matches no files
/// is logged at start and on every reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_fix_empty_glob_is_logged_at_start_and_on_reload() {
    let dir = temp_dir("reload-empty-glob");
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "include = [\"conf.d/*.toml\"]\n[server]\nlisten_udp = [\"127.0.0.1:{}\"]\n\
             listen_tcp = []\n[upstreams.default]\nservers = [{{ url = \"udp://127.0.0.1:9\" }}]\n",
            free_udp_port()
        ),
    )
    .unwrap();
    let mut proc = Proc::spawn(&dir, &cfg_path, Some(&notify_path));
    assert_eq!(next_notify(&notify).await, "READY=1");
    let warning = "include[0]: glob `conf.d/*.toml` matches no files";
    let count = |log: &str| {
        log.lines()
            .filter(|l| l.contains(warning) && l.contains("WARN"))
            .count()
    };
    assert_eq!(count(&proc.log()), 1, "{}", proc.log());
    hup(&proc, &notify).await;
    assert_eq!(count(&proc.log()), 2, "{}", proc.log());
    assert!(
        proc.log()
            .contains(&format!("{}:1: {warning}", cfg_path.display())),
        "{}",
        proc.log()
    );
    proc.signal("TERM");
    assert_eq!(next_notify(&notify).await, "STOPPING=1");
    let status = proc.wait_exit(Duration::from_secs(10)).await;
    assert!(status.success(), "unclean exit: {status:?}\n{}", proc.log());
}

/// `check` names the file and line of an error in a drop-in, and lists the
/// files it loaded and the warnings it found.
#[test]
fn include_check_names_file_and_line_and_lists_loaded_files() {
    let dir = temp_dir("check-include");
    let main = dir.join("main.toml");
    std::fs::write(
        &main,
        "include = [\"conf.d/*.toml\"]\n[upstreams.default]\nservers = [{ url = \"udp://192.168.1.1\" }]\n",
    )
    .unwrap();
    std::fs::create_dir(dir.join("conf.d")).unwrap();
    let warn = dir.join("conf.d/10-zone.toml");
    std::fs::write(
        &warn,
        "[local.zone.\"lab.lan\"]\nweb = { CNAME = \"nas\" }\n",
    )
    .unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_burrowdns"))
            .args(["check", "--no-files", "--config"])
            .arg(&main)
            .output()
            .unwrap()
    };

    // Warnings are printed and the exit code stays 0.
    let out = run();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("config OK"), "{stdout}");
    assert!(
        stdout.contains(&format!("warning: {}:2: ", warn.display())),
        "{stdout}"
    );
    assert!(stdout.contains(&warn.display().to_string()), "{stdout}");
    assert!(stdout.contains(&main.display().to_string()), "{stdout}");

    // An error in a second drop-in is reported at its file and line.
    let bad = dir.join("conf.d/20-bad.toml");
    std::fs::write(
        &bad,
        "# comment\n[[local.records]]\nname = \"x.lan\"\ntype = \"A\"\nvalue = \"nope\"\n",
    )
    .unwrap();
    let out = run();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains(&format!("{}:5: local.records[0].value: ", bad.display())),
        "{stderr}"
    );
}

/// Total latency samples across the upstreams in `/stats`.
async fn upstream_samples(port: u16) -> u64 {
    let resp = http_get(port, "/stats").await;
    let body = resp.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_else(|e| {
        panic!("/stats is not JSON ({e}):\n{resp}");
    });
    v["upstreams"]
        .as_object()
        .expect("upstreams object")
        .values()
        .map(|u| u["samples"].as_u64().unwrap())
        .sum()
}

/// A plain HTTP/1.1 GET to the stats endpoint.
async fn http_get(port: u16, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// A UDP upstream for the routing tests: every A query gets `ip` (TTL 60),
/// except names starting with `nx.`, which get NXDOMAIN with a SOA (so it is
/// negatively cached) when `nxdomain` is set. While `down` is set it answers
/// REFUSED, which the server counts as a failed attempt.
struct RouteUpstream {
    addr: std::net::SocketAddr,
    queries: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
}

async fn route_upstream(ip: [u8; 4], nxdomain: bool) -> RouteUpstream {
    use hickory_proto::op::Message;
    use hickory_proto::rr::rdata::{A, SOA};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let down = Arc::new(AtomicBool::new(false));
    let (q2, d2) = (queries.clone(), down.clone());
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let Ok(q) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            q2.fetch_add(1, Ordering::Relaxed);
            let mut r = Message::response(q.metadata.id, q.metadata.op_code);
            r.metadata.recursion_available = true;
            r.add_queries(q.queries.iter().cloned());
            let query = &q.queries[0];
            let name = query.name().clone();
            if d2.load(Ordering::Relaxed) {
                r.metadata.response_code = ResponseCode::Refused;
            } else if nxdomain && name.to_ascii().starts_with("nx.") {
                r.metadata.response_code = ResponseCode::NXDomain;
                let soa = SOA::new(
                    Name::from_ascii("ns.example.").unwrap(),
                    Name::from_ascii("h.example.").unwrap(),
                    1,
                    60,
                    60,
                    60,
                    60,
                );
                r.add_authority(Record::from_rdata(
                    Name::from_ascii("example.").unwrap(),
                    60,
                    RData::SOA(soa),
                ));
            } else if query.query_type() == RecordType::A {
                r.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A::new(ip[0], ip[1], ip[2], ip[3])),
                ));
            }
            let _ = socket.send_to(&r.to_vec().unwrap(), from).await;
        }
    });
    RouteUpstream {
        addr,
        queries,
        down,
    }
}

/// A config for the routing tests: `default` and `b` groups, plus `extra`.
fn route_config(dns: u16, default: &str, b: std::net::SocketAddr, extra: &str) -> String {
    format!(
        "[server]\ninstance = \"routes\"\nlisten_udp = [\"127.0.0.1:{dns}\"]\nlisten_tcp = []\n\
         allow_clients = [\"127.0.0.0/8\"]\n\
         [upstreams.default]\nservers = [{default}]\n\
         [upstreams.b]\nservers = [{{ url = \"udp://{b}\" }}]\n{extra}"
    )
}

fn udp(addr: std::net::SocketAddr) -> String {
    format!("{{ url = \"udp://{addr}\" }}")
}

/// PRD § Cache, reload keeps contents: a reload that changes no route keeps
/// the cache; adding a forward rule, changing `local.private_zones` or
/// changing a group's servers clears it, including a cached NXDOMAIN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_changing_reloads_clear_the_cache_and_others_keep_it() {
    let a = route_upstream([192, 0, 2, 1], true).await;
    let b = route_upstream([198, 51, 100, 7], false).await;
    let dir = temp_dir("reload-routes");
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let dns = free_udp_port();
    let cfg_path = dir.join("config.toml");
    let write = |default: &str, extra: &str| {
        std::fs::write(&cfg_path, route_config(dns, default, b.addr, extra)).unwrap();
    };
    write(&udp(a.addr), "");
    let server: std::net::SocketAddr = ([127, 0, 0, 1], dns).into();
    let mut proc = Proc::spawn(&dir, &cfg_path, Some(&notify_path));
    assert_eq!(next_notify(&notify).await, "READY=1");
    let t = Duration::from_secs(2);
    let ask_ = |name: &'static str| async move { ask(server, name, t).await.unwrap() };
    let ip = |name: &'static str| async move { first_a(&ask(server, name, t).await.unwrap()) };
    let a_queries = || a.queries.load(Ordering::Relaxed);
    let b_queries = || b.queries.load(Ordering::Relaxed);

    // Cache three answers from group default (upstream A).
    assert_eq!(ip("a.example.").await.as_deref(), Some("192.0.2.1"));
    assert_eq!(ip("x.corp.").await.as_deref(), Some("192.0.2.1"));
    let nx = ask_("nx.example.").await;
    assert_eq!(nx.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(a_queries(), 3);

    // A reload that changes no route keeps all three.
    let record = "[[local.records]]\nname = \"nas.lan\"\ntype = \"A\"\nvalue = \"192.168.1.10\"\n";
    write(&udp(a.addr), record);
    hup(&proc, &notify).await;
    assert_eq!(ip("nas.lan.").await.as_deref(), Some("192.168.1.10"));
    assert_eq!(ip("a.example.").await.as_deref(), Some("192.0.2.1"));
    assert_eq!(ip("x.corp.").await.as_deref(), Some("192.0.2.1"));
    assert_eq!(
        ask_("nx.example.").await.metadata.response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(
        a_queries(),
        3,
        "a reload without route changes kept the cache"
    );

    // A new forward rule sends *.example to group b: neither the cached
    // address nor the cached NXDOMAIN may answer for it any more.
    let rule = format!("{record}[[forward]]\nname = \"*.example\"\ngroup = \"b\"\n");
    write(&udp(a.addr), &rule);
    hup(&proc, &notify).await;
    assert_eq!(ip("a.example.").await.as_deref(), Some("198.51.100.7"));
    let nx = ask_("nx.example.").await;
    assert_eq!(nx.metadata.response_code, ResponseCode::NoError);
    assert_eq!(first_a(&nx).as_deref(), Some("198.51.100.7"));
    assert_eq!(b_queries(), 2);
    // x.corp is cached again, from group default.
    assert_eq!(ip("x.corp.").await.as_deref(), Some("192.0.2.1"));
    let before = a_queries();

    // `corp` becomes private: the cached x.corp answer must not be served.
    let private = format!("{rule}[local]\nprivate_zones = [\"lan\", \"corp\"]\n");
    write(&udp(a.addr), &private);
    hup(&proc, &notify).await;
    let r = ask_("x.corp.").await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(a_queries(), before, "a private name is never forwarded");

    // Group default's servers change from A to b's upstream: the cached
    // y.other from A is gone.
    assert_eq!(ip("y.other.").await.as_deref(), Some("192.0.2.1"));
    write(&udp(b.addr), &private);
    hup(&proc, &notify).await;
    assert_eq!(ip("y.other.").await.as_deref(), Some("198.51.100.7"));

    proc.signal("TERM");
    assert_eq!(next_notify(&notify).await, "STOPPING=1");
    let status = proc.wait_exit(Duration::from_secs(10)).await;
    assert!(status.success(), "unclean exit: {status:?}\n{}", proc.log());
}

/// An expired entry is served stale after a reload that kept the routes,
/// but not after one that changed them: it may have come from the old route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_changing_reload_drops_stale_entries() {
    let a = route_upstream([192, 0, 2, 1], true).await;
    let b = route_upstream([198, 51, 100, 7], false).await;
    let c = route_upstream([203, 0, 113, 9], false).await;
    let dir = temp_dir("reload-stale");
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let dns = free_udp_port();
    let cfg_path = dir.join("config.toml");
    // Entries expire after 1 s and stay servable stale for a day.
    let ttl = "[cache]\nmin_ttl = 1\nmax_ttl = 1\n";
    let write = |default: &str, extra: &str| {
        std::fs::write(
            &cfg_path,
            route_config(dns, default, b.addr, &format!("{ttl}{extra}")),
        )
        .unwrap();
    };
    write(&udp(a.addr), "");
    let server: std::net::SocketAddr = ([127, 0, 0, 1], dns).into();
    let mut proc = Proc::spawn(&dir, &cfg_path, Some(&notify_path));
    assert_eq!(next_notify(&notify).await, "READY=1");
    let t = Duration::from_secs(5);

    let first = ask(server, "a.example.", t).await.unwrap();
    assert_eq!(first_a(&first).as_deref(), Some("192.0.2.1"));
    tokio::time::sleep(Duration::from_millis(1300)).await;
    a.down.store(true, Ordering::Relaxed);
    c.down.store(true, Ordering::Relaxed);

    // Routes unchanged: the failed upstream falls back to the stale entry.
    write(
        &udp(a.addr),
        "[[local.records]]\nname = \"nas.lan\"\ntype = \"A\"\nvalue = \"192.168.1.10\"\n",
    );
    hup(&proc, &notify).await;
    let stale = ask(server, "a.example.", t).await.unwrap();
    assert_eq!(first_a(&stale).as_deref(), Some("192.0.2.1"), "{stale:?}");
    assert_eq!(stale.answers[0].ttl, 30, "served stale");

    // Group default moves to C, which fails too: the stale entry came from
    // A and must not answer for the new route.
    write(&udp(c.addr), "");
    hup(&proc, &notify).await;
    let r = ask(server, "a.example.", t).await.unwrap();
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail, "{r:?}");
    assert!(c.queries.load(Ordering::Relaxed) > 0);

    proc.signal("TERM");
    assert_eq!(next_notify(&notify).await, "STOPPING=1");
    let status = proc.wait_exit(Duration::from_secs(10)).await;
    assert!(status.success(), "unclean exit: {status:?}\n{}", proc.log());
}
