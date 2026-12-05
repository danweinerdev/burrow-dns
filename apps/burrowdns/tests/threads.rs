//! Runs the real binary under a burst of concurrent queries and checks the
//! PRD thread budget (at most 5 threads) from `/proc/<pid>/task`, then checks
//! that SIGTERM gives a clean exit. Everything that can start work is on:
//! both exporters (one through a host-name URL, so internal lookups run),
//! the stats endpoint (scraped during the burst), and a URL and a file
//! blocklist (download, parse and build on the blocking pool).

#![cfg(target_os = "linux")]

mod common;

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::net::UdpSocket;

const BUDGET: usize = 5;
const BURST: u16 = 500;
/// The fake upstream holds each answer this long, so the whole burst is in
/// flight inside the server at once.
const UPSTREAM_DELAY: Duration = Duration::from_millis(100);

fn free_port() -> u16 {
    StdUdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn threads_of(pid: u32) -> Option<usize> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()
        .map(|d| d.count())
}

/// Answers every query with `A 192.0.2.1` after [`UPSTREAM_DELAY`], with each
/// query handled in its own task.
async fn fake_upstream() -> SocketAddr {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            let socket = socket.clone();
            tokio::spawn(async move {
                tokio::time::sleep(UPSTREAM_DELAY).await;
                let mut r = Message::response(q.metadata.id, q.metadata.op_code);
                r.add_queries(q.queries.iter().cloned());
                let name = q.queries[0].name().clone();
                r.add_answer(Record::from_rdata(name, 60, RData::A(A::new(192, 0, 2, 1))));
                let _ = socket.send_to(&r.to_vec().unwrap(), from).await;
            });
        }
    });
    addr
}

fn query(id: u16) -> Vec<u8> {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    let name = Name::from_str(&format!("host{id}.example.")).unwrap();
    m.add_query(Query::query(name, RecordType::A));
    m.to_vec().unwrap()
}

struct Proc {
    child: Child,
    dir: PathBuf,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        } else {
            eprintln!("server output kept in {}", self.dir.display());
        }
    }
}

fn spawn_server(upstream: SocketAddr, port: u16, http: SocketAddr, stats: u16) -> Proc {
    let dir = std::env::temp_dir().join(format!(
        "burrow-threads-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos() ^ u128::from(port)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("es.key"), "k\n").unwrap();
    std::fs::write(dir.join("influx.token"), "t\n").unwrap();
    let mut list = String::new();
    for i in 0..50_000 {
        list.push_str(&format!("0.0.0.0 ad{i}.local-list.test\n"));
    }
    std::fs::write(dir.join("local-list.txt"), list).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            r#"
[server]
listen_udp = ["127.0.0.1:{port}"]
listen_tcp = []
allow_clients = ["127.0.0.0/8"]

[upstreams.default]
servers = [{{ url = "udp://{upstream}" }}]

[[local.records]]
name = "influx.test"
type = "A"
value = "127.0.0.1"

[blocking]
lists = ["http://{http}/list.txt", "{dir}/local-list.txt"]
refresh = "1s"

[export.elasticsearch]
url = "http://{http}"
batch_size = 100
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
"#,
            dir = dir.display(),
            http_port = http.port(),
        ),
    )
    .unwrap();
    let log = std::fs::File::create(dir.join("server.log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_burrowdns"))
        .arg("run")
        .arg("--config")
        .arg(&config)
        .env("RUST_LOG", "info")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    Proc { child, dir }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn burst_stays_within_thread_budget_and_sigterm_exits_cleanly() {
    let upstream = fake_upstream().await;
    let mut list = String::new();
    for i in 0..50_000 {
        list.push_str(&format!("ad{i}.url-list.test\n"));
    }
    let http = common::fake_http(&list).await;
    let port = free_port();
    let stats = common::free_tcp_port();
    let server: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut proc = spawn_server(upstream, port, http.addr, stats);
    let pid = proc.child.id();

    // Sample the thread count every millisecond for the whole run.
    let stop = Arc::new(AtomicBool::new(false));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (stop, max_seen) = (stop.clone(), max_seen.clone());
        std::thread::spawn(move || {
            let mut samples = 0u64;
            while !stop.load(Ordering::Relaxed) {
                if let Some(n) = threads_of(pid) {
                    max_seen.fetch_max(n, Ordering::Relaxed);
                    samples += 1;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            samples
        })
    };

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 4096];

    // Wait until the server answers.
    let probe = query(60000);
    let ready = async {
        loop {
            client.send_to(&probe, server).await.unwrap();
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(500), client.recv(&mut buf)).await
            {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), ready)
        .await
        .expect("server did not come up");

    // Scrape the stats endpoint throughout the burst.
    let scraper = tokio::spawn(async move {
        let mut ok = 0u32;
        for _ in 0..40 {
            if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", stats)).await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let _ = s
                    .write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    .await;
                let mut out = Vec::new();
                if s.read_to_end(&mut out).await.is_ok() && out.starts_with(b"HTTP/1.1 200") {
                    ok += 1;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        ok
    });

    // Burst: every query sent before any answer is read. Unanswered ones are
    // retransmitted, as a stub resolver would, in case a socket buffer
    // overflowed.
    let mut pending: HashSet<u16> = (0..BURST).collect();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !pending.is_empty() && Instant::now() < deadline {
        for id in &pending {
            client.send_to(&query(*id), server).await.unwrap();
        }
        let round_end = tokio::time::Instant::now() + Duration::from_secs(1);
        while let Ok(Ok(n)) = tokio::time::timeout_at(round_end, client.recv(&mut buf)).await {
            let r = Message::from_vec(&buf[..n]).unwrap();
            if pending.remove(&r.metadata.id) {
                assert_eq!(r.metadata.response_code, ResponseCode::NoError);
                assert_eq!(r.answers.len(), 1);
            }
            if pending.is_empty() {
                break;
            }
        }
    }
    assert!(
        pending.is_empty(),
        "{} queries never answered",
        pending.len()
    );
    let during_burst = max_seen.load(Ordering::Relaxed);
    assert!(scraper.await.unwrap() > 0, "stats endpoint never answered");
    // Everything that starts work has run at least once (sampling goes on).
    let seen = |pred: &dyn Fn(&common::HttpReq) -> bool| http.requests().iter().any(pred);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !(seen(&|r| r.target.contains("/_bulk"))
        && seen(&|r| r.target.starts_with("/api/v2/write"))
        && seen(&|r| r.target == "/list.txt"))
    {
        assert!(
            Instant::now() < deadline,
            "exporters or blocklist never ran: {:?}",
            http.requests()
                .iter()
                .map(|r| r.target.clone())
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Graceful shutdown.
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let exit_deadline = Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(s) = proc.child.try_wait().unwrap() {
            break s;
        }
        assert!(
            Instant::now() < exit_deadline,
            "no exit within 10 s of SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    stop.store(true, Ordering::Relaxed);
    let samples = sampler.join().unwrap();
    let max = max_seen.load(Ordering::Relaxed);
    eprintln!(
        "thread budget: max {max} threads observed ({during_burst} during the burst) over {samples} samples; exit {exit:?}"
    );
    assert!(samples > 100, "sampler barely ran: {samples} samples");
    assert!(max >= 3, "expected main + 2 data workers, saw {max}");
    assert!(max <= BUDGET, "thread budget exceeded: {max} > {BUDGET}");
    assert!(exit.success(), "unclean exit: {exit:?}");

    let log = std::fs::read_to_string(proc.dir.join("server.log")).unwrap();
    assert!(log.contains("SIGTERM received"), "server log:\n{log}");
}
