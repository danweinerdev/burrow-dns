//! Helpers shared by the binary's integration tests: a fake UDP upstream, a
//! minimal fake HTTP server (Elasticsearch, InfluxDB, blocklist downloads),
//! DNS query helpers, and a handle on the spawned binary.

#![allow(dead_code)]

use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub fn free_udp_port() -> u16 {
    StdUdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let dir = std::env::temp_dir().join(format!(
        "burrow-{tag}-{}-{nanos}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A UDP upstream answering every A query with `192.0.2.1` (TTL 60) after
/// `delay`, each query in its own task. Counts queries per run.
pub struct FakeUpstream {
    pub addr: SocketAddr,
    pub queries: Arc<AtomicUsize>,
    pub names: Arc<Mutex<Vec<String>>>,
}

pub async fn fake_upstream(delay: Duration) -> FakeUpstream {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let names = Arc::new(Mutex::new(Vec::new()));
    let (q2, n2) = (queries.clone(), names.clone());
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let Ok(q) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            q2.fetch_add(1, Ordering::Relaxed);
            if let Some(query) = q.queries.first() {
                n2.lock().unwrap().push(query.name().to_string());
            }
            let socket = socket.clone();
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut r = Message::response(q.metadata.id, q.metadata.op_code);
                r.metadata.recursion_available = true;
                r.add_queries(q.queries.iter().cloned());
                let query = &q.queries[0];
                if query.query_type() == RecordType::A {
                    r.add_answer(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::A(A::new(192, 0, 2, 1)),
                    ));
                }
                let _ = socket.send_to(&r.to_vec().unwrap(), from).await;
            });
        }
    });
    FakeUpstream {
        addr,
        queries,
        names,
    }
}

/// One request seen by [`FakeHttp`].
#[derive(Clone, Debug)]
pub struct HttpReq {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub at: Instant,
}

impl HttpReq {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

type Route = dyn Fn(&HttpReq) -> (u16, String) + Send + Sync;

/// A tiny HTTP/1.1 server: one request per connection (the server's client
/// sends `Connection: close`), every request recorded.
pub struct FakeHttp {
    pub addr: SocketAddr,
    pub reqs: Arc<Mutex<Vec<HttpReq>>>,
}

impl FakeHttp {
    pub fn requests(&self) -> Vec<HttpReq> {
        self.reqs.lock().unwrap().clone()
    }
}

/// Elasticsearch bulk → `{"errors":false}`, Influx write → 204, `/list.txt`
/// → `list`, anything else 404.
pub async fn fake_http(list: &str) -> FakeHttp {
    let list = list.to_owned();
    fake_http_with(Arc::new(move |r: &HttpReq| {
        if r.target.contains("/_bulk") {
            (200, r#"{"errors":false,"items":[]}"#.to_owned())
        } else if r.target.starts_with("/api/v2/write") {
            (204, String::new())
        } else if r.target == "/list.txt" {
            (200, list.clone())
        } else {
            (404, String::new())
        }
    }))
    .await
}

pub async fn fake_http_with(route: Arc<Route>) -> FakeHttp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let reqs = Arc::new(Mutex::new(Vec::new()));
    let r2 = reqs.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let (reqs, route) = (r2.clone(), route.clone());
            tokio::spawn(async move {
                let Some(req) = read_request(&mut stream).await else {
                    return;
                };
                let (status, body) = route(&req);
                reqs.lock().unwrap().push(req);
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    FakeHttp { addr, reqs }
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<HttpReq> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(HttpReq {
        method,
        target,
        headers,
        body,
        at: Instant::now(),
    })
}

pub fn query_bytes(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(name).unwrap(), qtype));
    m.to_vec().unwrap()
}

/// Ask `server` over UDP with a fresh socket; `Err` on timeout.
pub async fn ask(server: SocketAddr, name: &str, timeout: Duration) -> Result<Message, String> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let id = rand_id();
    sock.send_to(&query_bytes(id, name, RecordType::A), server)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| format!("{name}: timed out"))?
        .map_err(|e| e.to_string())?;
    let m = Message::from_vec(&buf[..n]).map_err(|e| e.to_string())?;
    if m.metadata.id != id {
        return Err("id mismatch".into());
    }
    Ok(m)
}

fn rand_id() -> u16 {
    static N: AtomicU64 = AtomicU64::new(1);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos() as u64;
    ((t ^ N.fetch_add(7919, Ordering::Relaxed)) & 0xffff) as u16
}

/// The first A address in the answer, as text.
pub fn first_a(m: &Message) -> Option<String> {
    m.answers.iter().find_map(|r| match &r.data {
        RData::A(a) => Some(a.0.to_string()),
        _ => None,
    })
}

/// The spawned binary. Killed on drop; its log is kept if the test panicked.
pub struct Proc {
    pub child: Child,
    pub dir: PathBuf,
}

impl Proc {
    pub fn spawn(dir: &Path, config: &Path, notify_socket: Option<&Path>) -> Proc {
        let log = std::fs::File::create(dir.join("server.log")).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_burrowdns"));
        cmd.arg("run")
            .arg("--config")
            .arg(config)
            .env("RUST_LOG", "info")
            .env_remove("NOTIFY_SOCKET")
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log));
        if let Some(s) = notify_socket {
            cmd.env("NOTIFY_SOCKET", s);
        }
        Proc {
            child: cmd.spawn().unwrap(),
            dir: dir.to_path_buf(),
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn signal(&self, sig: &str) {
        let ok = Command::new("kill")
            .args([&format!("-{sig}"), &self.pid().to_string()])
            .status()
            .unwrap();
        assert!(ok.success(), "kill -{sig} failed");
    }

    pub fn alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    pub async fn wait_exit(&mut self, within: Duration) -> ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s;
            }
            assert!(Instant::now() < deadline, "no exit within {within:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "server output kept in {}:\n{}",
                self.dir.display(),
                self.log()
            );
        } else {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Poll `f` every 50 ms until it returns `Some`, or panic after `within`.
pub async fn eventually<T>(what: &str, within: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + within;
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until the server answers `name` over UDP.
pub async fn wait_serving(server: SocketAddr, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if ask(server, name, Duration::from_millis(300)).await.is_ok() {
            return;
        }
    }
    panic!("server did not come up");
}
