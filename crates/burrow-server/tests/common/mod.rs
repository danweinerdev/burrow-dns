//! Shared helpers for the TLS listener tests: a fake upstream, rcgen
//! certificates, an in-process server and TLS clients. No internet access.

#![allow(dead_code)] // each test binary uses a different subset

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use burrow_config::Config;
use burrow_server::hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use burrow_server::hickory_proto::rr::rdata::A;
use burrow_server::hickory_proto::rr::{Name, RData, Record, RecordType};
use burrow_server::rustls::pki_types::{CertificateDer, ServerName};
use burrow_server::rustls::{self, ClientConfig, RootCertStore};
use burrow_server::{CertStore, QueryOutcome, Server, Snapshot, TcpListener, event_channel};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// A fake upstream. Answers `A 192.0.2.1` with TTL 60; `ttl.*` gets two
/// records with TTLs 300 and 45; `nx.*` gets NXDOMAIN.
pub async fn fake_upstream() -> SocketAddr {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            let name = q.queries[0].name().clone();
            let mut r = Message::response(q.metadata.id, q.metadata.op_code);
            r.metadata.recursion_desired = q.metadata.recursion_desired;
            r.metadata.recursion_available = true;
            r.add_queries(q.queries.iter().cloned());
            let label = name.to_ascii();
            if label.starts_with("nx.") {
                r.metadata.response_code = ResponseCode::NXDomain;
            } else if label.starts_with("ttl.") {
                for (ttl, last) in [(300, 1), (45, 2)] {
                    let a = A::new(192, 0, 2, last);
                    r.add_answer(Record::from_rdata(name.clone(), ttl, RData::A(a)));
                }
            } else {
                r.add_answer(Record::from_rdata(name, 60, RData::A(A::from(ANSWER))));
            }
            socket.send_to(&r.to_vec().unwrap(), from).await.unwrap();
        }
    });
    addr
}

/// A self-signed certificate for `localhost` and its PEM files' contents.
pub struct TestCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub der: CertificateDer<'static>,
}

pub fn test_cert() -> TestCert {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    TestCert {
        cert_pem: ck.cert.pem(),
        key_pem: ck.signing_key.serialize_pem(),
        der: ck.cert.der().clone(),
    }
}

/// A fresh directory under the system temp dir, removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "burrow-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    pub fn cert(&self) -> PathBuf {
        self.0.join("cert.pem")
    }

    pub fn key(&self) -> PathBuf {
        self.0.join("key.pem")
    }

    pub fn write(&self, cert: &TestCert) {
        write(&self.cert(), cert.cert_pem.as_bytes());
        write(&self.key(), cert.key_pem.as_bytes());
    }
}

pub fn write(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Harness {
    pub dot: SocketAddr,
    pub doh: SocketAddr,
    pub events: mpsc::Receiver<QueryOutcome>,
    pub certs: Arc<CertStore>,
    pub server: Server,
    pub dir: TempDir,
}

/// Start DoT and DoH listeners on 127.0.0.1 serving `cert`, with the DoH path
/// `/dns-query`.
pub async fn start(cert: &TestCert, allow: &str, handshake: Option<Duration>) -> Harness {
    start_with(cert, allow, |s| match handshake {
        Some(t) => s.with_tls_handshake_timeout(t),
        None => s,
    })
    .await
}

/// [`start`] with `tune` applied to the server before the listeners spawn.
pub async fn start_with(
    cert: &TestCert,
    allow: &str,
    tune: impl FnOnce(Server) -> Server,
) -> Harness {
    let upstream = fake_upstream().await;
    let config = Config::from_toml_str(&format!(
        r#"
[server]
allow_clients = ["{allow}"]

[upstreams.default]
servers = [{{ url = "udp://{upstream}" }}]
"#
    ))
    .unwrap();
    let dir = TempDir::new("tls");
    dir.write(cert);
    let certs = Arc::new(CertStore::load(dir.cert(), dir.key()).unwrap());
    let (sink, events) = event_channel(1024);
    let snapshot = Snapshot::from_config(&config, Duration::from_millis(1500)).unwrap();
    let pipeline = Arc::new(burrow_server::Pipeline::new(
        snapshot,
        no_cache(&config),
        sink,
    ));
    let server = tune(Server::new(pipeline, 64));
    let dot = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let doh = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let (dot_addr, doh_addr) = (dot.local_addr().unwrap(), doh.local_addr().unwrap());
    server.spawn_dot(dot, certs.clone());
    server.spawn_doh(doh, certs.clone(), "/dns-query");
    Harness {
        dot: dot_addr,
        doh: doh_addr,
        events,
        certs,
        server,
        dir,
    }
}

/// A disabled answer cache (capacity 0), for listener tests that expect
/// every query to reach the upstream.
pub fn no_cache(config: &Config) -> Arc<burrow_server::burrow_cache::Cache> {
    let mut cfg = burrow_server::cache_config(&config.cache);
    cfg.capacity = 0;
    Arc::new(burrow_server::burrow_cache::Cache::new(&cfg))
}

/// A TLS client trusting `roots` and offering `alpn`.
pub fn client_config(roots: &[&TestCert], alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut store = RootCertStore::empty();
    for c in roots {
        store.add(c.der.clone()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

pub async fn connect_tls(addr: SocketAddr, config: Arc<ClientConfig>) -> TlsStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .expect("handshake within 5 s")
    .unwrap()
}

/// The end-entity certificate the server presented.
pub fn peer_cert(tls: &TlsStream<TcpStream>) -> CertificateDer<'static> {
    tls.get_ref().1.peer_certificates().unwrap()[0]
        .clone()
        .into_owned()
}

pub fn query(name: &str, id: u16) -> Message {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
    m
}

pub fn frame(wire: &[u8]) -> Vec<u8> {
    let mut out = (wire.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(wire);
    out
}

/// Read one length-prefixed message; `None` on a clean close.
pub async fn read_msg<S: AsyncRead + Unpin>(s: &mut S) -> Option<Message> {
    let mut len = [0u8; 2];
    match tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut len))
        .await
        .expect("read within 5 s")
    {
        Ok(_) => {}
        Err(_) => return None,
    }
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut body).await.unwrap();
    Some(Message::from_vec(&body).unwrap())
}

/// Send one query over a DoT stream and return the answer.
pub async fn dot_query<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    name: &str,
    id: u16,
) -> Message {
    s.write_all(&frame(&query(name, id).to_vec().unwrap()))
        .await
        .unwrap();
    read_msg(s).await.expect("an answer")
}

/// Events received so far, waiting briefly for `n`.
pub async fn take_events(rx: &mut mpsc::Receiver<QueryOutcome>, n: usize) -> Vec<QueryOutcome> {
    let mut out = Vec::new();
    while out.len() < n {
        match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
            Ok(Some(e)) => out.push(e),
            _ => break,
        }
    }
    // Anything extra that is already queued.
    tokio::time::sleep(Duration::from_millis(50)).await;
    while let Ok(e) = rx.try_recv() {
        out.push(e);
    }
    out
}
