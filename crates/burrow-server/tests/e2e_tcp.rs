//! End to end over real sockets on 127.0.0.1: client → TCP listener →
//! pipeline → `udp://` upstream (a fake) → client. No internet access.

use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use burrow_config::Config;
use burrow_server::hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use burrow_server::hickory_proto::rr::rdata::{A, TXT};
use burrow_server::hickory_proto::rr::{Name, RData, Record, RecordType};
use burrow_server::{
    Action, Pipeline, QueryOutcome, Server, Snapshot, TcpListener, Transport, event_channel,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1500);
const SLOW: Duration = Duration::from_millis(400);
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// A fake upstream. It answers `A 192.0.2.1`, delays `slow.*` by `SLOW`, and
/// answers `big.*` with about 1.7 KB of TXT.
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
                let name = q.queries[0].name().clone();
                if name.to_ascii().starts_with("slow.") {
                    tokio::time::sleep(SLOW).await;
                }
                let mut r = Message::response(q.metadata.id, q.metadata.op_code);
                r.metadata.recursion_desired = q.metadata.recursion_desired;
                r.metadata.recursion_available = true;
                r.add_queries(q.queries.iter().cloned());
                if name.to_ascii().starts_with("big.") {
                    for i in 0..8 {
                        let txt = TXT::try_from(format!("{i:0>200}")).unwrap();
                        r.add_answer(Record::from_rdata(name.clone(), 60, RData::TXT(txt)));
                    }
                } else {
                    r.add_answer(Record::from_rdata(name, 60, RData::A(A::from(ANSWER))));
                }
                socket.send_to(&r.to_vec().unwrap(), from).await.unwrap();
            });
        }
    });
    addr
}

struct Harness {
    server_addr: SocketAddr,
    events: mpsc::Receiver<QueryOutcome>,
    server: Server,
}

async fn start(idle: Duration) -> Harness {
    start_with_frame(idle, burrow_server::DEFAULT_TCP_FRAME_TIMEOUT).await
}

async fn start_with_frame(idle: Duration, frame_timeout: Duration) -> Harness {
    start_tuned(
        idle,
        frame_timeout,
        64,
        burrow_server::DEFAULT_TCP_WRITE_TIMEOUT,
    )
    .await
}

/// [`start_with_frame`] with the server-wide in-flight bound and the write
/// timeout injected.
async fn start_tuned(
    idle: Duration,
    frame_timeout: Duration,
    inflight: usize,
    write_timeout: Duration,
) -> Harness {
    start_allowing("127.0.0.0/8", idle, frame_timeout, inflight, write_timeout).await
}

/// [`start_tuned`] with an explicit `allow_clients` entry.
async fn start_allowing(
    allow: &str,
    idle: Duration,
    frame_timeout: Duration,
    inflight: usize,
    write_timeout: Duration,
) -> Harness {
    let upstream = fake_upstream().await;
    let config = Config::from_toml_str(&format!(
        r#"
[server]
listen_udp = ["127.0.0.1:0"]
listen_tcp = ["127.0.0.1:0"]
allow_clients = ["{allow}"]

[upstreams.default]
servers = [{{ url = "udp://{upstream}" }}]
"#
    ))
    .unwrap();
    let (sink, events) = event_channel(1024);
    let snapshot = Snapshot::from_config(&config, UPSTREAM_TIMEOUT).unwrap();
    // Cache disabled: these tests expect every query to reach the upstream.
    let mut cache = burrow_server::cache_config(&config.cache);
    cache.capacity = 0;
    let cache = Arc::new(burrow_server::burrow_cache::Cache::new(&cache));
    let pipeline = Arc::new(Pipeline::new(snapshot, cache, sink));
    let server = Server::new(pipeline, inflight)
        .with_tcp_idle_timeout(idle)
        .with_tcp_frame_timeout(frame_timeout)
        .with_tcp_write_timeout(write_timeout);
    let listener = TcpListener::bind(config.server.listen_tcp[0]).unwrap();
    let server_addr = listener.local_addr().unwrap();
    server.spawn_tcp(listener);
    Harness {
        server_addr,
        events,
        server,
    }
}

/// Connect to `addr` from loopback `source`, e.g. `127.0.0.2`, so a test can
/// present a second client address.
async fn connect_from(source: Ipv4Addr, addr: SocketAddr) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(source.into(), 0)).unwrap();
    socket.connect(addr).await.unwrap()
}

fn query(name: &str, id: u16) -> Message {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
    m
}

fn frame(wire: &[u8]) -> Vec<u8> {
    let mut out = (wire.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(wire);
    out
}

/// Read one framed message; `None` on a clean close.
async fn read_msg(s: &mut TcpStream) -> Option<Message> {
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

async fn next_event(rx: &mut mpsc::Receiver<QueryOutcome>) -> QueryOutcome {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("event within 2 s")
        .expect("channel open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_query_is_answered() {
    let h = start(Duration::from_secs(10)).await;
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    s.write_all(&frame(&query("www.example.com.", 0xbeef).to_vec().unwrap()))
        .await
        .unwrap();
    let r = read_msg(&mut s).await.expect("answer");
    assert_eq!(r.metadata.id, 0xbeef);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(r.answers[0].data, RData::A(A::from(ANSWER)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_queries_complete_out_of_order() {
    let mut h = start(Duration::from_secs(10)).await;
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    // Ids 0..5 are slow, 5..10 fast; all sent in one write.
    let mut out = Vec::new();
    for id in 0u16..10 {
        let name = if id < 5 { "slow" } else { "fast" };
        let q = query(&format!("{name}.n{id}.example."), id);
        out.extend(frame(&q.to_vec().unwrap()));
    }
    s.write_all(&out).await.unwrap();

    let mut order = Vec::new();
    for _ in 0..10 {
        let r = read_msg(&mut s).await.expect("answer");
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        let expect = format!(
            "{}.n{}.example.",
            if r.metadata.id < 5 { "slow" } else { "fast" },
            r.metadata.id
        );
        assert_eq!(
            r.queries[0].name().to_ascii(),
            expect,
            "id matches question"
        );
        order.push(r.metadata.id);
    }
    let mut sorted = order.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..10).collect::<Vec<_>>(), "every id once");
    assert!(
        order[..5].iter().all(|id| *id >= 5),
        "fast answers overtake slow ones: {order:?}"
    );

    for _ in 0..10 {
        let ev = next_event(&mut h.events).await;
        assert_eq!(ev.transport, Transport::Tcp);
        assert_eq!(ev.action, Action::Forwarded);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(h.events.try_recv().is_err(), "exactly one event per query");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_response_is_delivered_whole() {
    let h = start(Duration::from_secs(10)).await;
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    s.write_all(&frame(&query("big.example.", 5).to_vec().unwrap()))
        .await
        .unwrap();
    let r = read_msg(&mut s).await.expect("answer");
    assert!(!r.metadata.truncation);
    assert_eq!(r.answers.len(), 8);
    assert!(r.to_vec().unwrap().len() > 1232);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_connection_is_closed_but_not_while_in_flight() {
    let h = start(Duration::from_millis(200)).await;

    // In flight longer than the idle timeout: stays open and is answered.
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    s.write_all(&frame(&query("slow.example.", 1).to_vec().unwrap()))
        .await
        .unwrap();
    assert_eq!(read_msg(&mut s).await.expect("answer").metadata.id, 1);

    // Then idle: closed soon after the timeout.
    let started = Instant::now();
    assert!(read_msg(&mut s).await.is_none(), "closed when idle");
    assert!(started.elapsed() < Duration::from_secs(2));

    // A connection that never sends anything is closed too.
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    assert!(read_msg(&mut s).await.is_none());
}

/// One byte every 150 ms keeps resetting the idle timer (1 s) but must not
/// keep the connection open past the frame deadline (500 ms). A pipelined
/// client on the same server is unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trickling_client_is_closed_at_the_frame_deadline() {
    let h = start_with_frame(Duration::from_secs(1), Duration::from_millis(500)).await;

    let mut slow = TcpStream::connect(h.server_addr).await.unwrap();
    let wire = frame(&query("a.example.", 1).to_vec().unwrap());
    let started = Instant::now();
    let mut closed = false;
    for b in &wire {
        if slow.write_all(&[*b]).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        if started.elapsed() > Duration::from_secs(3) {
            break;
        }
    }
    assert!(
        closed || read_msg(&mut slow).await.is_none(),
        "trickle client closed"
    );
    assert!(started.elapsed() < Duration::from_secs(3));

    // Pipelined queries sent at once still get all their answers.
    let mut ok = TcpStream::connect(h.server_addr).await.unwrap();
    let mut burst = Vec::new();
    for id in 1..=5u16 {
        burst.extend(frame(&query("a.example.", id).to_vec().unwrap()));
    }
    ok.write_all(&burst).await.unwrap();
    for _ in 0..5 {
        assert!(read_msg(&mut ok).await.is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_framing_closes_the_connection() {
    let h = start(Duration::from_secs(10)).await;

    // Zero length.
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    s.write_all(&[0, 0]).await.unwrap();
    assert!(read_msg(&mut s).await.is_none());

    // Truncated frame: promises 100 bytes, sends 5, then half-closes.
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    s.write_all(&[0, 100, 1, 2, 3, 4, 5]).await.unwrap();
    s.shutdown().await.unwrap();
    assert!(read_msg(&mut s).await.is_none());

    // The listener is unharmed.
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    s.write_all(&frame(&query("ok.example.", 9).to_vec().unwrap()))
        .await
        .unwrap();
    assert_eq!(read_msg(&mut s).await.unwrap().metadata.id, 9);
}

/// A client that sends many queries and never reads, with a small receive
/// buffer. The server's writer blocks on a full socket and hits its write
/// timeout while the reader is still waiting on the (open, silent) client,
/// so the writer finishes inside the connection loop's `select!`. Its
/// `JoinHandle` must not be polled again ("JoinHandle polled after
/// completion").
///
/// `WRITE_TIMEOUT` is a fixed 10 s and not injectable, so this test waits it
/// out.
///
/// The server runs on this test's own runtime, whose worker threads carry a
/// unique name. The panic hook counts only panics on those threads, so a
/// panic in another test running in parallel can't fail this one, and the
/// previous hook is put back afterwards.
#[test]
fn non_reading_client_write_timeout_does_not_panic_the_connection() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const WORKER: &str = "e2e-tcp-write-timeout";
    static PANICS: AtomicUsize = AtomicUsize::new(0);
    type Hook = dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send + 'static;
    let previous: Arc<Hook> = Arc::from(std::panic::take_hook());
    let chained = Arc::clone(&previous);
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().name() == Some(WORKER) {
            PANICS.fetch_add(1, Ordering::SeqCst);
        }
        chained(info);
    }));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name(WORKER)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(write_timeout_body(&PANICS));
    drop(rt);

    let _ours = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| previous(info)));
}

async fn write_timeout_body(panics: &std::sync::atomic::AtomicUsize) {
    use std::sync::atomic::Ordering;

    let h = start(Duration::from_secs(60)).await;

    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket.set_recv_buffer_size(2048).unwrap();
    socket.connect(&h.server_addr.into()).unwrap();
    socket.set_nonblocking(true).unwrap();
    let s = TcpStream::from_std(socket.into()).unwrap();
    let (mut s, mut wr) = s.into_split();

    // Each answer is about 1.7 KB; 20000 of them (about 34 MB) overflow any
    // socket buffer autotuning. The server stops reading once its queue is
    // full, so the sending side may block; it runs in its own task.
    let mut batch = Vec::new();
    for i in 0..20_000u16 {
        batch.extend(frame(&query("big.example.", i).to_vec().unwrap()));
    }
    tokio::spawn(async move {
        let _ = wr.write_all(&batch).await;
        std::future::pending::<()>().await; // keep the write half open
    });

    // Never read. The writer blocks, times out after 10 s and ends; the
    // server then closes the connection.
    tokio::time::sleep(Duration::from_millis(11_500)).await;
    assert_eq!(panics.load(Ordering::SeqCst), 0, "connection task panicked");

    // The server has dropped the connection: draining it ends in EOF/error
    // rather than hanging.
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sink = [0u8; 8192];
        while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
    })
    .await;
    assert!(drained.is_ok(), "server kept the connection open");

    // The listener still serves a normal client.
    let mut ok = TcpStream::connect(h.server_addr).await.unwrap();
    ok.write_all(&frame(&query("ok.example.", 77).to_vec().unwrap()))
        .await
        .unwrap();
    assert_eq!(read_msg(&mut ok).await.expect("answer").metadata.id, 77);
    assert_eq!(panics.load(Ordering::SeqCst), 0);
}

/// A client that stops reading fills its connection's writer queue. The
/// answer's server-wide in-flight permit is released as soon as it is
/// computed, so the stalled connection cannot pin the server: the
/// per-connection bound of 32, the writer queue and the write timeout bound
/// that one connection instead (PRD § Performance, Fixed limits). A second
/// connection keeps being served meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_reading_client_does_not_pin_the_server_inflight_permits() {
    // Eight permits server-wide, so one connection can hold all of them; the
    // write timeout is long enough that it cannot be what frees them.
    let mut h = start_tuned(
        Duration::from_secs(60),
        burrow_server::DEFAULT_TCP_FRAME_TIMEOUT,
        8,
        Duration::from_secs(60),
    )
    .await;

    // Many large answers (about 1.7 KB each), and a client that never reads.
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket.set_recv_buffer_size(2048).unwrap();
    socket.connect(&h.server_addr.into()).unwrap();
    socket.set_nonblocking(true).unwrap();
    let s = TcpStream::from_std(socket.into()).unwrap();
    let (_rd, mut wr) = s.into_split();
    let mut batch = Vec::new();
    for i in 0..20_000u16 {
        batch.extend(frame(&query("big.example.", i).to_vec().unwrap()));
    }
    tokio::spawn(async move {
        let _ = wr.write_all(&batch).await;
        std::future::pending::<()>().await; // keep the write half open
    });

    // Wait until the connection's writer is stuck: the socket and the writer
    // queue are full, so the pipeline stops producing answers.
    let mut seen = 0usize;
    let mut quiet = 0;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && quiet < 10 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut n = 0usize;
        while h.events.try_recv().is_ok() {
            n += 1;
        }
        seen += n;
        quiet = if n == 0 { quiet + 1 } else { 0 };
    }
    assert!(seen > 0, "the server answered at least one query");
    assert_eq!(quiet, 10, "the stalled connection's queue filled up");

    // Another connection is answered: the permits came back.
    let mut ok = TcpStream::connect(h.server_addr).await.unwrap();
    ok.write_all(&frame(&query("ok.example.", 7).to_vec().unwrap()))
        .await
        .unwrap();
    let r = tokio::time::timeout(Duration::from_secs(2), read_msg(&mut ok))
        .await
        .expect("a second connection is answered while the first is stalled")
        .expect("answer");
    assert_eq!(r.metadata.id, 7);
    assert!(
        h.server.drain(Duration::from_millis(500)).await,
        "the server-wide in-flight permits came back"
    );
}

/// A client outside `allow_clients` is closed at accept, before any frame is
/// read, and counted as one refused query (PRD § Listeners, Client ACL).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disallowed_client_is_closed_at_accept_and_counted() {
    // Loopback, the test's client, is deliberately not in the ACL.
    let mut h = start_allowing(
        "127.0.0.2/32",
        Duration::from_secs(10),
        burrow_server::DEFAULT_TCP_FRAME_TIMEOUT,
        64,
        burrow_server::DEFAULT_TCP_WRITE_TIMEOUT,
    )
    .await;

    let started = Instant::now();
    let mut s = TcpStream::connect(h.server_addr).await.unwrap();
    // The server closes without reading anything: a query is never answered.
    let mut buf = [0u8; 2];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
        .await
        .expect("closed at accept")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(started.elapsed() < Duration::from_secs(2));

    let ev = next_event(&mut h.events).await;
    assert_eq!(ev.action, Action::Refused);
    assert_eq!(ev.rcode, ResponseCode::Refused);
    assert_eq!(ev.transport, Transport::Tcp);
    assert_eq!(ev.upstream, None);
}

/// At most 32 concurrent connections per client address: the 33rd from one
/// address is closed at accept and counted in `conn_limited`, while the first
/// 32 and a connection from a second address keep being served, and a slot is
/// released when a connection closes (PRD § Performance, Fixed limits).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_client_connection_cap_closes_the_33rd_counts_it_and_releases_slots() {
    const CAP: usize = 32;
    let first = Ipv4Addr::new(127, 0, 0, 2);
    let second = Ipv4Addr::new(127, 0, 0, 3);
    let h = start(Duration::from_secs(60)).await;

    // Fill the cap from 127.0.0.2; each connection is proved served.
    let mut held = Vec::new();
    for id in 0..CAP as u16 {
        let mut s = connect_from(first, h.server_addr).await;
        s.write_all(&frame(&query("a.example.", id).to_vec().unwrap()))
            .await
            .unwrap();
        assert_eq!(read_msg(&mut s).await.expect("answer").metadata.id, id);
        held.push(s);
    }
    assert_eq!(
        h.server.pipeline().conn_limited(),
        0,
        "the first 32 are within the limit"
    );

    // The 33rd connection from the same address is closed at accept.
    let mut excess = connect_from(first, h.server_addr).await;
    let mut buf = [0u8; 2];
    let n = tokio::time::timeout(Duration::from_secs(2), excess.read(&mut buf))
        .await
        .expect("the 33rd connection is closed")
        .unwrap_or(0);
    assert_eq!(n, 0, "33rd connection closed at accept");
    assert_eq!(
        h.server.pipeline().conn_limited(),
        1,
        "the closed connection is counted"
    );

    // A second address has its own allowance and is served.
    let mut other = connect_from(second, h.server_addr).await;
    other
        .write_all(&frame(&query("a.example.", 99).to_vec().unwrap()))
        .await
        .unwrap();
    assert_eq!(
        read_msg(&mut other)
            .await
            .expect("second address served")
            .metadata
            .id,
        99
    );

    // Closing one connection releases its slot for a new one.
    held.pop();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut served = false;
    while Instant::now() < deadline {
        let mut s = connect_from(first, h.server_addr).await;
        if s.write_all(&frame(&query("a.example.", 7).to_vec().unwrap()))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        match tokio::time::timeout(Duration::from_millis(200), read_msg(&mut s)).await {
            Ok(Some(r)) if r.metadata.id == 7 => {
                served = true;
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    assert!(served, "a slot was released after a connection closed");
}

/// The local host's own loopback address is exempt from the per-client cap,
/// so a same-host reverse proxy is never disconnected (PRD § Performance,
/// Fixed limits).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_client_is_exempt_from_the_connection_cap() {
    let h = start(Duration::from_secs(60)).await;
    let mut held = Vec::new();
    for id in 0..40u16 {
        let mut s = TcpStream::connect(h.server_addr).await.unwrap();
        s.write_all(&frame(&query("a.example.", id).to_vec().unwrap()))
            .await
            .unwrap();
        assert_eq!(
            read_msg(&mut s)
                .await
                .expect("loopback is served")
                .metadata
                .id,
            id
        );
        held.push(s);
    }
    assert_eq!(
        h.server.pipeline().conn_limited(),
        0,
        "no loopback connection is closed by the cap"
    );
}
