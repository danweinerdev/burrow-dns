//! End to end over real sockets on 127.0.0.1: client → UDP listener →
//! pipeline → `udp://` upstream (a fake) → client. No internet access.

use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use burrow_config::Config;
use burrow_server::hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use burrow_server::hickory_proto::rr::rdata::{A, TXT};
use burrow_server::hickory_proto::rr::{Name, RData, Record, RecordType};
use burrow_server::{
    Action, Pipeline, QueryOutcome, Server, Snapshot, Transport, UdpListener, event_channel,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(300);
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// A fake upstream. It answers `A 192.0.2.1`, never answers `silent.*`, and
/// answers `big.*` with about 1.7 KB of TXT.
async fn fake_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            h.fetch_add(1, Ordering::SeqCst);
            let q = Message::from_vec(&buf[..n]).unwrap();
            let name = q.queries[0].name().clone();
            if name.to_ascii().starts_with("silent.") {
                continue;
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
            r.edns = q.edns.clone();
            socket.send_to(&r.to_vec().unwrap(), from).await.unwrap();
        }
    });
    (addr, hits)
}

struct Harness {
    server_addr: SocketAddr,
    upstream: SocketAddr,
    upstream_hits: Arc<AtomicUsize>,
    events: mpsc::Receiver<QueryOutcome>,
    _server: Server,
}

/// Start the server in-process on 127.0.0.1 with `allow_clients = allow`.
async fn start(allow: &[&str]) -> Harness {
    start_on("127.0.0.1:0", allow).await
}

/// Start the server in-process on `listen` with `allow_clients = allow`.
async fn start_on(listen: &str, allow: &[&str]) -> Harness {
    let (upstream, upstream_hits) = fake_upstream().await;
    let allow = allow
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let config = Config::from_toml_str(&format!(
        r#"
[server]
listen_udp = ["{listen}"]
allow_clients = [{allow}]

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
    let server = Server::new(pipeline, 64);
    let listener = UdpListener::bind(config.server.listen_udp[0]).unwrap();
    let server_addr = listener.local_addr().unwrap();
    server.spawn_udp(listener);
    Harness {
        server_addr,
        upstream,
        upstream_hits,
        events,
        _server: server,
    }
}

fn query(name: &str, id: u16) -> Message {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
    m
}

async fn ask(server: SocketAddr, wire: &[u8]) -> Option<Message> {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(wire, server).await.unwrap();
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), client.recv(&mut buf))
        .await
        .ok()?
        .unwrap();
    Some(Message::from_vec(&buf[..n]).unwrap())
}

async fn next_event(rx: &mut mpsc::Receiver<QueryOutcome>) -> QueryOutcome {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("event within 2 s")
        .expect("channel open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn query_is_answered_with_the_client_id() {
    let mut h = start(&["127.0.0.0/8"]).await;
    let q = query("www.example.com.", 0xbeef);
    let r = ask(h.server_addr, &q.to_vec().unwrap())
        .await
        .expect("answer");

    assert_eq!(r.metadata.id, 0xbeef);
    assert_eq!(r.metadata.message_type, MessageType::Response);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.metadata.recursion_available);
    assert_eq!(r.queries, q.queries);
    assert_eq!(r.answers.len(), 1);
    assert_eq!(r.answers[0].data, RData::A(A::from(ANSWER)));
    assert!(r.edns.is_none(), "no OPT for a client that sent none");

    let ev = next_event(&mut h.events).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(ev.transport, Transport::Udp);
    assert_eq!(ev.client, std::net::IpAddr::from([127, 0, 0, 1]));
    assert_eq!(ev.qname, Some(Name::from_str("www.example.com.").unwrap()));
    assert_eq!(ev.qtype, Some(RecordType::A));
    assert_eq!(ev.rcode, ResponseCode::NoError);
    let expected = format!("udp://{}", h.upstream);
    assert_eq!(ev.upstream.as_deref(), Some(expected.as_str()));
    assert!(ev.latency > Duration::ZERO && ev.latency < Duration::from_secs(2));
}

/// PRD Listeners › Reply address: on a wildcard listener the answer comes
/// from the address the query was sent to. Linux routes all of 127/8 to
/// `lo`, so a query to 127.0.0.2 from a socket on 127.0.0.1 would, without
/// `IP_PKTINFO`, be answered from 127.0.0.1 (the route's preferred source),
/// and a resolver that checks the reply's source would drop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wildcard_listener_answers_from_the_queried_address() {
    let h = start_on("0.0.0.0:0", &["127.0.0.0/8"]).await;
    let port = h.server_addr.port();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 4096];
    for (i, last) in [2u8, 1, 53].into_iter().enumerate() {
        let target = SocketAddr::from(([127, 0, 0, last], port));
        let id = 0x5100 + i as u16;
        let q = query("www.example.com.", id);
        client.send_to(&q.to_vec().unwrap(), target).await.unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .expect("reply")
            .unwrap();
        let r = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(r.metadata.id, id);
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        assert_eq!(from, target, "reply must come from the queried address");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_timeout_gives_servfail() {
    let mut h = start(&["127.0.0.0/8"]).await;
    let started = std::time::Instant::now();
    let r = ask(
        h.server_addr,
        &query("silent.example.", 7).to_vec().unwrap(),
    )
    .await
    .expect("answer");
    let took = started.elapsed();

    assert_eq!(r.metadata.id, 7);
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
    assert!(
        took >= UPSTREAM_TIMEOUT,
        "answered before the timeout: {took:?}"
    );
    assert!(took < UPSTREAM_TIMEOUT * 4, "too slow: {took:?}");

    let ev = next_event(&mut h.events).await;
    assert_eq!(ev.action, Action::Error);
    assert_eq!(ev.rcode, ResponseCode::ServFail);
    assert!(ev.upstream.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disallowed_client_is_refused_and_never_forwarded() {
    // Loopback is deliberately not in the ACL.
    let mut h = start(&["10.0.0.0/8", "fc00::/7"]).await;
    let q = query("www.example.com.", 99);
    let r = ask(h.server_addr, &q.to_vec().unwrap())
        .await
        .expect("answer");

    assert_eq!(r.metadata.id, 99);
    assert_eq!(r.metadata.response_code, ResponseCode::Refused);
    assert!(r.answers.is_empty());

    let ev = next_event(&mut h.events).await;
    assert_eq!(ev.action, Action::Refused);
    assert_eq!(ev.rcode, ResponseCode::Refused);
    assert_eq!(ev.upstream, None);
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_query_gets_formerr_and_junk_is_dropped() {
    let mut h = start(&["127.0.0.0/8"]).await;
    // A readable header claiming a question that is not there.
    let hdr = [0x0a, 0x0b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let r = ask(h.server_addr, &hdr).await.expect("answer");
    assert_eq!(r.metadata.id, 0x0a0b);
    assert_eq!(r.metadata.response_code, ResponseCode::FormErr);
    assert_eq!(next_event(&mut h.events).await.action, Action::Error);

    // Shorter than a header: no answer and no event.
    assert!(ask(h.server_addr, &[1, 2, 3]).await.is_none());
    assert!(h.events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_answer_is_truncated_to_client_payload() {
    let h = start(&["127.0.0.0/8"]).await;
    // No EDNS: 512-byte limit, so TC is set.
    let r = ask(h.server_addr, &query("big.example.", 1).to_vec().unwrap())
        .await
        .unwrap();
    assert!(r.metadata.truncation);
    assert!(r.answers.is_empty());
    assert_eq!(r.metadata.id, 1);

    // EDNS 4096: capped at 1232 by the server, still too big for 8 × 200 B.
    let mut q = query("big.example.", 2);
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    q.edns = Some(edns);
    let r = ask(h.server_addr, &q.to_vec().unwrap()).await.unwrap();
    assert!(r.metadata.truncation);
    assert!(r.edns.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exactly_one_event_per_answered_query() {
    let mut h = start(&["127.0.0.0/8"]).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ok = 40u16;
    let silent = 5u16;
    let malformed = 3u16;
    for i in 0..ok {
        let q = query(&format!("n{i}.example."), i);
        client
            .send_to(&q.to_vec().unwrap(), h.server_addr)
            .await
            .unwrap();
    }
    for i in 0..silent {
        let q = query(&format!("silent.n{i}.example."), 1000 + i);
        client
            .send_to(&q.to_vec().unwrap(), h.server_addr)
            .await
            .unwrap();
    }
    for i in 0..malformed {
        let id = (2000 + i).to_be_bytes();
        let hdr = [id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        client.send_to(&hdr, h.server_addr).await.unwrap();
    }
    client.send_to(&[0u8; 4], h.server_addr).await.unwrap(); // dropped

    let total = usize::from(ok + silent + malformed);
    let mut replies = 0;
    let mut buf = [0u8; 4096];
    while replies < total {
        tokio::time::timeout(Duration::from_secs(3), client.recv(&mut buf))
            .await
            .expect("all replies")
            .unwrap();
        replies += 1;
    }

    let mut counts = std::collections::HashMap::new();
    for _ in 0..total {
        *counts
            .entry(next_event(&mut h.events).await.action)
            .or_insert(0) += 1;
    }
    // Nothing further arrives after a grace period.
    tokio::time::sleep(UPSTREAM_TIMEOUT).await;
    assert!(h.events.try_recv().is_err(), "more events than queries");
    assert_eq!(counts[&Action::Forwarded], usize::from(ok));
    assert_eq!(counts[&Action::Error], usize::from(silent + malformed));
}

/// An upstream that reads every query and never answers.
async fn hanging_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            socket.recv_from(&mut buf).await.unwrap();
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, hits)
}

/// One query from a fresh socket; the reply and how long it took.
async fn timed(server: SocketAddr, q: &Message) -> (Message, Duration) {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wire = q.to_vec().unwrap();
    let mut buf = [0u8; 4096];
    let started = std::time::Instant::now();
    client.send_to(&wire, server).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(3), client.recv(&mut buf))
        .await
        .expect("reply")
        .unwrap();
    let took = started.elapsed();
    (Message::from_vec(&buf[..n]).unwrap(), took)
}

/// An upstream outage saturates forwarding, but never the listener: while
/// more uncached queries than the forwarding budget wait on a hanging
/// upstream, local and cached names are still answered at once, a name with
/// a stale entry is answered stale, and every uncached query ends in
/// SERVFAIL, most of them without waiting for the attempt timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_outage_never_starves_local_and_cached_answers_budget_exhausted_counted() {
    const FORWARDING: usize = 8;
    const WAITERS: usize = 8;
    const UNCACHED: u16 = 100;
    // The production per-attempt timeout: forwarding permits stay busy.
    const ATTEMPT: Duration = Duration::from_secs(2);

    let (upstream, upstream_hits) = hanging_upstream().await;
    let config = Config::from_toml_str(&format!(
        r#"
[server]
listen_udp = ["127.0.0.1:0"]
allow_clients = ["127.0.0.0/8"]

[upstreams.default]
servers = [{{ url = "udp://{upstream}" }}]

[[local.records]]
name = "nas.lan"
type = "A"
value = "192.168.1.10"
"#
    ))
    .unwrap();
    let (sink, _events) = event_channel(1024);
    let snapshot = Snapshot::from_config(&config, ATTEMPT).unwrap();
    let cache = Arc::new(burrow_server::burrow_cache::Cache::new(
        &burrow_server::cache_config(&config.cache),
    ));
    let seed = |name: &str, at: std::time::Instant| {
        let name = Name::from_str(name).unwrap();
        let record = Record::from_rdata(name.clone(), 60, RData::A(A::from(ANSWER)));
        let parts = burrow_cache::ResponseParts {
            rcode: ResponseCode::NoError,
            authentic_data: false,
            answers: vec![record],
            authority: Vec::new(),
            additional: Vec::new(),
        };
        let key = burrow_cache::CacheKey::new(
            &name,
            RecordType::A,
            burrow_server::hickory_proto::rr::DNSClass::IN,
        );
        assert!(cache.insert(key, parts, at));
    };
    let now = std::time::Instant::now();
    seed("cached.example.", now);
    // TTL 60, inserted two minutes ago: expired, inside the stale window.
    seed("stale.example.", now - Duration::from_secs(120));

    let pipeline =
        Arc::new(Pipeline::new(snapshot, cache, sink).with_forward_budget(FORWARDING, WAITERS));
    let observed = Arc::clone(&pipeline);
    // The listeners' bound is well above forwarding + waiters, as in
    // production (2048 vs 512 + 512), but far below UNCACHED.
    let server = Server::new(pipeline, 64);
    let listener = UdpListener::bind(config.server.listen_udp[0]).unwrap();
    let server_addr = listener.local_addr().unwrap();
    server.spawn_udp(listener);

    // Saturate forwarding: more uncached queries than the listener bound.
    let flood = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let flood_started = std::time::Instant::now();
    for i in 0..UNCACHED {
        let q = query(&format!("u{i}.example."), i);
        flood
            .send_to(&q.to_vec().unwrap(), server_addr)
            .await
            .unwrap();
    }
    // Wait until the whole budget is held by queries hanging upstream.
    tokio::time::timeout(Duration::from_secs(1), async {
        while upstream_hits.load(Ordering::SeqCst) < FORWARDING {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("forwarding budget saturated");

    // While saturated: local and cached names within 10 ms each.
    for round in 0..20u16 {
        let (r, took) = timed(server_addr, &query("nas.lan.", 5000 + round)).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r.answers.len(), 1, "local answer");
        assert!(r.metadata.authoritative);
        assert!(
            took < Duration::from_millis(10),
            "local answer took {took:?}"
        );

        let (r, took) = timed(server_addr, &query("cached.example.", 6000 + round)).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        assert_eq!(r.answers[0].data, RData::A(A::from(ANSWER)));
        assert!(
            took < Duration::from_millis(10),
            "cached answer took {took:?}"
        );
    }
    // A name with a stale entry is answered stale, without an upstream
    // attempt and so long before the attempt timeout.
    let (r, took) = timed(server_addr, &query("stale.example.", 7000)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(r.answers[0].ttl, burrow_cache::STALE_TTL);
    assert!(took < ATTEMPT / 2, "stale answer took {took:?}");
    assert!(
        flood_started.elapsed() < ATTEMPT,
        "checks ran while forwarding was saturated"
    );

    // Every uncached query is answered SERVFAIL: all but the ones holding
    // the budget without waiting for the attempt timeout.
    let mut buf = [0u8; 4096];
    let mut early = 0;
    for _ in 0..UNCACHED {
        let n = tokio::time::timeout(ATTEMPT * 3, flood.recv(&mut buf))
            .await
            .expect("every uncached query is answered")
            .unwrap();
        let r = Message::from_vec(&buf[..n]).unwrap();
        assert!(r.metadata.id < UNCACHED);
        assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
        if flood_started.elapsed() < ATTEMPT {
            early += 1;
        }
    }
    assert!(
        early >= usize::from(UNCACHED) - FORWARDING,
        "only {early} answered before the attempt timeout"
    );

    // Every query that reached upstream held a permit; every other uncached
    // query (the flood's rest, plus the stale one) was answered without
    // forwarding, and the counter says so, stale or SERVFAIL alike.
    let forwarded = upstream_hits.load(Ordering::SeqCst);
    assert_eq!(forwarded, FORWARDING, "only the budget reached upstream");
    assert_eq!(
        observed.forward_budget_exhausted(),
        u64::from(UNCACHED) - forwarded as u64 + 1,
        "budget_exhausted counts SERVFAIL and stale answers"
    );
}
