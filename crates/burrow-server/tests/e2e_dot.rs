//! End to end over real sockets on 127.0.0.1: client → DoT listener (rcgen
//! certificate) → pipeline → fake `udp://` upstream → client.

mod common;

use std::time::{Duration, Instant};

use burrow_server::hickory_proto::op::ResponseCode;
use burrow_server::hickory_proto::rr::RData;
use burrow_server::{Action, Transport};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test]
async fn query_answered_with_dot_alpn_and_one_event() {
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.0/8", None).await;
    let mut tls = connect_tls(h.dot, client_config(&[&cert], &[b"dot"])).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"dot"[..]));

    let r = dot_query(&mut tls, "a.example.", 7).await;
    assert_eq!(r.metadata.id, 7);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(matches!(r.answers[0].data, RData::A(a) if a.0 == ANSWER));

    let ev = take_events(&mut h.events, 1).await;
    assert_eq!(ev.len(), 1, "exactly one event per query");
    assert_eq!(ev[0].transport, Transport::Dot);
    assert_eq!(ev[0].action, Action::Forwarded);
}

#[tokio::test]
async fn client_without_alpn_is_served() {
    let cert = test_cert();
    let h = start(&cert, "127.0.0.0/8", None).await;
    let mut tls = connect_tls(h.dot, client_config(&[&cert], &[])).await;
    let r = dot_query(&mut tls, "a.example.", 9).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
}

#[tokio::test]
async fn pipelined_queries_all_answered() {
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.0/8", None).await;
    let mut tls = connect_tls(h.dot, client_config(&[&cert], &[b"dot"])).await;

    let mut burst = Vec::new();
    for id in 1..=5u16 {
        burst.extend(frame(
            &query(&format!("h{id}.example."), id).to_vec().unwrap(),
        ));
    }
    tls.write_all(&burst).await.unwrap();
    let mut ids = Vec::new();
    for _ in 0..5 {
        let r = read_msg(&mut tls).await.expect("answer");
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        ids.push(r.metadata.id);
    }
    ids.sort_unstable();
    assert_eq!(ids, [1, 2, 3, 4, 5]);

    let ev = take_events(&mut h.events, 5).await;
    assert_eq!(ev.len(), 5);
    assert!(ev.iter().all(|e| e.transport == Transport::Dot));
}

#[tokio::test]
async fn disallowed_client_is_closed_at_accept_and_counted() {
    // Loopback, the test's client, is deliberately not in the ACL.
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.2/32", None).await;
    let started = Instant::now();
    let mut tcp = TcpStream::connect(h.dot).await.unwrap();
    // No ClientHello is sent: the connection is closed at accept, before the
    // TLS handshake and any query.
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf))
        .await
        .expect("closed at accept")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(started.elapsed() < Duration::from_secs(2));

    let ev = take_events(&mut h.events, 1).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(
        (ev[0].action, ev[0].transport),
        (Action::Refused, Transport::Dot)
    );
    assert_eq!(ev[0].rcode, ResponseCode::Refused);
    assert!(ev[0].qname.is_none());
}

/// A client that connects and never sends a ClientHello is closed after the
/// handshake timeout, and does not hold up other clients meanwhile.
#[tokio::test]
async fn silent_client_times_out_without_blocking_accept() {
    let cert = test_cert();
    let timeout = Duration::from_millis(400);
    let h = start(&cert, "127.0.0.0/8", Some(timeout)).await;

    let started = Instant::now();
    let mut silent = TcpStream::connect(h.dot).await.unwrap();

    // Another client is served while the silent one is still pending.
    let mut tls = connect_tls(h.dot, client_config(&[&cert], &[b"dot"])).await;
    let r = dot_query(&mut tls, "a.example.", 1).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(
        started.elapsed() < timeout,
        "served before the silent client timed out"
    );

    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(3), silent.read(&mut buf))
        .await
        .expect("closed within 3 s")
        .unwrap_or(0);
    assert_eq!(n, 0, "server closed the connection");
    let waited = started.elapsed();
    assert!(
        waited >= timeout,
        "closed only after the timeout ({waited:?})"
    );
}

/// After the handshake, a client trickling one byte every 150 ms is closed at
/// the frame deadline (500 ms) even though the idle timeout (10 s) never fires.
#[tokio::test]
async fn trickling_client_is_closed_at_the_frame_deadline() {
    let cert = test_cert();
    let h = start_with(&cert, "127.0.0.0/8", |s| {
        s.with_tcp_frame_timeout(Duration::from_millis(500))
    })
    .await;
    let mut tls = connect_tls(h.dot, client_config(&[&cert], &[b"dot"])).await;

    let wire = frame(&query("a.example.", 1).to_vec().unwrap());
    let started = Instant::now();
    let mut closed = false;
    for b in &wire {
        if tls.write_all(&[*b]).await.is_err() || tls.flush().await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        if started.elapsed() > Duration::from_secs(3) {
            break;
        }
    }
    assert!(
        closed || read_msg(&mut tls).await.is_none(),
        "trickle client closed"
    );
    assert!(started.elapsed() < Duration::from_secs(3));

    // A normal client is unaffected.
    let mut ok = connect_tls(h.dot, client_config(&[&cert], &[b"dot"])).await;
    let r = dot_query(&mut ok, "a.example.", 2).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
}
