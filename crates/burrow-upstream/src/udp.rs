//! `udp://` upstream.
//!
//! Spoofing resistance (RFC 5452):
//! - **A fresh socket per query**, bound to port 0. Linux picks the ephemeral
//!   port at random from `ip_local_port_range`, so an off-path attacker has to
//!   guess about 16 bits of port as well as 16 bits of ID.
//! - **A random query ID.** The client's ID is never sent upstream.
//! - **The socket is `connect`ed to the upstream.** The kernel then delivers
//!   only datagrams whose source address and port equal the upstream's, which
//!   is the source-address check.
//! - **Only a matching response is accepted:** QR set, our ID, the same
//!   opcode, and a question section equal to the request's. Anything else,
//!   including undecodable datagrams, is dropped and the wait continues until
//!   the timeout.
//!
//! A truncated (TC) answer is retried over TCP to the same address, within the
//! remaining part of the same timeout. The truncated answer is never returned:
//! if the TCP attempt fails, the query fails, so the caller can try elsewhere.
//!
//! The outgoing query carries none of the client's EDNS options; see
//! [`crate::wire`].

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::wire::{UDP_RECV_BUF, is_response_to, outgoing_query};
use crate::{QueryFuture, Upstream, UpstreamError};

/// A plain DNS upstream over UDP.
#[derive(Debug)]
pub struct UdpUpstream {
    addr: SocketAddr,
    label: Arc<str>,
}

impl UdpUpstream {
    pub fn new(addr: SocketAddr) -> UdpUpstream {
        UdpUpstream {
            addr,
            label: Arc::from(format!("udp://{addr}")),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    async fn exchange(&self, request: &Message) -> Result<Message, UpstreamError> {
        let id: u16 = rand::random();
        let wire = outgoing_query(request, id)
            .to_vec()
            .map_err(|e| UpstreamError::Encode(e.to_string()))?;

        let local: SocketAddr = if self.addr.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        // A `SocketAddr` resolves without `spawn_blocking`, so this never
        // touches the blocking pool.
        let socket = UdpSocket::bind(local).await?;
        socket.connect(self.addr).await?;
        socket.send(&wire).await?;

        let mut buf = vec![0u8; UDP_RECV_BUF];
        loop {
            let n = socket.recv(&mut buf).await?;
            let Ok(mut response) = Message::from_vec(&buf[..n]) else {
                tracing::debug!(upstream = %self.label, "undecodable datagram ignored");
                continue;
            };
            if !is_response_to(&response, id, request) {
                tracing::debug!(upstream = %self.label, "mismatched response ignored");
                continue;
            }
            if response.metadata.truncation {
                // The UDP answer is incomplete, so it is never returned. If
                // TCP fails the error propagates and the caller can try
                // another upstream. The `timeout` in `query` bounds UDP and
                // TCP together, so TCP gets only the time that remains.
                tracing::debug!(upstream = %self.label, "truncated; retrying over TCP");
                response = self.exchange_tcp(request, &wire, id).await?;
            }
            response.metadata.id = request.metadata.id;
            return Ok(response);
        }
    }

    /// Send `wire` (query ID `id`) over a fresh TCP connection to the same
    /// address, with RFC 1035 two-byte length framing, and wait for a matching
    /// response. Mismatched messages are skipped, as over UDP.
    async fn exchange_tcp(
        &self,
        request: &Message,
        wire: &[u8],
        id: u16,
    ) -> Result<Message, UpstreamError> {
        let len = u16::try_from(wire.len())
            .map_err(|_| UpstreamError::Encode("query exceeds 65535 bytes".into()))?;
        let mut stream = TcpStream::connect(self.addr).await?;
        let mut framed = Vec::with_capacity(wire.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(wire);
        stream.write_all(&framed).await?;

        loop {
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await?;
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut body).await?;
            let Ok(response) = Message::from_vec(&body) else {
                tracing::debug!(upstream = %self.label, "undecodable TCP message ignored");
                continue;
            };
            if !is_response_to(&response, id, request) {
                tracing::debug!(upstream = %self.label, "mismatched TCP response ignored");
                continue;
            }
            return Ok(response);
        }
    }
}

impl Upstream for UdpUpstream {
    fn label(&self) -> &Arc<str> {
        &self.label
    }

    fn query<'a>(&'a self, request: &'a Message, timeout: Duration) -> QueryFuture<'a> {
        Box::pin(async move {
            match tokio::time::timeout(timeout, self.exchange(request)).await {
                Ok(result) => result,
                Err(_) => Err(UpstreamError::Timeout),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::EDNS_PAYLOAD;
    use hickory_proto::op::{Edns, MessageType, Query, ResponseCode};
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
    use std::str::FromStr;

    fn request(name: &str, id: u16) -> Message {
        let mut m = Message::new(id, MessageType::Query, hickory_proto::op::OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m
    }

    fn answer_for(query: &Message, ip: [u8; 4]) -> Message {
        let mut r = Message::response(query.metadata.id, query.metadata.op_code);
        r.add_queries(query.queries.iter().cloned());
        let name = query.queries[0].name().clone();
        r.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A::from(Ipv4Addr::from(ip))),
        ));
        r
    }

    fn first_a(m: &Message) -> Ipv4Addr {
        match &m.answers[0].data {
            RData::A(a) => a.0,
            other => panic!("not an A record: {other:?}"),
        }
    }

    async fn fake() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = s.local_addr().unwrap();
        (s, a)
    }

    #[tokio::test]
    async fn answers_carry_client_id() {
        let (server, addr) = fake().await;
        let up = UdpUpstream::new(addr);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            server
                .send_to(&answer_for(&q, [1, 2, 3, 4]).to_vec().unwrap(), from)
                .await
                .unwrap();
        });
        let req = request("example.com.", 0x1234);
        let resp = up.query(&req, Duration::from_secs(2)).await.unwrap();
        assert_eq!(resp.metadata.id, 0x1234);
        assert_eq!(first_a(&resp), Ipv4Addr::new(1, 2, 3, 4));
    }

    #[tokio::test]
    async fn mismatched_and_spoofed_responses_are_ignored() {
        let (server, addr) = fake().await;
        let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up = UdpUpstream::new(addr);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            // 1. Correct ID and question, but from another source port.
            spoofer
                .send_to(&answer_for(&q, [6, 6, 6, 1]).to_vec().unwrap(), from)
                .await
                .unwrap();
            // 2. Wrong ID from the right source.
            let mut wrong_id = answer_for(&q, [6, 6, 6, 2]);
            wrong_id.metadata.id = q.metadata.id.wrapping_add(1);
            server
                .send_to(&wrong_id.to_vec().unwrap(), from)
                .await
                .unwrap();
            // 3. Right ID, wrong question.
            let other = request("evil.example.", q.metadata.id);
            let mut wrong_q = answer_for(&other, [6, 6, 6, 3]);
            wrong_q.metadata.id = q.metadata.id;
            server
                .send_to(&wrong_q.to_vec().unwrap(), from)
                .await
                .unwrap();
            // 4. Garbage.
            server.send_to(&[0xde, 0xad], from).await.unwrap();
            // 5. The query echoed back (QR clear).
            server.send_to(&buf[..n], from).await.unwrap();
            // 6. The real answer.
            tokio::time::sleep(Duration::from_millis(20)).await;
            server
                .send_to(&answer_for(&q, [1, 1, 1, 1]).to_vec().unwrap(), from)
                .await
                .unwrap();
        });
        let req = request("example.com.", 7);
        let resp = up.query(&req, Duration::from_secs(2)).await.unwrap();
        assert_eq!(first_a(&resp), Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(resp.metadata.id, 7);
    }

    #[tokio::test]
    async fn only_mismatched_responses_time_out() {
        let (server, addr) = fake().await;
        let up = UdpUpstream::new(addr);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            let mut wrong_id = answer_for(&q, [6, 6, 6, 2]);
            wrong_id.metadata.id = q.metadata.id.wrapping_add(1);
            server
                .send_to(&wrong_id.to_vec().unwrap(), from)
                .await
                .unwrap();
            // Keep the socket alive past the client's timeout.
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let err = up
            .query(&request("example.com.", 1), Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err:?}");
    }

    #[tokio::test]
    async fn fresh_source_port_and_random_id_per_query() {
        let (server, addr) = fake().await;
        let up = Arc::new(UdpUpstream::new(addr));
        let seen = tokio::spawn(async move {
            let mut ports = std::collections::HashSet::new();
            let mut ids = std::collections::HashSet::new();
            let mut buf = [0u8; 512];
            for _ in 0..8 {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                let q = Message::from_vec(&buf[..n]).unwrap();
                server
                    .send_to(&answer_for(&q, [1, 2, 3, 4]).to_vec().unwrap(), from)
                    .await
                    .unwrap();
                ports.insert(from.port());
                ids.insert(q.metadata.id);
            }
            (ports, ids)
        });
        // The same client ID every time: the wire IDs must still vary.
        for _ in 0..8 {
            up.query(&request("example.com.", 5), Duration::from_secs(2))
                .await
                .unwrap();
        }
        let (ports, ids) = seen.await.unwrap();
        // Random selection: 8 queries landing on fewer than 6 distinct
        // ports or IDs would mean reuse. The chance of a false failure is
        // negligible (on the order of 1e-9 for IDs).
        assert!(ports.len() >= 6, "ports reused: {ports:?}");
        assert!(ids.len() >= 6, "ids not random: {ids:?}");
    }

    #[tokio::test]
    async fn padding_udp_query_is_not_padded() {
        let (server, addr) = fake().await;
        let up = UdpUpstream::new(addr);
        let got = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            server
                .send_to(&answer_for(&q, [1, 2, 3, 4]).to_vec().unwrap(), from)
                .await
                .unwrap();
            (n, q)
        });
        up.query(&request("example.com.", 3), Duration::from_secs(2))
            .await
            .unwrap();
        let (n, q) = got.await.unwrap();
        assert!(q.edns.is_none(), "udp query gained an OPT record");
        assert_ne!(n % 128, 0, "udp query looks padded");
    }

    #[test]
    fn outgoing_query_is_clean_and_payload_capped() {
        let mut req = request("example.com.", 9);
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        edns.set_dnssec_ok(true);
        req.edns = Some(edns);
        req.metadata.checking_disabled = true;
        req.add_additional(Record::from_rdata(
            Name::from_str("x.").unwrap(),
            1,
            RData::A(A::new(1, 1, 1, 1)),
        ));
        let out = outgoing_query(&req, 42);
        assert_eq!(out.metadata.id, 42);
        assert!(out.metadata.recursion_desired && out.metadata.checking_disabled);
        assert!(out.additionals.is_empty());
        assert_eq!(out.queries, req.queries);
        let e = out.edns.unwrap();
        assert_eq!(e.max_payload(), EDNS_PAYLOAD);
        assert!(e.flags().dnssec_ok);
        assert_eq!(out.metadata.response_code, ResponseCode::NoError);
    }

    /// UDP and TCP sockets on the same 127.0.0.1 port.
    async fn fake_both(with_tcp: bool) -> (UdpSocket, Option<tokio::net::TcpListener>, SocketAddr) {
        for _ in 0..50 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            if !with_tcp {
                return (udp, None, addr);
            }
            if let Ok(tcp) = tokio::net::TcpListener::bind(addr).await {
                return (udp, Some(tcp), addr);
            }
        }
        panic!("no port free for both UDP and TCP");
    }

    /// Answer the first UDP query with TC set, and return the query.
    async fn truncate_once(udp: &UdpSocket) -> Message {
        let mut buf = [0u8; 4096];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        let q = Message::from_vec(&buf[..n]).unwrap();
        let mut tc = answer_for(&q, [9, 9, 9, 9]);
        tc.metadata.truncation = true;
        udp.send_to(&tc.to_vec().unwrap(), from).await.unwrap();
        q
    }

    async fn read_tcp_query(s: &mut TcpStream) -> Message {
        let mut p = [0u8; 2];
        s.read_exact(&mut p).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(p))];
        s.read_exact(&mut body).await.unwrap();
        Message::from_vec(&body).unwrap()
    }

    async fn write_tcp(s: &mut TcpStream, m: &Message) {
        let w = m.to_vec().unwrap();
        s.write_all(&(w.len() as u16).to_be_bytes()).await.unwrap();
        s.write_all(&w).await.unwrap();
    }

    #[tokio::test]
    async fn udp_truncated_falls_back_to_tcp() {
        let (udp, tcp, addr) = fake_both(true).await;
        let tcp = tcp.unwrap();
        tokio::spawn(async move {
            let q = truncate_once(&udp).await;
            let (mut s, _) = tcp.accept().await.unwrap();
            let q2 = read_tcp_query(&mut s).await;
            assert_eq!(q2.queries, q.queries);
            // A wrong-ID answer first: it must be skipped.
            let mut bad = answer_for(&q2, [6, 6, 6, 6]);
            bad.metadata.id = q2.metadata.id.wrapping_add(1);
            write_tcp(&mut s, &bad).await;
            write_tcp(&mut s, &answer_for(&q2, [1, 2, 3, 4])).await;
        });
        let up = UdpUpstream::new(addr);
        let resp = up
            .query(&request("example.com.", 0x4321), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 0x4321);
        assert!(!resp.metadata.truncation);
        assert_eq!(first_a(&resp), Ipv4Addr::new(1, 2, 3, 4));
    }

    #[tokio::test]
    async fn udp_truncated_then_tcp_refused_is_error() {
        let (udp, _, addr) = fake_both(false).await;
        tokio::spawn(async move {
            truncate_once(&udp).await;
        });
        let err = UdpUpstream::new(addr)
            .query(&request("example.com.", 1), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Io(_)), "{err:?}");
    }

    #[tokio::test]
    async fn udp_truncated_then_tcp_closed_is_error() {
        let (udp, tcp, addr) = fake_both(true).await;
        let tcp = tcp.unwrap();
        tokio::spawn(async move {
            truncate_once(&udp).await;
            let (s, _) = tcp.accept().await.unwrap();
            drop(s);
        });
        let err = UdpUpstream::new(addr)
            .query(&request("example.com.", 1), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Io(_)), "{err:?}");
    }

    #[tokio::test]
    async fn udp_truncated_then_slow_tcp_times_out() {
        let (udp, tcp, addr) = fake_both(true).await;
        let tcp = tcp.unwrap();
        tokio::spawn(async move {
            let q = truncate_once(&udp).await;
            let (mut s, _) = tcp.accept().await.unwrap();
            let q2 = read_tcp_query(&mut s).await;
            assert_eq!(q2.queries, q.queries);
            tokio::time::sleep(Duration::from_secs(2)).await;
            write_tcp(&mut s, &answer_for(&q2, [1, 2, 3, 4])).await;
        });
        let started = std::time::Instant::now();
        let err = UdpUpstream::new(addr)
            .query(&request("example.com.", 1), Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn no_client_edns_options_sent_upstream() {
        let (server, addr) = fake().await;
        let up = UdpUpstream::new(addr);
        let seen = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let q = Message::from_vec(&buf[..n]).unwrap();
            server
                .send_to(&answer_for(&q, [1, 2, 3, 4]).to_vec().unwrap(), from)
                .await
                .unwrap();
            q
        });
        let mut req = request("example.com.", 3);
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                24,
                0,
            )));
        // Cookie (code 10) and an unknown option, with the ECS above.
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
        edns.options_mut()
            .insert(EdnsOption::Unknown(65001, vec![7]));
        req.edns = Some(edns);
        up.query(&req, Duration::from_secs(2)).await.unwrap();
        let received = seen.await.unwrap();
        let edns = received.edns.expect("OPT kept");
        assert_eq!(edns.max_payload(), EDNS_PAYLOAD);
        assert!(
            edns.options().options.is_empty(),
            "client options forwarded: {:?}",
            edns.options().options
        );
    }
}
