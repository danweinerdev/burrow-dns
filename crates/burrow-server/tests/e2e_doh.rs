//! End to end over real sockets on 127.0.0.1: hyper client (HTTP/2 and
//! HTTP/1.1 over tokio-rustls) → DoH listener → pipeline → fake upstream.

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use burrow_server::hickory_proto::op::{Message, ResponseCode};
use burrow_server::{Action, Transport};
use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Method, path and query, content type, body, expected status.
type Case<'a> = (&'a str, String, Option<&'a str>, Vec<u8>, StatusCode);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Proto {
    H2,
    H1,
}

/// One HTTP connection to the DoH listener.
enum Client {
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
    H1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
}

impl Client {
    async fn connect(h: &Harness, cert: &TestCert, proto: Proto) -> Client {
        let alpn: &[u8] = match proto {
            Proto::H2 => b"h2",
            Proto::H1 => b"http/1.1",
        };
        let tls = connect_tls(h.doh, client_config(&[cert], &[alpn])).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
        let io = TokioIo::new(tls);
        match proto {
            Proto::H2 => {
                let (send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .unwrap();
                tokio::spawn(conn);
                Client::H2(send)
            }
            Proto::H1 => {
                let (send, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
                tokio::spawn(conn);
                Client::H1(send)
            }
        }
    }

    /// Send a request for `path_and_query`; returns status, headers, body.
    async fn send(
        &mut self,
        method: &str,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (Response<()>, Vec<u8>) {
        let uri = match self {
            Client::H2(_) => format!("https://localhost{path_and_query}"),
            Client::H1(_) => path_and_query.to_string(),
        };
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "localhost");
        if let Some(ct) = content_type {
            req = req.header(CONTENT_TYPE, ct);
        }
        let req = req.body(Full::new(Bytes::from(body))).unwrap();
        let resp = match self {
            Client::H2(s) => s.send_request(req).await.unwrap(),
            Client::H1(s) => {
                s.ready().await.unwrap();
                s.send_request(req).await.unwrap()
            }
        };
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes().to_vec();
        (Response::from_parts(parts, ()), bytes)
    }

    async fn get(&mut self, msg: &Message) -> (Response<()>, Vec<u8>) {
        let b64 = URL_SAFE_NO_PAD.encode(msg.to_vec().unwrap());
        self.send("GET", &format!("/dns-query?dns={b64}"), None, Vec::new())
            .await
    }

    async fn post(&mut self, msg: &Message) -> (Response<()>, Vec<u8>) {
        self.send(
            "POST",
            "/dns-query",
            Some("application/dns-message"),
            msg.to_vec().unwrap(),
        )
        .await
    }
}

fn header(r: &Response<()>, name: hyper::header::HeaderName) -> &str {
    r.headers().get(name).unwrap().to_str().unwrap()
}

#[tokio::test]
async fn get_and_post_over_h2_and_http1_answered() {
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.0/8", None).await;
    let mut n = 0;
    for proto in [Proto::H2, Proto::H1] {
        let mut c = Client::connect(&h, &cert, proto).await;
        for post in [false, true] {
            // RFC 8484 clients use ID 0; any ID is echoed.
            for id in [0u16, 4242] {
                let q = query("a.example.", id);
                let (r, body) = if post {
                    c.post(&q).await
                } else {
                    c.get(&q).await
                };
                assert_eq!(r.status(), StatusCode::OK, "{proto:?} post={post}");
                assert_eq!(header(&r, CONTENT_TYPE), "application/dns-message");
                assert_eq!(header(&r, CACHE_CONTROL), "max-age=60");
                let m = Message::from_vec(&body).unwrap();
                assert_eq!(m.metadata.id, id);
                assert_eq!(m.metadata.response_code, ResponseCode::NoError);
                assert_eq!(m.answers.len(), 1);
                n += 1;
            }
        }
    }
    let ev = take_events(&mut h.events, n).await;
    assert_eq!(ev.len(), n, "one event per request");
    assert!(ev.iter().all(|e| e.transport == Transport::Doh));
    assert!(ev.iter().all(|e| e.action == Action::Forwarded));
}

#[tokio::test]
async fn cache_control_is_min_answer_ttl_or_zero() {
    let cert = test_cert();
    let h = start(&cert, "127.0.0.0/8", None).await;
    let mut c = Client::connect(&h, &cert, Proto::H2).await;

    let (r, _) = c.get(&query("ttl.example.", 0)).await;
    assert_eq!(header(&r, CACHE_CONTROL), "max-age=45");

    let (r, body) = c.get(&query("nx.example.", 0)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let m = Message::from_vec(&body).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(header(&r, CACHE_CONTROL), "max-age=0");
}

#[tokio::test]
async fn http_errors() {
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.0/8", None).await;
    for proto in [Proto::H2, Proto::H1] {
        let mut c = Client::connect(&h, &cert, proto).await;
        let q = query("a.example.", 0).to_vec().unwrap();
        let b64 = URL_SAFE_NO_PAD.encode(&q);
        let dns = "application/dns-message";
        let cases: Vec<Case> = vec![
            (
                "GET",
                format!("/other?dns={b64}"),
                None,
                vec![],
                StatusCode::NOT_FOUND,
            ),
            (
                "PUT",
                "/dns-query".into(),
                Some(dns),
                q.clone(),
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (
                "GET",
                "/dns-query".into(),
                None,
                vec![],
                StatusCode::BAD_REQUEST,
            ),
            (
                "GET",
                "/dns-query?dns=".into(),
                None,
                vec![],
                StatusCode::BAD_REQUEST,
            ),
            (
                "GET",
                "/dns-query?dns=!!notbase64".into(),
                None,
                vec![],
                StatusCode::BAD_REQUEST,
            ),
            // Decodes, but shorter than a DNS header.
            (
                "GET",
                "/dns-query?dns=AAAA".into(),
                None,
                vec![],
                StatusCode::BAD_REQUEST,
            ),
            (
                "POST",
                "/dns-query".into(),
                Some("text/plain"),
                q.clone(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "POST",
                "/dns-query".into(),
                None,
                q.clone(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "POST",
                "/dns-query".into(),
                Some(dns),
                vec![],
                StatusCode::BAD_REQUEST,
            ),
            // Last: HTTP/1.1 cannot reuse the connection after this one.
            (
                "POST",
                "/dns-query".into(),
                Some(dns),
                vec![0; 70_000],
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (method, path, ct, body, want) in cases {
            let (r, _) = c.send(method, &path, ct, body).await;
            assert_eq!(r.status(), want, "{proto:?} {method} {path} {ct:?}");
            if want == StatusCode::METHOD_NOT_ALLOWED {
                assert_eq!(header(&r, hyper::header::ALLOW), "GET, POST");
            }
        }
        // HTTP/2 keeps the connection after errors. HTTP/1.1 closes it after
        // the oversized POST, whose body is rejected unread (by its
        // Content-Length), so it needs a new connection.
        if proto == Proto::H1 {
            c = Client::connect(&h, &cert, proto).await;
        }
        let (r, _) = c.get(&query("a.example.", 0)).await;
        assert_eq!(r.status(), StatusCode::OK);
    }
    let ev = take_events(&mut h.events, 2).await;
    assert_eq!(ev.len(), 2, "no events for HTTP-level errors");
}

#[tokio::test]
async fn disallowed_client_is_closed_at_accept_and_counted() {
    // Loopback, the test's client, is deliberately not in the ACL.
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.2/32", None).await;

    // No ClientHello and no request are sent: the connection is closed at
    // accept, before the TLS handshake and before any request is read.
    let mut tcp = tokio::net::TcpStream::connect(h.doh).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), tcp.read(&mut buf))
        .await
        .expect("closed at accept")
        .unwrap_or(0);
    assert_eq!(n, 0);

    let ev = take_events(&mut h.events, 1).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].action, Action::Refused);
    assert_eq!(ev[0].rcode, ResponseCode::Refused);
    assert_eq!(ev[0].transport, Transport::Doh);
    assert!(ev[0].qname.is_none());
}

#[tokio::test]
async fn disallowed_client_is_closed_without_reading_a_request() {
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.2/32", None).await;
    let started = std::time::Instant::now();

    // A plaintext POST that claims a large body and never finishes it. The
    // server closes at accept instead of waiting for the TLS handshake or the
    // request, so no response ever comes.
    let mut tcp = tokio::net::TcpStream::connect(h.doh).await.unwrap();
    let _ = tcp
        .write_all(
            b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\n\
              Content-Type: application/dns-message\r\nContent-Length: 65535\r\n\r\n\x00",
        )
        .await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_millis(500), tcp.read(&mut buf))
        .await
        .expect("closed without waiting for the body")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(started.elapsed() < std::time::Duration::from_millis(500));

    let ev = take_events(&mut h.events, 1).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(
        (ev[0].action, ev[0].transport),
        (Action::Refused, Transport::Doh)
    );
    assert!(ev[0].qname.is_none());
}

#[tokio::test]
async fn disallowed_doh_connection_flood_is_counted_but_logs_a_bounded_number_of_events() {
    let cert = test_cert();
    let mut h = start(&cert, "127.0.0.2/32", None).await;
    let started = std::time::Instant::now();
    // Every connection from a disallowed client is one refused query, closed
    // at accept before the handshake.
    for _ in 0..40 {
        let mut tcp = tokio::net::TcpStream::connect(h.doh).await.unwrap();
        let mut buf = [0u8; 1];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), tcp.read(&mut buf)).await;
    }
    let windows = started.elapsed().as_secs() + 1;
    let ev = take_events(&mut h.events, 40).await;
    // At most the limit per one-second window the flood spanned (plus one for
    // the alignment of the windows).
    let max = (windows + 1) as usize * burrow_server::REFUSED_EVENTS_PER_SECOND as usize;
    assert!(
        (10..=max).contains(&ev.len()),
        "{} events in {windows} s",
        ev.len()
    );
    // Every refused connection is counted, in an event or as suppressed.
    let suppressed: u64 = h
        .server
        .pipeline()
        .refused_suppressed()
        .iter()
        .map(|(_, n)| n)
        .sum();
    assert_eq!(ev.len() as u64 + suppressed, 40);
}

#[tokio::test]
async fn shutdown_closes_connections_and_stops_accepting() {
    let cert = test_cert();
    let h = start(&cert, "127.0.0.0/8", None).await;
    let mut c = Client::connect(&h, &cert, Proto::H2).await;
    let (r, _) = c.get(&query("a.example.", 0)).await;
    assert_eq!(r.status(), StatusCode::OK);

    h.server.shutdown();
    assert!(h.server.drain(std::time::Duration::from_secs(2)).await);
    // The open HTTP/2 connection gets GOAWAY and closes.
    let Client::H2(mut send) = c else {
        unreachable!()
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while send.ready().await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("connection closed after shutdown");
    // No new connection completes a handshake.
    let tcp = tokio::net::TcpStream::connect(h.doh).await;
    if let Ok(tcp) = tcp {
        let name = burrow_server::rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio_rustls::TlsConnector::from(client_config(&[&cert], &[b"h2"])).connect(name, tcp),
        )
        .await;
        assert!(!matches!(tls, Ok(Ok(_))), "no handshake after shutdown");
    }
}

#[tokio::test]
async fn idle_connections_are_closed() {
    use std::time::{Duration, Instant};
    let cert = test_cert();
    let idle = Duration::from_millis(300);
    let h = start_with(&cert, "127.0.0.0/8", |s| s.with_doh_idle_timeout(idle)).await;
    for proto in [Proto::H2, Proto::H1] {
        let mut c = Client::connect(&h, &cert, proto).await;
        let (r, _) = c.get(&query("a.example.", 0)).await;
        assert_eq!(r.status(), StatusCode::OK);
        let since = Instant::now();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let open = match &mut c {
                    Client::H2(s) => s.ready().await.is_ok(),
                    Client::H1(s) => s.ready().await.is_ok(),
                };
                if !open {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{proto:?} idle connection closed within 3 s"));
        assert!(
            since.elapsed() >= idle - Duration::from_millis(50),
            "{proto:?}"
        );
    }
}
