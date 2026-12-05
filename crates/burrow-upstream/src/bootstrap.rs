//! Bootstrap-IP rotation shared by the `tls://` and `https://` upstreams.
//!
//! The host name is only SNI and certificate name; connections go to the
//! configured IPs. [`Bootstrap::connect`] tries them in rotation, each under
//! [`ATTEMPT_TIMEOUT`] for TCP connect plus TLS handshake, so a blackholed
//! address costs at most that much before the next is tried.
//!
//! The starting index is advanced **before** an attempt begins, so a caller
//! that is cancelled mid-attempt (its own timeout fires first) still leaves
//! the next connect starting on the next address. A success stores the index
//! that worked, so the last good IP is tried first next time.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Connect plus handshake budget per bootstrap IP, so that a blackholed
/// address does not eat the caller's whole timeout before the next is tried.
///
/// It is deliberately below [`crate::DEFAULT_TIMEOUT`] (the attempt timeout),
/// so that rotating past one dead address still fits inside a single attempt;
/// it does not scale with the number of IPs, because it bounds one address at a
/// time. Raising the attempt timeout alone would keep this relation and leave
/// the rotation with more room, not less.
pub(crate) const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1500);

pub(crate) type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

pub(crate) struct Bootstrap {
    server_name: ServerName<'static>,
    port: u16,
    ips: Vec<IpAddr>,
    /// Index of the bootstrap IP to try first.
    next_ip: AtomicUsize,
    tls: TlsConnector,
    /// If set, the handshake must negotiate this ALPN protocol, else the IP
    /// counts as failed.
    alpn: Option<&'static [u8]>,
}

impl Bootstrap {
    /// `ips` must not be empty (callers check).
    pub(crate) fn new(
        server_name: ServerName<'static>,
        port: u16,
        ips: Vec<IpAddr>,
        tls: TlsConnector,
        alpn: Option<&'static [u8]>,
    ) -> Bootstrap {
        Bootstrap {
            server_name,
            port,
            ips,
            next_ip: AtomicUsize::new(0),
            tls,
            alpn,
        }
    }

    pub(crate) fn ips(&self) -> &[IpAddr] {
        &self.ips
    }

    /// A TLS stream to the first bootstrap IP that completes TCP connect and
    /// the handshake within [`ATTEMPT_TIMEOUT`], starting at the last good IP.
    /// Cancel-safe: dropping the future mid-attempt keeps the rotation.
    pub(crate) async fn connect(&self) -> io::Result<TlsStream> {
        let n = self.ips.len();
        if n == 0 {
            return Err(io::Error::other("no bootstrap IPs"));
        }
        let start = self.next_ip.load(Ordering::Relaxed) % n;
        let mut last = io::Error::other("no bootstrap IP tried");
        for k in 0..n {
            let i = (start + k) % n;
            // Advance first: if this attempt is cancelled, the next connect
            // starts on the following address.
            self.next_ip.store((i + 1) % n, Ordering::Relaxed);
            let addr = SocketAddr::new(self.ips[i], self.port);
            match timeout(ATTEMPT_TIMEOUT, self.connect_one(addr)).await {
                Ok(Ok(stream)) => {
                    self.next_ip.store(i, Ordering::Relaxed);
                    return Ok(stream);
                }
                Ok(Err(e)) => {
                    tracing::debug!(%addr, error = %e, "bootstrap connect failed");
                    last = e;
                }
                Err(_) => {
                    tracing::debug!(%addr, "bootstrap connect timed out");
                    last = io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
                }
            }
        }
        Err(last)
    }

    async fn connect_one(&self, addr: SocketAddr) -> io::Result<TlsStream> {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let tls = self.tls.connect(self.server_name.clone(), tcp).await?;
        if let Some(alpn) = self.alpn
            && tls.get_ref().1.alpn_protocol() != Some(alpn)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "server did not negotiate h2",
            ));
        }
        Ok(tls)
    }
}

/// Test support: a listener whose accept queue is full and never drained, so
/// further TCP connects to it hang (SYNs are dropped) instead of failing.
#[cfg(test)]
pub(crate) struct Blackhole {
    _listener: tokio::net::TcpListener,
    _fillers: Vec<TcpStream>,
}

#[cfg(test)]
impl Blackhole {
    /// Saturate the backlog of `listener`, bound with backlog 0.
    async fn fill(listener: tokio::net::TcpListener) -> (Blackhole, SocketAddr) {
        let addr = listener.local_addr().unwrap();
        let mut fillers = Vec::new();
        loop {
            match timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
                Ok(Ok(s)) => fillers.push(s),
                _ => break,
            }
            assert!(fillers.len() < 64, "backlog never filled");
        }
        (
            Blackhole {
                _listener: listener,
                _fillers: fillers,
            },
            addr,
        )
    }
}

/// Test support: a listening socket on `ip:port` (port 0 picks one) with the
/// given accept backlog, and its port.
#[cfg(test)]
fn bind_listener(
    ip: IpAddr,
    port: u16,
    backlog: u32,
) -> io::Result<(tokio::net::TcpListener, u16)> {
    let socket = match ip {
        IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.bind(SocketAddr::new(ip, port))?;
    let listener = socket.listen(backlog)?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}

/// Attempts at finding a port free on both addresses of a pair.
#[cfg(test)]
const PAIR_ATTEMPTS: usize = 64;

/// Test support: two sockets on one port. `bind_first` picks a port (normally
/// by binding port 0) and `bind_second` takes the same port on another
/// address. Another test or process may already hold that port on the second
/// address, so a pair that fails with `AddrInUse` is released (dropping the
/// first socket) and tried again on a fresh port, at most [`PAIR_ATTEMPTS`]
/// times. Any other error, or running out of attempts, fails the test. Both
/// sockets are held from the moment they are bound.
#[cfg(test)]
pub(crate) fn same_port_pair<A, B>(
    mut bind_first: impl FnMut() -> io::Result<(A, u16)>,
    mut bind_second: impl FnMut(u16) -> io::Result<B>,
) -> (A, B, u16) {
    for _ in 0..PAIR_ATTEMPTS {
        let (first, port) = match bind_first() {
            Ok(x) => x,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("binding the first address of a pair: {e}"),
        };
        match bind_second(port) {
            Ok(second) => return (first, second, port),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("binding the second address of a pair on port {port}: {e}"),
        }
    }
    panic!("no port was free on both addresses after {PAIR_ATTEMPTS} attempts");
}

/// Test support: a live listener on `127.0.0.1` and a [`Blackhole`] on `dead`,
/// both on one port, reserved together (see [`same_port_pair`]).
#[cfg(test)]
pub(crate) async fn listener_beside_blackhole(
    dead: IpAddr,
) -> (tokio::net::TcpListener, Blackhole) {
    let (live, hole, _) = same_port_pair(
        || bind_listener(std::net::Ipv4Addr::LOCALHOST.into(), 0, 1024),
        |port| bind_listener(dead, port, 0).map(|(l, _)| l),
    );
    (live, Blackhole::fill(hole).await.0)
}

/// Test support: a live listener on `127.0.0.1` and, on `refused`, the same
/// port bound but not listening, reserved together (see [`same_port_pair`]).
/// Connects to `refused:port` are refused at once, as when nothing is there,
/// and no other socket can take that address and port meanwhile: the
/// reservation does not set `SO_REUSEADDR`, so every other bind fails.
#[cfg(test)]
pub(crate) fn listener_beside_refuser(
    refused: IpAddr,
) -> (tokio::net::TcpListener, tokio::net::TcpSocket) {
    let (live, reserved, _) = same_port_pair(
        || bind_listener(std::net::Ipv4Addr::LOCALHOST.into(), 0, 1024),
        |port| {
            let socket = match refused {
                IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
                IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
            };
            socket.bind(SocketAddr::new(refused, port))?;
            Ok(socket)
        },
    );
    (live, reserved)
}

#[cfg(test)]
mod pair_tests {
    use super::*;

    /// Only `AddrInUse` is retried, on a fresh port each time, and the pair
    /// returned keeps both sockets.
    #[test]
    fn same_port_pair_retries_only_addr_in_use_on_a_fresh_port() {
        let mut next_port = 1000u16;
        let mut released = Vec::new();
        let mut busy = 2;
        let (first, second, port) = same_port_pair(
            || {
                next_port += 1;
                Ok((next_port, next_port))
            },
            |port| {
                if busy > 0 {
                    busy -= 1;
                    released.push(port);
                    return Err(io::Error::from(io::ErrorKind::AddrInUse));
                }
                Ok(port)
            },
        );
        assert_eq!((first, second, port), (1003, 1003, 1003));
        assert_eq!(released, [1001, 1002], "each retry used a fresh port");
    }

    #[test]
    #[should_panic(expected = "binding the second address of a pair on port 7")]
    fn same_port_pair_fails_on_any_other_error() {
        same_port_pair(
            || Ok(((), 7)),
            |_| Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied)),
        );
    }

    #[test]
    #[should_panic(expected = "no port was free on both addresses after 64 attempts")]
    fn same_port_pair_gives_up_after_bounded_attempts() {
        same_port_pair(
            || Ok(((), 7)),
            |_| Err::<(), _>(io::Error::from(io::ErrorKind::AddrInUse)),
        );
    }

    /// The reserved address refuses connects at once, and holds its port
    /// against any other bind, `SO_REUSEADDR` or not.
    #[tokio::test]
    async fn listener_beside_refuser_refuses_and_holds_the_port() {
        let refused: IpAddr = std::net::Ipv4Addr::new(127, 0, 0, 2).into();
        for _ in 0..8 {
            let (live, reserved) = listener_beside_refuser(refused);
            let port = live.local_addr().unwrap().port();
            let at = SocketAddr::new(refused, port);
            assert_eq!(reserved.local_addr().unwrap(), at);
            let err = timeout(Duration::from_secs(1), TcpStream::connect(at))
                .await
                .expect("a refused connect fails at once, it does not hang")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err}");
            let other = tokio::net::TcpSocket::new_v4().unwrap();
            other.set_reuseaddr(true).unwrap();
            assert_eq!(other.bind(at).unwrap_err().kind(), io::ErrorKind::AddrInUse);
            assert_eq!(
                tokio::net::TcpListener::bind(at).await.unwrap_err().kind(),
                io::ErrorKind::AddrInUse
            );
        }
    }

    /// The real pair holds one port on both addresses at once.
    #[tokio::test]
    async fn listener_beside_blackhole_binds_both_addresses_on_one_port() {
        let dead: IpAddr = std::net::Ipv4Addr::new(127, 0, 0, 2).into();
        for _ in 0..8 {
            let (live, hole) = listener_beside_blackhole(dead).await;
            let port = live.local_addr().unwrap().port();
            assert_eq!(
                live.local_addr().unwrap(),
                SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port)
            );
            assert_eq!(
                hole._listener.local_addr().unwrap(),
                SocketAddr::new(dead, port)
            );
        }
    }
}
