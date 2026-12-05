//! UDP listener.
//!
//! # Reply address
//!
//! A UDP answer must come from the address the query was sent to (PRD
//! Listeners › Reply address): resolvers drop answers from any other
//! address. A socket bound to a specific address always sends from it. A
//! wildcard socket (`0.0.0.0`, `[::]`) would let the kernel pick the source
//! from the route back to the client, which on a host with several
//! addresses (VIPs, secondary or temporary IPv6 addresses, all of `127/8`)
//! is often a different one. So wildcard listeners enable `IP_PKTINFO` /
//! `IPV6_RECVPKTINFO`, learn each datagram's local address and receiving
//! interface from `recvmsg`, and pass it back as an `IP_PKTINFO` /
//! `IPV6_PKTINFO` control message on the reply's `sendmsg`.
//!
//! * IPv4: the reply's `ipi_spec_dst` is the received `ipi_spec_dst`, the
//!   local address the datagram arrived at (equal to the header destination
//!   for unicast; the interface's address for a broadcast). `ipi_ifindex` is
//!   0, so the reply is routed normally instead of being forced out of the
//!   receiving interface.
//! * IPv6: `ipi6_addr` is the header destination. `ipi6_ifindex` is the
//!   receiving interface only for a link-local destination, whose scope it
//!   names; otherwise 0, for the same reason as IPv4. A multicast
//!   destination cannot be a source, so its reply carries no control
//!   message and the kernel picks the source.
//! * IPv4-mapped addresses never occur: IPv6 sockets are `IPV6_V6ONLY` (see
//!   [`UdpListener::bind`]), so IPv4 clients reach the `0.0.0.0` socket.
//! * If the kernel refuses the source (the address was removed between
//!   receive and reply, or the query reached us for a non-local address),
//!   the reply is sent once more without it, from the kernel's choice.
//!
//! Every listener receives with `recvmsg` (wildcard listeners with a
//! control buffer), which reports `MSG_TRUNC`: a datagram larger than the
//! receive buffer is not a legitimate query and is dropped unanswered.
//! Specific-address listeners send with plain `send_to`.
//!
//! `recvmsg` and `sendmsg` are non-blocking `nix` calls run under the tokio
//! socket's readiness ([`UdpSocket::async_io`]): `EAGAIN` clears readiness
//! and the task waits for the next edge, exactly as `recv_from` /
//! `send_to` do internally.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

use nix::libc;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrIn, SockaddrIn6, SockaddrStorage,
    recvmsg, sendmsg, setsockopt, sockopt,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, watch};

use crate::pipeline::Pipeline;
use crate::wire::encode_udp;
use crate::{QueryContext, Transport};
use burrow_upstream::UDP_RECV_BUF;

/// Requested `SO_RCVBUF`. The kernel default (`net.core.rmem_default`, about
/// 208 KiB) holds only ~220 small queries, so a short stall drops traffic.
/// The kernel clamps the request to `net.core.rmem_max`.
const UDP_RCVBUF: usize = 4 * 1024 * 1024;

/// Below this effective size the listener warns that the buffer is too small.
const UDP_RCVBUF_WARN_BELOW: usize = 1024 * 1024;

/// A bound UDP listener socket.
#[derive(Debug)]
pub struct UdpListener {
    socket: Arc<UdpSocket>,
    /// Wildcard bind: receive with `recvmsg` and answer from the queried
    /// address (see the module docs).
    pktinfo: bool,
}

/// The source of a reply: the `IP_PKTINFO` / `IPV6_PKTINFO` control message
/// that makes the answer leave from the address the query arrived at.
#[derive(Clone, Copy)]
enum ReplySource {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

impl ReplySource {
    fn from_v4(rx: &libc::in_pktinfo) -> ReplySource {
        ReplySource::V4(libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: rx.ipi_spec_dst,
            ipi_addr: libc::in_addr { s_addr: 0 },
        })
    }

    fn from_v6(rx: &libc::in6_pktinfo) -> Option<ReplySource> {
        let dst = Ipv6Addr::from(rx.ipi6_addr.s6_addr);
        if dst.is_multicast() {
            return None;
        }
        let ipi6_ifindex = if dst.is_unicast_link_local() {
            rx.ipi6_ifindex
        } else {
            0
        };
        Some(ReplySource::V6(libc::in6_pktinfo {
            ipi6_addr: rx.ipi6_addr,
            ipi6_ifindex,
        }))
    }
}

/// Room for one `in6_pktinfo` control message (the larger of the two).
fn pktinfo_cmsg_buffer() -> Vec<u8> {
    nix::cmsg_space!(libc::in6_pktinfo)
}

/// One received datagram.
struct Received {
    len: usize,
    client: SocketAddr,
    /// Where to answer from (wildcard listeners only).
    source: Option<ReplySource>,
    /// The datagram was larger than the buffer (`MSG_TRUNC`): `len` bytes
    /// are only its start.
    truncated: bool,
}

/// One non-blocking `recvmsg`. With a `cmsg` buffer (wildcard listeners)
/// it also learns the reply source; without one it is a plain receive that,
/// unlike `recv_from`, reports truncation.
fn recv_datagram(fd: RawFd, buf: &mut [u8], cmsg: Option<&mut [u8]>) -> io::Result<Received> {
    let mut iov = [IoSliceMut::new(buf)];
    let msg = recvmsg::<SockaddrStorage>(fd, &mut iov, cmsg, MsgFlags::MSG_DONTWAIT)?;
    let client = msg
        .address
        .as_ref()
        .and_then(std_addr)
        .ok_or_else(|| io::Error::other("datagram without an IP source address"))?;
    let mut source = None;
    // A truncated control buffer (ENOBUFS) cannot happen with only pktinfo
    // enabled; if it does, the kernel picks the source.
    if let Ok(cmsgs) = msg.cmsgs() {
        for c in cmsgs {
            match c {
                ControlMessageOwned::Ipv4PacketInfo(i) => source = Some(ReplySource::from_v4(&i)),
                ControlMessageOwned::Ipv6PacketInfo(i) => source = ReplySource::from_v6(&i),
                _ => {}
            }
        }
    }
    Ok(Received {
        len: msg.bytes,
        client,
        source,
        truncated: msg.flags.contains(MsgFlags::MSG_TRUNC),
    })
}

/// One non-blocking `sendmsg` from `source` to `client`.
fn send_pktinfo(
    fd: RawFd,
    bytes: &[u8],
    client: SocketAddr,
    source: &ReplySource,
) -> io::Result<usize> {
    let iov = [IoSlice::new(bytes)];
    let flags = MsgFlags::MSG_DONTWAIT;
    let sent = match (client, source) {
        (SocketAddr::V4(c), ReplySource::V4(info)) => sendmsg(
            fd,
            &iov,
            &[ControlMessage::Ipv4PacketInfo(info)],
            flags,
            Some(&SockaddrIn::from(c)),
        ),
        (SocketAddr::V6(c), ReplySource::V6(info)) => sendmsg(
            fd,
            &iov,
            &[ControlMessage::Ipv6PacketInfo(info)],
            flags,
            Some(&SockaddrIn6::from(c)),
        ),
        // A family mismatch cannot come from one socket; send plainly.
        (SocketAddr::V4(c), _) => sendmsg(fd, &iov, &[], flags, Some(&SockaddrIn::from(c))),
        (SocketAddr::V6(c), _) => sendmsg(fd, &iov, &[], flags, Some(&SockaddrIn6::from(c))),
    };
    Ok(sent?)
}

/// Whether a failed pinned send should be retried once without a source.
///
/// These are the kernel's ways of saying "this source cannot be used": the
/// address was removed between receive and reply, or the datagram reached
/// us for a non-local address (TPROXY). IPv4 reports a non-local source as
/// `ENETUNREACH` (no route from it), IPv6 as `EINVAL`; `EADDRNOTAVAIL`
/// covers the address going away. For a genuinely unreachable client the
/// retry fails the same way, at the cost of one more syscall. Anything else
/// (`EAGAIN`, `EMSGSIZE`, `EPERM`, ...) would fail the same way without a
/// source, so it is not retried.
fn retry_unpinned(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::EADDRNOTAVAIL | libc::ENETUNREACH)
    )
}

fn std_addr(a: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = a.as_sockaddr_in() {
        return Some(SocketAddr::V4((*v4).into()));
    }
    a.as_sockaddr_in6().map(|v6| SocketAddr::V6((*v6).into()))
}

/// Send `bytes` to `client`, from `source` when the datagram was received
/// on a wildcard listener. If the kernel refuses that source (see
/// [`retry_unpinned`]), send once more and let the kernel pick the source:
/// an answer from another address may still be accepted, a dropped one
/// never is.
async fn send_reply(
    socket: &UdpSocket,
    bytes: &[u8],
    client: SocketAddr,
    source: Option<ReplySource>,
) -> io::Result<usize> {
    let Some(source) = source else {
        return socket.send_to(bytes, client).await;
    };
    let fd = socket.as_raw_fd();
    let pinned = socket
        .async_io(Interest::WRITABLE, || {
            send_pktinfo(fd, bytes, client, &source)
        })
        .await;
    match pinned {
        Err(e) if retry_unpinned(&e) => {
            tracing::debug!(
                %client,
                error = %e,
                "udp reply source could not be pinned to the queried address; \
                 sending from the kernel's choice"
            );
            socket.send_to(bytes, client).await
        }
        r => r,
    }
}

impl UdpListener {
    /// Bind `addr`. Must be called inside the data-plane runtime's context,
    /// because the socket registers with that runtime's I/O driver.
    ///
    /// IPv6 sockets are `IPV6_V6ONLY`, so `0.0.0.0:53` and `[::]:53` (the
    /// default `listen_udp`) can both be bound on Linux, and IPv4 clients
    /// never appear as IPv4-mapped IPv6 addresses.
    pub fn bind(addr: SocketAddr) -> io::Result<UdpListener> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.set_nonblocking(true)?;
        if let Err(e) = socket.set_recv_buffer_size(UDP_RCVBUF) {
            tracing::warn!(%addr, error = %e, "could not set UDP SO_RCVBUF");
        }
        let effective = socket.recv_buffer_size().unwrap_or(0);
        let pktinfo = addr.ip().is_unspecified();
        if pktinfo {
            if addr.is_ipv4() {
                setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
            } else {
                setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
            }
        }
        socket.bind(&addr.into())?;
        tracing::info!(%addr, requested = UDP_RCVBUF, effective, "udp listener bound");
        if effective < UDP_RCVBUF_WARN_BELOW {
            tracing::warn!(
                %addr,
                effective,
                wanted = UDP_RCVBUF,
                "UDP receive buffer is small and queries may be dropped during stalls; \
                 raise net.core.rmem_max (see deploy/sysctl.d/90-burrowdns.conf)"
            );
        }
        let socket = UdpSocket::from_std(socket.into())?;
        Ok(UdpListener {
            socket: Arc::new(socket),
            pktinfo,
        })
    }

    /// Receive one datagram: its length, the client, (on a wildcard
    /// listener) the address to answer from, and whether it was truncated.
    async fn recv(&self, buf: &mut [u8], cmsg: &mut [u8]) -> io::Result<Received> {
        let fd = self.socket.as_raw_fd();
        let pktinfo = self.pktinfo;
        self.socket
            .async_io(Interest::READABLE, || {
                let cmsg = pktinfo.then_some(&mut *cmsg);
                recv_datagram(fd, buf, cmsg)
            })
            .await
    }

    /// Effective `SO_RCVBUF` in bytes (the kernel reports double the request).
    pub fn recv_buffer_size(&self) -> io::Result<usize> {
        socket2::SockRef::from(&*self.socket).recv_buffer_size()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Receive loop. Each datagram is handled in its own task. A permit from
    /// `inflight` is taken *before* each receive, so a full server stops
    /// reading and the kernel's socket buffer absorbs (and eventually drops)
    /// the excess instead of tasks piling up without bound.
    ///
    /// Forwarding cannot fill `inflight`: the pipeline bounds queries waiting
    /// on upstreams with its own, smaller forwarding budget and answers the
    /// excess stale or SERVFAIL (see [`Pipeline`], *Admission*). So during an
    /// upstream outage this loop keeps reading, and local and cached answers
    /// keep flowing.
    pub(crate) async fn serve(
        self,
        pipeline: Arc<Pipeline>,
        inflight: Arc<Semaphore>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let local = self.socket.local_addr().ok();
        let mut buf = vec![0u8; UDP_RECV_BUF];
        let mut cmsg = pktinfo_cmsg_buffer();
        loop {
            let permit = tokio::select! {
                p = inflight.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break, // semaphore closed
                },
                _ = shutdown.wait_for(|stop| *stop) => break,
            };
            let Received {
                len: n,
                client,
                source,
                truncated,
            } = tokio::select! {
                r = self.recv(&mut buf, &mut cmsg) => match r {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::debug!(listener = ?local, error = %e, "udp recv error");
                        continue;
                    }
                },
                _ = shutdown.wait_for(|stop| *stop) => break,
            };
            if truncated {
                // Larger than any legitimate DNS query over UDP; answering
                // its start would answer a message the client never sent.
                tracing::debug!(
                    listener = ?local,
                    %client,
                    buffer = buf.len(),
                    "udp datagram larger than the receive buffer dropped"
                );
                continue;
            }
            let ctx = QueryContext::new(client, Transport::Udp);
            let datagram = buf[..n].to_vec();
            let socket = self.socket.clone();
            let pipeline = pipeline.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let Some(reply) = pipeline.handle_wire(&ctx, &datagram).await else {
                    return;
                };
                let Some(bytes) = encode_udp(&reply.response, reply.client_payload) else {
                    return;
                };
                if let Err(e) = send_reply(&socket, &bytes, client, source).await {
                    tracing::debug!(%client, error = %e, "udp send failed");
                }
            });
        }
        tracing::debug!(listener = ?local, "udp listener stopped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `BURROW_TEST_NO_IPV6=1` lets tests that need IPv6 skip on a host
    /// without it (PRD Layout › CI). Without it, missing IPv6 is a failure.
    fn ipv6_or_skip<T>(what: &str, r: io::Result<T>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(e) if std::env::var("BURROW_TEST_NO_IPV6").as_deref() == Ok("1") => {
                eprintln!("skipped by request (BURROW_TEST_NO_IPV6=1): {what}: {e}");
                None
            }
            Err(e) => panic!(
                "{what} failed: {e}. This test needs IPv6; \
                 set BURROW_TEST_NO_IPV6=1 to skip it on a host without IPv6"
            ),
        }
    }

    /// The default `listen_udp` is `0.0.0.0:53` plus `[::]:53`. Without
    /// `IPV6_V6ONLY` the second bind fails with EADDRINUSE on Linux.
    #[tokio::test]
    async fn ipv4_and_ipv6_wildcards_share_a_port() {
        let Some(v6) = ipv6_or_skip(
            "binding [::]:0",
            UdpListener::bind("[::]:0".parse().unwrap()),
        ) else {
            return;
        };
        let port = v6.local_addr().unwrap().port();
        let v4 = UdpListener::bind(SocketAddr::from(([0, 0, 0, 0], port)));
        assert!(v4.is_ok(), "{:?}", v4.err());
    }

    /// Echo one datagram through `listener` the way `serve` does (`recv`,
    /// then `send_reply` with the learned source) and return where the
    /// client saw the reply come from, plus the learned source.
    async fn echo_via(
        listener: &UdpListener,
        client: &UdpSocket,
        target: SocketAddr,
    ) -> (SocketAddr, Option<ReplySource>) {
        client.send_to(b"ping", target).await.unwrap();
        let mut buf = [0u8; 64];
        let mut cmsg = pktinfo_cmsg_buffer();
        let Received {
            len: n,
            client: from,
            source,
            truncated,
        } = listener.recv(&mut buf, &mut cmsg).await.unwrap();
        assert!(!truncated);
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from, client.local_addr().unwrap());
        send_reply(&listener.socket, &buf[..n], from, source)
            .await
            .unwrap();
        let (n, replied_from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("reply")
        .unwrap();
        assert_eq!(&buf[..n], b"ping");
        (replied_from, source)
    }

    /// IPv4 wildcard: the learned source is the queried address with no
    /// interface pinning, and the reply leaves from it.
    #[tokio::test]
    async fn ipv4_wildcard_replies_from_the_queried_address() {
        let l = UdpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))).unwrap();
        assert!(l.pktinfo);
        let port = l.local_addr().unwrap().port();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocketAddr::from(([127, 0, 0, 3], port));
        let (from, source) = echo_via(&l, &client, target).await;
        assert_eq!(from, target);
        let Some(ReplySource::V4(info)) = source else {
            panic!("no IPv4 pktinfo learned");
        };
        assert_eq!(
            std::net::Ipv4Addr::from(u32::from_be(info.ipi_spec_dst.s_addr)),
            std::net::Ipv4Addr::new(127, 0, 0, 3)
        );
        assert_eq!(info.ipi_ifindex, 0);
    }

    /// A specific-address listener learns no reply source and sends plainly.
    #[tokio::test]
    async fn specific_address_listener_uses_plain_io() {
        let l = UdpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        assert!(!l.pktinfo);
        let target = l.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (from, source) = echo_via(&l, &client, target).await;
        assert_eq!(from, target);
        assert!(source.is_none());
    }

    /// IPv6 wildcard over `::1`. Only one IPv6 loopback address exists and
    /// adding another needs root, so this proves the `IPV6_PKTINFO` path
    /// works end to end rather than that it changes the source.
    #[tokio::test]
    async fn ipv6_wildcard_replies_from_the_queried_address() {
        let Some(l) = ipv6_or_skip(
            "binding [::]:0",
            UdpListener::bind("[::]:0".parse().unwrap()),
        ) else {
            return;
        };
        assert!(l.pktinfo);
        let port = l.local_addr().unwrap().port();
        let Some(client) = ipv6_or_skip("binding [::1]:0", UdpSocket::bind("[::1]:0").await) else {
            return;
        };
        let target: SocketAddr = format!("[::1]:{port}").parse().unwrap();
        let (from, source) = echo_via(&l, &client, target).await;
        assert_eq!(from, target);
        let Some(ReplySource::V6(info)) = source else {
            panic!("no IPv6 pktinfo learned");
        };
        assert_eq!(Ipv6Addr::from(info.ipi6_addr.s6_addr), Ipv6Addr::LOCALHOST);
        assert_eq!(info.ipi6_ifindex, 0, "only link-local pins the interface");
    }

    /// IPv6 interface pinning: kept for a link-local destination (it names
    /// the scope), dropped otherwise; a multicast destination gives no source.
    #[test]
    fn ipv6_reply_source_rules() {
        let rx = |addr: Ipv6Addr| libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: addr.octets(),
            },
            ipi6_ifindex: 7,
        };
        let ifindex = |a: &str| match ReplySource::from_v6(&rx(a.parse().unwrap())) {
            Some(ReplySource::V6(i)) => Some(i.ipi6_ifindex),
            _ => None,
        };
        assert_eq!(ifindex("fe80::1"), Some(7));
        assert_eq!(ifindex("2001:db8::53"), Some(0));
        assert_eq!(ifindex("fd00::53"), Some(0));
        assert_eq!(ifindex("ff02::fb"), None);
    }

    /// Only "this source cannot be used" errors fall back to an unpinned
    /// send; anything else would fail the same way without a source.
    #[test]
    fn pinned_send_failure_decides_retry() {
        let errno = |e: i32| io::Error::from_raw_os_error(e);
        assert!(retry_unpinned(&errno(libc::EINVAL)));
        assert!(retry_unpinned(&errno(libc::EADDRNOTAVAIL)));
        // IPv4's answer to a non-local source (see the fallback test).
        assert!(retry_unpinned(&errno(libc::ENETUNREACH)));
        assert!(!retry_unpinned(&errno(libc::EAGAIN)));
        assert!(!retry_unpinned(&errno(libc::EHOSTUNREACH)));
        assert!(!retry_unpinned(&errno(libc::EMSGSIZE)));
        assert!(!retry_unpinned(&errno(libc::EPERM)));
        assert!(!retry_unpinned(&io::Error::other("not an errno")));
    }

    /// A source the kernel refuses (here an address this host does not
    /// have, as after the address was removed or a TPROXY'd destination)
    /// still gets the answer out, from the kernel's choice of source.
    #[tokio::test]
    async fn unusable_source_falls_back_to_the_kernel_choice() {
        let l = UdpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))).unwrap();
        let port = l.local_addr().unwrap().port();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = client.local_addr().unwrap();
        let foreign = ReplySource::V4(libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from(std::net::Ipv4Addr::new(192, 0, 2, 1)).to_be(),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        });
        send_reply(&l.socket, b"pong", to, Some(foreign))
            .await
            .expect("falls back to an unpinned send");
        let mut buf = [0u8; 16];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("reply")
        .unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(from, SocketAddr::from(([127, 0, 0, 1], port)));

        // The kernel's answer to a pinned send from a foreign address is
        // one the fallback covers (IPv4: ENETUNREACH).
        let pinned = send_pktinfo(l.socket.as_raw_fd(), b"x", to, &foreign).unwrap_err();
        assert!(retry_unpinned(&pinned), "pinned send failed with {pinned}");
    }

    /// The same over IPv6 (`::1` to `::1`, pinned to a documentation
    /// address this host does not have; IPv6 answers EINVAL).
    #[tokio::test]
    async fn unusable_ipv6_source_falls_back_to_the_kernel_choice() {
        let Some(l) = ipv6_or_skip(
            "binding [::]:0",
            UdpListener::bind("[::]:0".parse().unwrap()),
        ) else {
            return;
        };
        let port = l.local_addr().unwrap().port();
        let Some(client) = ipv6_or_skip("binding [::1]:0", UdpSocket::bind("[::1]:0").await) else {
            return;
        };
        let to = client.local_addr().unwrap();
        let foreign = ReplySource::V6(libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
            },
            ipi6_ifindex: 0,
        });
        send_reply(&l.socket, b"pong", to, Some(foreign))
            .await
            .expect("falls back to an unpinned send");
        let mut buf = [0u8; 16];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("reply")
        .unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(from, format!("[::1]:{port}").parse().unwrap());

        let pinned = send_pktinfo(l.socket.as_raw_fd(), b"x", to, &foreign).unwrap_err();
        assert!(retry_unpinned(&pinned), "pinned send failed with {pinned}");
    }

    /// A full server on `listen` answering `t.lan` locally.
    fn serve_locally(listen: SocketAddr) -> (crate::Server, SocketAddr) {
        let config = burrow_config::Config::from_toml_str(&format!(
            r#"
[server]
listen_udp = ["{listen}"]
allow_clients = ["127.0.0.0/8"]

[upstreams.default]
servers = [{{ url = "udp://127.0.0.1:9" }}]

[[local.records]]
name = "t.lan"
type = "A"
value = "10.0.0.1"
"#
        ))
        .unwrap();
        let (sink, _events) = crate::event_channel(64);
        let snapshot =
            crate::Snapshot::from_config(&config, std::time::Duration::from_millis(300)).unwrap();
        let cache = Arc::new(burrow_cache::Cache::new(&crate::cache_config(
            &config.cache,
        )));
        let pipeline = Arc::new(Pipeline::new(snapshot, cache, sink));
        let server = crate::Server::new(pipeline, 64);
        let listener = UdpListener::bind(listen).unwrap();
        let addr = listener.local_addr().unwrap();
        server.spawn_udp(listener);
        (server, addr)
    }

    fn local_query(id: u16) -> Vec<u8> {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};
        let mut m = Message::new(id, MessageType::Query, OpCode::Query);
        m.add_query(Query::query(
            Name::from_ascii("t.lan.").unwrap(),
            RecordType::A,
        ));
        m.to_vec().unwrap()
    }

    /// A datagram larger than the receive buffer arrives truncated; it is
    /// not a legitimate query, so it is dropped unanswered, and the next
    /// query is answered as usual. Checked on both receive paths.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_datagram_is_dropped_unanswered() {
        for listen in ["0.0.0.0:0", "127.0.0.1:0"] {
            let (_server, addr) = serve_locally(listen.parse().unwrap());
            let target = SocketAddr::from(([127, 0, 0, 1], addr.port()));
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            // A well-formed query for a local name, padded past the buffer:
            // its first UDP_RECV_BUF bytes alone would be answered.
            let mut big = local_query(1);
            big.resize(UDP_RECV_BUF + 512, 0);
            client.send_to(&big, target).await.unwrap();
            client.send_to(&local_query(2), target).await.unwrap();

            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.recv(&mut buf))
                .await
                .expect("the normal query is answered")
                .unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            assert_eq!(id, 2, "{listen}: the oversized datagram was answered");
            assert!(n > 12);
            let extra =
                tokio::time::timeout(std::time::Duration::from_millis(300), client.recv(&mut buf))
                    .await;
            assert!(extra.is_err(), "{listen}: a second reply arrived");
        }
    }

    /// The 4 MiB `SO_RCVBUF` request must reach the kernel: the effective
    /// size is at least the default, and at least the request clamped to
    /// `net.core.rmem_max` when that is readable.
    #[tokio::test]
    async fn receive_buffer_is_requested() {
        let l = UdpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let got = l.recv_buffer_size().unwrap();
        let max: Option<usize> = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .ok()
            .and_then(|s| s.trim().parse().ok());
        let default: usize = std::fs::read_to_string("/proc/sys/net/core/rmem_default")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        // Linux doubles the value to account for bookkeeping overhead.
        let want = max.map_or(default, |m| m.min(UDP_RCVBUF) * 2);
        assert!(
            got >= want.max(default),
            "effective {got}, expected >= {want}"
        );
    }
}
