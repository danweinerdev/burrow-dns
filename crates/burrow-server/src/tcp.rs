//! TCP listener (RFC 1035 § 4.2.2 framing, RFC 7766 pipelining). DoT reuses
//! the framing and the per-connection reader and writer after its handshake.
//!
//! Each connection has one reader (this task) and one writer task fed by a
//! bounded channel. Every complete frame is handled in its own task, and its
//! response goes to the writer as soon as it is ready, so responses may be
//! out of order (RFC 7766 § 6.2.1.1).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::pipeline::Pipeline;
use crate::wire::encode_tcp;
use crate::{QueryContext, Transport};

/// A connection with no query in flight and no data received for this long
/// is closed. Not configurable; tests override it with
/// [`Server::with_tcp_idle_timeout`](crate::Server::with_tcp_idle_timeout).
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Once the first byte of a frame arrives, the whole frame must arrive within
/// this long or the connection is closed, so a client cannot hold a
/// connection slot by trickling bytes. Not configurable; tests override it with
/// [`Server::with_tcp_frame_timeout`](crate::Server::with_tcp_frame_timeout).
pub const DEFAULT_TCP_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Most concurrent connections per listener. Further connections wait for a
/// free slot (mostly in the kernel's accept backlog) before they are served.
/// Each connection costs one file descriptor, so this, with the forwarding
/// budget for upstream sockets, bounds the server's descriptors.
pub const MAX_TCP_CONNECTIONS: usize = 256;

/// Most concurrent connections one client address may hold on one listener
/// (PRD § Performance, Fixed limits). IPv4 and IPv6 clients count per full
/// address, IPv4-mapped IPv6 peers as their IPv4 address; the local host's own
/// loopback addresses (`127.0.0.1`, `::1`) are exempt, so a same-host reverse
/// proxy is never disconnected. Excess connections are closed at accept,
/// before any handshake.
pub const MAX_CONNECTIONS_PER_CLIENT: usize = 32;

/// Most queries in flight on one connection. At the limit the reader stops
/// reading, and TCP flow control pushes back on the client.
pub const MAX_CONN_INFLIGHT: usize = 32;

/// A single response write that takes longer than this closes the connection,
/// so a client that never reads cannot pin queries and permits. Not
/// configurable; tests override it with
/// [`Server::with_tcp_write_timeout`](crate::Server::with_tcp_write_timeout).
pub const DEFAULT_TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Listen backlog.
const BACKLOG: i32 = 1024;

/// The key that `ip`'s connections share for the per-client cap, or `None`
/// when the address is exempt. The local host's own loopback addresses
/// (`127.0.0.1`, `::1`) have no limit; every other IPv4 or IPv6 address is its
/// own key (IPv4-mapped IPv6 addresses key as their IPv4 address).
fn client_key(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4 == Ipv4Addr::LOCALHOST => None,
        IpAddr::V6(v6) if v6 == Ipv6Addr::LOCALHOST => None,
        ip => Some(ip),
    }
}

/// Concurrent connections per client key on one listener. A [`ClientSlot`]
/// is released when the connection's task ends, panic included.
#[derive(Debug)]
struct ClientSlots {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl ClientSlots {
    fn new() -> ClientSlots {
        ClientSlots {
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Reserve a slot for `key`, or `None` when it already holds
    /// [`MAX_CONNECTIONS_PER_CLIENT`].
    fn try_acquire(self: &Arc<Self>, key: IpAddr) -> Option<ClientSlot> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let n = counts.entry(key).or_insert(0);
        if *n >= MAX_CONNECTIONS_PER_CLIENT {
            return None;
        }
        *n += 1;
        Some(ClientSlot {
            slots: Arc::clone(self),
            key,
        })
    }
}

/// One reserved per-client connection slot; released on drop.
struct ClientSlot {
    slots: Arc<ClientSlots>,
    key: IpAddr,
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut counts = self.slots.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = counts.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// A bound TCP listener socket.
#[derive(Debug)]
pub struct TcpListener {
    listener: TokioTcpListener,
}

impl TcpListener {
    /// Bind `addr`. Must be called inside the data-plane runtime's context.
    /// IPv6 sockets are `IPV6_V6ONLY`, as for UDP.
    pub fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        if addr.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        socket.listen(BACKLOG)?;
        Ok(TcpListener {
            listener: TokioTcpListener::from_std(socket.into())?,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) async fn serve(
        self,
        pipeline: Arc<Pipeline>,
        inflight: Arc<Semaphore>,
        shutdown: watch::Receiver<bool>,
        timeouts: ConnTimeouts,
    ) {
        let rx = shutdown.clone();
        let acl = Arc::clone(&pipeline);
        self.accept_loop("tcp", Transport::Tcp, acl, shutdown, move |stream, peer| {
            serve_conn(
                stream,
                peer,
                Transport::Tcp,
                pipeline.clone(),
                inflight.clone(),
                rx.clone(),
                timeouts,
            )
        })
        .await;
    }

    /// Accept connections until shutdown, at most [`MAX_TCP_CONNECTIONS`] at
    /// once, and run `on_conn` for each in its own task. A peer outside the
    /// client ACL is counted as one refused query and closed before any
    /// handshake, and so is a connection beyond
    /// [`MAX_CONNECTIONS_PER_CLIENT`] for one client key. `on_conn` is called
    /// on the accept loop, so it must only build the future; any slow work
    /// (a TLS handshake) belongs inside the future.
    pub(crate) async fn accept_loop<F, Fut>(
        self,
        kind: &'static str,
        transport: Transport,
        pipeline: Arc<Pipeline>,
        mut shutdown: watch::Receiver<bool>,
        mut on_conn: F,
    ) where
        F: FnMut(TcpStream, SocketAddr) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let local = self.listener.local_addr().ok();
        let conns = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
        let clients = Arc::new(ClientSlots::new());
        loop {
            let (stream, peer) = tokio::select! {
                r = self.listener.accept() => match r {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::debug!(listener = ?local, error = %e, "{kind} accept error");
                        // e.g. EMFILE: avoid a hot loop.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                _ = stopped(&mut shutdown) => break,
            };
            // A client outside the ACL is closed at accept, before any TLS
            // handshake, request or connection permit, and counted as one
            // refused query (PRD § Listeners, Client ACL). The warning is
            // rate limited per address.
            if !pipeline.client_allowed(peer.ip()) {
                pipeline.refuse(&QueryContext::new(peer, transport), || None);
                drop(stream);
                continue;
            }
            // At most MAX_CONNECTIONS_PER_CLIENT connections per client
            // address; loopback is exempt. An over-limit connection is counted
            // in `conn_limited` and closed; its warning is rate limited per
            // address. The slot lives as long as the connection's task.
            let slot = match client_key(peer.ip()) {
                None => None,
                Some(key) => match clients.try_acquire(key) {
                    Some(slot) => Some(slot),
                    None => {
                        pipeline.note_conn_limited();
                        pipeline.warn_conn_limited(key);
                        drop(stream);
                        continue;
                    }
                },
            };
            let permit = tokio::select! {
                p = conns.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break,
                },
                _ = stopped(&mut shutdown) => break,
            };
            let _ = stream.set_nodelay(true);
            let conn = on_conn(stream, peer);
            tokio::spawn(async move {
                let _permit = permit;
                let _slot = slot;
                conn.await;
            });
        }
        tracing::debug!(listener = ?local, "{kind} listener stopped");
    }
}

/// Take the next complete frame off the front of `buf`. `Err` means a
/// zero-length frame, which is a framing violation.
fn next_frame(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ()> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if len == 0 {
        return Err(());
    }
    if buf.len() < 2 + len {
        return Ok(None);
    }
    let frame = buf[2..2 + len].to_vec();
    buf.drain(..2 + len);
    Ok(Some(frame))
}

/// The per-connection deadlines of TCP and DoT.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnTimeouts {
    /// No query in flight and nothing received (see [`DEFAULT_TCP_IDLE_TIMEOUT`]).
    pub idle: Duration,
    /// A started frame must be complete (see [`DEFAULT_TCP_FRAME_TIMEOUT`]).
    pub frame: Duration,
    /// One response write (see [`DEFAULT_TCP_WRITE_TIMEOUT`]).
    pub write: Duration,
}

impl Default for ConnTimeouts {
    fn default() -> ConnTimeouts {
        ConnTimeouts {
            idle: DEFAULT_TCP_IDLE_TIMEOUT,
            frame: DEFAULT_TCP_FRAME_TIMEOUT,
            write: DEFAULT_TCP_WRITE_TIMEOUT,
        }
    }
}

/// Serve one framed DNS stream: plain TCP, or DoT after the TLS handshake.
pub(crate) async fn serve_conn<S>(
    stream: S,
    client: SocketAddr,
    transport: Transport,
    pipeline: Arc<Pipeline>,
    inflight: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
    timeouts: ConnTimeouts,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let ConnTimeouts {
        idle,
        frame: frame_timeout,
        write: write_timeout,
    } = timeouts;
    let (mut rd, wr) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel::<Vec<u8>>(MAX_CONN_INFLIGHT);
    let mut writer: JoinHandle<()> = tokio::spawn(write_loop(wr, rx, write_timeout));
    let mut writer_done = false;
    let slots = Arc::new(Semaphore::new(MAX_CONN_INFLIGHT));
    let mut buf: Vec<u8> = Vec::with_capacity(512);

    // When the frame being received must be complete; `None` while `buf` is
    // empty.
    let mut frame_deadline: Option<tokio::time::Instant> = None;

    'conn: loop {
        // Dispatch every complete frame already buffered.
        let mut dispatched = false;
        loop {
            let frame = match next_frame(&mut buf) {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(()) => {
                    tracing::debug!(%client, %transport, "zero-length frame; closing");
                    break 'conn;
                }
            };
            // Backpressure: no new frame is dispatched, and so none is read,
            // until both the connection and the server have a free slot.
            let slot = tokio::select! {
                p = slots.clone().acquire_owned() => p.expect("never closed"),
                _ = stopped(&mut shutdown) => break 'conn,
            };
            let permit = tokio::select! {
                p = inflight.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break 'conn,
                },
                _ = stopped(&mut shutdown) => break 'conn,
            };
            dispatched = true;
            let ctx = QueryContext::new(client, transport);
            let pipeline = pipeline.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let _slot = slot;
                // The server-wide permit covers computing the answer, not
                // handing it to this connection's writer: a client that stops
                // reading must not pin permits the other connections and
                // listeners need. The slot, the writer queue and the write
                // timeout bound this connection instead.
                let reply = {
                    let _permit = permit;
                    pipeline.handle_wire(&ctx, &frame).await
                };
                let Some(reply) = reply else {
                    return;
                };
                let Some(bytes) = encode_tcp(&reply.response) else {
                    return;
                };
                let _ = tx.send(bytes).await;
            });
        }

        // `buf` now holds at most a partial frame. Its clock starts at the
        // first byte and restarts for each frame that follows a dispatched one.
        if buf.is_empty() {
            frame_deadline = None;
        } else if dispatched || frame_deadline.is_none() {
            frame_deadline = Some(tokio::time::Instant::now() + frame_timeout);
        }
        let wait = match frame_deadline {
            Some(d) => idle.min(d.saturating_duration_since(tokio::time::Instant::now())),
            None => idle,
        };

        tokio::select! {
            r = tokio::time::timeout(wait, rd.read_buf(&mut buf)) => match r {
                Ok(Ok(0)) => {
                    if !buf.is_empty() {
                        tracing::debug!(%client, %transport, "truncated frame; closing");
                    }
                    break; // EOF; in-flight replies are still written below
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    tracing::debug!(%client, %transport, error = %e, "read error");
                    break;
                }
                Err(_) => {
                    if frame_deadline.is_some_and(|d| d <= tokio::time::Instant::now()) {
                        tracing::debug!(%client, %transport, "frame incomplete; closing");
                        break;
                    }
                    if slots.available_permits() == MAX_CONN_INFLIGHT {
                        tracing::debug!(%client, %transport, "idle; closing");
                        break;
                    }
                }
            },
            _ = &mut writer => {
                // Peer stopped accepting responses; the writer has finished
                // and its handle must not be polled again.
                writer_done = true;
                break;
            }
            _ = stopped(&mut shutdown) => break,
        }
    }

    // The writer ends once every in-flight task has dropped its sender and
    // the queue is flushed; then the socket closes.
    drop(tx);
    if !writer_done {
        let _ = writer.await;
    }
}

/// Write each queued response with its 2-byte length prefix, each write
/// bounded by `timeout`. A failed or timed-out write ends the loop, which
/// drops the queue and closes the connection.
async fn write_loop<W: AsyncWrite>(wr: W, mut rx: mpsc::Receiver<Vec<u8>>, timeout: Duration) {
    tokio::pin!(wr);
    while let Some(msg) = rx.recv().await {
        let Some(out) = frame(&msg) else {
            // `encode_tcp` never yields such a message; drop it rather than
            // send a corrupt length prefix.
            tracing::warn!(
                len = msg.len(),
                "response too long for a TCP frame; dropped"
            );
            continue;
        };
        match tokio::time::timeout(timeout, wr.write_all(&out)).await {
            Ok(Ok(())) => {}
            _ => return,
        }
    }
    let _ = wr.shutdown().await;
}

/// `msg` behind its 2-byte length prefix, or `None` if it is longer than a
/// frame can carry.
fn frame(msg: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(msg.len()).ok()?;
    let mut out = Vec::with_capacity(2 + msg.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(msg);
    Some(out)
}

/// Resolves once shutdown is signalled. Returns `()` so no `watch::Ref` (not
/// `Send`) is held across an await in the callers.
pub(crate) async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|stop| *stop).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_prefixes_length_and_rejects_oversize() {
        assert_eq!(frame(&[7, 8, 9]), Some(vec![0, 3, 7, 8, 9]));
        let max = vec![0u8; usize::from(u16::MAX)];
        assert_eq!(frame(&max).map(|f| f[..2].to_vec()), Some(vec![0xff, 0xff]));
        assert_eq!(frame(&vec![0u8; usize::from(u16::MAX) + 1]), None);
    }

    #[tokio::test]
    async fn write_loop_skips_oversize_and_writes_the_rest() {
        let (wr, mut peer) = tokio::io::duplex(1024);
        let (tx, rx) = mpsc::channel(4);
        tx.send(vec![0u8; usize::from(u16::MAX) + 1]).await.unwrap();
        tx.send(vec![1, 2]).await.unwrap();
        drop(tx);
        write_loop(wr, rx, Duration::from_secs(5)).await;
        let mut got = Vec::new();
        peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, vec![0, 2, 1, 2]);
    }

    #[tokio::test]
    async fn write_loop_gives_up_on_a_peer_that_never_reads() {
        // The peer's buffer holds 16 bytes and is never drained, so the
        // write can only end by the injected timeout.
        let (wr, _peer) = tokio::io::duplex(16);
        let (tx, rx) = mpsc::channel(4);
        tx.send(vec![0u8; 512]).await.unwrap();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(5),
            write_loop(wr, rx, Duration::from_millis(50)),
        )
        .await
        .expect("write_loop ends at its write timeout");
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(tx);
    }

    #[test]
    fn client_key_uses_the_full_address_and_exempts_localhost_loopback() {
        let key = |s: &str| client_key(s.parse().unwrap());
        // Every IPv6 address is its own key, even inside one /64...
        assert_ne!(key("2001:db8:1:2:aaaa::1"), key("2001:db8:1:2:ffff::9"));
        assert_eq!(
            key("2001:db8:1:2:aaaa::1"),
            Some("2001:db8:1:2:aaaa::1".parse().unwrap())
        );
        // ...so link-local clients on different interfaces are not merged.
        assert_ne!(key("fe80::1"), key("fe80::2"));
        // IPv4-mapped addresses are keyed as their IPv4 address.
        assert_eq!(key("::ffff:10.0.0.1"), Some("10.0.0.1".parse().unwrap()));
        // The local host's loopback addresses are exempt.
        assert_eq!(key("127.0.0.1"), None);
        assert_eq!(key("::1"), None);
        assert_eq!(key("::ffff:127.0.0.1"), None);
        // Any other address, including another 127/8 address, is capped.
        assert_eq!(key("127.0.0.2"), Some("127.0.0.2".parse().unwrap()));
    }

    #[test]
    fn client_slots_admit_32_and_release_on_drop() {
        let slots = Arc::new(ClientSlots::new());
        let addr: IpAddr = "127.0.0.2".parse().unwrap();
        let mut held: Vec<ClientSlot> = (0..MAX_CONNECTIONS_PER_CLIENT)
            .map(|_| slots.try_acquire(addr).expect("within the limit"))
            .collect();
        assert!(slots.try_acquire(addr).is_none(), "the 33rd is over");
        assert!(
            slots.try_acquire("127.0.0.3".parse().unwrap()).is_some(),
            "another address has its own limit"
        );
        held.pop();
        assert!(slots.try_acquire(addr).is_some(), "a freed slot is reused");
    }
}
