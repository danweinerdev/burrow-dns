//! sd_notify without a crate: one datagram per state change to `$NOTIFY_SOCKET`
//! (PRD § Configuration and Operation, systemd).
//!
//! The socket is non-blocking. A full systemd socket buffer makes the sender
//! retry every [`RETRY_INTERVAL`] (for at most [`SEND_TIMEOUT`]) and never
//! blocks the thread. When `NOTIFY_SOCKET` is unset every call is a no-op.
//!
//! Retrying on a timer instead of waiting for write readiness is deliberate:
//! on Linux a send that fails with `EAGAIN` on an unconnected datagram socket
//! re-raises the sender's own epoll edge, so reactor readiness never clears
//! (even through tokio's `try_io`) and `writable()` would spin the thread.

use std::io;
use std::os::unix::net::{SocketAddr, UnixDatagram as StdDatagram};
use std::time::Duration;

/// How long one notification may wait for socket buffer space.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// Pause between sends while the receiver's buffer is full.
const RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// Send attempts of `notify`, to prove a full buffer does not spin.
#[cfg(test)]
static ATTEMPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub struct Notifier {
    target: Option<Target>,
}

struct Target {
    /// Non-blocking; `send_to_addr` also reaches abstract addresses, which
    /// tokio's `send_to` cannot.
    raw: StdDatagram,
    addr: SocketAddr,
    display: String,
}

impl Notifier {
    /// Reads `NOTIFY_SOCKET`. Call it inside the control-plane runtime.
    /// Failures are logged and leave a no-op notifier: readiness reporting
    /// must never stop the server.
    pub fn from_env() -> Notifier {
        let Some(value) = std::env::var_os("NOTIFY_SOCKET") else {
            return Notifier { target: None };
        };
        let shown = value.to_string_lossy().into_owned();
        match Target::open(&value) {
            Ok(target) => Notifier {
                target: Some(target),
            },
            Err(e) => {
                tracing::warn!(socket = %shown, error = %e, "sd_notify: cannot use NOTIFY_SOCKET");
                Notifier { target: None }
            }
        }
    }

    /// Send `state` (newline-separated `KEY=VALUE` pairs, e.g. `READY=1`).
    pub async fn notify(&self, state: &str) {
        let Some(t) = &self.target else { return };
        let send = async {
            loop {
                #[cfg(test)]
                ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match t.raw.send_to_addr(state.as_bytes(), &t.addr) {
                    Ok(_) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(RETRY_INTERVAL).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        match tokio::time::timeout(SEND_TIMEOUT, send).await {
            Ok(Ok(())) => tracing::debug!(state, "sd_notify sent"),
            Ok(Err(e)) => {
                tracing::warn!(socket = %t.display, state, error = %e, "sd_notify failed")
            }
            Err(_) => tracing::warn!(socket = %t.display, state, "sd_notify timed out"),
        }
    }
}

impl Target {
    fn open(value: &std::ffi::OsStr) -> io::Result<Target> {
        use std::os::unix::ffi::OsStrExt;
        let bytes = value.as_bytes();
        let addr = match bytes.first() {
            Some(b'/') => SocketAddr::from_pathname(std::path::Path::new(value))?,
            Some(b'@') => abstract_addr(&bytes[1..])?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "only absolute paths and abstract (@) sockets are supported",
                ));
            }
        };
        let raw = StdDatagram::unbound()?;
        raw.set_nonblocking(true)?;
        Ok(Target {
            raw,
            addr,
            display: value.to_string_lossy().into_owned(),
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn abstract_addr(name: &[u8]) -> io::Result<SocketAddr> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    SocketAddr::from_abstract_name(name)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn abstract_addr(_name: &[u8]) -> io::Result<SocketAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract sockets need Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixDatagram;

    fn notifier_for(value: &str) -> Notifier {
        Notifier {
            target: Some(Target::open(std::ffi::OsStr::new(value)).unwrap()),
        }
    }

    #[tokio::test]
    async fn sends_to_a_path_socket() {
        let dir = std::env::temp_dir().join(format!("burrow-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify.sock");
        let _ = std::fs::remove_file(&path);
        let rx = UnixDatagram::bind(&path).unwrap();
        notifier_for(path.to_str().unwrap()).notify("READY=1").await;
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sends_to_an_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("burrow-notify-test-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let rx = StdDatagram::bind_addr(&addr).unwrap();
        rx.set_nonblocking(true).unwrap();
        let rx = UnixDatagram::from_std(rx).unwrap();
        notifier_for(&format!("@{name}")).notify("STOPPING=1").await;
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"STOPPING=1");
    }

    /// A receiver that never reads: once its queue is full the send must wait
    /// for the timeout without spinning.
    #[tokio::test]
    async fn full_receive_buffer_times_out_without_spinning() {
        use std::sync::atomic::Ordering;
        let dir = std::env::temp_dir().join(format!("burrow-notify-full-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("full.sock");
        let _ = std::fs::remove_file(&path);
        let rx = StdDatagram::bind(&path).unwrap(); // never read
        let n = notifier_for(path.to_str().unwrap());

        // Fill the receiver's queue. A Unix datagram send fails with EAGAIN
        // when the receiver holds `net.unix.max_dgram_qlen` datagrams (10 by
        // kernel default, 512 under systemd) or when the sender's own send
        // buffer is full. One filler can run out of its own buffer first,
        // leaving room in the queue, so keep opening fresh fillers until a
        // fresh socket's first send is refused: only then is the queue full.
        let mut fillers = Vec::new();
        loop {
            assert!(fillers.len() < 1000, "receive queue never filled");
            let filler = StdDatagram::unbound().unwrap();
            filler.set_nonblocking(true).unwrap();
            match filler.send_to(b"x", &path) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("filling the receive queue failed: {e}"),
                Ok(_) => {}
            }
            loop {
                match filler.send_to(b"x", &path) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("filling the receive queue failed: {e}"),
                }
            }
            fillers.push(filler);
        }

        ATTEMPTS.store(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        n.notify("READY=1").await;
        let waited = started.elapsed();
        assert!(
            waited >= SEND_TIMEOUT,
            "waited for the timeout ({waited:?})"
        );
        assert!(waited < SEND_TIMEOUT * 3);
        let attempts = ATTEMPTS.load(Ordering::Relaxed);
        assert!(attempts <= 110, "send loop spun {attempts} times");
        drop(rx);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relative_paths_are_rejected() {
        assert!(Target::open(std::ffi::OsStr::new("vsock:2:1")).is_err());
    }
}
