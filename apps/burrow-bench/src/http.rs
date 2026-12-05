//! In-process fake Elasticsearch + InfluxDB on one HTTP/1.1 port, and a
//! tiny client for the server's `/stats` endpoint.
//!
//! The fake can be switched between three modes at run time:
//! - `Up`: `_bulk` → 200 `{"errors":false}`, `/api/v2/write` → 204;
//! - `Hang`: connections are accepted and held open with no reply;
//! - `Refuse`: the listener is closed, so connects get RST (connection
//!   refused); switching back to `Up` binds the same port again.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Up = 0,
    Hang = 1,
    Refuse = 2,
}

pub struct FakeHttp {
    pub addr: SocketAddr,
    mode: Arc<AtomicU8>,
    /// Requests answered (Up mode).
    pub answered: Arc<AtomicU64>,
    /// Connections accepted and left hanging (Hang mode).
    pub hung: Arc<AtomicU64>,
}

impl FakeHttp {
    pub fn start() -> std::io::Result<FakeHttp> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let mode = Arc::new(AtomicU8::new(Mode::Up as u8));
        let answered = Arc::new(AtomicU64::new(0));
        let hung = Arc::new(AtomicU64::new(0));
        let (m, a, h) = (mode.clone(), answered.clone(), hung.clone());
        std::thread::Builder::new()
            .name("fake-http".into())
            .spawn(move || accept_loop(Some(listener), addr, &m, &a, &h))?;
        Ok(FakeHttp {
            addr,
            mode,
            answered,
            hung,
        })
    }

    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(mode as u8, Ordering::Release);
        // Let the accept loop apply it (it polls every few ms).
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn accept_loop(
    mut listener: Option<TcpListener>,
    addr: SocketAddr,
    mode: &AtomicU8,
    answered: &Arc<AtomicU64>,
    hung: &AtomicU64,
) {
    let mut held: Vec<TcpStream> = Vec::new();
    loop {
        let m = mode.load(Ordering::Acquire);
        if m == Mode::Refuse as u8 {
            listener = None;
            held.clear();
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        if m == Mode::Up as u8 {
            held.clear(); // closing them ends any hung request with EOF
        }
        let l = match &listener {
            Some(l) => l,
            None => match TcpListener::bind(addr) {
                Ok(l) => {
                    let _ = l.set_nonblocking(true);
                    listener.insert(l)
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
            },
        };
        let _ = l.set_nonblocking(true);
        match l.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                if m == Mode::Hang as u8 {
                    hung.fetch_add(1, Ordering::Relaxed);
                    held.push(stream);
                } else {
                    let a = answered.clone();
                    std::thread::spawn(move || serve(stream, &a));
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(2)),
        }
    }
}

/// Answer requests on one connection until the client closes it.
fn serve(mut s: TcpStream, answered: &AtomicU64) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
        let target = head.split(' ').nth(1).unwrap_or("").to_owned();
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while buf.len() < head_end + len {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        buf.drain(..head_end + len);
        let (status, body) = if target.contains("/_bulk") {
            ("200 OK", r#"{"errors":false,"items":[]}"#)
        } else if target.starts_with("/api/v2/write") {
            ("204 No Content", "")
        } else {
            ("404 Not Found", "")
        };
        answered.fetch_add(1, Ordering::Relaxed);
        let resp = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        if s.write_all(resp.as_bytes()).is_err() {
            return;
        }
    }
}

/// `GET /stats` from the server's stats endpoint, parsed.
pub fn get_stats(addr: SocketAddr) -> Result<serde_json::Value, String> {
    let mut s =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    s.write_all(b"GET /stats HTTP/1.1\r\nHost: bench\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).map_err(|e| e.to_string())?;
    let i = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no header end")?;
    if !out.starts_with(b"HTTP/1.1 200") {
        return Err(String::from_utf8_lossy(&out[..i]).into_owned());
    }
    serde_json::from_slice(&out[i + 4..]).map_err(|e| e.to_string())
}
