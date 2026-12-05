//! Minimal DNS wire handling: just enough to build A queries, check replies
//! and answer as a fake upstream, without allocating on the hot path.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const TYPE_A: u16 = 1;

/// A recursion-desired A query for `name` with id 0 (patch with [`set_id`]).
pub fn query(name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(12 + name.len() + 6);
    q.extend_from_slice(&[0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&TYPE_A.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

pub fn set_id(msg: &mut [u8], id: u16) {
    msg[..2].copy_from_slice(&id.to_be_bytes());
}

pub fn id_of(msg: &[u8]) -> Option<u16> {
    (msg.len() >= 12).then(|| u16::from_be_bytes([msg[0], msg[1]]))
}

/// A reply is good when it is a response (QR), NOERROR, with an answer.
pub fn good_reply(msg: &[u8]) -> bool {
    msg.len() >= 12 && msg[2] & 0x80 != 0 && msg[3] & 0x0f == 0 && (msg[6] | msg[7]) != 0
}

/// The first A record's address in a reply, if any (answers are expected to
/// use a compression pointer or a plain name; both are skipped).
pub fn first_a(msg: &[u8]) -> Option<[u8; 4]> {
    if !good_reply(msg) {
        return None;
    }
    let mut i = skip_name(msg, 12)? + 4;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    for _ in 0..ancount {
        i = skip_name(msg, i)?;
        let rtype = u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]);
        let rdlen = usize::from(u16::from_be_bytes([*msg.get(i + 8)?, *msg.get(i + 9)?]));
        let rdata = msg.get(i + 10..i + 10 + rdlen)?;
        if rtype == TYPE_A && rdlen == 4 {
            return Some([rdata[0], rdata[1], rdata[2], rdata[3]]);
        }
        i += 10 + rdlen;
    }
    None
}

fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *msg.get(i)?;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + usize::from(l);
    }
}

/// Build the fake upstream's reply to `q` into `out`: the question echoed,
/// one `A 192.0.2.1` answer with TTL 3600 for A queries, nothing else.
pub fn answer(q: &[u8], out: &mut Vec<u8>) -> bool {
    if q.len() < 12 || q[2] & 0x80 != 0 {
        return false;
    }
    let Some(qname_end) = skip_name(q, 12) else {
        return false;
    };
    let qend = qname_end + 4;
    if q.len() < qend {
        return false;
    }
    let qtype = u16::from_be_bytes([q[qname_end], q[qname_end + 1]]);
    out.clear();
    out.extend_from_slice(&q[..qend]);
    out[2] = 0x80 | (q[2] & 0x79); // QR, opcode, RD
    out[3] = 0x80; // RA, NOERROR
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    let an: u16 = u16::from(qtype == TYPE_A);
    out[6..8].copy_from_slice(&an.to_be_bytes());
    out[8..12].fill(0);
    if an == 1 {
        out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        out.extend_from_slice(&3600u32.to_be_bytes());
        out.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
    }
    true
}

/// In-process UDP upstream on its own thread. Counts every query it answers.
pub struct FakeUpstream {
    pub addr: SocketAddr,
    pub queries: Arc<AtomicU64>,
}

impl FakeUpstream {
    pub fn start() -> std::io::Result<FakeUpstream> {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        let addr = sock.local_addr()?;
        let queries = Arc::new(AtomicU64::new(0));
        let q2 = queries.clone();
        std::thread::Builder::new()
            .name("fake-upstream".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                let mut out = Vec::with_capacity(512);
                loop {
                    let Ok((n, from)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    if answer(&buf[..n], &mut out) {
                        q2.fetch_add(1, Ordering::Relaxed);
                        let _ = sock.send_to(&out, from);
                    }
                }
            })?;
        Ok(FakeUpstream { addr, queries })
    }

    pub fn count(&self) -> u64 {
        self.queries.load(Ordering::Relaxed)
    }
}

/// One query over a fresh socket; the reply, or `None` on timeout.
pub fn ask(server: SocketAddr, name: &str, timeout: Duration) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    let mut q = query(name);
    let id = (std::process::id() as u16) ^ (name.len() as u16).wrapping_mul(7919);
    set_id(&mut q, id);
    sock.send_to(&q, server).ok()?;
    let mut buf = [0u8; 4096];
    loop {
        let (n, _) = sock.recv_from(&mut buf).ok()?;
        if id_of(&buf[..n]) == Some(id) {
            return Some(buf[..n].to_vec());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_round_trip() {
        let mut q = query("w1.warm.bench.test");
        set_id(&mut q, 0xbeef);
        let mut out = Vec::new();
        assert!(answer(&q, &mut out));
        assert_eq!(id_of(&out), Some(0xbeef));
        assert!(good_reply(&out));
        assert_eq!(first_a(&out), Some([192, 0, 2, 1]));
        assert!(!good_reply(&q));
    }
}
