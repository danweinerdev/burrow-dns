//! Load generators.
//!
//! - [`closed_loop`]: each of `threads` sockets keeps `depth` queries
//!   outstanding, for saturation throughput, or sends a list exactly once
//!   (warm-up), retransmitting anything unanswered.
//! - [`Stream`]: fixed-rate open-loop sending on several sockets, with a
//!   separate receiver thread per socket, so a slow reply never delays the
//!   next send (no coordinated omission). Latency is measured from the
//!   moment just before `send` to the moment `recv` returns.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::dns;
use crate::hist::Hist;

const IDS: usize = 1 << 16;

fn now_ns(base: Instant) -> u64 {
    // +1 keeps 0 free as the "empty slot" marker.
    base.elapsed().as_nanos() as u64 + 1
}

#[derive(Default)]
pub struct ClosedResult {
    /// Good replies counted inside the measured window.
    pub good: u64,
    /// Replies that were not NOERROR-with-an-answer, in the window.
    pub bad: u64,
    /// Queries given up on (no reply within `expire`), whole run.
    pub lost: u64,
    pub measured: Duration,
    pub latency: Hist,
}

pub enum Work {
    /// Cycle through the queries until `ramp + measure` has passed; only the
    /// `measure` part is counted.
    Cycle { ramp: Duration, measure: Duration },
    /// Send every query once (retransmitting losses) and stop.
    Once,
}

/// Run a closed loop against `server`. Thread `t` uses queries `t, t+T, ..`
/// in order, so a `Once` run inserts names in (nearly) list order.
pub fn closed_loop(
    server: SocketAddr,
    queries: Arc<Vec<Vec<u8>>>,
    threads: usize,
    depth: usize,
    work: Work,
) -> std::io::Result<ClosedResult> {
    let base = Instant::now();
    let (ramp, measure, once) = match work {
        Work::Cycle { ramp, measure } => (ramp, measure, false),
        Work::Once => (Duration::ZERO, Duration::from_secs(3600), true),
    };
    let mut handles = Vec::new();
    for t in 0..threads {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.connect(server)?;
        sock.set_read_timeout(Some(Duration::from_millis(5)))?;
        let queries = queries.clone();
        handles.push(std::thread::spawn(move || {
            closed_thread(
                &sock, &queries, t, threads, depth, base, ramp, measure, once,
            )
        }));
    }
    let mut total = ClosedResult {
        measured: if once { base.elapsed() } else { measure },
        ..Default::default()
    };
    for h in handles {
        let r = h.join().expect("load thread panicked");
        total.good += r.good;
        total.bad += r.bad;
        total.lost += r.lost;
        total.latency.merge(&r.latency);
    }
    if once {
        total.measured = base.elapsed();
    }
    Ok(total)
}

#[allow(clippy::too_many_arguments)]
fn closed_thread(
    sock: &UdpSocket,
    queries: &[Vec<u8>],
    t: usize,
    threads: usize,
    depth: usize,
    base: Instant,
    ramp: Duration,
    measure: Duration,
    once: bool,
) -> ClosedResult {
    const EXPIRE_NS: u64 = 1_000_000_000;
    let mut r = ClosedResult::default();
    // slot[id] = (send time, query index); time 0 = free.
    let mut slots: Vec<(u64, u32)> = vec![(0, 0); IDS];
    let mut inflight = 0usize;
    let mut next_id: u16 = (t as u16).wrapping_mul(4099);
    let mut cursor = t;
    let mut retry: Vec<u32> = Vec::new();
    let mut buf = [0u8; 4096];
    let mut msg = [0u8; 512];
    let start_ns = ramp.as_nanos() as u64;
    let end_ns = start_ns + measure.as_nanos() as u64;
    let mut last_sweep = 0u64;
    loop {
        let now = now_ns(base);
        if now >= end_ns {
            break;
        }
        // Fill the window.
        while inflight < depth {
            let qi = if let Some(q) = retry.pop() {
                q as usize
            } else if once {
                if cursor >= queries.len() {
                    break;
                }
                let q = cursor;
                cursor += threads;
                q
            } else {
                let q = cursor % queries.len();
                cursor += threads;
                q
            };
            let id = next_id;
            next_id = next_id.wrapping_add(1);
            let slot = &mut slots[usize::from(id)];
            if slot.0 != 0 {
                // Id wrapped onto a query never answered.
                r.lost += 1;
                inflight -= 1;
                if once {
                    retry.push(slot.1);
                }
            }
            let q = &queries[qi];
            msg[..q.len()].copy_from_slice(q);
            dns::set_id(&mut msg[..q.len()], id);
            if sock.send(&msg[..q.len()]).is_err() {
                continue;
            }
            *slot = (now_ns(base), qi as u32);
            inflight += 1;
        }
        if once && inflight == 0 && retry.is_empty() && cursor >= queries.len() {
            break;
        }
        if let Ok(n) = sock.recv(&mut buf) {
            let reply = &buf[..n];
            if let Some(id) = dns::id_of(reply) {
                let slot = &mut slots[usize::from(id)];
                if slot.0 != 0 {
                    let at = now_ns(base);
                    let sent = slot.0;
                    *slot = (0, 0);
                    inflight -= 1;
                    if sent >= start_ns && at <= end_ns {
                        if dns::good_reply(reply) {
                            r.good += 1;
                            r.latency.record(at - sent);
                        } else {
                            r.bad += 1;
                        }
                    }
                }
            }
        }
        // Expire queries with no reply (a full scan every 50 ms is cheap).
        let now = now_ns(base);
        if now - last_sweep > 50_000_000 {
            last_sweep = now;
            for slot in slots.iter_mut() {
                if slot.0 != 0 && now - slot.0 > EXPIRE_NS {
                    r.lost += 1;
                    inflight -= 1;
                    if once {
                        retry.push(slot.1);
                    }
                    *slot = (0, 0);
                }
            }
        }
    }
    r
}

/// Result of a fixed-rate stream.
#[derive(Default)]
pub struct StreamResult {
    pub sent: u64,
    pub answered: u64,
    pub bad: u64,
    /// Sent but never answered within the grace period after the stream.
    pub lost: u64,
    pub latency: Hist,
    /// Worst lateness of a send against its schedule (bench-side health).
    pub max_send_lag: Duration,
    pub elapsed: Duration,
}

/// Grace after the last send before outstanding queries count as lost.
const GRACE: Duration = Duration::from_secs(2);

pub struct Stream {
    stop: Arc<AtomicBool>,
    senders: Vec<JoinHandle<(u64, u64, Duration)>>,
    receivers: Vec<JoinHandle<(u64, u64, u64, Hist)>>,
    started: Instant,
}

impl Stream {
    /// Start sending `rate` queries/s in total over `sockets` sockets,
    /// cycling through `queries`, until [`Stream::finish`].
    pub fn start(
        server: SocketAddr,
        queries: Arc<Vec<Vec<u8>>>,
        rate: u64,
        sockets: usize,
    ) -> std::io::Result<Stream> {
        let stop = Arc::new(AtomicBool::new(false));
        let base = Instant::now();
        let interval_ns = 1_000_000_000 * sockets as u64 / rate;
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        for s in 0..sockets {
            let sock = UdpSocket::bind("127.0.0.1:0")?;
            sock.connect(server)?;
            sock.set_read_timeout(Some(Duration::from_millis(20)))?;
            let rsock = sock.try_clone()?;
            let slots: Arc<Vec<AtomicU64>> =
                Arc::new((0..IDS).map(|_| AtomicU64::new(0)).collect());
            let done = Arc::new(AtomicBool::new(false));
            let (q, st, sl, dn) = (queries.clone(), stop.clone(), slots.clone(), done.clone());
            let offset = interval_ns * s as u64 / sockets as u64;
            senders.push(std::thread::spawn(move || {
                let r = send_loop(&sock, &q, s, sockets, &sl, base, offset, interval_ns, &st);
                dn.store(true, Ordering::Release);
                r
            }));
            receivers.push(std::thread::spawn(move || {
                recv_loop(&rsock, &slots, base, &done)
            }));
        }
        Ok(Stream {
            stop,
            senders,
            receivers,
            started: base,
        })
    }

    pub fn finish(self) -> StreamResult {
        self.stop.store(true, Ordering::Release);
        let mut r = StreamResult::default();
        for s in self.senders {
            let (sent, wrapped, lag) = s.join().expect("sender panicked");
            r.sent += sent;
            r.lost += wrapped;
            r.max_send_lag = r.max_send_lag.max(lag);
        }
        r.elapsed = self.started.elapsed();
        for h in self.receivers {
            let (answered, bad, lost, hist) = h.join().expect("receiver panicked");
            r.answered += answered;
            r.bad += bad;
            r.lost += lost;
            r.latency.merge(&hist);
        }
        r
    }
}

#[allow(clippy::too_many_arguments)]
fn send_loop(
    sock: &UdpSocket,
    queries: &[Vec<u8>],
    s: usize,
    sockets: usize,
    slots: &[AtomicU64],
    base: Instant,
    offset: u64,
    interval_ns: u64,
    stop: &AtomicBool,
) -> (u64, u64, Duration) {
    let mut msg = [0u8; 512];
    let mut sent = 0u64;
    let mut max_lag = 0u64;
    let mut wrapped = 0u64;
    let mut cursor = s * queries.len() / sockets;
    let mut id: u16 = (s as u16).wrapping_mul(7);
    while !stop.load(Ordering::Acquire) {
        let due = offset + sent * interval_ns;
        let now = now_ns(base);
        if now < due {
            let wait = due - now;
            if wait > 200_000 {
                std::thread::sleep(Duration::from_nanos(wait - 150_000));
            } else {
                std::hint::spin_loop();
            }
            continue;
        }
        max_lag = max_lag.max(now - due);
        let q = &queries[cursor % queries.len()];
        cursor += 1;
        msg[..q.len()].copy_from_slice(q);
        dns::set_id(&mut msg[..q.len()], id);
        // At these rates an id comes round again only after many seconds; a
        // slot still pending then is a query that was never answered.
        let t = now_ns(base);
        if slots[usize::from(id)].swap(t, Ordering::AcqRel) != 0 {
            wrapped += 1;
        }
        let _ = sock.send(&msg[..q.len()]);
        id = id.wrapping_add(1);
        sent += 1;
    }
    (sent, wrapped, Duration::from_nanos(max_lag))
}

fn recv_loop(
    sock: &UdpSocket,
    slots: &[AtomicU64],
    base: Instant,
    sender_done: &AtomicBool,
) -> (u64, u64, u64, Hist) {
    let mut hist = Hist::new();
    let (mut answered, mut bad) = (0u64, 0u64);
    let mut buf = [0u8; 4096];
    let mut grace_end: Option<Instant> = None;
    loop {
        if grace_end.is_none() && sender_done.load(Ordering::Acquire) {
            grace_end = Some(Instant::now() + GRACE);
        }
        if let Some(g) = grace_end
            && Instant::now() >= g
        {
            break;
        }
        match sock.recv(&mut buf) {
            Ok(n) => {
                let at = now_ns(base);
                let reply = &buf[..n];
                let Some(id) = dns::id_of(reply) else {
                    continue;
                };
                let sent = slots[usize::from(id)].swap(0, Ordering::AcqRel);
                if sent == 0 {
                    continue; // duplicate or very late
                }
                answered += 1;
                hist.record(at.saturating_sub(sent));
                if !dns::good_reply(reply) {
                    bad += 1;
                }
            }
            Err(_) => {
                if grace_end.is_some() && slots.iter().all(|s| s.load(Ordering::Acquire) == 0) {
                    break;
                }
            }
        }
    }
    let lost = slots
        .iter()
        .filter(|s| s.load(Ordering::Acquire) != 0)
        .count() as u64;
    (answered, bad, lost, hist)
}
