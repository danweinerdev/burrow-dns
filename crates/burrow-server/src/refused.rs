//! Rate limit on the query events of refused queries (PRD § Listeners, Client
//! ACL).
//!
//! A client outside `server.allow_clients` can send queries as fast as the
//! network allows. Counting them is cheap; an event per query is not (a log
//! line, an Elasticsearch document, queue space). [`RefusedGate`] admits at
//! most [`REFUSED_EVENTS_PER_SECOND`] refused-query events per one-second
//! window across the whole server and every transport. A refused query the
//! gate turns away produces no event and is counted per transport in
//! [`RefusedGate::suppressed`]; the control plane adds those counts to the
//! `refused` action, transport and rcode counters, so every refused query is
//! still counted.
//!
//! The gate is lock-free: one `AtomicU64` holds the window and its count, and
//! a compare-and-swap loop updates it. Once the window is full the check is a
//! single load. The windows are aligned to the gate's creation, so across a
//! window boundary up to twice the limit can pass within one second.
//!
//! [`WarnLimiter`] rate-limits the two `warn` lines the data plane can emit:
//! a client refused by the ACL (once per address per hour, one line a second
//! server-wide) and a client that hit the per-connection limit (once per
//! address per minute). A lock-free direct-mapped slot remembers each warned
//! address for an hour, so a continuously refused client is turned away
//! without claiming the second and cannot starve another address's first
//! line. Only a miss tries to claim the second; once it is claimed, every
//! further refusal is an atomic count with no lock. A per-key table bounded
//! to [`WARN_LIMITER_KEYS`] entries backs the claim path; a new key at
//! capacity evicts the least recently used entry, and the scan for it runs
//! only on that insert (a HashMap hit is allocation-free).
//!
//! Refusals that are not logged are summarised once a minute: one line says
//! how many there were and from how many distinct client addresses, counted
//! exactly. [`RefusalCounter`] keeps one counting interval at a time: an
//! atomic refusal count and a set of full canonical addresses (a `HashSet`
//! with a randomly keyed hasher, so colliding hashes are told apart by
//! comparing addresses), capped at the configured capacity. A distinct
//! address beyond the cap marks the interval "more than N"; after that the
//! count is final and refusals skip the set's lock. Only data-plane threads
//! take that lock, for one lookup; the set never grows past its capacity, so
//! inserting never allocates.
//!
//! The control plane ends an interval on its 5 s tick once it is a minute
//! old ([`flush_refusal_summary`]), so the summary appears even when the
//! refusals have stopped. The interval is published through an `ArcSwap`;
//! the data plane takes a strong reference for each refusal it counts, so
//! the refusal and its address always land in the same interval. Ending one
//! swaps in a fresh interval and reads the old one only through
//! `Arc::get_mut`, which succeeds once no data-plane thread holds it; until
//! then it stays pending and no further interval starts, so at most two
//! intervals exist and the control plane never waits on, or takes a lock
//! from, the data plane.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

use crate::Transport;

/// Most query events for refused queries (action `refused`) emitted per
/// second, across the server. Further refused queries are counted in
/// `refused_suppressed` and produce no event.
pub const REFUSED_EVENTS_PER_SECOND: u32 = 10;

/// Source of the current instant. Production uses [`Instant::now`]; tests
/// inject their own to step time deterministically.
pub(crate) type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

const TRANSPORTS: [Transport; 5] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Dot,
    Transport::Doh,
    Transport::Internal,
];

fn slot(t: Transport) -> usize {
    match t {
        Transport::Udp => 0,
        Transport::Tcp => 1,
        Transport::Dot => 2,
        Transport::Doh => 3,
        Transport::Internal => 4,
    }
}

/// Limiter and suppressed-query counters; see the module docs.
pub(crate) struct RefusedGate {
    base: Instant,
    clock: Clock,
    /// Window index (seconds since `base`) in the high 32 bits, events
    /// admitted in that window in the low 32.
    window: AtomicU64,
    suppressed: [AtomicU64; 5],
}

impl fmt::Debug for RefusedGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefusedGate").finish_non_exhaustive()
    }
}

impl RefusedGate {
    pub(crate) fn new() -> RefusedGate {
        RefusedGate::with_clock(Box::new(Instant::now))
    }

    pub(crate) fn with_clock(clock: Clock) -> RefusedGate {
        RefusedGate {
            base: clock(),
            clock,
            window: AtomicU64::new(0),
            suppressed: Default::default(),
        }
    }

    /// True if an event for a refused query on `transport` may be emitted.
    /// Otherwise the query is counted as suppressed and false is returned.
    /// Never blocks.
    pub(crate) fn admit(&self, transport: Transport) -> bool {
        let secs = (self.clock)()
            .saturating_duration_since(self.base)
            .as_secs();
        let secs = u64::from(u32::try_from(secs).unwrap_or(u32::MAX));
        let mut cur = self.window.load(Ordering::Relaxed);
        loop {
            let (win, count) = (cur >> 32, cur & 0xFFFF_FFFF);
            let next = if secs > win {
                (secs << 32) | 1
            } else if count >= u64::from(REFUSED_EVENTS_PER_SECOND) {
                self.suppressed[slot(transport)].fetch_add(1, Ordering::Relaxed);
                return false;
            } else {
                cur + 1
            };
            match self
                .window
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Refused queries turned away so far, per transport.
    pub(crate) fn suppressed(&self) -> [(Transport, u64); 5] {
        TRANSPORTS.map(|t| (t, self.suppressed[slot(t)].load(Ordering::Relaxed)))
    }
}

/// Most entries in the per-key warning table. A new key when the table is full
/// evicts the least recently used entry, so a flood of addresses cannot grow
/// memory.
pub(crate) const WARN_LIMITER_KEYS: usize = 4096;

/// One refusal warning per client address per this interval.
const REFUSAL_WARN_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// One per-client-limit warning per address per this interval.
const CONN_LIMIT_WARN_INTERVAL: Duration = Duration::from_secs(60);

/// A counting interval of the suppression summary ends once it is this old.
const SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

/// Distinct addresses a counting interval tracks when the server is not told
/// otherwise (`server.refusal_summary_capacity` sets it in production).
pub(crate) const DEFAULT_REFUSAL_SUMMARY_CAPACITY: usize = 4096;

/// Slots in the fast-path table of warned addresses. A power of two.
const WARNED_SLOTS: usize = 4096;

/// No refusal warning line has been emitted yet.
const NO_SECOND: u64 = u64::MAX;

/// One counting interval: every refusal that was not logged while it was
/// current, and the distinct client addresses among them.
struct Interval<S> {
    /// When it became current, as time since `WarnLimiter::base`.
    started: Duration,
    /// Most distinct addresses tracked; fixed for the interval's life.
    capacity: usize,
    refusals: AtomicU64,
    /// Set once a distinct address beyond `capacity` was seen. The count is
    /// then final ("more than `capacity`"), so later refusals skip the lock.
    overflowed: AtomicBool,
    /// Full canonical addresses: equal hashes are told apart by equality.
    addresses: Mutex<HashSet<IpAddr, S>>,
}

impl<S: BuildHasher> Interval<S> {
    fn new(started: Duration, capacity: usize, hasher: S) -> Interval<S> {
        Interval {
            started,
            capacity,
            refusals: AtomicU64::new(0),
            overflowed: AtomicBool::new(false),
            // Never grows past `capacity`, so inserting never allocates.
            addresses: Mutex::new(HashSet::with_capacity_and_hasher(capacity, hasher)),
        }
    }

    /// Count one refusal from `client` (already canonical). Data plane only;
    /// the lock is held for one lookup and is never taken by the control
    /// plane.
    fn record(&self, client: IpAddr) {
        self.refusals.fetch_add(1, Ordering::Relaxed);
        if self.overflowed.load(Ordering::Relaxed) {
            return;
        }
        let mut set = self.addresses.lock().unwrap_or_else(|e| e.into_inner());
        if set.contains(&client) {
            return;
        }
        if set.len() < self.capacity {
            set.insert(client);
        } else {
            self.overflowed.store(true, Ordering::Relaxed);
        }
    }

    /// The summary of an interval that ended at `ended`, read through
    /// exclusive access: every data-plane update has completed.
    fn summary(&mut self, ended: Duration) -> Option<SuppressedSummary> {
        let refusals = *self.refusals.get_mut();
        if refusals == 0 {
            return None;
        }
        let set = self.addresses.get_mut().unwrap_or_else(|e| e.into_inner());
        Some(SuppressedSummary {
            refusals,
            addresses: set.len() as u64,
            exceeded: *self.overflowed.get_mut(),
            capacity: self.capacity,
            span: ended.saturating_sub(self.started),
        })
    }
}

/// The summary of one counting interval, as one line reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SuppressedSummary {
    /// Refusals not logged during the interval.
    pub(crate) refusals: u64,
    /// Distinct client addresses among them; exact unless `exceeded`, and
    /// then equal to `capacity`.
    pub(crate) addresses: u64,
    /// More than `capacity` distinct addresses were refused.
    pub(crate) exceeded: bool,
    /// The interval's capacity.
    pub(crate) capacity: usize,
    /// How long the interval was current.
    pub(crate) span: Duration,
}

/// An interval taken out of service whose summary is not read yet because a
/// data-plane thread still held it.
struct Ended<S> {
    interval: Arc<Interval<S>>,
    ended: Duration,
}

/// Exact distinct-address counting for the suppression summary; see the
/// module docs.
pub(crate) struct RefusalCounter<S = RandomState> {
    hasher: S,
    /// Capacity of the next interval; a reload changes it.
    next_capacity: AtomicUsize,
    /// The interval refusals are counted in. The data plane only loads it.
    current: ArcSwap<Interval<S>>,
    /// At most one ended interval still held by a data-plane thread. Locked
    /// only by the control plane, never by the data plane.
    pending: Mutex<Option<Ended<S>>>,
}

impl<S: BuildHasher + Clone> RefusalCounter<S> {
    /// A counter whose first interval starts at `started`.
    fn with_hasher(started: Duration, capacity: usize, hasher: S) -> RefusalCounter<S> {
        RefusalCounter {
            current: ArcSwap::from_pointee(Interval::new(started, capacity, hasher.clone())),
            hasher,
            next_capacity: AtomicUsize::new(capacity),
            pending: Mutex::new(None),
        }
    }

    /// Count one refusal that was not logged. Data plane.
    fn record(&self, client: IpAddr) {
        // A strong reference: an interval swapped out while this runs cannot
        // be read until it is dropped (see `roll`).
        self.current.load_full().record(client.to_canonical());
    }

    /// Distinct addresses tracked from the next interval on.
    fn set_capacity(&self, capacity: usize) {
        self.next_capacity.store(capacity, Ordering::Relaxed);
    }

    /// The capacity the next interval will start with.
    fn next_capacity(&self) -> usize {
        self.next_capacity.load(Ordering::Relaxed)
    }

    /// Control plane: end the current interval if it is at least a minute
    /// old at `now`, and return the summaries now readable (at most two: a
    /// previously held interval and the one just ended). Never blocks on the
    /// data plane: an interval a data-plane thread still holds stays pending,
    /// and while one is pending no new interval starts, so at most two
    /// intervals ever exist.
    fn roll(&self, now: Duration) -> Vec<SuppressedSummary> {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        if let Some(mut held) = pending.take() {
            match Arc::get_mut(&mut held.interval) {
                Some(interval) => out.extend(interval.summary(held.ended)),
                None => {
                    // Still held: the current interval keeps counting until
                    // this one is read.
                    *pending = Some(held);
                    return out;
                }
            }
            // `held` is dropped here, before another interval is allocated.
        }
        if now.saturating_sub(self.current.load().started) < SUMMARY_INTERVAL {
            return out;
        }
        let fresh = Interval::new(
            now,
            self.next_capacity.load(Ordering::Relaxed),
            self.hasher.clone(),
        );
        // After `swap` returns, any data-plane thread still using the old
        // interval holds a strong reference to it, and no later load returns
        // it (arc-swap pays every outstanding debt before `swap` returns).
        let mut old = self.current.swap(Arc::new(fresh));
        match Arc::get_mut(&mut old) {
            // No other reference: every update to it happened before this
            // (Arc's release on drop, acquire in `get_mut`).
            Some(interval) => out.extend(interval.summary(now)),
            None => {
                *pending = Some(Ended {
                    interval: old,
                    ended: now,
                })
            }
        }
        out
    }
}

/// Per-address rate limits for the data plane's warning lines, and the
/// suppression summary's counter; see the module docs.
pub(crate) struct WarnLimiter {
    base: Instant,
    clock: Clock,
    /// The second (since `base`) whose refusal decision is taken, or
    /// [`NO_SECOND`]. Only the thread that moves it with a compare-and-swap
    /// may take the lock for that second, so refused packets are lock-free
    /// once the second is claimed.
    refusal_second: AtomicU64,
    /// Keyed hash of client addresses for the fast-path table, random per
    /// process, so the table cannot be aimed at with chosen addresses.
    hasher: RandomState,
    /// Refusals not logged, counted per interval with their exact distinct
    /// addresses.
    counter: RefusalCounter,
    /// Direct-mapped fast-path slots: `warned`/`warned_secs` let a refusal
    /// whose address was warned within the hour be suppressed without even
    /// touching the per-second claim.
    slots: Box<[WarnSlot]>,
    inner: Mutex<WarnState>,
    #[cfg(test)]
    lock_acquisitions: AtomicU64,
}

#[derive(Default)]
struct WarnState {
    entries: HashMap<IpAddr, WarnEntry>,
    /// Recency counter for lazy eviction.
    next_used: u64,
}

struct WarnEntry {
    /// Recency for eviction.
    last_used: u64,
    /// When a refusal warning was last logged, as time since `WarnLimiter::base`.
    refused_at: Option<Duration>,
    /// When a per-client-limit warning was last logged.
    limited_at: Option<Duration>,
}

/// One direct-mapped fast-path slot. A zero hash means empty (address hashes
/// are never zero).
struct WarnSlot {
    /// Address hash of the most recent refusal warning (0 = none).
    warned: AtomicU64,
    /// Second (since base) at which `warned` was last logged.
    warned_secs: AtomicU64,
}

impl WarnState {
    /// The entry for `key`, moving it to most recently used. A new key when
    /// the table is full evicts the least recently used entry; the scan runs
    /// only on that insert.
    fn entry(&mut self, key: IpAddr) -> &mut WarnEntry {
        self.next_used += 1;
        let used = self.next_used;
        // Evict before taking the entry so the map is not borrowed twice.
        if !self.entries.contains_key(&key)
            && self.entries.len() >= WARN_LIMITER_KEYS
            && let Some(old) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| *key)
        {
            self.entries.remove(&old);
        }
        let entry = self.entries.entry(key).or_insert(WarnEntry {
            last_used: used,
            refused_at: None,
            limited_at: None,
        });
        entry.last_used = used;
        entry
    }
}

impl fmt::Debug for WarnLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarnLimiter").finish_non_exhaustive()
    }
}

impl WarnLimiter {
    pub(crate) fn new() -> WarnLimiter {
        WarnLimiter::with_clock(Box::new(Instant::now))
    }

    pub(crate) fn with_clock(clock: Clock) -> WarnLimiter {
        WarnLimiter {
            base: clock(),
            clock,
            refusal_second: AtomicU64::new(NO_SECOND),
            hasher: RandomState::new(),
            counter: RefusalCounter::with_hasher(
                Duration::ZERO,
                DEFAULT_REFUSAL_SUMMARY_CAPACITY,
                RandomState::new(),
            ),
            slots: (0..WARNED_SLOTS)
                .map(|_| WarnSlot {
                    warned: AtomicU64::new(0),
                    warned_secs: AtomicU64::new(0),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            inner: Mutex::new(WarnState::default()),
            #[cfg(test)]
            lock_acquisitions: AtomicU64::new(0),
        }
    }

    /// Start counting with `capacity` distinct addresses per interval. Only
    /// before the limiter is in use: the current interval is replaced.
    pub(crate) fn with_summary_capacity(mut self, capacity: usize) -> WarnLimiter {
        self.counter = RefusalCounter::with_hasher(self.elapsed(), capacity, RandomState::new());
        self
    }

    /// Distinct addresses tracked per interval, from the next interval on;
    /// the current interval finishes with the capacity it started with.
    pub(crate) fn set_summary_capacity(&self, capacity: usize) {
        self.counter.set_capacity(capacity);
    }

    /// The capacity the next counting interval will start with.
    pub(crate) fn next_summary_capacity(&self) -> usize {
        self.counter.next_capacity()
    }

    fn elapsed(&self) -> Duration {
        (self.clock)().saturating_duration_since(self.base)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WarnState> {
        #[cfg(test)]
        self.lock_acquisitions.fetch_add(1, Ordering::Relaxed);
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The keyed hash of `client`, never zero.
    fn address_hash(&self, client: IpAddr) -> u64 {
        self.hasher.hash_one(client.to_canonical()).max(1)
    }

    /// The direct-mapped fast-path slot for `hash`.
    fn slot(&self, hash: u64) -> &WarnSlot {
        &self.slots[hash as usize & (WARNED_SLOTS - 1)]
    }

    /// The lock-free fast path: true when the address hashing to `hash` was
    /// warned within the hour. A hash collision or a slot overwritten by
    /// another address is a miss; the claim path then resolves the address
    /// against the authoritative table and refreshes this slot.
    fn recently_warned(&self, hash: u64, secs: u64) -> bool {
        let slot = self.slot(hash);
        if slot.warned.load(Ordering::Relaxed) != hash {
            return false;
        }
        secs.saturating_sub(slot.warned_secs.load(Ordering::Relaxed))
            < REFUSAL_WARN_INTERVAL.as_secs()
    }

    /// Record in the fast-path slot that the address hashing to `hash` was
    /// warned at `secs`.
    fn note_warned(&self, hash: u64, secs: u64) {
        let slot = self.slot(hash);
        slot.warned_secs.store(secs, Ordering::Relaxed);
        slot.warned.store(hash, Ordering::Relaxed);
    }

    /// True when a refusal warning line for `client` should be logged now.
    /// Otherwise the refusal is counted for the summary. An address warned
    /// within the hour is turned away without claiming the second or taking
    /// the warning table's lock; once the second is claimed by another
    /// refusal this is true for every address.
    pub(crate) fn refuse(&self, client: IpAddr) -> bool {
        let secs = self.elapsed().as_secs();
        let hash = self.address_hash(client);
        // A recently warned address must not consume the second: another
        // address's first refusal may need it.
        if self.recently_warned(hash, secs) {
            self.counter.record(client);
            return false;
        }
        let prev = self.refusal_second.load(Ordering::Relaxed);
        let claim = prev == NO_SECOND || secs > prev;
        // Claim this second's decision slot; only one thread wins. A stale
        // reading can never move the slot backwards, because the swap only
        // succeeds from `prev` and is only attempted when `secs > prev`.
        if !claim
            || self
                .refusal_second
                .compare_exchange(prev, secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            self.counter.record(client);
            return false;
        }
        // This thread owns the second. Re-read the clock under the lock: the
        // decision uses a fresh, monotonic reading.
        let mut state = self.lock();
        let now = self.elapsed();
        let (admitted, previous) = {
            let entry = state.entry(client);
            let previous = entry.refused_at;
            let admitted = previous.is_none_or(|t| now.saturating_sub(t) >= REFUSAL_WARN_INTERVAL);
            if admitted {
                entry.refused_at = Some(now);
            }
            (admitted, previous)
        };
        drop(state);
        if admitted {
            self.note_warned(hash, now.as_secs());
        } else {
            self.counter.record(client);
            // A hash collision or an overwritten slot got us past the fast
            // path. Refresh it from the table so the next packet is lock-free.
            if let Some(previous) = previous {
                self.note_warned(hash, previous.as_secs());
            }
        }
        admitted
    }

    /// Control plane: end the counting interval if a minute has passed and
    /// return the summaries to log; see [`RefusalCounter::roll`].
    pub(crate) fn take_summaries(&self) -> Vec<SuppressedSummary> {
        self.counter.roll(self.elapsed())
    }

    /// True when a per-address-limit warning for `key` may be logged now: at
    /// most once per address per minute.
    pub(crate) fn conn_limited(&self, key: IpAddr) -> bool {
        let mut state = self.lock();
        let now = self.elapsed();
        let entry = state.entry(key);
        let admitted = entry
            .limited_at
            .is_none_or(|t| now.saturating_sub(t) >= CONN_LIMIT_WARN_INTERVAL);
        if admitted {
            entry.limited_at = Some(now);
        }
        admitted
    }

    #[cfg(test)]
    fn lock_count(&self) -> u64 {
        self.lock_acquisitions.load(Ordering::Relaxed)
    }
}

/// Log a refusal warning for `client` when the limiter admits one.
pub(crate) fn log_refused(limiter: &WarnLimiter, client: IpAddr) {
    if limiter.refuse(client) {
        tracing::warn!(
            client = %client,
            "client is not in server.allow_clients; refusing its queries"
        );
    }
}

/// Control plane: log the suppression summary when a counting interval has
/// ended, whether or not refusals are still arriving. Returns the number of
/// summary lines logged.
pub(crate) fn flush_refusal_summary(limiter: &WarnLimiter) -> usize {
    let summaries = limiter.take_summaries();
    for s in &summaries {
        log_summary(s);
    }
    summaries.len()
}

fn log_summary(s: &SuppressedSummary) {
    let SuppressedSummary {
        refusals,
        addresses,
        exceeded,
        capacity,
        span,
    } = *s;
    let span_secs = span.as_secs();
    if exceeded {
        tracing::warn!(
            refusals,
            capacity,
            span_secs,
            "{refusals} refusals from more than {capacity} addresses were not logged in the last {span_secs} s"
        );
    } else {
        tracing::warn!(
            refusals,
            addresses,
            span_secs,
            "{refusals} refusals from {addresses} addresses were not logged in the last {span_secs} s"
        );
    }
}

/// Log a per-client connection-limit warning for `key` when the limiter
/// admits one.
pub(crate) fn log_conn_limited(limiter: &WarnLimiter, key: IpAddr) {
    if !limiter.conn_limited(key) {
        return;
    }
    tracing::warn!(
        client = %key,
        "per-client connection limit reached; closing the connection"
    );
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;

    fn manual() -> (RefusedGate, Arc<Mutex<Instant>>) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let c = now.clone();
        (
            RefusedGate::with_clock(Box::new(move || *c.lock().unwrap())),
            now,
        )
    }

    fn manual_warn() -> (WarnLimiter, Arc<Mutex<Instant>>) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let c = now.clone();
        (
            WarnLimiter::with_clock(Box::new(move || *c.lock().unwrap())),
            now,
        )
    }

    fn advance(now: &Arc<Mutex<Instant>>, d: Duration) {
        *now.lock().unwrap() += d;
    }

    fn total(g: &RefusedGate) -> u64 {
        g.suppressed().iter().map(|(_, n)| n).sum()
    }

    #[test]
    fn refused_gate_admits_the_limit_then_suppresses() {
        let (g, _) = manual();
        let admitted = (0..100).filter(|_| g.admit(Transport::Udp)).count();
        assert_eq!(admitted, REFUSED_EVENTS_PER_SECOND as usize);
        assert_eq!(total(&g), 90);
    }

    #[test]
    fn refused_gate_refills_each_second() {
        let (g, now) = manual();
        for _ in 0..50 {
            g.admit(Transport::Tcp);
        }
        *now.lock().unwrap() += Duration::from_millis(999);
        assert!(!g.admit(Transport::Tcp), "same window");
        *now.lock().unwrap() += Duration::from_millis(1);
        let admitted = (0..50).filter(|_| g.admit(Transport::Tcp)).count();
        assert_eq!(admitted, REFUSED_EVENTS_PER_SECOND as usize);
    }

    #[test]
    fn refused_gate_limit_is_shared_and_suppression_counted_per_transport() {
        let (g, _) = manual();
        let all = [Transport::Udp, Transport::Doh];
        let admitted = (0..30).filter(|i| g.admit(all[i % 2])).count();
        assert_eq!(admitted, REFUSED_EVENTS_PER_SECOND as usize);
        let s = g.suppressed();
        assert_eq!(s[slot(Transport::Udp)].1 + s[slot(Transport::Doh)].1, 20);
        assert_eq!(s[slot(Transport::Tcp)].1, 0);
    }

    #[test]
    fn refused_gate_concurrent_callers_never_exceed_the_limit() {
        let (g, _) = manual();
        let g = Arc::new(g);
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let g = g.clone();
                std::thread::spawn(move || (0..1000).filter(|_| g.admit(Transport::Udp)).count())
            })
            .collect();
        let admitted: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(admitted, REFUSED_EVENTS_PER_SECOND as usize);
        assert_eq!(total(&g), 8000 - u64::from(REFUSED_EVENTS_PER_SECOND));
    }

    #[test]
    fn refusal_warn_is_once_per_address_per_hour() {
        let (w, now) = manual_warn();
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        let b: IpAddr = "203.0.113.10".parse().unwrap();
        assert!(w.refuse(a), "the first refusal is logged");
        assert!(!w.refuse(a), "a repeat in the same second is not");
        advance(&now, Duration::from_secs(59 * 60));
        assert!(!w.refuse(a), "59 minutes is still within the hour");
        advance(&now, Duration::from_secs(60));
        assert!(w.refuse(b), "another address has its own allowance");
        advance(&now, Duration::from_secs(1));
        assert!(w.refuse(a), "an hour later it is logged again");
    }

    #[test]
    fn refusal_warn_is_one_line_per_second() {
        let (w, now) = manual_warn();
        let admitted = (0..20u8)
            .filter(|i| w.refuse(IpAddr::from([198, 51, 100, *i])))
            .count();
        assert_eq!(admitted, 1, "one refusal warning line a second");
        advance(&now, Duration::from_secs(1));
        // The address turned away by the ceiling was not recorded, so it is
        // admitted in the next second.
        assert!(w.refuse(IpAddr::from([198, 51, 100, 19])));
    }

    #[test]
    fn conn_limited_warn_is_once_per_key_per_minute() {
        let (w, now) = manual_warn();
        let key: IpAddr = "2001:db8:1:2::".parse().unwrap();
        assert!(w.conn_limited(key));
        assert!(!w.conn_limited(key));
        advance(&now, Duration::from_secs(59));
        assert!(!w.conn_limited(key));
        advance(&now, Duration::from_secs(1));
        assert!(w.conn_limited(key));
    }

    #[test]
    fn warn_table_is_bounded_and_evicts() {
        let (w, _) = manual_warn();
        for i in 0..(WARN_LIMITER_KEYS as u32 + 1000) {
            w.conn_limited(IpAddr::from(i.to_be_bytes()));
        }
        assert_eq!(w.inner.lock().unwrap().entries.len(), WARN_LIMITER_KEYS);
    }

    /// Capture the messages of the warning events emitted while `f` runs.
    fn capture(f: impl FnOnce()) -> Vec<String> {
        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Metadata, Subscriber};

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<String>>>);

        struct Message(String);

        impl Visit for Message {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={value:?} ", field.name()));
            }
        }

        impl Subscriber for Capture {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut message = Message(String::new());
                event.record(&mut message);
                self.0.lock().unwrap().push(message.0);
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        let capture = Capture::default();
        tracing::subscriber::with_default(capture.clone(), f);
        capture.0.lock().unwrap().clone()
    }

    #[test]
    fn warn_lines_name_the_client_and_are_rate_limited() {
        let (w, now) = manual_warn();
        let client: IpAddr = "203.0.113.9".parse().unwrap();
        let key: IpAddr = "2001:db8:1:2::".parse().unwrap();
        let lines = capture(|| {
            log_refused(&w, client);
            log_refused(&w, client);
            log_conn_limited(&w, key);
            log_conn_limited(&w, key);
        });
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("203.0.113.9") && l.contains("not in server.allow_clients")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("2001:db8:1:2::") && l.contains("per-client connection limit")),
            "{lines:?}"
        );

        advance(&now, Duration::from_secs(60 * 60));
        let lines = capture(|| {
            log_refused(&w, client);
            flush_refusal_summary(&w);
        });
        assert_eq!(
            lines.len(),
            2,
            "the address line and the summary: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l
                    .contains("1 refusals from 1 addresses were not logged in the last 3600 s")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("203.0.113.9") && l.contains("not in server.allow_clients")),
            "{lines:?}"
        );
    }

    #[test]
    fn a_flood_is_summarised_once_a_minute() {
        let (w, now) = manual_warn();
        let mut lines = 0u64;
        for i in 0..10_000u32 {
            if i > 0 && i % 2_000 == 0 {
                advance(&now, Duration::from_secs(1));
            }
            if w.refuse(IpAddr::from(i.to_be_bytes())) {
                lines += 1;
            }
        }
        assert!(
            w.take_summaries().is_empty(),
            "no summary before the minute"
        );
        assert_eq!(lines, 5, "one line per second of the flood");

        // A real client after the flood, in a later second, gets its line and
        // the minute's summary.
        advance(&now, Duration::from_secs(60));
        let client: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(w.refuse(client), "a client after the flood is logged");
        let s = w.take_summaries();
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(
            s[0].refusals,
            10_000 - lines,
            "every refusal left out is counted"
        );
        assert!(
            s[0].exceeded && s[0].capacity == DEFAULT_REFUSAL_SUMMARY_CAPACITY,
            "{} distinct addresses are more than the capacity: {s:?}",
            10_000 - lines
        );

        // The same client is within its hour, so it is not logged again...
        advance(&now, Duration::from_secs(1));
        assert!(!w.refuse(client));
        // ...until an hour has passed.
        advance(&now, Duration::from_secs(60 * 60));
        assert!(w.refuse(client));
    }

    #[test]
    fn fast_path_does_not_lock_once_the_second_is_spent() {
        let (w, now) = manual_warn();
        let first: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(w.refuse(first));
        let locks = w.lock_count();
        for i in 0..1_000u32 {
            assert!(!w.refuse(IpAddr::from((0xc000_0200 + i).to_be_bytes())));
        }
        assert_eq!(
            w.lock_count(),
            locks,
            "no lock once the second's line is claimed"
        );
        advance(&now, Duration::from_secs(1));
        let _ = w.refuse("198.51.100.2".parse().unwrap());
        assert_eq!(w.lock_count(), locks + 1, "a new second locks once");
    }

    #[test]
    fn a_warned_address_does_not_starve_others_of_their_first_line() {
        let (w, now) = manual_warn();
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        let b: IpAddr = "203.0.113.10".parse().unwrap();
        let c: IpAddr = "203.0.113.11".parse().unwrap();
        let d: IpAddr = "203.0.113.12".parse().unwrap();
        let mut a_lines = 0;
        for sec in 0..10u64 {
            if sec > 0 {
                advance(&now, Duration::from_secs(1));
            }
            // A is refused 100 times a second for the whole window.
            for _ in 0..100 {
                if w.refuse(a) {
                    a_lines += 1;
                }
            }
            // B, C and D have a single refusal each, in seconds 2, 4 and 6.
            let newcomer = match sec {
                2 => Some(b),
                4 => Some(c),
                6 => Some(d),
                _ => None,
            };
            if let Some(client) = newcomer {
                assert!(
                    w.refuse(client),
                    "a newcomer is logged in its second even while A keeps being refused"
                );
            }
        }
        assert_eq!(a_lines, 1, "A is logged once and then within its hour");
    }

    #[test]
    fn summary_is_flushed_even_when_every_refusal_is_within_its_hour() {
        let (w, now) = manual_warn();
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(w.refuse(a), "the first refusal is logged");
        for _ in 0..59 {
            advance(&now, Duration::from_secs(1));
            assert!(!w.refuse(a));
        }
        advance(&now, Duration::from_secs(1));
        let s = w.take_summaries();
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(
            (s[0].refusals, s[0].addresses, s[0].exceeded),
            (59, 1, false)
        );
    }

    /// Every address hashes to the same value, so the set can only tell
    /// them apart by comparing full addresses.
    #[derive(Clone, Default)]
    struct Collide;

    struct CollideHasher;

    impl std::hash::Hasher for CollideHasher {
        fn finish(&self) -> u64 {
            7
        }
        fn write(&mut self, _: &[u8]) {}
    }

    impl BuildHasher for Collide {
        type Hasher = CollideHasher;
        fn build_hasher(&self) -> CollideHasher {
            CollideHasher
        }
    }

    const MINUTE: Duration = Duration::from_secs(60);

    fn v4(i: u32) -> IpAddr {
        IpAddr::from((0x0a00_0000 + i).to_be_bytes())
    }

    fn v6(i: u32) -> IpAddr {
        IpAddr::from(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16,
        ))
    }

    fn counter(capacity: usize) -> RefusalCounter {
        RefusalCounter::with_hasher(Duration::ZERO, capacity, RandomState::new())
    }

    fn one(mut v: Vec<SuppressedSummary>) -> SuppressedSummary {
        assert_eq!(v.len(), 1, "{v:?}");
        v.remove(0)
    }

    #[test]
    fn forced_hash_collisions_are_resolved_by_full_address_equality() {
        let c = RefusalCounter::with_hasher(Duration::ZERO, 4096, Collide);
        for round in 0..3 {
            for i in 0..100 {
                c.record(v4(i));
                c.record(v6(i));
            }
            // The v4-mapped form is the same client as the IPv4 address.
            if round == 0 {
                c.record(IpAddr::V6(
                    std::net::Ipv4Addr::from(0x0a00_0000u32).to_ipv6_mapped(),
                ));
            }
        }
        let s = one(c.roll(MINUTE));
        assert_eq!((s.refusals, s.addresses, s.exceeded), (601, 200, false));
    }

    #[test]
    fn capacity_distinct_addresses_are_exact_and_duplicates_never_overflow() {
        let c = counter(64);
        for i in 0..64 {
            c.record(v4(i));
        }
        // A full set: repeats of tracked addresses are not new addresses.
        for i in 0..64 {
            c.record(v4(i));
        }
        let s = one(c.roll(MINUTE));
        assert_eq!(
            (s.refusals, s.addresses, s.exceeded, s.capacity),
            (128, 64, false, 64)
        );
    }

    #[test]
    fn one_more_distinct_address_than_capacity_is_more_than_capacity() {
        let c = counter(64);
        for i in 0..65 {
            c.record(v4(i));
        }
        for i in 0..65 {
            c.record(v4(i));
        }
        let s = one(c.roll(MINUTE));
        assert_eq!((s.refusals, s.exceeded, s.capacity), (130, true, 64));
    }

    #[test]
    fn the_summary_comes_on_the_minute_without_more_refusals_and_only_once() {
        let c = counter(4096);
        c.record(v4(1));
        c.record(v4(2));
        c.record(v4(1));
        // Ticks every 5 s; no refusal after the first second.
        let mut taken = Vec::new();
        for tick in 1..=30u64 {
            let now = Duration::from_secs(tick * 5);
            let got = c.roll(now);
            if now < MINUTE {
                assert!(got.is_empty(), "{now:?}: {got:?}");
            }
            taken.extend(got);
        }
        assert_eq!(
            taken,
            vec![SuppressedSummary {
                refusals: 3,
                addresses: 2,
                exceeded: false,
                capacity: 4096,
                span: MINUTE,
            }],
            "one summary, at the minute; quiet intervals log nothing"
        );
    }

    #[test]
    fn tracking_resets_each_interval() {
        let c = counter(2);
        for i in 0..3 {
            c.record(v4(i));
        }
        let s = one(c.roll(MINUTE));
        assert!(s.exceeded);
        // The new interval starts empty: the same addresses count again, and
        // the overflow of the previous interval does not carry over.
        c.record(v4(0));
        c.record(v4(0));
        c.record(v4(1));
        let s = one(c.roll(MINUTE * 2 + Duration::from_secs(3)));
        assert_eq!(
            (s.refusals, s.addresses, s.exceeded, s.span),
            (3, 2, false, MINUTE + Duration::from_secs(3))
        );
    }

    #[test]
    fn a_changed_capacity_applies_from_the_next_interval() {
        let c = counter(4);
        c.set_capacity(2);
        for i in 0..4 {
            c.record(v4(i));
        }
        let s = one(c.roll(MINUTE));
        assert_eq!(
            (s.addresses, s.exceeded, s.capacity),
            (4, false, 4),
            "the current interval keeps its capacity"
        );
        for i in 0..4 {
            c.record(v4(i));
        }
        let s = one(c.roll(MINUTE * 2));
        assert_eq!((s.exceeded, s.capacity), (true, 2));
    }

    #[test]
    fn a_held_interval_is_read_once_released_and_no_third_interval_starts() {
        let c = counter(4096);
        c.record(v4(1));
        // A data-plane thread is still inside the interval when it ends.
        let straggler = c.current.load_full();
        assert!(c.roll(MINUTE).is_empty(), "not readable while held");
        let current = c.current.load_full();
        assert_eq!(current.started, MINUTE, "the next interval started");
        drop(current);
        c.record(v4(2));
        // Held past another whole minute: the current interval keeps
        // counting and no third interval is started.
        for tick in 1..=30u64 {
            assert!(c.roll(MINUTE + Duration::from_secs(tick * 5)).is_empty());
            assert_eq!(c.current.load().started, MINUTE);
        }
        // The straggler finishes its update, then lets go.
        straggler.record(v4(3));
        drop(straggler);
        let now = MINUTE * 4;
        let got = c.roll(now);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(
            (got[0].refusals, got[0].addresses, got[0].span),
            (2, 2, MINUTE),
            "the held interval, with the straggler's refusal"
        );
        assert_eq!(
            (got[1].refusals, got[1].addresses, got[1].span),
            (1, 1, MINUTE * 3),
            "the interval that kept counting meanwhile"
        );
        assert!(c.pending.lock().unwrap().is_none());
    }

    #[test]
    fn concurrent_refusals_across_rollovers_are_conserved_and_never_overcounted() {
        const THREADS: u32 = 4;
        const EACH: u64 = 20_000;
        for _ in 0..20 {
            let c = Arc::new(counter(4096));
            let start = Arc::new(std::sync::Barrier::new(THREADS as usize + 1));
            let handles: Vec<_> = (0..THREADS)
                .map(|t| {
                    let (c, start) = (c.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        // Each thread is one client address.
                        for _ in 0..EACH {
                            c.record(v6(t));
                        }
                    })
                })
                .collect();
            start.wait();
            let mut summaries = Vec::new();
            let mut now = Duration::ZERO;
            while handles.iter().any(|h| !h.is_finished()) {
                now += MINUTE;
                summaries.extend(c.roll(now));
            }
            for h in handles {
                h.join().unwrap();
            }
            // Drain: a pending interval, then the last one.
            for _ in 0..2 {
                now += MINUTE;
                summaries.extend(c.roll(now));
            }
            let total: u64 = summaries.iter().map(|s| s.refusals).sum();
            assert_eq!(total, u64::from(THREADS) * EACH, "{summaries:?}");
            for s in &summaries {
                assert!(!s.exceeded);
                assert!(
                    s.addresses >= 1 && s.addresses <= u64::from(THREADS).min(s.refusals),
                    "{s:?}"
                );
            }
        }
    }

    #[test]
    fn concurrent_distinct_addresses_are_counted_exactly() {
        for _ in 0..20 {
            let c = Arc::new(counter(4096));
            let start = Arc::new(std::sync::Barrier::new(5));
            let handles: Vec<_> = (0..4u32)
                .map(|t| {
                    let (c, start) = (c.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        // Overlapping ranges: 0..1000 shifted by 250 per
                        // thread, 1750 distinct in all.
                        for i in 0..1000 {
                            c.record(v4(t * 250 + i));
                        }
                    })
                })
                .collect();
            start.wait();
            for h in handles {
                h.join().unwrap();
            }
            let s = one(c.roll(MINUTE));
            assert_eq!((s.refusals, s.addresses, s.exceeded), (4000, 1750, false));
        }
    }

    #[test]
    fn rolling_over_never_takes_a_data_plane_lock() {
        let (w, now) = manual_warn();
        for i in 0..100 {
            let _ = w.refuse(v4(i));
        }
        let locks = w.lock_count();
        advance(&now, MINUTE);
        assert_eq!(w.take_summaries().len(), 1);
        assert!(w.take_summaries().is_empty());
        assert_eq!(w.lock_count(), locks, "the warning table is not touched");
    }

    #[test]
    fn the_flushed_summary_lines_are_exact() {
        let (w, now) = manual_warn();
        let w = w.with_summary_capacity(3);
        for i in 0..3 {
            let _ = w.refuse(v4(i));
            let _ = w.refuse(v4(i));
        }
        advance(&now, MINUTE);
        let lines = capture(|| assert_eq!(flush_refusal_summary(&w), 1));
        assert!(
            lines[0].contains("5 refusals from 3 addresses were not logged in the last 60 s"),
            "{lines:?}"
        );
        assert!(capture(|| assert_eq!(flush_refusal_summary(&w), 0)).is_empty());

        // A new second: the first is logged, four more are not.
        for i in 0..5 {
            let _ = w.refuse(v4(100 + i));
        }
        advance(&now, MINUTE);
        let lines = capture(|| assert_eq!(flush_refusal_summary(&w), 1));
        assert!(
            lines[0].contains("from more than 3 addresses were not logged in the last 60 s"),
            "{lines:?}"
        );
    }
}
