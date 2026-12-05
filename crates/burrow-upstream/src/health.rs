//! Per-member health: smoothed latency, consecutive failures and probe timing.
//!
//! All state is atomics, so the two data-plane workers share it without locks.
//! Updates are load/store races by design: a lost EWMA update or a double
//! failure count is harmless, and the one decision that must be exact (who
//! gets to send a probe) uses compare-and-swap.
//!
//! A failure counts toward the unhealthy threshold only when the member has
//! answered nothing since that attempt was sent: an upstream that answers
//! other queries is alive, and the failure is then about that one name.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

/// Smoothing factor of the latency EWMA: `new = α·sample + (1-α)·old`.
pub const EWMA_ALPHA: f64 = 0.3;
/// Consecutive failures after which a member is unhealthy.
pub const UNHEALTHY_AFTER_FAILURES: u32 = 3;
/// While unhealthy, at most one real query per interval is let through as a probe.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(10);

const PROBE_INTERVAL_MS: u64 = PROBE_INTERVAL.as_millis() as u64;

/// No success yet, in the [`Health::last_success_ms`] clock.
const NO_SUCCESS: u64 = u64::MAX;

/// A health snapshot of one member, for telemetry.
#[derive(Debug, Clone, PartialEq)]
pub struct MemberHealth {
    pub label: Arc<str>,
    pub healthy: bool,
    /// Smoothed latency; `None` until the first success.
    pub ewma_ms: Option<f64>,
    pub consecutive_failures: u32,
}

#[derive(Debug)]
pub(crate) struct Health {
    base: Instant,
    /// Smoothed latency in µs; 0 means no sample yet.
    ewma_us: AtomicU64,
    failures: AtomicU32,
    /// Milliseconds since `base` of the last success, or [`NO_SUCCESS`].
    last_success_ms: AtomicU64,
    /// Milliseconds since `base` of the last probe grant (or of the moment the
    /// member turned unhealthy). Only meaningful while unhealthy.
    last_probe_ms: AtomicU64,
}

impl Health {
    pub(crate) fn new(base: Instant) -> Health {
        Health {
            base,
            ewma_us: AtomicU64::new(0),
            failures: AtomicU32::new(0),
            last_success_ms: AtomicU64::new(NO_SUCCESS),
            last_probe_ms: AtomicU64::new(0),
        }
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }

    pub(crate) fn is_healthy(&self) -> bool {
        self.failures.load(Ordering::Relaxed) < UNHEALTHY_AFTER_FAILURES
    }

    /// EWMA in µs, `None` while untried.
    pub(crate) fn ewma_us(&self) -> Option<u64> {
        match self.ewma_us.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        }
    }

    pub(crate) fn record_success(&self, latency: Duration) {
        let sample = (latency.as_micros() as u64).max(1);
        let old = self.ewma_us.load(Ordering::Relaxed);
        let new = if old == 0 {
            sample
        } else {
            (EWMA_ALPHA * sample as f64 + (1.0 - EWMA_ALPHA) * old as f64) as u64
        };
        self.ewma_us.store(new.max(1), Ordering::Relaxed);
        self.last_success_ms.store(self.now_ms(), Ordering::Relaxed);
        self.failures.store(0, Ordering::Relaxed);
    }

    /// Whether the member has answered nothing since an attempt sent at
    /// `sent_ms`. A member that answered anything after that (even for
    /// another query) is alive, so the failure is about that one name.
    fn silent_since(&self, sent_ms: u64) -> bool {
        let last = self.last_success_ms.load(Ordering::Relaxed);
        last == NO_SUCCESS || last < sent_ms
    }

    /// Record a failed attempt sent at `sent_ms`, counting it toward the
    /// unhealthy threshold only if the member has been silent since.
    pub(crate) fn record_failure(&self, sent_ms: u64) {
        if !self.silent_since(sent_ms) {
            return;
        }
        let prev = self
            .failures
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |f| {
                Some(f.saturating_add(1))
            })
            .unwrap_or(u32::MAX);
        if prev.saturating_add(1) == UNHEALTHY_AFTER_FAILURES {
            self.last_probe_ms.store(self.now_ms(), Ordering::Relaxed);
        }
    }

    /// Milliseconds since the last probe grant.
    pub(crate) fn probe_age_ms(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_probe_ms.load(Ordering::Relaxed))
    }

    /// Claims the probe slot if this member is unhealthy and a probe is due.
    /// Exactly one concurrent caller wins.
    pub(crate) fn try_claim_probe(&self, now: u64) -> bool {
        if self.is_healthy() {
            return false;
        }
        let last = self.last_probe_ms.load(Ordering::Relaxed);
        now.saturating_sub(last) >= PROBE_INTERVAL_MS
            && self
                .last_probe_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    /// Stamps a probe grant without a due check, used for every attempt to a
    /// group with no healthy member. The group picks the most overdue member,
    /// so each attempt rotates to the one that has waited longest.
    pub(crate) fn force_probe(&self, now: u64) {
        self.last_probe_ms.store(now, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self, label: &Arc<str>) -> MemberHealth {
        MemberHealth {
            label: label.clone(),
            healthy: self.is_healthy(),
            ewma_ms: self.ewma_us().map(|us| us as f64 / 1000.0),
            consecutive_failures: self.failures.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn health_ewma_smooths() {
        let h = Health::new(Instant::now());
        assert_eq!(h.ewma_us(), None);
        h.record_success(Duration::from_millis(100));
        assert_eq!(h.ewma_us(), Some(100_000));
        h.record_success(Duration::from_millis(200));
        assert_eq!(h.ewma_us(), Some(130_000));
    }

    #[tokio::test(start_paused = true)]
    async fn health_three_failures_unhealthy_success_resets() {
        let h = Health::new(Instant::now());
        h.record_failure(h.now_ms());
        h.record_failure(h.now_ms());
        assert!(h.is_healthy());
        h.record_failure(h.now_ms());
        assert!(!h.is_healthy());
        h.record_success(Duration::from_millis(5));
        assert!(h.is_healthy());
        assert_eq!(h.snapshot(&Arc::from("x")).consecutive_failures, 0);
    }

    /// Failures whose attempt was sent before the last success are about the
    /// queried name, not the upstream, so they do not count.
    #[tokio::test(start_paused = true)]
    async fn health_failures_after_an_answer_do_not_count() {
        let h = Health::new(Instant::now());
        tokio::time::advance(Duration::from_millis(10)).await;
        let sent = h.now_ms();
        tokio::time::advance(Duration::from_millis(10)).await;
        h.record_success(Duration::from_millis(5));
        for _ in 0..4 {
            h.record_failure(sent);
        }
        assert!(
            h.is_healthy(),
            "the member answered after the attempt was sent"
        );
        assert_eq!(h.snapshot(&Arc::from("x")).consecutive_failures, 0);

        // Silent since the attempt: the failures count.
        tokio::time::advance(Duration::from_millis(5)).await;
        let sent = h.now_ms();
        for _ in 0..UNHEALTHY_AFTER_FAILURES {
            h.record_failure(sent);
        }
        assert!(!h.is_healthy());
    }

    #[tokio::test(start_paused = true)]
    async fn health_probe_claimed_once_per_interval() {
        let h = Health::new(Instant::now());
        for _ in 0..3 {
            h.record_failure(h.now_ms());
        }
        assert!(!h.try_claim_probe(h.now_ms()));
        tokio::time::advance(PROBE_INTERVAL).await;
        assert!(h.try_claim_probe(h.now_ms()));
        assert!(!h.try_claim_probe(h.now_ms()));
    }
}
