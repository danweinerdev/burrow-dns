//! Exponential backoff with jitter, shared by the exporters.

use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

use tokio::time::Instant;

const INITIAL: Duration = Duration::from_secs(1);
const MAX: Duration = Duration::from_secs(60);

/// Retry gate: 1 s doubling to 60 s, each delay jittered into [0.75, 1.0] of its base.
#[derive(Debug)]
pub(crate) struct Backoff {
    initial: Duration,
    max: Duration,
    failures: u32,
    retry_at: Option<Instant>,
}

impl Backoff {
    pub(crate) fn new() -> Self {
        Self {
            initial: INITIAL,
            max: MAX,
            failures: 0,
            retry_at: None,
        }
    }

    pub(crate) fn with_bounds(mut self, initial: Duration, max: Duration) -> Self {
        self.initial = initial;
        self.max = max;
        self
    }

    /// When the next attempt is allowed, if backing off.
    pub(crate) fn retry_at(&self) -> Option<Instant> {
        self.retry_at
    }

    /// True while a send must not be attempted yet.
    pub(crate) fn blocked(&self) -> bool {
        self.retry_at.is_some_and(|t| Instant::now() < t)
    }

    pub(crate) fn success(&mut self) {
        self.failures = 0;
        self.retry_at = None;
    }

    /// Record a failure and schedule the next attempt; returns the delay.
    pub(crate) fn failure(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let exp = self.failures.saturating_sub(1).min(16);
        let base = self.initial.saturating_mul(1 << exp).min(self.max);
        // Jitter so retries from many instances spread out.
        let r = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        let delay = base.mul_f64(0.75 + 0.25 * (r % 1000) as f64 / 999.0);
        self.retry_at = Some(Instant::now() + delay);
        delay
    }
}
