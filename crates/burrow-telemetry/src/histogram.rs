//! Bounded-memory latency histogram with fixed log-scale buckets.

/// Lower edge of the first regular bucket, in milliseconds.
const MIN_MS: f64 = 0.1;
/// Upper edge of the last regular bucket, in milliseconds.
const MAX_MS: f64 = 10_000.0;
/// Buckets per decade. Five decades (0.1 ms to 10 s) give 100 regular buckets; adjacent edges
/// differ by a factor of 10^(1/20), about 12.2%, which bounds the percentile error.
const PER_DECADE: usize = 20;
const DECADES: usize = 5;
const REGULAR: usize = PER_DECADE * DECADES;
/// Index 0 holds values below `MIN_MS`; the last index holds values at or above `MAX_MS`.
const BUCKETS: usize = REGULAR + 2;

/// Worst-case relative error of a reported percentile for in-range samples.
pub const RELATIVE_ERROR: f64 = 0.123;

/// Fixed-size histogram: 102 counters regardless of sample count.
#[derive(Clone, Debug)]
pub struct LatencyHistogram {
    counts: [u64; BUCKETS],
    total: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

fn upper_edge(i: usize) -> f64 {
    MIN_MS * 10f64.powf(i as f64 / PER_DECADE as f64)
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            counts: [0; BUCKETS],
            total: 0,
        }
    }

    pub fn record(&mut self, ms: f64) {
        let idx = if ms.is_nan() || ms < MIN_MS {
            0
        } else if ms >= MAX_MS {
            BUCKETS - 1
        } else {
            let i = ((ms / MIN_MS).log10() * PER_DECADE as f64).floor() as usize;
            1 + i.min(REGULAR - 1)
        };
        self.counts[idx] += 1;
        self.total += 1;
    }

    pub fn count(&self) -> u64 {
        self.total
    }

    /// Estimated latency (ms) at quantile `q` in `0.0..=1.0`, or `None` with no samples.
    ///
    /// Reports the upper edge of the bucket holding the sample, so it never under-reports in
    /// range. Samples below 0.1 ms report 0.1; samples at or above 10 s report 10 000.
    pub fn quantile(&self, q: f64) -> Option<f64> {
        if self.total == 0 {
            return None;
        }
        let rank = ((q.clamp(0.0, 1.0) * self.total as f64).ceil() as u64).max(1);
        let mut seen = 0;
        for (i, c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                return Some(match i {
                    0 => MIN_MS,
                    i if i == BUCKETS - 1 => MAX_MS,
                    i => upper_edge(i),
                });
            }
        }
        Some(MAX_MS)
    }
}
