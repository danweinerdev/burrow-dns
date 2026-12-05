//! A small HDR-style (log-linear) latency histogram over nanoseconds.
//!
//! Values below 128 ns are exact; above that each power of two is split into
//! 64 sub-buckets, so a reported quantile is at most 1/64 (1.6 %) above the
//! true value. Quantiles report the bucket's upper bound (conservative); the
//! maximum is tracked exactly.

const SUB_BITS: u32 = 6;
const SUB: u64 = 1 << SUB_BITS; // 64
const LINEAR: u64 = SUB * 2; // 128 exact buckets
const BUCKETS: usize = LINEAR as usize + (63 - SUB_BITS as usize) * SUB as usize;

#[derive(Clone)]
pub struct Hist {
    counts: Vec<u64>,
    total: u64,
    max: u64,
    min: u64,
}

impl Default for Hist {
    fn default() -> Self {
        Self::new()
    }
}

fn index(v: u64) -> usize {
    if v < LINEAR {
        return v as usize;
    }
    let exp = 63 - v.leading_zeros(); // >= 7
    let shift = exp - SUB_BITS;
    let m = v >> shift; // in [64, 128)
    (LINEAR + u64::from(shift - 1) * SUB + (m - SUB)) as usize
}

/// Largest value that lands in bucket `i`.
fn upper(i: usize) -> u64 {
    let i = i as u64;
    if i < LINEAR {
        return i;
    }
    let k = i - LINEAR;
    let shift = k / SUB + 1;
    let m = k % SUB + SUB;
    // Wraps to u64::MAX for the top bucket, whose bound is 2^64.
    ((m + 1) << shift).wrapping_sub(1)
}

impl Hist {
    pub fn new() -> Self {
        Hist {
            counts: vec![0; BUCKETS],
            total: 0,
            max: 0,
            min: u64::MAX,
        }
    }

    pub fn record(&mut self, ns: u64) {
        self.counts[index(ns)] += 1;
        self.total += 1;
        self.max = self.max.max(ns);
        self.min = self.min.min(ns);
    }

    pub fn merge(&mut self, o: &Hist) {
        for (a, b) in self.counts.iter_mut().zip(&o.counts) {
            *a += b;
        }
        self.total += o.total;
        self.max = self.max.max(o.max);
        self.min = self.min.min(o.min);
    }

    pub fn count(&self) -> u64 {
        self.total
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    /// Value at quantile `q` (0..=1), as the upper bound of its bucket,
    /// capped at the exact maximum. 0 when empty.
    pub fn quantile(&self, q: f64) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let rank = ((q * self.total as f64).ceil() as u64).clamp(1, self.total);
        let mut seen = 0;
        for (i, c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                return upper(i).min(self.max);
            }
        }
        self.max
    }

    /// Number of samples strictly above `ns` (bucket resolution).
    pub fn count_above(&self, ns: u64) -> u64 {
        let i = index(ns);
        self.counts[i + 1..].iter().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_contiguous_and_bounded() {
        let mut prev = None;
        for v in 0..200_000u64 {
            let i = index(v);
            assert!(upper(i) >= v);
            if v >= LINEAR {
                // relative error of the upper bound
                assert!((upper(i) - v) as f64 / v as f64 <= 1.0 / 64.0 + 1e-9);
            }
            if let Some(p) = prev {
                assert!(i == p || i == p + 1, "gap at {v}");
            }
            prev = Some(i);
        }
        for v in [u64::MAX / 2, u64::MAX - 1, u64::MAX] {
            let i = index(v);
            assert!(i < BUCKETS);
            assert!(upper(i) >= v);
        }
        assert_eq!(index(u64::MAX), BUCKETS - 1);
    }

    #[test]
    fn quantiles() {
        let mut h = Hist::new();
        for v in 1..=10_000u64 {
            h.record(v * 1000);
        }
        let p50 = h.quantile(0.5);
        let p99 = h.quantile(0.99);
        assert!((5_000_000..=5_000_000 * 65 / 64).contains(&p50), "{p50}");
        assert!((9_900_000..=9_900_000 * 65 / 64).contains(&p99), "{p99}");
        assert_eq!(h.quantile(1.0), 10_000_000);
        assert_eq!(h.max(), 10_000_000);
        assert_eq!(h.count_above(9_999_000 * 65 / 64), 0);
        assert!(h.count_above(5_000_000) >= 4_900);
    }
}
