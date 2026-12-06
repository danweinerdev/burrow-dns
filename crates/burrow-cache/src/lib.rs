//! Owns the LRU answer cache, TTL clamping, negative caching and serve-stale.
//!
//! # API shape
//!
//! Time is passed in as `now: Instant`, so tests never sleep.
//!
//! The pipeline calls [`Cache::get`] first. It returns only a *fresh* answer
//! (TTLs decremented by the elapsed time) or `None`. After every upstream has
//! failed it calls [`Cache::get_stale`], which returns only an expired entry
//! still inside the stale window (all TTLs set to [`STALE_TTL`]). The caller
//! never has to re-check freshness. Entries that are expired but inside the
//! stale window stay in the cache until [`Cache::get_stale`] needs them, they
//! age out past the window, or LRU pushes them out.
//!
//! # Size gate
//!
//! An answer whose DNS wire size exceeds [`MAX_CACHED_WIRE_SIZE`] is never
//! stored ([`Inserted::Oversize`]); the caller still serves it and counts it.
//! The size is that of a response carrying the key's question and the
//! entry's three sections, with name compression and without OPT, so it does
//! not depend on the upstream's EDNS padding or the client's EDNS.
//!
//! # Epochs
//!
//! [`Cache::invalidate`] empties the cache and starts a new *epoch*. The
//! `*_in` methods take the epoch the caller's query started in: a lookup or
//! insert from an older epoch misses and stores nothing. A query that was
//! already in flight when the routes changed therefore can neither read an
//! entry of the new routes nor put its old-route answer into the new cache.
//! The epoch is checked under the shard lock that guards the entry, and
//! `invalidate` bumps the epoch before it clears each shard under that same
//! lock, so an insert either lands before its shard is cleared or sees the
//! new epoch and is refused. The plain methods ([`Cache::get`],
//! [`Cache::insert`], [`Cache::get_stale`]) use the current epoch.

use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinEncodable;
use lru::LruCache;
use parking_lot::Mutex;

/// TTL (seconds) put on every record of a stale answer (RFC 8767).
pub const STALE_TTL: u32 = 30;

/// Largest DNS wire size, in bytes, of an answer the cache stores (PRD
/// § Cache, oversize answers). Larger answers are served but not cached.
pub const MAX_CACHED_WIRE_SIZE: usize = 4096;

/// What [`Cache::insert_in`] did with an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inserted {
    /// Stored.
    Cached,
    /// Cacheable, but its wire size exceeds [`MAX_CACHED_WIRE_SIZE`]; not
    /// stored. Reported whatever the epoch, as the answer is served anyway.
    Oversize,
    /// The cache was invalidated since the caller's epoch; not stored.
    StaleEpoch,
    /// Never cached: the cache is disabled, the rcode is not NOERROR or
    /// NXDOMAIN, a negative answer has no SOA, or the clamped TTL is 0.
    NotCacheable,
}

/// Number of independently locked shards. Fixed at construction so that a
/// key's shard never changes and a reload never has to move entries.
const SHARDS: usize = 8;

/// Plain-value cache settings; mapped from the daemon config elsewhere.
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// Maximum number of entries across all shards. 0 disables caching.
    pub capacity: usize,
    /// Lower clamp for every cached TTL.
    pub min_ttl: Duration,
    /// Upper clamp for every cached TTL.
    pub max_ttl: Duration,
    /// How long after expiry an entry may still be served stale.
    pub stale_window: Duration,
}

/// The DNSSEC request bits that are part of a [`CacheKey`] (PRD § Cache): a
/// client asking for DNSSEC records (DO) or for unvalidated data (CD) never
/// shares an entry with a client that asked differently.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DnssecBits {
    /// The EDNS DO bit (RFC 3225). A query without an OPT record has DO clear.
    pub dnssec_ok: bool,
    /// The header CD bit (RFC 4035 § 3.2.2).
    pub checking_disabled: bool,
}

impl DnssecBits {
    /// The DO and CD bits of a client's query.
    pub fn of(request: &Message) -> Self {
        Self {
            dnssec_ok: request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            checking_disabled: request.metadata.checking_disabled,
        }
    }
}

/// Cache key: lowercased name, record type, class, and the DO and CD bits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    name: LowerName,
    rtype: RecordType,
    class: DNSClass,
    dnssec: DnssecBits,
}

impl CacheKey {
    /// Builds the key of a plain query (DO and CD clear); the name is
    /// lowercased so lookups are case-insensitive. Use
    /// [`CacheKey::with_dnssec`] for a client's query.
    pub fn new(name: &Name, rtype: RecordType, class: DNSClass) -> Self {
        Self {
            name: LowerName::new(name),
            rtype,
            class,
            dnssec: DnssecBits::default(),
        }
    }

    /// This key with the given DO and CD bits, usually
    /// [`DnssecBits::of`] the client's query.
    pub fn with_dnssec(mut self, dnssec: DnssecBits) -> Self {
        self.dnssec = dnssec;
        self
    }
}

/// The parts of an upstream response that are cached and replayed.
#[derive(Debug, Clone)]
pub struct ResponseParts {
    pub rcode: ResponseCode,
    /// The upstream's AD bit. The cache stores and returns it as is; whether
    /// a client may see it (RFC 6840 § 5.8) is the caller's decision.
    pub authentic_data: bool,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

/// A cached answer as handed to the pipeline, with TTLs already adjusted.
pub type CachedAnswer = ResponseParts;

#[derive(Debug)]
struct Entry {
    parts: ResponseParts,
    inserted: Instant,
    /// Effective TTL in seconds (after clamping).
    ttl: u32,
}

impl Entry {
    fn expiry(&self) -> Instant {
        self.inserted + Duration::from_secs(u64::from(self.ttl))
    }
}

/// Sharded, thread-safe LRU answer cache.
///
/// Settings can be changed while queries run with [`Cache::apply_config`].
///
/// # Capacity and the shard count
///
/// The shard count is fixed (8 by default), so a non-zero capacity below the
/// shard count is rounded up to one entry per shard. Capacity 0 disables the
/// cache: inserts are refused, lookups miss and the contents are dropped.
pub struct Cache {
    shards: Vec<Mutex<LruCache<CacheKey, Entry>>>,
    hasher: RandomState,
    /// `min_ttl << 32 | max_ttl`, in one atomic so a reader never sees a
    /// min above the max.
    ttl_clamp: AtomicU64,
    /// Stale window in nanoseconds (saturating).
    stale_window: AtomicU64,
    enabled: AtomicBool,
    /// The current epoch (see the module docs, *Epochs*).
    epoch: AtomicU64,
    /// Serialises `apply_config` and `invalidate` calls.
    apply: Mutex<()>,
}

fn secs(d: Duration) -> u32 {
    u32::try_from(d.as_secs()).unwrap_or(u32::MAX)
}

fn pack_clamp(config: &CacheConfig) -> u64 {
    let min = secs(config.min_ttl);
    let max = secs(config.max_ttl).max(min);
    (u64::from(min) << 32) | u64::from(max)
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Size of shard `i` of `n` for a non-zero `capacity`: the sizes sum to
/// `capacity`, or to `n` when the capacity is smaller than the shard count.
fn shard_size(capacity: usize, n: usize, i: usize) -> NonZeroUsize {
    let total = capacity.max(n);
    NonZeroUsize::new(total / n + usize::from(i < total % n)).expect("shard size is at least 1")
}

impl Cache {
    pub fn new(config: &CacheConfig) -> Self {
        Self::with_shards(config, SHARDS)
    }

    fn with_shards(config: &CacheConfig, n: usize) -> Self {
        let shards = (0..n)
            .map(|i| {
                // A disabled cache keeps placeholder shards of size 1.
                let size = if config.capacity == 0 {
                    NonZeroUsize::MIN
                } else {
                    shard_size(config.capacity, n, i)
                };
                Mutex::new(LruCache::new(size))
            })
            .collect();
        Self {
            shards,
            hasher: RandomState::new(),
            ttl_clamp: AtomicU64::new(pack_clamp(config)),
            stale_window: AtomicU64::new(nanos(config.stale_window)),
            enabled: AtomicBool::new(config.capacity > 0),
            epoch: AtomicU64::new(0),
            apply: Mutex::new(()),
        }
    }

    /// The current epoch. A query reads it once, before its first lookup,
    /// and passes it to every `*_in` call it makes.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Empties the cache and starts a new epoch, which it returns. From the
    /// moment it starts, lookups and inserts from earlier epochs miss and
    /// store nothing (see the module docs, *Epochs*). Settings are kept.
    pub fn invalidate(&self) -> u64 {
        let _serial = self.apply.lock();
        let epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        for shard in &self.shards {
            shard.lock().clear();
        }
        epoch
    }

    /// Applies new settings to the live cache without clearing it.
    ///
    /// Safe to call while queries run. TTL clamps affect only later inserts
    /// (stored entries keep their expiry); the stale window applies to the
    /// next read. A smaller capacity evicts least-recently-used entries, one
    /// shard at a time, so a query waits for at most one shard's resize.
    /// Capacity 0 disables the cache and drops its contents; going back above
    /// 0 re-enables it, empty.
    pub fn apply_config(&self, config: &CacheConfig) {
        let _serial = self.apply.lock();
        self.ttl_clamp.store(pack_clamp(config), Ordering::Relaxed);
        self.stale_window
            .store(nanos(config.stale_window), Ordering::Relaxed);

        let n = self.shards.len();
        if config.capacity == 0 {
            self.enabled.store(false, Ordering::Release);
            for shard in &self.shards {
                shard.lock().clear();
            }
            return;
        }
        for (i, shard) in self.shards.iter().enumerate() {
            shard.lock().resize(shard_size(config.capacity, n, i));
        }
        self.enabled.store(true, Ordering::Release);
    }

    fn stale_window(&self) -> Duration {
        Duration::from_nanos(self.stale_window.load(Ordering::Relaxed))
    }

    fn shard(&self, key: &CacheKey) -> Option<&Mutex<LruCache<CacheKey, Entry>>> {
        if !self.enabled.load(Ordering::Acquire) {
            return None;
        }
        let h = self.hasher.hash_one(key);
        // Truncation is fine: only used to pick a shard.
        Some(&self.shards[(h as usize) % self.shards.len()])
    }

    fn clamp(&self, ttl: u32) -> u32 {
        let packed = self.ttl_clamp.load(Ordering::Relaxed);
        // Truncation is the point: low half is max, high half is min.
        ttl.clamp((packed >> 32) as u32, packed as u32)
    }

    /// [`Cache::insert_in`] in the current epoch. Returns whether it was
    /// cached.
    pub fn insert(&self, key: CacheKey, parts: ResponseParts, now: Instant) -> bool {
        self.insert_in(self.epoch(), key, parts, now) == Inserted::Cached
    }

    /// Stores a response for a query that started in `epoch`.
    ///
    /// Positive answers use the minimum answer TTL; NXDOMAIN and NODATA use
    /// min(SOA TTL, SOA MINIMUM) from the authority section (RFC 2308) and are
    /// skipped without a SOA. Other rcodes are never cached, nor is anything
    /// whose clamped TTL is 0. An answer that would be cached but is larger
    /// than [`MAX_CACHED_WIRE_SIZE`] is [`Inserted::Oversize`]; then, an
    /// answer from an epoch other than the current one is
    /// [`Inserted::StaleEpoch`].
    pub fn insert_in(
        &self,
        epoch: u64,
        key: CacheKey,
        mut parts: ResponseParts,
        now: Instant,
    ) -> Inserted {
        let Some(shard) = self.shard(&key) else {
            return Inserted::NotCacheable;
        };
        // OPT is a transport pseudo-record, not cacheable data.
        parts
            .additional
            .retain(|r| r.record_type() != RecordType::OPT);

        let negative = match parts.rcode {
            ResponseCode::NXDomain => true,
            ResponseCode::NoError => parts.answers.is_empty(),
            _ => return Inserted::NotCacheable,
        };

        let ttl = if negative {
            let soa_ttl = parts.authority.iter().find_map(|r| match &r.data {
                RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
                _ => None,
            });
            let Some(soa_ttl) = soa_ttl else {
                return Inserted::NotCacheable;
            };
            self.clamp(soa_ttl)
        } else {
            let min = parts.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
            self.clamp(min)
        };
        if ttl == 0 {
            return Inserted::NotCacheable;
        }
        let parts = match wire_size(&key, parts) {
            (Some(size), parts) if size <= MAX_CACHED_WIRE_SIZE => parts,
            (Some(_), _) => return Inserted::Oversize,
            // Not encodable, so it could not be replayed either.
            (None, _) => return Inserted::NotCacheable,
        };
        let mut parts = parts;

        // Normalise stored TTLs so none is below the effective TTL or above it
        // by more than its own value: records are clamped like the entry, and
        // an SOA in a negative answer carries the effective TTL (RFC 2308).
        for r in parts
            .answers
            .iter_mut()
            .chain(parts.authority.iter_mut())
            .chain(parts.additional.iter_mut())
        {
            r.ttl = if negative && r.record_type() == RecordType::SOA {
                ttl
            } else {
                self.clamp(r.ttl)
            };
        }

        let mut lru = shard.lock();
        // Under the shard lock: see the module docs, *Epochs*.
        if self.epoch.load(Ordering::Acquire) != epoch {
            return Inserted::StaleEpoch;
        }
        lru.put(
            key,
            Entry {
                parts,
                inserted: now,
                ttl,
            },
        );
        Inserted::Cached
    }

    /// [`Cache::get_in`] in the current epoch.
    pub fn get(&self, key: &CacheKey, now: Instant) -> Option<CachedAnswer> {
        self.get_in(self.epoch(), key, now)
    }

    /// Returns a fresh answer with every TTL decremented by the elapsed time,
    /// for a query that started in `epoch`; `None` for an older epoch.
    ///
    /// Expired entries are left alone (they may still serve [`Self::get_stale`])
    /// unless they are past the stale window, in which case they are evicted.
    pub fn get_in(&self, epoch: u64, key: &CacheKey, now: Instant) -> Option<CachedAnswer> {
        let mut lru = self.shard(key)?.lock();
        if self.epoch.load(Ordering::Acquire) != epoch {
            return None;
        }
        let entry = lru.get(key)?;
        if now < entry.expiry() {
            let elapsed = now.saturating_duration_since(entry.inserted);
            // Round up so we never advertise more TTL than remains.
            let dec = secs(elapsed) + u32::from(elapsed.subsec_nanos() > 0);
            return Some(adjust(&entry.parts, |t| t.saturating_sub(dec)));
        }
        if now >= entry.expiry() + self.stale_window() {
            lru.pop(key);
        }
        None
    }

    /// [`Cache::get_stale_in`] in the current epoch.
    pub fn get_stale(&self, key: &CacheKey, now: Instant) -> Option<CachedAnswer> {
        self.get_stale_in(self.epoch(), key, now)
    }

    /// Returns an expired entry still within the stale window, with every TTL
    /// set to [`STALE_TTL`], for a query that started in `epoch`; `None` for
    /// an older epoch. Call only after all upstreams failed.
    pub fn get_stale_in(&self, epoch: u64, key: &CacheKey, now: Instant) -> Option<CachedAnswer> {
        let mut lru = self.shard(key)?.lock();
        if self.epoch.load(Ordering::Acquire) != epoch {
            return None;
        }
        let entry = lru.get(key)?;
        let expiry = entry.expiry();
        if now < expiry {
            return None;
        }
        if now >= expiry + self.stale_window() {
            lru.pop(key);
            return None;
        }
        Some(adjust(&entry.parts, |_| STALE_TTL))
    }

    /// Number of entries currently held (including not-yet-evicted stale ones).
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The DNS wire size of a response to `key`'s question carrying `parts`
/// (header, question, the three sections, name compression, no OPT), or
/// `None` if it cannot be encoded. The sections are moved into the message
/// and back, not copied.
fn wire_size(key: &CacheKey, parts: ResponseParts) -> (Option<usize>, ResponseParts) {
    let mut query = Query::query(Name::from(key.name.clone()), key.rtype);
    query.set_query_class(key.class);
    let mut message = Message::response(0, OpCode::Query);
    message.add_query(query);
    message.metadata.response_code = parts.rcode;
    let ResponseParts {
        rcode,
        authentic_data,
        answers,
        authority,
        additional,
    } = parts;
    message.answers = answers;
    message.authorities = authority;
    message.additionals = additional;
    let size = message.to_bytes().ok().map(|b| b.len());
    let parts = ResponseParts {
        rcode,
        authentic_data,
        answers: std::mem::take(&mut message.answers),
        authority: std::mem::take(&mut message.authorities),
        additional: std::mem::take(&mut message.additionals),
    };
    (size, parts)
}

fn adjust(parts: &ResponseParts, f: impl Fn(u32) -> u32) -> ResponseParts {
    let mut out = parts.clone();
    for r in out
        .answers
        .iter_mut()
        .chain(out.authority.iter_mut())
        .chain(out.additional.iter_mut())
    {
        r.ttl = f(r.ttl);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, SOA};
    use std::sync::Arc;

    const S: fn(u64) -> Duration = Duration::from_secs;

    fn cfg(capacity: usize) -> CacheConfig {
        CacheConfig {
            capacity,
            min_ttl: S(10),
            max_ttl: S(1000),
            stale_window: S(500),
        }
    }

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn key(s: &str) -> CacheKey {
        CacheKey::new(&name(s), RecordType::A, DNSClass::IN)
    }

    fn a(s: &str, ttl: u32) -> Record {
        Record::from_rdata(name(s), ttl, RData::A(A::new(1, 2, 3, 4)))
    }

    fn soa(ttl: u32, minimum: u32) -> Record {
        Record::from_rdata(
            name("example.com."),
            ttl,
            RData::SOA(SOA::new(
                name("ns.example.com."),
                name("h.example.com."),
                1,
                1,
                1,
                1,
                minimum,
            )),
        )
    }

    fn positive(ttls: &[u32]) -> ResponseParts {
        ResponseParts {
            rcode: ResponseCode::NoError,
            authentic_data: false,
            answers: ttls.iter().map(|t| a("a.example.com.", *t)).collect(),
            authority: vec![],
            additional: vec![],
        }
    }

    fn negative(rcode: ResponseCode, soa: Option<Record>) -> ResponseParts {
        ResponseParts {
            rcode,
            authentic_data: false,
            answers: vec![],
            authority: soa.into_iter().collect(),
            additional: vec![],
        }
    }

    #[test]
    fn fresh_hit_decrements_ttls() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let mut p = positive(&[300, 100]);
        p.authority.push(a("ns.example.com.", 200));
        assert!(c.insert(key("a.example.com."), p, t0));
        let got = c.get(&key("a.example.com."), t0 + S(40)).unwrap();
        assert_eq!(got.answers[0].ttl, 260);
        assert_eq!(got.answers[1].ttl, 60);
        assert_eq!(got.authority[0].ttl, 160);
        assert_eq!(got.rcode, ResponseCode::NoError);
        assert!(c.get_stale(&key("a.example.com."), t0 + S(40)).is_none());
    }

    #[test]
    fn expiry_stale_then_evicted() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        c.insert(key("a.example.com."), positive(&[100]), t0);
        let k = key("a.example.com.");
        assert!(c.get(&k, t0 + S(99)).is_some());
        // Expired: no fresh answer, stale answer with TTL 30.
        assert!(c.get(&k, t0 + S(100)).is_none());
        let st = c.get_stale(&k, t0 + S(100)).unwrap();
        assert!(st.answers.iter().all(|r| r.ttl == STALE_TTL));
        assert!(c.get_stale(&k, t0 + S(599)).is_some());
        assert_eq!(c.len(), 1);
        // Past expiry + window: gone, and evicted from storage.
        assert!(c.get_stale(&k, t0 + S(600)).is_none());
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn lazy_eviction_via_get() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        c.insert(key("a.example.com."), positive(&[100]), t0);
        assert!(c.get(&key("a.example.com."), t0 + S(700)).is_none());
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn ttl_clamped_both_ends() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        c.insert(key("lo.example.com."), positive(&[1]), t0);
        c.insert(key("hi.example.com."), positive(&[999_999]), t0);
        let lo = c.get(&key("lo.example.com."), t0).unwrap();
        let hi = c.get(&key("hi.example.com."), t0).unwrap();
        assert_eq!(lo.answers[0].ttl, 10);
        assert_eq!(hi.answers[0].ttl, 1000);
        // Raised TTL really lasts min_ttl.
        assert!(c.get(&key("lo.example.com."), t0 + S(9)).is_some());
        assert!(c.get(&key("lo.example.com."), t0 + S(10)).is_none());
    }

    #[test]
    fn negative_uses_min_of_soa_ttl_and_minimum() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let k = key("nx.example.com.");
        assert!(c.insert(
            k.clone(),
            negative(ResponseCode::NXDomain, Some(soa(500, 60))),
            t0
        ));
        assert!(c.get(&k, t0 + S(59)).is_some());
        assert!(c.get(&k, t0 + S(60)).is_none());
        let got = c.get(&k, t0 + S(20)).unwrap();
        assert_eq!(got.rcode, ResponseCode::NXDomain);
        assert_eq!(got.authority[0].ttl, 40);

        // SOA TTL smaller than MINIMUM; NODATA; clamped up to min_ttl.
        let k2 = key("nodata.example.com.");
        assert!(c.insert(
            k2.clone(),
            negative(ResponseCode::NoError, Some(soa(5, 900))),
            t0
        ));
        assert!(c.get(&k2, t0 + S(9)).is_some());
        assert!(c.get(&k2, t0 + S(10)).is_none());
    }

    #[test]
    fn negative_without_soa_not_cached() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        assert!(!c.insert(
            key("a.example.com."),
            negative(ResponseCode::NXDomain, None),
            t0
        ));
        assert!(!c.insert(
            key("b.example.com."),
            negative(ResponseCode::NoError, None),
            t0
        ));
        assert!(c.is_empty());
    }

    #[test]
    fn error_rcodes_not_cached() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        for rc in [
            ResponseCode::ServFail,
            ResponseCode::Refused,
            ResponseCode::FormErr,
            ResponseCode::NotImp,
        ] {
            let mut p = positive(&[300]);
            p.rcode = rc;
            assert!(!c.insert(key("a.example.com."), p, t0));
            let mut n = negative(rc, Some(soa(300, 300)));
            n.rcode = rc;
            assert!(!c.insert(key("a.example.com."), n, t0));
        }
        assert!(c.is_empty());
    }

    #[test]
    fn lru_eviction_at_capacity() {
        // Capacity 1 gives a single shard, so eviction order is deterministic.
        let c = Cache::with_shards(&cfg(1), 1);
        let t0 = Instant::now();
        c.insert(key("a.example.com."), positive(&[300]), t0);
        c.insert(key("b.example.com."), positive(&[300]), t0);
        assert_eq!(c.len(), 1);
        assert!(c.get(&key("a.example.com."), t0).is_none());
        assert!(c.get(&key("b.example.com."), t0).is_some());

        // Recency: touching `x` protects it from eviction.
        let c = Cache::with_shards(&cfg(2), 2);
        for i in 0..100 {
            c.insert(key(&format!("h{i}.example.com.")), positive(&[300]), t0);
        }
        assert!(c.len() <= 2);
    }

    #[test]
    fn lru_respects_recency_within_shard() {
        let c = Cache::new(&cfg(8));
        let t0 = Instant::now();
        for i in 0..1000 {
            c.insert(key(&format!("h{i}.example.com.")), positive(&[300]), t0);
        }
        assert!(c.len() <= 8);
        // The most recent insert is always retained.
        assert!(c.get(&key("h999.example.com."), t0).is_some());
    }

    #[test]
    fn keys_are_case_insensitive() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        c.insert(key("WwW.Example.COM."), positive(&[300]), t0);
        assert!(c.get(&key("www.example.com."), t0).is_some());
        assert!(c.get(&key("WWW.EXAMPLE.COM."), t0).is_some());
        // Type and class are part of the key.
        let aaaa = CacheKey::new(&name("www.example.com."), RecordType::AAAA, DNSClass::IN);
        assert!(c.get(&aaaa, t0).is_none());
    }

    fn bits(dnssec_ok: bool, checking_disabled: bool) -> DnssecBits {
        DnssecBits {
            dnssec_ok,
            checking_disabled,
        }
    }

    #[test]
    fn dnssec_bits_separate_entries() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let k = |d, cd| key("a.example.com.").with_dnssec(bits(d, cd));
        assert_eq!(k(false, false), key("a.example.com."), "new() is DO=0 CD=0");
        assert!(c.insert(k(true, false), positive(&[300]), t0));
        assert!(c.get(&k(true, false), t0).is_some());
        assert!(c.get(&k(false, false), t0).is_none());
        assert!(c.get(&k(false, true), t0).is_none());
        assert!(c.get(&k(true, true), t0).is_none());
        // Each combination holds its own entry.
        assert!(c.insert(k(false, true), positive(&[100]), t0));
        assert_eq!(c.len(), 2);
        assert_eq!(c.get(&k(false, true), t0).unwrap().answers[0].ttl, 100);
        assert_eq!(c.get(&k(true, false), t0).unwrap().answers[0].ttl, 300);
        // Stale and negative entries follow the same key.
        assert!(c.get_stale(&k(false, true), t0 + S(150)).is_some());
        assert!(c.get_stale(&k(false, false), t0 + S(150)).is_none());
        let nx = key("nx.example.com.").with_dnssec(bits(true, true));
        assert!(c.insert(
            nx.clone(),
            negative(ResponseCode::NXDomain, Some(soa(60, 60))),
            t0
        ));
        assert!(c.get(&nx, t0).is_some());
        assert!(c.get(&key("nx.example.com."), t0).is_none());
    }

    #[test]
    fn dnssec_bits_of_a_request() {
        use hickory_proto::op::{Edns, MessageType, OpCode};
        let mut m = Message::new(1, MessageType::Query, OpCode::Query);
        assert_eq!(DnssecBits::of(&m), bits(false, false), "no OPT is DO=0");
        m.edns = Some(Edns::new());
        assert_eq!(DnssecBits::of(&m), bits(false, false));
        m.edns.as_mut().unwrap().set_dnssec_ok(true);
        assert_eq!(DnssecBits::of(&m), bits(true, false));
        m.metadata.checking_disabled = true;
        assert_eq!(DnssecBits::of(&m), bits(true, true));
        m.edns = None;
        assert_eq!(DnssecBits::of(&m), bits(false, true));
        // AD in the query is not part of the key.
        m.metadata.authentic_data = true;
        assert_eq!(DnssecBits::of(&m), bits(false, true));
    }

    #[test]
    fn authentic_data_is_stored_and_returned() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let mut p = positive(&[100]);
        p.authentic_data = true;
        let k = key("a.example.com.").with_dnssec(bits(true, false));
        assert!(c.insert(k.clone(), p, t0));
        assert!(c.insert(key("b.example.com."), positive(&[100]), t0));
        assert!(c.get(&k, t0).unwrap().authentic_data);
        assert!(c.get_stale(&k, t0 + S(100)).unwrap().authentic_data);
        assert!(!c.get(&key("b.example.com."), t0).unwrap().authentic_data);
    }

    #[test]
    fn zero_capacity_disables() {
        let c = Cache::new(&cfg(0));
        assert!(!c.insert(key("a.example.com."), positive(&[300]), Instant::now()));
        assert!(c.get(&key("a.example.com."), Instant::now()).is_none());
    }

    #[test]
    fn concurrent_smoke() {
        let c = Arc::new(Cache::new(&cfg(64)));
        let t0 = Instant::now();
        let handles: Vec<_> = (0..2)
            .map(|t| {
                let c = Arc::clone(&c);
                std::thread::spawn(move || {
                    for i in 0..2000 {
                        let k = key(&format!("h{}.example.com.", i % 100));
                        if i % 3 == 0 {
                            c.insert(k, positive(&[300]), t0);
                        } else if let Some(got) = c.get(&k, t0 + S(5)) {
                            assert_eq!(got.answers[0].ttl, 295, "thread {t}");
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(c.len() <= 64);
    }

    /// One shard, so recency order is deterministic.
    fn single(capacity: usize) -> Cache {
        Cache::with_shards(&cfg(capacity), 1)
    }

    fn fill(c: &Cache, n: usize, t0: Instant) {
        for i in 0..n {
            assert!(c.insert(key(&format!("h{i}.example.com.")), positive(&[300]), t0));
        }
    }

    #[test]
    fn apply_shrink_evicts_lru_keeps_recent() {
        let c = single(6);
        let t0 = Instant::now();
        fill(&c, 6, t0);
        // Touch h0 so h1 is now least recently used.
        assert!(c.get(&key("h0.example.com."), t0).is_some());
        c.apply_config(&cfg(3));
        assert_eq!(c.len(), 3);
        // Order oldest->newest was h1 h2 h3 h4 h5 h0; the last three stay.
        for gone in ["h1", "h2", "h3"] {
            assert!(c.get(&key(&format!("{gone}.example.com.")), t0).is_none());
        }
        for kept in ["h4", "h5", "h0"] {
            assert!(c.get(&key(&format!("{kept}.example.com.")), t0).is_some());
        }
    }

    #[test]
    fn apply_shrink_across_shards_bounds_len() {
        let c = Cache::new(&cfg(64));
        let t0 = Instant::now();
        fill(&c, 64, t0);
        c.apply_config(&cfg(16));
        assert!(c.len() <= 16);
    }

    #[test]
    fn apply_grow_keeps_everything() {
        let c = single(4);
        let t0 = Instant::now();
        fill(&c, 4, t0);
        c.apply_config(&cfg(10));
        assert_eq!(c.len(), 4);
        fill(&c, 10, t0);
        assert_eq!(c.len(), 10);
        // Per-shard room is ample, so all 16 stay through the grow.
        let c = Cache::new(&cfg(800));
        fill(&c, 16, t0);
        c.apply_config(&cfg(1000));
        assert_eq!(c.len(), 16);
        for i in 0..16 {
            let k = key(&format!("h{i}.example.com."));
            assert!(c.get(&k, t0).is_some());
        }
    }

    #[test]
    fn apply_ttl_clamps_affect_only_later_inserts() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        c.insert(key("old.example.com."), positive(&[1]), t0); // clamped up to 10
        c.apply_config(&CacheConfig {
            capacity: 16,
            min_ttl: S(100),
            max_ttl: S(200),
            stale_window: S(500),
        });
        c.insert(key("new.example.com."), positive(&[1]), t0); // now 100
        // Old entry keeps its 10 s expiry; new one lasts 100 s.
        assert!(c.get(&key("old.example.com."), t0 + S(10)).is_none());
        assert!(c.get(&key("new.example.com."), t0 + S(99)).is_some());
        assert!(c.get(&key("new.example.com."), t0 + S(100)).is_none());
        let old = c.get(&key("old.example.com."), t0 + S(5)).unwrap();
        assert_eq!(old.answers[0].ttl, 5);
        // Max applies to later inserts too.
        c.insert(key("big.example.com."), positive(&[999_999]), t0);
        assert_eq!(
            c.get(&key("big.example.com."), t0).unwrap().answers[0].ttl,
            200
        );
    }

    #[test]
    fn apply_stale_window_changes_existing_entries_at_once() {
        let c = Cache::new(&cfg(16)); // window 500
        let t0 = Instant::now();
        let k = key("a.example.com.");
        c.insert(k.clone(), positive(&[100]), t0);
        let mut next = cfg(16);
        next.stale_window = S(50);
        c.apply_config(&next);
        assert!(c.get_stale(&k, t0 + S(149)).is_some());
        assert!(c.get_stale(&k, t0 + S(150)).is_none());

        // Widening brings the window back for another entry.
        c.insert(k.clone(), positive(&[100]), t0);
        c.apply_config(&cfg(16));
        assert!(c.get_stale(&k, t0 + S(500)).is_some());
        // And a stale-window of zero ends staleness immediately.
        next.stale_window = S(0);
        c.apply_config(&next);
        assert!(c.get_stale(&k, t0 + S(100)).is_none());
    }

    #[test]
    fn apply_zero_to_n_and_n_to_zero() {
        let t0 = Instant::now();
        let c = Cache::new(&cfg(0));
        assert!(!c.insert(key("a.example.com."), positive(&[300]), t0));
        c.apply_config(&cfg(20));
        assert!(c.insert(key("a.example.com."), positive(&[300]), t0));
        assert!(c.get(&key("a.example.com."), t0).is_some());

        c.apply_config(&cfg(0));
        assert!(c.is_empty());
        assert!(c.get(&key("a.example.com."), t0).is_none());
        assert!(!c.insert(key("b.example.com."), positive(&[300]), t0));

        c.apply_config(&cfg(20));
        assert!(c.insert(key("b.example.com."), positive(&[300]), t0));
        assert!(c.get(&key("b.example.com."), t0).is_some());
    }

    #[test]
    fn apply_small_capacity_rounds_up_to_shard_count() {
        let c = Cache::new(&cfg(100));
        let t0 = Instant::now();
        fill(&c, 100, t0);
        c.apply_config(&cfg(3));
        assert!(c.len() <= SHARDS);
        assert!(c.insert(key("z.example.com."), positive(&[300]), t0));
        assert!(c.get(&key("z.example.com."), t0).is_some());
    }

    #[test]
    fn apply_concurrent_smoke() {
        let c = Arc::new(Cache::new(&cfg(64)));
        let t0 = Instant::now();
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let c = Arc::clone(&c);
                std::thread::spawn(move || {
                    for i in 0..5000 {
                        let k = key(&format!("h{}.example.com.", i % 100));
                        if i % 3 == 0 {
                            c.insert(k, positive(&[300]), t0);
                        } else {
                            let _ = c.get(&k, t0 + S(5));
                            let _ = c.get_stale(&k, t0 + S(400));
                        }
                    }
                })
            })
            .collect();
        for round in 0..200usize {
            let mut next = cfg([0, 8, 16, 128, 40][round % 5]);
            next.min_ttl = S(1 + (round % 3) as u64);
            next.stale_window = S(round as u64);
            c.apply_config(&next);
        }
        for h in handles {
            h.join().unwrap();
        }
        c.apply_config(&cfg(32));
        assert!(c.len() <= 32);
    }

    /// A positive answer for `a.example.com.` A holding one TXT record whose
    /// wire size, as the test computes it independently with a full message,
    /// is exactly `size` bytes.
    fn answer_of_wire_size(size: usize) -> ResponseParts {
        use hickory_proto::op::{OpCode, Query};
        use hickory_proto::rr::rdata::TXT;
        use hickory_proto::serialize::binary::BinEncodable;
        let txt = |len: usize| {
            // TXT strings are at most 255 bytes each.
            let mut strings = Vec::new();
            let mut left = len;
            while left > 0 {
                let n = left.min(255);
                strings.push("x".repeat(n));
                left -= n;
            }
            Record::from_rdata(
                name("a.example.com."),
                300,
                RData::TXT(TXT::try_new(strings.into_iter().map(String::into_bytes)).unwrap()),
            )
        };
        let wire = |parts: &ResponseParts| {
            let mut m = Message::response(0, OpCode::Query);
            m.add_query(Query::query(name("a.example.com."), RecordType::A));
            m.answers.clone_from(&parts.answers);
            m.to_bytes().unwrap().len()
        };
        let mut parts = positive(&[]);
        parts.answers = vec![txt(1)];
        // Grow until the size is reached; each extra byte of text adds one or
        // (on a new 255-byte string) two bytes of wire.
        let mut len = 1;
        while wire(&parts) < size {
            len += 1;
            parts.answers = vec![txt(len)];
        }
        assert_eq!(wire(&parts), size, "could not hit {size} exactly");
        parts
    }

    #[test]
    fn oversize_boundary_4096_cached_4097_not() {
        assert_eq!(MAX_CACHED_WIRE_SIZE, 4096);
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let k = key("a.example.com.");
        assert_eq!(
            c.insert_in(c.epoch(), k.clone(), answer_of_wire_size(4096), t0),
            Inserted::Cached,
            "exactly 4 KiB is cached"
        );
        assert!(c.get(&k, t0).is_some());

        let c = Cache::new(&cfg(16));
        assert_eq!(
            c.insert_in(c.epoch(), k.clone(), answer_of_wire_size(4097), t0),
            Inserted::Oversize,
            "one byte over 4 KiB is refused for size"
        );
        assert!(c.get(&k, t0).is_none());
        assert!(c.get_stale(&k, t0 + S(400)).is_none());
        assert!(c.is_empty());
        // The plain insert reports it as not cached.
        assert!(!c.insert(k, answer_of_wire_size(5000), t0));
    }

    #[test]
    fn oversize_is_checked_only_for_otherwise_cacheable_answers() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let mut p = answer_of_wire_size(5000);
        p.rcode = ResponseCode::ServFail;
        assert_eq!(
            c.insert_in(c.epoch(), key("a.example.com."), p, t0),
            Inserted::NotCacheable,
            "an uncacheable rcode is not an oversize answer"
        );
    }

    #[test]
    fn invalidate_clears_and_bumps_epoch() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let e0 = c.epoch();
        assert!(c.insert(key("a.example.com."), positive(&[100]), t0));
        let e1 = c.invalidate();
        assert_eq!(e1, e0 + 1);
        assert_eq!(c.epoch(), e1);
        assert!(c.is_empty());
        assert!(c.get_stale(&key("a.example.com."), t0 + S(150)).is_none());
    }

    #[test]
    fn an_old_epoch_neither_reads_nor_writes() {
        let c = Cache::new(&cfg(16));
        let t0 = Instant::now();
        let old = c.epoch();
        let k = key("a.example.com.");
        let new = c.invalidate();
        // A query that started before the invalidation cannot repopulate the
        // cache...
        assert_eq!(
            c.insert_in(old, k.clone(), positive(&[100]), t0),
            Inserted::StaleEpoch
        );
        assert!(c.is_empty());
        // ...and an entry of the new epoch is invisible to it, fresh or stale.
        assert_eq!(
            c.insert_in(new, k.clone(), positive(&[100]), t0),
            Inserted::Cached
        );
        assert!(c.get_in(old, &k, t0).is_none());
        assert!(c.get_stale_in(old, &k, t0 + S(150)).is_none());
        assert!(c.get_in(new, &k, t0).is_some());
        assert!(c.get_stale_in(new, &k, t0 + S(150)).is_some());
        // An oversize answer is reported as such whatever the epoch.
        assert_eq!(
            c.insert_in(old, k, answer_of_wire_size(5000), t0),
            Inserted::Oversize
        );
    }

    /// Interleaves inserts from an old epoch with `invalidate` on two
    /// threads: after the invalidation returns, nothing from the old epoch is
    /// ever in the cache.
    #[test]
    fn invalidate_races_with_old_epoch_inserts() {
        for _ in 0..50 {
            let c = Arc::new(Cache::new(&cfg(1024)));
            let t0 = Instant::now();
            let old = c.epoch();
            let writer = {
                let c = Arc::clone(&c);
                std::thread::spawn(move || {
                    for i in 0..2000 {
                        let k = key(&format!("h{i}.example.com."));
                        c.insert_in(old, k, positive(&[300]), t0);
                    }
                })
            };
            let new = c.invalidate();
            writer.join().unwrap();
            for i in 0..2000 {
                let k = key(&format!("h{i}.example.com."));
                assert!(c.get_in(new, &k, t0).is_none(), "h{i} leaked");
            }
            assert!(c.is_empty());
        }
    }

    #[test]
    fn cache_is_send_sync() {
        fn assert_ss<T: Send + Sync>() {}
        assert_ss::<Cache>();
    }
}
