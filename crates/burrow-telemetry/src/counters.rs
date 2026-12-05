//! In-memory counters owned by the control plane, and their point-in-time snapshot.
//!
//! Nothing here is keyed by query name or client address. Every map is keyed by a value from a
//! small closed set (transport, action, rcode) or by configuration (upstream, blocklist source,
//! exporter), and each is additionally capped so a misbehaving caller cannot grow it.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::event::{Action, QueryEvent, Transport};
use crate::histogram::LatencyHistogram;

/// Maximum distinct keys per map. Excess keys fold into [`OVERFLOW_KEY`].
pub const MAX_KEYS: usize = 64;
pub const OVERFLOW_KEY: &str = "other";

fn key_for<'a, V>(map: &BTreeMap<String, V>, key: &'a str) -> &'a str {
    if map.contains_key(key) || map.len() < MAX_KEYS {
        key
    } else {
        OVERFLOW_KEY
    }
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str) {
    let k = key_for(map, key).to_string();
    *map.entry(k).or_insert(0) += 1;
}

fn add(map: &mut BTreeMap<String, u64>, key: &str, n: u64) {
    let k = key_for(map, key).to_string();
    *map.entry(k).or_insert(0) += n;
}

#[derive(Clone, Debug, Default)]
struct Upstream {
    latency: LatencyHistogram,
    errors: u64,
    healthy: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Export {
    queue_depth: u64,
    dropped: u64,
}

/// Counters for one instance. Single-threaded; share as `Rc<RefCell<Counters>>`.
#[derive(Clone, Debug)]
pub struct Counters {
    instance: String,
    total: u64,
    by_transport: BTreeMap<String, u64>,
    by_rcode: BTreeMap<String, u64>,
    by_action: BTreeMap<String, u64>,
    cache_hits: u64,
    cache_misses: u64,
    cache_entries: u64,
    /// Answers served but not cached because they exceed the cache's size limit (absolute mirror).
    cache_oversize: u64,
    upstreams: BTreeMap<String, Upstream>,
    blocklist: BTreeMap<String, u64>,
    exports: BTreeMap<String, Export>,
    events_dropped: u64,
    /// Refused queries whose event the data plane suppressed, per transport (absolute mirror).
    refused_suppressed: BTreeMap<String, u64>,
    /// Queries answered without forwarding because the forwarding budget was full (absolute mirror).
    forward_budget_exhausted: u64,
    /// Connections closed by the per-client connection limit (absolute mirror).
    conn_limited: u64,
    /// Panics logged by the process's panic hook (absolute mirror).
    panics: u64,
}

impl Counters {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            total: 0,
            by_transport: BTreeMap::new(),
            by_rcode: BTreeMap::new(),
            by_action: BTreeMap::new(),
            cache_hits: 0,
            cache_misses: 0,
            cache_entries: 0,
            cache_oversize: 0,
            upstreams: BTreeMap::new(),
            blocklist: BTreeMap::new(),
            exports: BTreeMap::new(),
            events_dropped: 0,
            refused_suppressed: BTreeMap::new(),
            forward_budget_exhausted: 0,
            conn_limited: 0,
            panics: 0,
        }
    }

    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Fold one event into the counters.
    ///
    /// Cache definition: `cached` and `stale` actions are hits. A miss is a query whose cache
    /// lookup found nothing it could serve and that was not answered stale: `forwarded`, and
    /// `error` with rcode `SERVFAIL` (every upstream failed, or the forwarding budget was
    /// exhausted, with nothing stale). A query answered stale after its upstreams failed is one
    /// hit, never also a miss. Other actions (local, blocked, refused) and the other `error`
    /// rcodes (`FORMERR`, `NOTIMP`: the query was rejected before the cache) count as neither.
    /// The pipeline answers `SERVFAIL` with action `error` only after a cache lookup.
    ///
    /// Per-upstream latency and errors are not taken from the event (which is the query-level
    /// view); feed each upstream attempt to [`Counters::record_attempt`] instead.
    pub fn record(&mut self, ev: &QueryEvent) {
        self.total += 1;
        bump(&mut self.by_transport, ev.transport.as_str());
        bump(&mut self.by_rcode, &ev.rcode);
        bump(&mut self.by_action, ev.action.as_str());
        match ev.action {
            Action::Cached | Action::Stale => self.cache_hits += 1,
            Action::Forwarded => self.cache_misses += 1,
            Action::Error if ev.rcode == "SERVFAIL" => self.cache_misses += 1,
            _ => {}
        }
    }

    /// Fold one upstream attempt in: a successful attempt adds a latency sample for that
    /// upstream, a failed one counts an error (and no sample), whatever the query's final action.
    pub fn record_attempt(&mut self, upstream: &str, latency_ms: f64, ok: bool) {
        let u = self.upstream(upstream);
        if ok {
            u.latency.record(latency_ms);
        } else {
            u.errors += 1;
        }
    }

    fn upstream(&mut self, name: &str) -> &mut Upstream {
        let k = key_for(&self.upstreams, name).to_string();
        self.upstreams.entry(k).or_default()
    }

    pub fn set_upstream_health(&mut self, upstream: &str, healthy: bool) {
        self.upstream(upstream).healthy = Some(healthy);
    }

    /// Forget an upstream (it left the config), so it stops being reported.
    pub fn remove_upstream(&mut self, upstream: &str) {
        self.upstreams.remove(upstream);
    }

    /// Keep only the upstreams for which `keep` is true.
    pub fn retain_upstreams(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.upstreams.retain(|label, _| keep(label));
    }

    /// Entries loaded from one blocklist source (or inline rules).
    pub fn set_blocklist_entries(&mut self, source: &str, entries: u64) {
        let k = key_for(&self.blocklist, source).to_string();
        self.blocklist.insert(k, entries);
    }

    pub fn set_cache_entries(&mut self, entries: u64) {
        self.cache_entries = entries;
    }

    /// Mirror of the data plane's count of answers served but not cached because their DNS wire
    /// size exceeds the cache's limit (absolute value). These queries have their own events and
    /// are already in the totals and in `misses`; this is an extra field of `dns_cache` only.
    pub fn set_cache_oversize(&mut self, n: u64) {
        self.cache_oversize = n;
    }

    pub fn set_export_queue_depth(&mut self, exporter: &str, depth: u64) {
        let k = key_for(&self.exports, exporter).to_string();
        self.exports.entry(k).or_default().queue_depth = depth;
    }

    pub fn set_export_dropped(&mut self, exporter: &str, dropped: u64) {
        let k = key_for(&self.exports, exporter).to_string();
        self.exports.entry(k).or_default().dropped = dropped;
    }

    /// Mirror of the data plane's event-channel drop counter (absolute value).
    pub fn set_events_dropped(&mut self, dropped: u64) {
        self.events_dropped = dropped;
    }

    /// Mirror of the data plane's count of refused queries whose event was suppressed by the
    /// refused-event rate limit, for one transport (absolute value). Such a query has no event, so
    /// [`Counters::snapshot`] counts it here: under action `refused`, rcode `REFUSED`, its
    /// transport and in the total, as well as in `refused_suppressed`.
    pub fn set_refused_suppressed(&mut self, transport: Transport, suppressed: u64) {
        self.refused_suppressed
            .insert(transport.as_str().to_owned(), suppressed);
    }

    /// Mirror of the data plane's count of queries answered stale or SERVFAIL without forwarding
    /// because the forwarding budget was exhausted (absolute value). These queries have their own
    /// events and are already in the totals; this is an extra field only.
    pub fn set_forward_budget_exhausted(&mut self, n: u64) {
        self.forward_budget_exhausted = n;
    }

    /// Mirror of the data plane's count of connections closed by the per-client limit (absolute
    /// value). Such a connection has no query event; this is a field of `dns_queries` only.
    pub fn set_conn_limited(&mut self, n: u64) {
        self.conn_limited = n;
    }

    /// Mirror of the process panic hook's count of panics logged since start (absolute value).
    pub fn set_panics(&mut self, n: u64) {
        self.panics = n;
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut by_transport = self.by_transport.clone();
        let mut by_rcode = self.by_rcode.clone();
        let mut by_action = self.by_action.clone();
        let mut suppressed_total = 0;
        for (transport, n) in &self.refused_suppressed {
            if *n > 0 {
                add(&mut by_transport, transport, *n);
                suppressed_total += n;
            }
        }
        if suppressed_total > 0 {
            add(&mut by_rcode, "REFUSED", suppressed_total);
            add(&mut by_action, Action::Refused.as_str(), suppressed_total);
        }
        Snapshot {
            instance: self.instance.clone(),
            queries: QueriesSnapshot {
                total: self.total + suppressed_total,
                by_transport,
                by_rcode,
                by_action,
                events_dropped: self.events_dropped,
                refused_suppressed: suppressed_total,
                forward_budget_exhausted: self.forward_budget_exhausted,
                conn_limited: self.conn_limited,
            },
            cache: CacheSnapshot {
                hits: self.cache_hits,
                misses: self.cache_misses,
                entries: self.cache_entries,
                cache_oversize: self.cache_oversize,
            },
            upstreams: self
                .upstreams
                .iter()
                .map(|(k, u)| {
                    (
                        k.clone(),
                        UpstreamSnapshot {
                            samples: u.latency.count(),
                            p50_ms: u.latency.quantile(0.50),
                            p95_ms: u.latency.quantile(0.95),
                            p99_ms: u.latency.quantile(0.99),
                            errors: u.errors,
                            healthy: u.healthy,
                        },
                    )
                })
                .collect(),
            blocklist: self.blocklist.clone(),
            export: self
                .exports
                .iter()
                .map(|(k, e)| {
                    (
                        k.clone(),
                        ExportSnapshot {
                            queue_depth: e.queue_depth,
                            dropped: e.dropped,
                        },
                    )
                })
                .collect(),
            process: ProcessSnapshot {
                panics: self.panics,
            },
        }
    }
}

/// Point-in-time view. Sections map onto the PRD's InfluxDB measurements: `queries` is
/// `dns_queries`, `cache` is `dns_cache`, `upstreams` is `dns_upstream` (one point per key),
/// `blocklist` is `dns_blocklist` (entries per source), `export` is `dns_export` and `process` is
/// `dns_process`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Snapshot {
    pub instance: String,
    pub queries: QueriesSnapshot,
    pub cache: CacheSnapshot,
    pub upstreams: BTreeMap<String, UpstreamSnapshot>,
    pub blocklist: BTreeMap<String, u64>,
    pub export: BTreeMap<String, ExportSnapshot>,
    pub process: ProcessSnapshot,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct QueriesSnapshot {
    pub total: u64,
    pub by_transport: BTreeMap<String, u64>,
    pub by_rcode: BTreeMap<String, u64>,
    pub by_action: BTreeMap<String, u64>,
    pub events_dropped: u64,
    /// Refused queries (already counted under action `refused`) whose event was dropped by the
    /// refused-event rate limit. A field of `dns_queries`.
    pub refused_suppressed: u64,
    /// Queries answered stale or SERVFAIL without forwarding because the forwarding budget was
    /// exhausted (already counted under their action). A field of `dns_queries`.
    pub forward_budget_exhausted: u64,
    /// Connections closed by the per-client connection limit. A field of `dns_queries`; no query
    /// event describes it.
    pub conn_limited: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CacheSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub entries: u64,
    /// Answers served but not cached because their DNS wire size exceeds 4 KiB. A field of
    /// `dns_cache`.
    pub cache_oversize: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct UpstreamSnapshot {
    /// Number of latency samples behind the percentiles.
    pub samples: u64,
    /// Percentiles are `null` until a sample exists.
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub errors: u64,
    /// `null` until a health tracker reports.
    pub healthy: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct ExportSnapshot {
    pub queue_depth: u64,
    pub dropped: u64,
}

/// Process-level counters: `process` in `/stats`, `dns_process` in InfluxDB.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct ProcessSnapshot {
    /// Panics logged by the process's panic hook since start. A field of `dns_process`.
    pub panics: u64,
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::event::Transport;
    use crate::histogram::RELATIVE_ERROR;

    pub(crate) fn ev(action: Action) -> QueryEvent {
        QueryEvent {
            timestamp: UNIX_EPOCH + Duration::from_millis(1_793_654_043_120),
            instance: "dns-a".into(),
            client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            client_name: Some("kitchen-tv".into()),
            transport: Transport::Doh,
            qname: "example.com".into(),
            qtype: "AAAA".into(),
            rcode: "NOERROR".into(),
            action,
            upstream: None,
            latency_ms: 1.0,
            block_source: None,
            answers: vec![],
        }
    }

    #[test]
    fn event_json() {
        let mut e = ev(Action::Forwarded);
        e.upstream = Some("https://cloudflare-dns.com/dns-query".into());
        e.latency_ms = 12.4;
        e.answers = vec!["2606:2800:21f:cb07:6820:80da:af6b:8b2c".into()];
        let want: serde_json::Value = serde_json::from_str(
            r#"{
              "@timestamp": "2026-11-02T21:14:03.120Z",
              "instance": "dns-a",
              "client": { "ip": "192.168.1.20", "name": "kitchen-tv" },
              "transport": "doh",
              "query": { "name": "example.com", "type": "AAAA" },
              "rcode": "NOERROR",
              "action": "forwarded",
              "upstream": "https://cloudflare-dns.com/dns-query",
              "latency_ms": 12.4,
              "block_source": null,
              "answers": ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]
            }"#,
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&e).unwrap(), want);
    }

    #[test]
    fn event_json_nulls() {
        let mut e = ev(Action::Blocked);
        e.client_name = None;
        e.block_source = Some("ads".into());
        let v = serde_json::to_value(&e).unwrap();
        assert!(v["client"]["name"].is_null());
        assert!(v["upstream"].is_null());
        assert_eq!(v["block_source"], "ads");
    }

    #[test]
    fn aggregation() {
        let mut c = Counters::new("dns-a");
        let f = ev(Action::Forwarded);
        c.record(&f);
        c.record(&f);
        c.record_attempt("udp://1.1.1.1", 1.0, true);
        c.record_attempt("udp://1.1.1.1", 1.0, true);
        c.record(&ev(Action::Cached));
        c.record(&ev(Action::Stale));
        c.record(&ev(Action::Blocked));
        let mut t = ev(Action::Error);
        t.transport = Transport::Udp;
        t.rcode = "SERVFAIL".into();
        c.record(&t);
        c.record_attempt("udp://1.1.1.1", 2000.0, false);
        c.set_upstream_health("udp://1.1.1.1", true);
        c.set_blocklist_entries("ads", 1000);
        c.set_cache_entries(7);
        c.set_export_queue_depth("elasticsearch", 5);
        c.set_export_dropped("elasticsearch", 2);
        c.set_events_dropped(9);

        let s = c.snapshot();
        assert_eq!(s.queries.total, 6);
        assert_eq!(s.queries.by_transport["doh"], 5);
        assert_eq!(s.queries.by_transport["udp"], 1);
        assert_eq!(s.queries.by_rcode["NOERROR"], 5);
        assert_eq!(s.queries.by_rcode["SERVFAIL"], 1);
        assert_eq!(s.queries.by_action["forwarded"], 2);
        assert_eq!(s.queries.by_action["stale"], 1);
        // Hits: cached + stale. Misses: the two forwarded queries and the
        // SERVFAIL error `t` (a lookup miss whose upstream failed).
        assert_eq!((s.cache.hits, s.cache.misses, s.cache.entries), (2, 3, 7));
        let u = &s.upstreams["udp://1.1.1.1"];
        assert_eq!((u.samples, u.errors, u.healthy), (2, 1, Some(true)));
        assert_eq!(s.blocklist["ads"], 1000);
        assert_eq!(s.export["elasticsearch"].queue_depth, 5);
        assert_eq!(s.export["elasticsearch"].dropped, 2);
        assert_eq!(s.queries.events_dropped, 9);
    }

    #[test]
    fn budget_exhausted_is_an_absolute_mirror_that_adds_no_queries() {
        let mut c = Counters::new("dns-a");
        c.record(&ev(Action::Stale));
        c.record(&ev(Action::Error));
        assert_eq!(c.snapshot().queries.forward_budget_exhausted, 0);
        c.set_forward_budget_exhausted(5);
        c.set_forward_budget_exhausted(7);
        let q = c.snapshot().queries;
        assert_eq!(q.forward_budget_exhausted, 7);
        assert_eq!(q.total, 2, "the queries have their own events");
    }

    #[test]
    fn conn_limited_is_an_absolute_mirror_that_adds_no_queries() {
        let mut c = Counters::new("dns-a");
        c.record(&ev(Action::Forwarded));
        assert_eq!(c.snapshot().queries.conn_limited, 0);
        c.set_conn_limited(3);
        c.set_conn_limited(5);
        let q = c.snapshot().queries;
        assert_eq!(q.conn_limited, 5);
        assert_eq!(q.total, 1, "a closed connection is not a query");
    }

    #[test]
    fn panics_is_an_absolute_mirror_in_the_process_section() {
        let mut c = Counters::new("dns-a");
        c.record(&ev(Action::Forwarded));
        assert_eq!(c.snapshot().process.panics, 0);
        c.set_panics(2);
        c.set_panics(3);
        let s = c.snapshot();
        assert_eq!(s.process.panics, 3);
        assert_eq!(s.queries.total, 1, "a panic is not a query");
    }

    #[test]
    fn refused_suppressed_counts_under_refused_without_events() {
        let mut c = Counters::new("dns-a");
        let mut e = ev(Action::Refused);
        e.rcode = "REFUSED".into();
        e.transport = Transport::Udp;
        c.record(&e);
        c.record(&ev(Action::Forwarded));
        c.set_refused_suppressed(Transport::Udp, 5);
        c.set_refused_suppressed(Transport::Doh, 2);
        c.set_refused_suppressed(Transport::Tcp, 0);
        // The mirror is absolute: a later value replaces the earlier one.
        c.set_refused_suppressed(Transport::Udp, 7);

        let q = c.snapshot().queries;
        assert_eq!(q.refused_suppressed, 9);
        assert_eq!(q.total, 11);
        assert_eq!(q.by_action["refused"], 10);
        assert_eq!(q.by_rcode["REFUSED"], 10);
        assert_eq!(q.by_transport["udp"], 8);
        assert_eq!(q.by_transport["doh"], 3);
        assert!(!q.by_transport.contains_key("tcp"), "zero adds no key");
        assert_eq!(c.snapshot().cache.misses, 1, "refused is not a cache event");
    }

    #[test]
    fn cache_misses_include_lookups_that_ended_in_servfail() {
        let mut c = Counters::new("dns-a");
        // A miss whose upstreams all failed with nothing stale: SERVFAIL.
        let mut servfail = ev(Action::Error);
        servfail.rcode = "SERVFAIL".into();
        servfail.upstream = Some("udp://192.168.1.1".into());
        c.record(&servfail);
        // A miss that found the forwarding budget exhausted: no upstream.
        servfail.upstream = None;
        c.record(&servfail);
        c.record(&ev(Action::Forwarded));
        // A miss whose upstreams failed but a stale entry answered is one
        // hit, not a miss and a hit.
        c.record(&ev(Action::Stale));
        // Shape errors never reach the cache.
        for rcode in ["FORMERR", "NOTIMP"] {
            let mut e = ev(Action::Error);
            e.rcode = rcode.into();
            c.record(&e);
        }
        let s = c.snapshot().cache;
        assert_eq!((s.hits, s.misses), (1, 3));
    }

    #[test]
    fn cache_oversize_is_an_absolute_mirror_that_adds_no_queries() {
        let mut c = Counters::new("dns-a");
        c.record(&ev(Action::Forwarded));
        assert_eq!(c.snapshot().cache.cache_oversize, 0);
        c.set_cache_oversize(2);
        c.set_cache_oversize(4);
        let s = c.snapshot();
        assert_eq!(s.cache.cache_oversize, 4);
        assert_eq!(
            (s.cache.hits, s.cache.misses),
            (0, 1),
            "served answers keep their miss"
        );
        assert_eq!(s.queries.total, 1);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["cache"]["cache_oversize"], 4);
    }

    #[test]
    fn percentiles_within_bucket_error() {
        let mut c = Counters::new("x");
        // Uniform 1.0..=100.0 ms in 0.1 ms steps: compare with the exact nearest-rank percentile.
        let mut samples = Vec::new();
        for i in 10..=1000 {
            let ms = f64::from(i) / 10.0;
            samples.push(ms);
            c.record_attempt("u", ms, true);
        }
        let exact = |q: f64| samples[(q * samples.len() as f64).ceil() as usize - 1];
        let u = &c.snapshot().upstreams["u"];
        for (got, want) in [
            (u.p50_ms, exact(0.5)),
            (u.p95_ms, exact(0.95)),
            (u.p99_ms, exact(0.99)),
        ] {
            let got = got.unwrap();
            assert!(
                (got - want).abs() / want <= RELATIVE_ERROR,
                "got {got}, want {want}"
            );
        }
    }

    #[test]
    fn percentiles_empty_and_extremes() {
        let mut c = Counters::new("x");
        c.set_upstream_health("u", false);
        assert_eq!(c.snapshot().upstreams["u"].p50_ms, None);
        c.record_attempt("u", 0.001, true);
        c.record_attempt("u", 60_000.0, true);
        let u = &c.snapshot().upstreams["u"];
        assert_eq!(u.p50_ms, Some(0.1));
        assert_eq!(u.p99_ms, Some(10_000.0));
    }

    #[test]
    fn cardinality_bounded() {
        let mut c = Counters::new("x");
        for i in 0..10_000u32 {
            let mut e = ev(Action::Forwarded);
            e.qname = format!("host-{i}.example.com");
            e.client_ip = IpAddr::V4(Ipv4Addr::from(i));
            e.client_name = Some(format!("client-{i}"));
            c.record(&e);
            c.record_attempt("udp://1.1.1.1", 1.0, true);
        }
        let s = c.snapshot();
        assert_eq!(s.queries.total, 10_000);
        assert_eq!(s.queries.by_transport.len(), 1);
        assert_eq!(s.queries.by_rcode.len(), 1);
        assert_eq!(s.queries.by_action.len(), 1);
        assert_eq!(s.upstreams.len(), 1);
        assert!(s.blocklist.is_empty() && s.export.is_empty());
    }

    #[test]
    fn keys_capped_even_for_hostile_rcodes() {
        let mut c = Counters::new("x");
        for i in 0..1000 {
            let mut e = ev(Action::Local);
            e.rcode = format!("RCODE{i}");
            c.record(&e);
        }
        let s = c.snapshot();
        assert!(s.queries.by_rcode.len() <= MAX_KEYS + 1);
        assert_eq!(s.queries.by_rcode.values().sum::<u64>(), 1000);
    }

    #[test]
    fn counters_failover_attributes_latency_and_errors_per_attempt() {
        let mut c = Counters::new("x");
        // Group [A, B]: A times out after 2 s, the retry on B answers in 10 ms. The event
        // names B with the whole query latency.
        let mut e = ev(Action::Forwarded);
        e.upstream = Some("B".into());
        e.latency_ms = 2010.0;
        c.record(&e);
        c.record_attempt("A", 2000.0, false);
        c.record_attempt("B", 10.0, true);
        let s = c.snapshot();
        let (a, b) = (&s.upstreams["A"], &s.upstreams["B"]);
        assert_eq!((a.errors, a.samples, a.p50_ms), (1, 0, None));
        assert_eq!((b.errors, b.samples), (0, 1));
        let p50 = b.p50_ms.unwrap();
        assert!((p50 - 10.0).abs() / 10.0 <= RELATIVE_ERROR, "p50 {p50}");
    }

    #[test]
    fn counters_stale_after_failure_counts_errors() {
        let mut c = Counters::new("x");
        let mut e = ev(Action::Stale);
        e.upstream = Some("A".into());
        c.record(&e);
        c.record_attempt("A", 2000.0, false);
        c.record_attempt("B", 5.0, false);
        let s = c.snapshot();
        assert_eq!((s.upstreams["A"].errors, s.upstreams["A"].samples), (1, 0));
        assert_eq!((s.upstreams["B"].errors, s.upstreams["B"].samples), (1, 0));
    }

    #[test]
    fn counters_remove_upstream_and_retain() {
        let mut c = Counters::new("x");
        for u in ["a", "b", "c"] {
            c.set_upstream_health(u, true);
        }
        c.remove_upstream("a");
        assert!(!c.snapshot().upstreams.contains_key("a"));
        assert_eq!(c.snapshot().upstreams.len(), 2);
        c.retain_upstreams(|l| l == "c");
        let keys: Vec<_> = c.snapshot().upstreams.keys().cloned().collect();
        assert_eq!(keys, ["c"]);
        c.remove_upstream("missing");
    }
}
