//! The query pipeline end to end, in-process: config-built local records and
//! blocking rules, a real cache, and socketless fake upstreams behind real
//! `Group`s and forwarding rules. Every query goes through a helper that
//! asserts it emitted exactly one event.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use burrow_cache::{Cache, CacheKey, DnssecBits, ResponseParts, STALE_TTL};
use burrow_config::Config;
use burrow_rules::block::{BlockSet, SourceId, parse_list};
use burrow_server::hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use burrow_server::hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use burrow_server::hickory_proto::rr::rdata::{A, AAAA, CNAME, NULL, SOA, TXT};
use burrow_server::hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use burrow_server::{
    Action, EventSink, MAX_EVENT_ANSWER_BYTES, MAX_EVENT_ANSWERS, MAX_EVENT_ANSWERS_BYTES,
    Pipeline, QueryContext, QueryOutcome, Snapshot, Transport, cache_config,
};
use burrow_upstream::{Group, QueryFuture, Upstream, UpstreamError, Upstreams};

const V4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 10);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
const LIST: &str = "https://lists.example/hosts.txt";

/// A socketless upstream. `A` → 10.0.2.10, `AAAA` → 2001:db8::10, both TTL
/// 60; `nx.*` → NXDOMAIN with an SOA; `alias.*` → a CNAME to
/// `real.example.` plus its A record; `tc.*` → TC set with one A record.
/// `signed.*` acts like a validating resolver for a signed zone: AD is set
/// when the query set DO or AD (RFC 6840 § 5.8), and an RRSIG follows the
/// answer when it set DO. It records every request it sees.
#[derive(Debug)]
struct Fake {
    label: Arc<str>,
    fail: bool,
    hits: AtomicUsize,
    seen: Mutex<Vec<Message>>,
}

impl Fake {
    fn new(label: &str, fail: bool) -> Arc<Fake> {
        Arc::new(Fake {
            label: Arc::from(label),
            fail,
            hits: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
        })
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn seen_names(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .map(|m| m.queries[0].name().to_ascii())
            .collect()
    }
}

/// `records` TXT records for `name`, each of `strings` strings of `len`
/// bytes; every string starts with its record and string index.
fn big_txt(name: &Name, records: usize, strings: usize, len: usize) -> Vec<Record> {
    (0..records)
        .map(|i| {
            let txt = TXT::new(
                (0..strings)
                    .map(|j| format!("{i:02}{j:02}{}", "x".repeat(len - 4)))
                    .collect(),
            );
            Record::from_rdata(name.clone(), 300, RData::TXT(txt))
        })
        .collect()
}

fn answer(request: &Message) -> Message {
    let q = &request.queries[0];
    let name = q.name().clone();
    let label = name.to_ascii().to_ascii_lowercase();
    let mut r = request.clone().into_response();
    r.edns = None;
    let dnssec_ok = request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    // `into_response` keeps the query's AD; only `signed.*` earns it.
    r.metadata.authentic_data = false;
    if label.starts_with("signed.") {
        r.metadata.authentic_data = dnssec_ok || request.metadata.authentic_data;
        r.answers
            .push(Record::from_rdata(name.clone(), 60, RData::A(A(V4))));
        if dnssec_ok {
            r.answers.push(rrsig(&name));
        }
        return r;
    }
    if label.starts_with("nx.") {
        r.metadata.response_code = ResponseCode::NXDomain;
        let soa = SOA::new(
            Name::from_str("ns.example.").unwrap(),
            Name::from_str("host.example.").unwrap(),
            1,
            3600,
            600,
            86400,
            120,
        );
        let zone = Name::from_str("example.").unwrap();
        r.authorities
            .push(Record::from_rdata(zone, 300, RData::SOA(soa)));
        return r;
    }
    if label.starts_with("big.") {
        // 20 records of 16 × 200-byte strings: about 64 KB of TXT data.
        r.answers = big_txt(&name, 20, 16, 200);
        return r;
    }
    if label.starts_with("tc.") {
        // Partial but otherwise cacheable, so only the TC check keeps it out.
        r.metadata.truncation = true;
        r.answers
            .push(Record::from_rdata(name, 60, RData::A(A(V4))));
        return r;
    }
    let mut owner = name;
    if label.starts_with("alias.") {
        let real = Name::from_str("real.example.").unwrap();
        r.answers.push(Record::from_rdata(
            owner,
            60,
            RData::CNAME(CNAME(real.clone())),
        ));
        owner = real;
    }
    match q.query_type() {
        RecordType::A => r
            .answers
            .push(Record::from_rdata(owner, 60, RData::A(A(V4)))),
        RecordType::AAAA => r
            .answers
            .push(Record::from_rdata(owner, 60, RData::AAAA(AAAA(V6)))),
        // A DS answer, so a TLD-apex DS query is cacheable like a real one.
        RecordType::DS => r.answers.push(Record::from_rdata(
            owner,
            60,
            RData::Unknown {
                code: RecordType::DS,
                rdata: NULL::with(vec![0xab; 4]),
            },
        )),
        _ => {}
    }
    r
}

/// A stand-in RRSIG: the type is what the tests look for.
fn rrsig(owner: &Name) -> Record {
    let rdata = RData::Unknown {
        code: RecordType::RRSIG,
        rdata: NULL::with(vec![0xd5; 16]),
    };
    Record::from_rdata(owner.clone(), 60, rdata)
}

impl Upstream for Fake {
    fn label(&self) -> &Arc<str> {
        &self.label
    }

    fn query<'a>(&'a self, request: &'a Message, _: Duration) -> QueryFuture<'a> {
        Box::pin(async move {
            self.hits.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push(request.clone());
            if self.fail {
                return Err(UpstreamError::Timeout);
            }
            Ok(answer(request))
        })
    }
}

#[derive(Default)]
struct Collect(Mutex<Vec<QueryOutcome>>);

impl EventSink for Collect {
    fn emit(&self, o: QueryOutcome) {
        self.0.lock().unwrap().push(o);
    }
}

impl Collect {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn last(&self) -> QueryOutcome {
        self.0.lock().unwrap().last().cloned().unwrap()
    }
}

struct Harness {
    pipeline: Arc<Pipeline>,
    events: Arc<Collect>,
    cache: Arc<Cache>,
    default: Arc<Fake>,
    corp: Arc<Fake>,
}

const BASE: &str = r#"
[server]
allow_clients = ["127.0.0.0/8", "192.168.0.0/16"]

[upstreams.default]
servers = [{ url = "udp://10.0.2.1" }]

[upstreams.corp]
servers = [{ url = "udp://10.0.2.2" }]

[[forward]]
name = "*.corp.example"
group = "corp"

[[local.records]]
name = "nas.lan"
type = "A"
value = "192.168.1.10"

[[local.records]]
name = "nas.lan"
type = "TXT"
value = "storage"

[[local.records]]
name = "alias.lan"
type = "CNAME"
value = "nas.lan"

[[local.records]]
name = "www.lan"
type = "CNAME"
value = "edge.example"

[[local.records]]
name = "ad.lan"
type = "CNAME"
value = "tracker.example"

[[local.records]]
name = "es.lan"
type = "CNAME"
value = "es-host.example"

[clients.names]
"192.168.1.20" = "kitchen-tv"
"#;

const BLOCKING: &str = r#"
[blocking]
blocked_ttl = 7
deny = ["*.ads.example"]
allow = ["ok.ads.example"]
"#;

/// A pipeline over `BASE` + `extra` (a `[blocking]` section, or `BLOCKING`
/// when empty), with `nas.lan`, `tracker.example` and `exporter.example` on
/// a blocklist named `LIST`.
fn harness(extra: &str, fail_default: bool) -> Harness {
    harness_with(extra, fail_default, |p| p)
}

/// [`harness`] with `tune` applied to the pipeline before it is shared.
fn harness_with(
    extra: &str,
    fail_default: bool,
    tune: impl FnOnce(Pipeline) -> Pipeline,
) -> Harness {
    let blocking = if extra.is_empty() { BLOCKING } else { extra };
    let config = Config::from_toml_str(&format!("{BASE}{blocking}")).unwrap();
    let default = Fake::new("udp://default", fail_default);
    let corp = Fake::new("udp://corp", false);
    let groups = [
        Group::new(
            "default",
            vec![default.clone() as Arc<dyn Upstream>],
            Duration::from_secs(1),
        ),
        Group::new(
            "corp",
            vec![corp.clone() as Arc<dyn Upstream>],
            Duration::from_secs(1),
        ),
    ];
    let upstreams = Upstreams::from_groups(groups, &config.forward).unwrap();
    let lists = BlockSet::build([(
        SourceId(0),
        parse_list("0.0.0.0 nas.lan tracker.example exporter.example\n"),
    )])
    .with_source_names(vec![LIST.to_string()]);
    let snapshot = Snapshot::build(&config, Arc::new(upstreams))
        .unwrap()
        .with_block_set(Arc::new(lists));
    let cache = Arc::new(Cache::new(&cache_config(&config.cache)));
    let events = Arc::new(Collect::default());
    let pipeline = Arc::new(tune(Pipeline::new(snapshot, cache.clone(), events.clone())));
    Harness {
        pipeline,
        events,
        cache,
        default,
        corp,
    }
}

fn query(name: &str, qtype: RecordType) -> Message {
    let mut m = Message::new(0x4242, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(name).unwrap(), qtype));
    m
}

fn ctx(ip: &str) -> QueryContext {
    QueryContext::new(SocketAddr::new(ip.parse().unwrap(), 5353), Transport::Udp)
}

impl Harness {
    /// Send `request` from `ip`; assert exactly one event, and return the
    /// response and that event.
    async fn ask_from(&self, ip: &str, request: &Message) -> (Message, QueryOutcome) {
        let before = self.events.len();
        let r = self.pipeline.handle(&ctx(ip), request).await;
        assert_eq!(self.events.len(), before + 1, "exactly one event per query");
        let ev = self.events.last();
        assert_eq!(ev.rcode, r.metadata.response_code);
        assert_eq!(r.metadata.id, request.metadata.id);
        assert_eq!(r.metadata.message_type, MessageType::Response);
        assert!(r.metadata.recursion_available, "RA on every path");
        assert_eq!(r.queries, request.queries, "question echoed");
        (r, ev)
    }

    async fn ask(&self, name: &str, qtype: RecordType) -> (Message, QueryOutcome) {
        self.ask_from("127.0.0.1", &query(name, qtype)).await
    }

    fn upstream_hits(&self) -> usize {
        self.default.hits() + self.corp.hits()
    }
}

fn rdata(m: &Message) -> Vec<String> {
    m.answers.iter().map(|r| r.data.to_string()).collect()
}

/// Asserts `m` has exactly one authority record: the synthetic SOA owned by
/// `owner`, with record TTL and MINIMUM equal to `ttl`.
fn assert_synthetic_soa(m: &Message, owner: &str, ttl: u32) {
    assert_eq!(m.authorities.len(), 1, "authority: {:?}", m.authorities);
    let rec = &m.authorities[0];
    assert_eq!(rec.name.to_ascii(), owner);
    assert_eq!(rec.ttl, ttl);
    let RData::SOA(soa) = &rec.data else {
        panic!("authority is not an SOA: {:?}", rec.data)
    };
    assert_eq!(soa.mname.to_ascii(), "burrowdns.invalid.");
    assert_eq!(soa.minimum, ttl);
}

#[tokio::test]
async fn local_record_beats_blocklist_entry() {
    let h = harness("", false);
    let (r, ev) = h.ask("nas.lan.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.metadata.authoritative, "local answers set AA");
    assert_eq!(rdata(&r), ["192.168.1.10"]);
    assert_eq!(ev.action, Action::Local);
    assert_eq!(ev.block_source, None);
    assert_eq!(ev.upstream, None);
    assert_eq!(ev.answers, ["192.168.1.10"]);
    assert_eq!(h.upstream_hits(), 0);

    // Another type of a local name: NODATA, never forwarded.
    let (r, ev) = h.ask("nas.lan.", RecordType::MX).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.answers.is_empty() && r.metadata.authoritative);
    assert_synthetic_soa(&r, "nas.lan.", 300);
    assert_eq!(ev.action, Action::Local);
    assert_eq!(h.upstream_hits(), 0);

    // AAAA on an A-only name is the same NODATA, and positive answers carry no SOA.
    let (r, _) = h.ask("nas.lan.", RecordType::AAAA).await;
    assert!(r.answers.is_empty() && r.metadata.authoritative);
    assert_synthetic_soa(&r, "nas.lan.", 300);
    let (r, _) = h.ask("nas.lan.", RecordType::A).await;
    assert!(r.authorities.is_empty());
}

#[tokio::test]
async fn allowlist_beats_deny_and_continues_to_cache() {
    let h = harness("", false);
    let (r, ev) = h.ask("ok.ads.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(rdata(&r), [V4.to_string()]);
    let (_, ev) = h.ask("ok.ads.example.", RecordType::A).await;
    assert_eq!(
        ev.action,
        Action::Cached,
        "an allowed name still uses the cache"
    );
    assert_eq!(h.upstream_hits(), 1);

    let (r, ev) = h.ask("x.ads.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Blocked);
    assert_eq!(ev.block_source.as_deref(), Some("deny:*.ads.example"));
    assert_eq!(rdata(&r), ["0.0.0.0"]);
    assert_eq!(h.upstream_hits(), 1);
}

#[tokio::test]
async fn deny_wildcard_and_exact_list_entry_scope() {
    let h = harness("", false);
    // The wildcard covers any depth below, but not the apex.
    let (_, ev) = h.ask("a.b.ads.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Blocked);
    let (_, ev) = h.ask("ads.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);

    // A list entry blocks exactly that name (case-insensitively).
    let (_, ev) = h.ask("Tracker.Example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Blocked);
    assert_eq!(ev.block_source.as_deref(), Some(LIST));
    let (_, ev) = h.ask("sub.tracker.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(ev.block_source, None);
}

#[tokio::test]
async fn blocked_answers_null_and_nxdomain_with_blocked_ttl() {
    let h = harness("", false);
    let (r, ev) = h.ask("tracker.example.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(rdata(&r), ["0.0.0.0"]);
    assert_eq!(r.answers[0].ttl, 7);
    assert_eq!(ev.answers, ["0.0.0.0"]);
    let (r, _) = h.ask("tracker.example.", RecordType::AAAA).await;
    assert_eq!(rdata(&r), ["::"]);
    assert_eq!(r.answers[0].ttl, 7);
    let (r, ev) = h.ask("tracker.example.", RecordType::TXT).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.answers.is_empty());
    assert_synthetic_soa(&r, "tracker.example.", 7);
    assert_eq!(ev.action, Action::Blocked);
    let (r, _) = h.ask("tracker.example.", RecordType::A).await;
    assert!(r.authorities.is_empty(), "null A carries no SOA");

    let h = harness(
        "[blocking]\nresponse = \"nxdomain\"\ndeny = [\"*.ads.example\"]\n",
        false,
    );
    let (r, ev) = h.ask("x.ads.example.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert!(r.answers.is_empty());
    assert_synthetic_soa(&r, "x.ads.example.", 10);
    assert_eq!(ev.action, Action::Blocked);
    assert_eq!(ev.rcode, ResponseCode::NXDomain);
    assert_eq!(h.upstream_hits(), 0);
}

#[tokio::test]
async fn second_query_is_a_cache_hit() {
    let h = harness("", false);
    let (r1, ev1) = h.ask("www.example.", RecordType::A).await;
    assert_eq!(ev1.action, Action::Forwarded);
    assert_eq!(ev1.upstream.as_deref(), Some("udp://default"));
    assert_eq!(ev1.answers, [V4.to_string()]);
    assert_eq!(r1.answers[0].ttl, 60);

    let mut q = query("WWW.Example.", RecordType::A);
    q.metadata.id = 7;
    let (r2, ev2) = h.ask_from("127.0.0.1", &q).await;
    assert_eq!(ev2.action, Action::Cached);
    assert_eq!(ev2.upstream, None);
    assert_eq!(rdata(&r2), [V4.to_string()]);
    assert!(r2.answers[0].ttl <= 60);
    assert!(!r2.metadata.authoritative);
    assert_eq!(h.default.hits(), 1, "upstream hit once");

    // Negative answers are cached too (RFC 2308, SOA present).
    h.ask("nx.example.", RecordType::A).await;
    let (r, ev) = h.ask("nx.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Cached);
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(h.default.hits(), 2);
}

#[tokio::test]
async fn truncated_upstream_answer_is_not_cached() {
    let h = harness("", false);
    let (r, ev) = h.ask("tc.example.", RecordType::A).await;
    assert!(r.metadata.truncation);
    assert_eq!(ev.action, Action::Forwarded);
    let (_, ev) = h.ask("tc.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(h.default.hits(), 2);
    assert!(h.cache.is_empty());
}

#[tokio::test]
async fn local_and_blocked_answers_never_enter_the_cache() {
    let h = harness("", false);
    for (name, qtype) in [
        ("nas.lan.", RecordType::A),
        ("nas.lan.", RecordType::AAAA),
        ("alias.lan.", RecordType::A),
        ("tracker.example.", RecordType::A),
        ("x.ads.example.", RecordType::AAAA),
    ] {
        h.ask(name, qtype).await;
        h.ask(name, qtype).await;
    }
    assert!(h.cache.is_empty(), "cache holds {} entries", h.cache.len());
    assert_eq!(h.upstream_hits(), 0);
    h.ask("www.example.", RecordType::A).await;
    assert_eq!(h.cache.len(), 1);
}

#[tokio::test]
async fn forwarding_rule_routes_to_its_group_else_default() {
    let h = harness("", false);
    let (_, ev) = h.ask("host.corp.example.", RecordType::A).await;
    assert_eq!(ev.upstream.as_deref(), Some("udp://corp"));
    let (_, ev) = h.ask("corp.example.", RecordType::A).await;
    assert_eq!(ev.upstream.as_deref(), Some("udp://default"));
    let (_, ev) = h.ask("example.com.", RecordType::A).await;
    assert_eq!(ev.upstream.as_deref(), Some("udp://default"));
    assert_eq!((h.corp.hits(), h.default.hits()), (1, 2));
}

#[tokio::test]
async fn all_upstreams_fail_with_stale_entry_serves_stale() {
    let h = harness("", true);
    let name = Name::from_str("old.example.").unwrap();
    let record = Record::from_rdata(name.clone(), 60, RData::A(A(V4)));
    let parts = ResponseParts {
        rcode: ResponseCode::NoError,
        authentic_data: false,
        answers: vec![record],
        authority: Vec::new(),
        additional: Vec::new(),
    };
    // Inserted two minutes ago with TTL 60: expired, inside the 1-day window.
    let past = Instant::now() - Duration::from_secs(120);
    let key = CacheKey::new(&name, RecordType::A, DNSClass::IN);
    assert!(h.cache.insert(key, parts, past));

    let (r, ev) = h.ask("old.example.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(rdata(&r), [V4.to_string()]);
    assert_eq!(r.answers[0].ttl, STALE_TTL);
    assert_eq!(r.answers[0].ttl, 30);
    assert_eq!(ev.action, Action::Stale);
    assert_eq!(ev.upstream.as_deref(), Some("udp://default"));
    assert_eq!(h.default.hits(), 1, "stale only after the upstream failed");
}

/// Asserts the event's answer strings are capped: each at 256 bytes, all of
/// them at 2 KiB, every entry of `response` cut with an ellipsis, and the
/// first entry is the start of the first record's text.
fn assert_event_answers_capped(response: &Message, ev: &QueryOutcome) {
    assert_eq!(
        (MAX_EVENT_ANSWER_BYTES, MAX_EVENT_ANSWERS_BYTES),
        (256, 2048)
    );
    assert!(!ev.answers.is_empty());
    assert!(ev.answers.len() <= MAX_EVENT_ANSWERS);
    for a in &ev.answers {
        assert!(
            a.len() <= MAX_EVENT_ANSWER_BYTES,
            "entry of {} bytes",
            a.len()
        );
        assert!(
            a.ends_with('\u{2026}'),
            "a cut entry ends with an ellipsis: {a:?}"
        );
    }
    let total: usize = ev.answers.iter().map(String::len).sum();
    assert!(total <= MAX_EVENT_ANSWERS_BYTES, "total {total} bytes");
    let first = response.answers[0].data.to_string();
    let kept = ev.answers[0].trim_end_matches('\u{2026}');
    assert!(first.starts_with(kept));
}

/// A 64 KB TXT answer must not become a 64 KB event: each answer string is
/// capped at 256 bytes and all of them at 2 KiB. The 64 KB answer comes from
/// the upstream (it is over the cache's 4 KiB limit, so it is served but not
/// cached); a cached answer that is still far over the event caps is capped
/// the same way.
#[tokio::test]
async fn event_answers_are_capped_in_bytes() {
    let h = harness("", false);
    let name = Name::from_str("big.example.").unwrap();
    let wire_text: usize = big_txt(&name, 20, 16, 200)
        .iter()
        .map(|r| r.data.to_string().len())
        .sum();
    assert!(wire_text >= 64_000, "fixture is {wire_text} bytes of text");

    let (r, ev) = h.ask("big.example.", RecordType::TXT).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(r.answers.len(), 20, "the response itself is not cut");
    assert_event_answers_capped(&r, &ev);
    assert_eq!(h.pipeline.cache_oversize(), 1, "served, not cached");

    // From the cache: 12 records of 2 × 150-byte strings, about 3.6 KB of
    // text, under the cache's size limit and over the event caps.
    let name = Name::from_str("cached-big.example.").unwrap();
    let answers = big_txt(&name, 12, 2, 150);
    let text: usize = answers.iter().map(|r| r.data.to_string().len()).sum();
    assert!(
        text > MAX_EVENT_ANSWERS_BYTES,
        "fixture is {text} bytes of text"
    );
    let parts = ResponseParts {
        rcode: ResponseCode::NoError,
        authentic_data: false,
        answers,
        authority: Vec::new(),
        additional: Vec::new(),
    };
    let key = CacheKey::new(&name, RecordType::TXT, DNSClass::IN);
    assert!(h.cache.insert(key, parts, Instant::now()));
    let (r, ev) = h.ask("cached-big.example.", RecordType::TXT).await;
    assert_eq!(ev.action, Action::Cached);
    assert_eq!(r.answers.len(), 12, "the response itself is not cut");
    assert_event_answers_capped(&r, &ev);

    // Short answers are untouched.
    let (_, ev) = h.ask("short.example.", RecordType::A).await;
    assert_eq!(ev.answers, [V4.to_string()]);
}

#[tokio::test]
async fn all_upstreams_fail_without_stale_is_servfail() {
    let h = harness("", true);
    let (r, ev) = h.ask("new.example.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
    assert!(r.answers.is_empty());
    assert_eq!(ev.action, Action::Error);
    assert_eq!(ev.rcode, ResponseCode::ServFail);
    assert_eq!(ev.upstream.as_deref(), Some("udp://default"));
}

#[tokio::test]
async fn outcome_attempts_filled_for_forwarded_and_failed_queries() {
    let h = harness("", false);
    let (_, ev) = h.ask("ok.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(ev.attempts.len(), 1);
    assert_eq!(&*ev.attempts[0].upstream, "udp://default");
    assert!(ev.attempts[0].ok);
    // A cache hit makes no attempt.
    let (_, ev) = h.ask("ok.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(ev.attempts.is_empty());

    let h = harness("", true);
    let (_, ev) = h.ask("bad.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Error);
    assert_eq!(ev.attempts.len(), 1);
    assert_eq!(&*ev.attempts[0].upstream, "udp://default");
    assert!(!ev.attempts[0].ok);
}

#[tokio::test]
async fn external_cname_target_is_chased_with_chain_prepended() {
    let h = harness("", false);
    let (r, ev) = h.ask("www.lan.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(rdata(&r), ["edge.example.", &V4.to_string()]);
    assert_eq!(r.answers[0].name, Name::from_str("www.lan.").unwrap());
    assert_eq!(r.answers[1].name, Name::from_str("edge.example.").unwrap());
    assert!(r.metadata.authoritative, "answer starts at a local name");
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(ev.upstream.as_deref(), Some("udp://default"));
    assert_eq!(ev.qname, Some(Name::from_str("www.lan.").unwrap()));
    assert_eq!(ev.answers, ["edge.example.", &V4.to_string()]);
    // The upstream was asked for the target, never the local name.
    assert_eq!(h.default.seen_names(), ["edge.example."]);
    // Only the target's own answer is cached, under its own key.
    assert_eq!(h.cache.len(), 1);
    let (_, ev) = h.ask("edge.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Cached);
    let (r, ev) = h.ask("www.lan.", RecordType::A).await;
    assert_eq!(ev.action, Action::Cached);
    assert_eq!(rdata(&r).len(), 2);
    assert_eq!(h.default.hits(), 1);

    // A fully local chain stays local.
    let (r, ev) = h.ask("alias.lan.", RecordType::A).await;
    assert_eq!(rdata(&r), ["nas.lan.", "192.168.1.10"]);
    assert_eq!(ev.action, Action::Local);
}

#[tokio::test]
async fn blocking_applies_to_a_chased_cname_target() {
    let h = harness("", false);
    let (r, ev) = h.ask("ad.lan.", RecordType::A).await;
    assert_eq!(rdata(&r), ["tracker.example.", "0.0.0.0"]);
    assert!(r.authorities.is_empty());
    assert_eq!(ev.action, Action::Blocked);
    let (r, _) = h.ask("ad.lan.", RecordType::TXT).await;
    assert_eq!(rdata(&r), ["tracker.example."]);
    assert_synthetic_soa(&r, "tracker.example.", 7);
    assert!(r.metadata.authoritative);
    assert_eq!(ev.block_source.as_deref(), Some(LIST));
    assert_eq!(h.upstream_hits(), 0);
    assert!(h.cache.is_empty());

    let h = harness(
        "[blocking]\nresponse = \"nxdomain\"\ndeny = [\"tracker.example\"]\n",
        false,
    );
    let (r, ev) = h.ask("ad.lan.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(rdata(&r), ["tracker.example."], "the chain is kept");
    assert_synthetic_soa(&r, "tracker.example.", 10);
    assert_eq!(ev.action, Action::Blocked);
    assert_eq!(ev.block_source.as_deref(), Some("deny:tracker.example"));
}

#[tokio::test]
async fn chased_target_failure_takes_the_targets_rcode() {
    let h = harness("", true);
    let (r, ev) = h.ask("www.lan.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(ev.action, Action::Error);
    assert_eq!(ev.upstream.as_deref(), Some("udp://default"));
}

#[tokio::test]
async fn any_for_a_local_name_follows_rfc_8482() {
    let h = harness("", false);
    let (r, ev) = h.ask("nas.lan.", RecordType::ANY).await;
    assert_eq!(rdata(&r), ["192.168.1.10"], "a single RRset, A preferred");
    assert_eq!(ev.action, Action::Local);
    assert_eq!(h.upstream_hits(), 0);

    let (_, ev) = h.ask("other.example.", RecordType::ANY).await;
    assert_eq!(ev.action, Action::Forwarded, "non-local ANY is forwarded");
}

#[tokio::test]
async fn ecs_is_stripped_before_the_upstream_sees_the_query() {
    let h = harness("", false);
    let mut q = query("ecs.example.", RecordType::A);
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
            24,
            0,
        )));
    edns.options_mut()
        .insert(EdnsOption::Unknown(65001, vec![1, 2, 3]));
    q.edns = Some(edns);
    let (r, ev) = h.ask_from("192.168.1.20", &q).await;
    assert_eq!(ev.action, Action::Forwarded);
    let opt = r.edns.as_ref().expect("OPT echoed to an EDNS client");
    assert!(opt.option(EdnsCode::Subnet).is_none());

    let seen = h.default.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let sent = seen[0].edns.as_ref().expect("OPT kept upstream");
    assert!(
        sent.options()
            .options
            .iter()
            .all(|(code, _)| u16::from(*code) != 8),
        "ECS reached the upstream: {sent:?}"
    );
    assert_eq!(sent.options().options.len(), 1, "other options kept");
}

#[tokio::test]
async fn acl_refuses_and_client_names_are_attached() {
    let h = harness("", false);
    let (r, ev) = h
        .ask_from("10.9.9.9", &query("www.example.", RecordType::A))
        .await;
    assert_eq!(r.metadata.response_code, ResponseCode::Refused);
    assert!(r.answers.is_empty());
    assert_eq!(ev.action, Action::Refused);
    assert_eq!(ev.client_name, None);
    // Refused before local records too.
    let (_, ev) = h
        .ask_from("10.9.9.9", &query("nas.lan.", RecordType::A))
        .await;
    assert_eq!(ev.action, Action::Refused);
    assert_eq!(h.upstream_hits(), 0);

    let (_, ev) = h
        .ask_from("::ffff:192.168.1.20", &query("nas.lan.", RecordType::A))
        .await;
    assert_eq!(ev.client, IpAddr::from([192, 168, 1, 20]));
    assert_eq!(ev.client_name.as_deref(), Some("kitchen-tv"));
    assert_eq!(ev.transport, Transport::Udp);
}

/// Fold what the control plane would: each event into the counters, then the
/// pipeline's suppressed counts.
fn refused_snapshot(h: &Harness) -> burrow_server::burrow_telemetry::Snapshot {
    use burrow_server::burrow_telemetry::{Action as A, Counters, QueryEvent, Transport as T};
    let t = |t: Transport| match t {
        Transport::Udp => T::Udp,
        Transport::Tcp => T::Tcp,
        Transport::Dot => T::Dot,
        Transport::Doh => T::Doh,
        Transport::Internal => T::Internal,
    };
    let mut c = Counters::new("dns-a");
    for o in h.events.0.lock().unwrap().iter() {
        c.record(&QueryEvent {
            timestamp: o.timestamp,
            instance: "dns-a".into(),
            client_ip: o.client,
            client_name: None,
            transport: t(o.transport),
            qname: String::new(),
            qtype: String::new(),
            rcode: if o.rcode == ResponseCode::Refused {
                "REFUSED"
            } else {
                "NOERROR"
            }
            .into(),
            action: match o.action {
                Action::Refused => A::Refused,
                _ => A::Forwarded,
            },
            upstream: None,
            latency_ms: 0.0,
            block_source: None,
            answers: vec![],
        });
    }
    for (tr, n) in h.pipeline.refused_suppressed() {
        c.set_refused_suppressed(t(tr), n);
    }
    c.snapshot()
}

#[tokio::test]
async fn refused_burst_is_limited_to_ten_events_but_counted_in_full() {
    // A frozen clock keeps the whole burst in one window: deterministic.
    let t0 = Instant::now();
    let h = harness_with("", false, |p| p.with_refused_clock(move || t0));
    let from = |ip: &str, transport| {
        QueryContext::new(SocketAddr::new(ip.parse().unwrap(), 5353), transport)
    };
    let q = query("www.example.", RecordType::A);
    let malformed = &q.to_vec().unwrap()[..14]; // header says one question; body cut off
    for i in 0..100 {
        match i % 5 {
            0 | 1 => {
                h.pipeline
                    .handle(&from("10.9.9.9", Transport::Udp), &q)
                    .await;
            }
            2 => {
                h.pipeline
                    .handle(&from("10.9.9.9", Transport::Tcp), &q)
                    .await;
            }
            3 => {
                let r = h
                    .pipeline
                    .handle_wire(&from("10.9.9.9", Transport::Dot), malformed)
                    .await
                    .unwrap();
                assert_eq!(r.response.metadata.response_code, ResponseCode::Refused);
            }
            _ => h
                .pipeline
                .refuse(&from("10.9.9.9", Transport::Doh), || None),
        }
        // Traffic from allowed clients is never limited.
        if i % 10 == 0 {
            let (r, ev) = h.ask(&format!("a{i}.example."), RecordType::A).await;
            assert_eq!(r.metadata.response_code, ResponseCode::NoError);
            assert_eq!(ev.action, Action::Forwarded);
        }
    }
    let events = h.events.0.lock().unwrap().clone();
    let refused = events
        .iter()
        .filter(|e| e.action == Action::Refused)
        .count();
    let allowed = events
        .iter()
        .filter(|e| e.action != Action::Refused)
        .count();
    assert_eq!(refused, burrow_server::REFUSED_EVENTS_PER_SECOND as usize);
    assert_eq!(allowed, 10, "non-refused traffic is not limited");
    assert_eq!(h.upstream_hits(), 10, "refused queries are never forwarded");

    let s = refused_snapshot(&h);
    assert_eq!(s.queries.refused_suppressed, 90);
    assert_eq!(s.queries.by_action["refused"], 100);
    assert_eq!(s.queries.by_rcode["REFUSED"], 100);
    assert_eq!(s.queries.by_transport["udp"], 40 + 10);
    assert_eq!(s.queries.by_transport["tcp"], 20);
    assert_eq!(s.queries.by_transport["dot"], 20);
    assert_eq!(s.queries.by_transport["doh"], 20);
    assert_eq!(s.queries.total, 110);
}

#[tokio::test]
async fn refused_events_resume_in_the_next_second() {
    let now = Arc::new(Mutex::new(Instant::now()));
    let c = now.clone();
    let h = harness_with("", false, |p| {
        p.with_refused_clock(move || *c.lock().unwrap())
    });
    let q = query("www.example.", RecordType::A);
    for _ in 0..30 {
        h.pipeline.handle(&ctx("10.9.9.9"), &q).await;
    }
    assert_eq!(h.events.len(), 10);
    *now.lock().unwrap() += Duration::from_secs(1);
    for _ in 0..30 {
        h.pipeline.handle(&ctx("10.9.9.9"), &q).await;
    }
    assert_eq!(h.events.len(), 20);
    let suppressed: u64 = h.pipeline.refused_suppressed().iter().map(|(_, n)| n).sum();
    assert_eq!(suppressed, 40);
}

#[tokio::test]
async fn internal_lookup_bypasses_acl_and_is_attributed() {
    // Loopback is not in this ACL, so a normal client at 127.0.0.1 is refused.
    let h = harness("", false);
    let mut snapshot_cfg = Config::from_toml_str(&format!(
        "{}{BLOCKING}",
        BASE.replace("\"127.0.0.0/8\", ", "")
    ))
    .unwrap();
    snapshot_cfg.forward.clear();
    let groups = [Group::new(
        "default",
        vec![h.default.clone() as Arc<dyn Upstream>],
        Duration::from_secs(1),
    )];
    let upstreams = Upstreams::from_groups(groups, &[]).unwrap();
    h.pipeline
        .swap(Snapshot::build(&snapshot_cfg, Arc::new(upstreams)).unwrap());
    let (_, ev) = h.ask("www.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Refused);

    let name = Name::from_str("influx.example").unwrap();
    let before = h.events.len();
    let r = h
        .pipeline
        .lookup_internal(&name, RecordType::A, "influxdb")
        .await;
    assert_eq!(h.events.len(), before + 1);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(rdata(&r), [V4.to_string()]);
    let ev = h.events.last();
    assert_eq!(ev.transport, Transport::Internal);
    assert_eq!(ev.client, IpAddr::from([127, 0, 0, 1]));
    assert_eq!(ev.client_name.as_deref(), Some("burrowdns:influxdb"));
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(ev.qname, Some(Name::from_str("influx.example.").unwrap()));
}

#[tokio::test]
async fn resolve_addrs_queries_a_and_aaaa_and_follows_cnames() {
    let h = harness("", false);
    let before = h.events.len();
    let addrs = h
        .pipeline
        .resolve_addrs("es.lan", "elasticsearch")
        .await
        .unwrap();
    assert_eq!(addrs, [IpAddr::V4(V4), IpAddr::V6(V6)]);
    let events: Vec<_> = h.events.0.lock().unwrap()[before..].to_vec();
    assert_eq!(events.len(), 2, "one event per lookup (A and AAAA)");
    let mut types: Vec<_> = events.iter().map(|e| e.qtype.unwrap()).collect();
    types.sort();
    assert_eq!(types, [RecordType::A, RecordType::AAAA]);
    for ev in &events {
        assert_eq!(ev.transport, Transport::Internal);
        assert_eq!(ev.client_name.as_deref(), Some("burrowdns:elasticsearch"));
        assert_eq!(ev.action, Action::Forwarded);
    }

    // An upstream CNAME chain inside the answer is followed.
    let addrs = h
        .pipeline
        .resolve_addrs("alias.example", "blocklist")
        .await
        .unwrap();
    assert_eq!(addrs, [IpAddr::V4(V4), IpAddr::V6(V6)]);

    // A blocked host yields no usable address, never 0.0.0.0.
    let err = h
        .pipeline
        .resolve_addrs("exporter.example", "influxdb")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(h.events.last().action, Action::Blocked);

    // IP literals need no lookup and emit no event.
    let before = h.events.len();
    for (host, ip) in [
        ("10.0.2.7", IpAddr::from([10, 0, 2, 7])),
        ("[2001:db8::7]", "2001:db8::7".parse().unwrap()),
    ] {
        assert_eq!(h.pipeline.resolve_addrs(host, "x").await.unwrap(), [ip]);
    }
    assert_eq!(h.events.len(), before);

    let err = h
        .pipeline
        .resolve_addrs("bad..name", "x")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn resolve_addrs_localhost_is_loopback_without_a_lookup() {
    let h = harness("", false);
    let before = h.events.len();
    for host in ["localhost", "LocalHost", "localhost.", "LOCALHOST."] {
        let addrs = h.pipeline.resolve_addrs(host, "influxdb").await.unwrap();
        assert_eq!(
            addrs,
            [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ],
            "{host}"
        );
    }
    assert_eq!(h.events.len(), before, "no lookup, so no event");
    assert_eq!(h.upstream_hits(), 0);
}

#[test]
fn internal_lookups_run_on_the_data_plane_from_another_runtime() {
    fn assert_send_static<T: Send + 'static>(_: &T) {}

    let data = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let control = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let h = harness("", false);
    let handle = data.handle().clone();
    let pipeline = h.pipeline.clone();
    let (addrs, response) = control.block_on(async move {
        let fut = pipeline.resolve_addrs("api.example", "influxdb");
        assert_send_static(&fut);
        let addrs = handle.spawn(fut).await.unwrap().unwrap();
        let p = pipeline.clone();
        let lookup = async move {
            let name = Name::from_str("api.example.").unwrap();
            p.lookup_internal(&name, RecordType::AAAA, "blocklist")
                .await
        };
        assert_send_static(&lookup);
        let response = handle.spawn(lookup).await.unwrap();
        (addrs, response)
    });
    assert_eq!(addrs, [IpAddr::V4(V4), IpAddr::V6(V6)]);
    assert_eq!(rdata(&response), [V6.to_string()]);
    assert_eq!(h.events.len(), 3);
}

#[tokio::test]
async fn block_set_swap_applies_live_and_survives_a_reload() {
    let h = harness("", false);
    let (_, ev) = h.ask("new-ad.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);

    let lists = BlockSet::build([(SourceId(0), parse_list("new-ad.example\n"))])
        .with_source_names(vec!["/etc/lists/custom.txt".into()]);
    h.pipeline.swap_block_set(Arc::new(lists));
    let (_, ev) = h.ask("new-ad.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Blocked, "block beats a cached answer");
    assert_eq!(ev.block_source.as_deref(), Some("/etc/lists/custom.txt"));
    // Inline rules survive the list swap.
    let (_, ev) = h.ask("x.ads.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Blocked);

    // A reload that carries the current lists over keeps blocking them; the
    // cache survives it too.
    let config = Config::from_toml_str(&format!("{BASE}{BLOCKING}")).unwrap();
    let upstreams = h.pipeline.snapshot().upstreams.clone();
    let reloaded = Snapshot::build(&config, upstreams)
        .unwrap()
        .with_block_set(h.pipeline.block_set());
    h.pipeline.swap(reloaded);
    let (_, ev) = h.ask("new-ad.example.", RecordType::A).await;
    assert_eq!(ev.action, Action::Blocked);
    assert_eq!(h.cache.len(), 1);
}

#[tokio::test]
async fn shape_errors_and_refusals_emit_one_event_each() {
    let h = harness("", false);
    let mut two = query("a.example.", RecordType::A);
    two.add_query(Query::query(
        Name::from_str("b.example.").unwrap(),
        RecordType::A,
    ));
    let before = h.events.len();
    let r = h.pipeline.handle(&ctx("127.0.0.1"), &two).await;
    assert_eq!(r.metadata.response_code, ResponseCode::FormErr);
    assert_eq!(h.events.len(), before + 1);
    assert_eq!(h.events.last().action, Action::Error);

    let mut notify = query("a.example.", RecordType::A);
    notify.metadata.op_code = OpCode::Notify;
    let (r, ev) = h.ask_from("127.0.0.1", &notify).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NotImp);
    assert_eq!(ev.action, Action::Error);
    assert_eq!(h.upstream_hits(), 0);
}

/// Asserts a private-name NXDOMAIN: synthetic SOA owned by `owner` (TTL 300),
/// event action `local`, no upstream contacted, nothing cached.
async fn assert_private(h: &Harness, name: &str, owner: &str) {
    let before = h.upstream_hits();
    for _ in 0..2 {
        let (r, ev) = h.ask(name, RecordType::A).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NXDomain, "{name}");
        assert!(r.answers.is_empty(), "{name}");
        assert_synthetic_soa(&r, owner, 300);
        assert_eq!(ev.action, Action::Local, "{name}");
        assert_eq!(ev.upstream, None, "{name}");
        assert!(ev.attempts.is_empty(), "{name}");
    }
    assert_eq!(
        h.upstream_hits(),
        before,
        "{name} must not reach an upstream"
    );
    let key = CacheKey::new(&Name::from_str(name).unwrap(), RecordType::A, DNSClass::IN);
    assert!(
        h.cache.get(&key, Instant::now()).is_none(),
        "{name} is not cached"
    );
}

#[tokio::test]
async fn private_names_single_label_nxdomain() {
    let h = harness("", false);
    assert_private(&h, "myhost.", "myhost.").await;
    assert_private(&h, "MyHost.", "myhost.").await;
    // Any qtype, and the other private families, stay local too.
    let (r, _) = h.ask("myhost.", RecordType::AAAA).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_private(&h, "printer.home.arpa.", "printer.home.arpa.").await;
    assert_private(&h, "home.arpa.", "home.arpa.").await;
    assert_private(&h, "nas2.local.", "nas2.local.").await;
    assert_private(&h, "local.", "local.").await;
    // `nas.lan` is a local record: it wins over private-name handling.
    let (r, ev) = h.ask("nas.lan.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ev.action, Action::Local);
}

#[tokio::test]
async fn private_names_reverse_zone_nxdomain() {
    let h = harness("", false);
    for n in [
        "4.3.2.10.in-addr.arpa.",
        "9.1.20.172.in-addr.arpa.",
        "99.1.168.192.in-addr.arpa.",
        "1.0.0.127.in-addr.arpa.",
        "1.1.254.169.in-addr.arpa.",
        "5.0.0.0.d.f.ip6.arpa.",
        "5.0.0.0.b.e.f.ip6.arpa.",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
    ] {
        let (r, ev) = h.ask(n, RecordType::PTR).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NXDomain, "{n}");
        assert_synthetic_soa(&r, n, 300);
        assert_eq!(ev.action, Action::Local, "{n}");
    }
    // A public reverse name is forwarded.
    let (r, ev) = h.ask("8.8.8.8.in-addr.arpa.", RecordType::PTR).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(h.upstream_hits(), 1, "only the public reverse name");
}

#[tokio::test]
async fn private_names_configured_zone() {
    let h = harness("", false);
    // Default zone `lan`.
    assert_private(&h, "unknown.lan.", "unknown.lan.").await;
    assert_private(&h, "a.b.LAN.", "a.b.lan.").await;

    let extra = format!("{BLOCKING}\n[local]\nprivate_zones = [\"corp.internal\"]\n");
    let h = harness(&extra, false);
    assert_private(&h, "x.corp.internal.", "x.corp.internal.").await;
    // Replacing the list drops the default `lan`: it is forwarded again.
    let (_, ev) = h.ask("unknown.lan.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);
}

#[tokio::test]
async fn private_names_forward_rule_wins() {
    let extra = format!(
        "{BLOCKING}\n[[forward]]\nname = \"*.lan\"\ngroup = \"corp\"\n\n[[forward]]\nname = \"*.168.192.in-addr.arpa\"\ngroup = \"corp\"\n\n[[forward]]\nname = \"intranet\"\ngroup = \"default\"\n"
    );
    let h = harness(&extra, false);
    let (r, ev) = h.ask("printer.lan.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(&*ev.upstream.unwrap(), "udp://corp");
    let (_, ev) = h.ask("7.1.168.192.in-addr.arpa.", RecordType::PTR).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(h.corp.hits(), 2);
    // An exact rule that names the default group still counts as a rule.
    let (_, ev) = h.ask("intranet.", RecordType::A).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(h.default.hits(), 1);
    // Names the rules do not cover are still private; local records still win.
    let (r, ev) = h.ask("other", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(ev.action, Action::Local);
    let (_, ev) = h.ask("nas.lan.", RecordType::A).await;
    assert_eq!(ev.action, Action::Local);
    assert_eq!(h.upstream_hits(), 3);
}

#[tokio::test]
async fn private_names_public_name_still_forwarded() {
    let h = harness("", false);
    let (r, ev) = h.ask("www.example.com.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ev.action, Action::Forwarded);
    assert_eq!(h.default.seen_names(), ["www.example.com."]);
    // Look-alikes are public.
    for n in ["lan.example.", "home.example.", "local.example.com."] {
        let (_, ev) = h.ask(n, RecordType::A).await;
        assert_eq!(ev.action, Action::Forwarded, "{n}");
    }
    // The root is not private.
    let (_, ev) = h.ask(".", RecordType::NS).await;
    assert_eq!(ev.action, Action::Forwarded);
}

#[tokio::test]
async fn private_names_tld_apex_dnssec_queries_reach_the_upstream() {
    let h = harness("", false);
    // A single label queried for DS, DNSKEY, NS or SOA is forwarded, whatever
    // the label is called: a DNSSEC validator behind the server must reach the
    // TLD apexes.
    let apex = [
        ("com.", RecordType::DS),
        ("org.", RecordType::DNSKEY),
        ("com.", RecordType::NS),
        ("com.", RecordType::SOA),
        ("printer.", RecordType::DS),
    ];
    for (name, qtype) in apex {
        let (r, ev) = h.ask(name, qtype).await;
        assert_eq!(
            r.metadata.response_code,
            ResponseCode::NoError,
            "{name}/{qtype}"
        );
        assert_eq!(ev.action, Action::Forwarded, "{name}/{qtype}");
        assert_eq!(
            ev.upstream.as_deref(),
            Some("udp://default"),
            "{name}/{qtype}: the default group"
        );
        assert!(r.authorities.is_empty(), "{name}/{qtype}: no synthetic SOA");
    }
    assert_eq!(
        h.upstream_hits(),
        apex.len(),
        "each apex query forwarded once"
    );
    assert_eq!(
        h.default.seen_names(),
        ["com.", "org.", "com.", "com.", "printer."]
    );

    // Forwarded apex queries follow the normal path and use the cache.
    let (_, ev) = h.ask("com.", RecordType::DS).await;
    assert_eq!(ev.action, Action::Cached);
    assert_eq!(h.upstream_hits(), apex.len(), "a cached apex query");
}

#[tokio::test]
async fn private_names_single_label_other_types_stay_local() {
    let h = harness("", false);
    for (name, qtype) in [
        ("printer.", RecordType::A),
        ("printer.", RecordType::AAAA),
        ("com.", RecordType::A),
        ("com.", RecordType::AAAA),
        ("com.", RecordType::MX),
        ("printer.", RecordType::PTR),
    ] {
        let (r, ev) = h.ask(name, qtype).await;
        assert_eq!(
            r.metadata.response_code,
            ResponseCode::NXDomain,
            "{name}/{qtype}"
        );
        assert!(r.answers.is_empty(), "{name}/{qtype}");
        assert_synthetic_soa(&r, name, 300);
        assert_eq!(ev.action, Action::Local, "{name}/{qtype}");
        assert_eq!(ev.upstream, None, "{name}/{qtype}");
    }
    assert_eq!(h.upstream_hits(), 0);
}

#[tokio::test]
async fn private_names_apex_exception_is_single_label_only() {
    let h = harness("", false);
    // Below a single label, and for the other private families (which the PRD
    // leaves unchanged), the DNSSEC and delegation types stay local too.
    for (name, qtype) in [
        ("x.lan.", RecordType::DS),
        ("x.lan.", RecordType::DNSKEY),
        ("x.lan.", RecordType::NS),
        ("x.lan.", RecordType::SOA),
        ("printer.home.arpa.", RecordType::DS),
        ("nas2.local.", RecordType::SOA),
    ] {
        let (r, ev) = h.ask(name, qtype).await;
        assert_eq!(
            r.metadata.response_code,
            ResponseCode::NXDomain,
            "{name}/{qtype}"
        );
        assert!(r.answers.is_empty(), "{name}/{qtype}");
        assert_synthetic_soa(&r, name, 300);
        assert_eq!(ev.action, Action::Local, "{name}/{qtype}");
        assert_eq!(ev.upstream, None, "{name}/{qtype}");
    }
    assert_eq!(h.upstream_hits(), 0);
}

/// A query for `name`/A with the given DNSSEC bits. `dnssec_ok` adds an OPT
/// record with DO set; otherwise the query has no OPT (DO=0).
fn dnssec_query(name: &str, dnssec_ok: bool, cd: bool, ad: bool) -> Message {
    let mut m = query(name, RecordType::A);
    if dnssec_ok {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        m.edns = Some(edns);
    }
    m.metadata.checking_disabled = cd;
    m.metadata.authentic_data = ad;
    m
}

fn has_rrsig(m: &Message) -> bool {
    m.answers
        .iter()
        .any(|r| r.record_type() == RecordType::RRSIG)
}

#[tokio::test]
async fn dnssec_do_and_plain_clients_get_their_own_entries() {
    let h = harness("", false);
    let signed = dnssec_query("signed.example.", true, false, false);
    let plain = dnssec_query("signed.example.", false, false, false);

    let (r, ev) = h.ask_from("127.0.0.1", &signed).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert!(has_rrsig(&r), "DO client gets the RRSIG");
    assert!(r.edns.as_ref().unwrap().flags().dnssec_ok, "DO echoed");

    // Not served the DO client's entry: forwarded, and no RRSIG.
    let (r, ev) = h.ask_from("127.0.0.1", &plain).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert!(!has_rrsig(&r), "plain client never gets the RRSIG");
    assert!(r.edns.is_none());
    assert_eq!(h.default.hits(), 2, "DO=1 and DO=0 each reach the upstream");
    assert_eq!(h.cache.len(), 2);

    // Each is now a hit on its own entry.
    let (r, ev) = h.ask_from("127.0.0.1", &signed).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(has_rrsig(&r));
    let (r, ev) = h.ask_from("127.0.0.1", &plain).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(!has_rrsig(&r));
    assert_eq!(h.default.hits(), 2);

    // An OPT record with DO clear is the same key as no OPT at all.
    let mut edns_plain = plain.clone();
    edns_plain.edns = Some(Edns::new());
    let (r, ev) = h.ask_from("127.0.0.1", &edns_plain).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(!has_rrsig(&r));
    assert!(!r.edns.unwrap().flags().dnssec_ok);
}

#[tokio::test]
async fn dnssec_cd_separates_entries_and_is_mirrored() {
    let h = harness("", false);
    let cd = dnssec_query("www.example.", false, true, false);
    let plain = dnssec_query("www.example.", false, false, false);

    let (r, ev) = h.ask_from("127.0.0.1", &cd).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert!(r.metadata.checking_disabled);
    let (_, ev) = h.ask_from("127.0.0.1", &plain).await;
    assert_eq!(
        ev.action,
        Action::Forwarded,
        "CD=0 not served the CD=1 entry"
    );
    assert_eq!(h.default.hits(), 2);

    let (r, ev) = h.ask_from("127.0.0.1", &cd).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(
        r.metadata.checking_disabled,
        "CD on a hit mirrors the query"
    );
    let (r, ev) = h.ask_from("127.0.0.1", &plain).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(!r.metadata.checking_disabled);
    assert_eq!(h.default.hits(), 2);
}

#[tokio::test]
async fn dnssec_ad_on_hits_only_for_do_or_ad_clients() {
    let h = harness("", false);
    let ad = dnssec_query("signed.example.", false, false, true);
    let plain = dnssec_query("signed.example.", false, false, false);
    let signed = dnssec_query("signed.example.", true, false, false);

    // The AD client and the plain client share the DO=0 CD=0 entry, which
    // the AD client's forward stored with the upstream's AD=1.
    let (r, ev) = h.ask_from("127.0.0.1", &ad).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert!(r.metadata.authentic_data);
    let (r, ev) = h.ask_from("127.0.0.1", &ad).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(r.metadata.authentic_data, "AD client gets the stored AD");
    let (r, ev) = h.ask_from("127.0.0.1", &plain).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(!r.metadata.authentic_data, "plain client gets AD clear");

    let (r, ev) = h.ask_from("127.0.0.1", &signed).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert!(r.metadata.authentic_data);
    let (r, ev) = h.ask_from("127.0.0.1", &signed).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(r.metadata.authentic_data, "DO client gets the stored AD");
    assert_eq!(h.default.hits(), 2);

    // An entry stored with AD=0 never gains it on a hit.
    let unsigned = dnssec_query("www.example.", true, false, true);
    h.ask_from("127.0.0.1", &unsigned).await;
    let (r, ev) = h.ask_from("127.0.0.1", &unsigned).await;
    assert_eq!(ev.action, Action::Cached);
    assert!(!r.metadata.authentic_data);
}

#[tokio::test]
async fn dnssec_bits_reach_the_upstream() {
    let h = harness("", false);
    let mut q = dnssec_query("www.example.", true, true, true);
    // ECS forces the pipeline's stripped copy; the bits must survive it.
    let subnet = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24, 0);
    q.edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Subnet(subnet));
    h.ask_from("127.0.0.1", &q).await;
    h.ask_from(
        "127.0.0.1",
        &dnssec_query("www.example.", false, false, false),
    )
    .await;
    let seen = h.default.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let edns = seen[0].edns.as_ref().expect("OPT forwarded");
    assert!(edns.flags().dnssec_ok, "DO reaches the upstream");
    assert!(
        edns.option(EdnsCode::Subnet).is_none(),
        "ECS still stripped"
    );
    assert!(
        seen[0].metadata.checking_disabled,
        "CD reaches the upstream"
    );
    assert!(seen[0].metadata.authentic_data, "AD reaches the upstream");
    assert!(seen[1].edns.is_none());
    assert!(!seen[1].metadata.checking_disabled);
    assert!(!seen[1].metadata.authentic_data);
}

#[tokio::test]
async fn dnssec_negative_and_stale_entries_use_the_same_key() {
    let h = harness("", false);
    let nx_do = dnssec_query("nx.example.", true, false, false);
    let nx_plain = dnssec_query("nx.example.", false, false, false);
    h.ask_from("127.0.0.1", &nx_do).await;
    let (r, ev) = h.ask_from("127.0.0.1", &nx_plain).await;
    assert_eq!(ev.action, Action::Forwarded, "negative entries split by DO");
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    let (_, ev) = h.ask_from("127.0.0.1", &nx_do).await;
    assert_eq!(ev.action, Action::Cached);
    assert_eq!(h.default.hits(), 2);

    // Stale: an expired DO=1 entry with AD serves only DO=1 clients.
    let h = harness("", true);
    let name = Name::from_str("old.example.").unwrap();
    let parts = ResponseParts {
        rcode: ResponseCode::NoError,
        authentic_data: true,
        answers: vec![
            Record::from_rdata(name.clone(), 60, RData::A(A(V4))),
            rrsig(&name),
        ],
        authority: Vec::new(),
        additional: Vec::new(),
    };
    let past = Instant::now() - Duration::from_secs(120);
    let key = CacheKey::new(&name, RecordType::A, DNSClass::IN).with_dnssec(DnssecBits {
        dnssec_ok: true,
        checking_disabled: false,
    });
    assert!(h.cache.insert(key, parts, past));

    let (r, ev) = h
        .ask_from(
            "127.0.0.1",
            &dnssec_query("old.example.", false, false, false),
        )
        .await;
    assert_eq!(ev.action, Action::Error, "DO=0 has no stale entry");
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
    let (r, ev) = h
        .ask_from(
            "127.0.0.1",
            &dnssec_query("old.example.", true, false, false),
        )
        .await;
    assert_eq!(ev.action, Action::Stale);
    assert!(has_rrsig(&r));
    assert!(
        !r.metadata.authentic_data,
        "a stale answer never carries AD"
    );
    assert!(r.answers.iter().all(|a| a.ttl == STALE_TTL));
}

#[tokio::test]
async fn dnssec_cname_chase_keys_the_target_with_the_clients_bits() {
    let h = harness("", false);
    let mut local = dnssec_query("www.lan.", true, true, false);
    local.metadata.id = 1;
    let (r, ev) = h.ask_from("127.0.0.1", &local).await;
    assert_eq!(ev.action, Action::Forwarded);
    assert!(r.metadata.checking_disabled);
    {
        let seen = h.default.seen.lock().unwrap();
        assert_eq!(seen[0].queries[0].name().to_ascii(), "edge.example.");
        assert!(seen[0].edns.as_ref().unwrap().flags().dnssec_ok);
        assert!(seen[0].metadata.checking_disabled);
    }
    // The target was cached under DO=1 CD=1, not under the plain key.
    let (_, ev) = h
        .ask_from(
            "127.0.0.1",
            &dnssec_query("edge.example.", false, false, false),
        )
        .await;
    assert_eq!(ev.action, Action::Forwarded);
    let (_, ev) = h
        .ask_from(
            "127.0.0.1",
            &dnssec_query("edge.example.", true, true, false),
        )
        .await;
    assert_eq!(ev.action, Action::Cached);
    let (_, ev) = h.ask_from("127.0.0.1", &local).await;
    assert_eq!(ev.action, Action::Cached);
    assert_eq!(h.default.hits(), 2);
}
