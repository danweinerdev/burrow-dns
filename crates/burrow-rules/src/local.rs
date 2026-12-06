//! The local-records engine: answers queries for names defined in the config.
//!
//! Records are grouped per owner pattern in a [`NameMatcher`], so the most
//! specific pattern wins as a whole (an exact name hides a wildcard entirely;
//! record sets are never merged across patterns).

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use burrow_config::{Local, RecordData, TXT_CHUNK};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, PTR, SRV, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::matcher::{NameMatcher, Pattern};

/// Maximum number of local CNAME hops followed in one lookup.
const MAX_CNAME_HOPS: usize = 8;

/// The result of a local lookup (see [`LocalRecords::lookup`]).
#[derive(Debug, Clone, PartialEq)]
pub enum LocalAnswer {
    /// Records to answer with; owner names are the queried name (or, after a
    /// CNAME hop, the CNAME target).
    Records(Vec<Record>),
    /// The name is defined locally, but not for the requested type.
    NoData,
    /// The name (or a local chain from it) ends at a CNAME whose target is not
    /// local. `chain` holds the CNAME records followed so far; the pipeline
    /// resolves `target` and prepends `chain`.
    Cname { chain: Vec<Record>, target: Name },
}

#[derive(Debug)]
struct Entry {
    ttl: u32,
    data: RData,
}

/// Local records indexed by owner pattern.
#[derive(Debug, Default)]
pub struct LocalRecords {
    matcher: NameMatcher<Vec<Entry>>,
    default_ttl: u32,
}

fn reverse_v4(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

fn reverse_v6(ip: Ipv6Addr) -> String {
    let mut s = String::with_capacity(72);
    for byte in ip.octets().iter().rev() {
        s.push_str(&format!("{:x}.{:x}.", byte & 0xf, byte >> 4));
    }
    s.push_str("ip6.arpa");
    s
}

/// `s` as TXT data, split into 255-byte character-strings. `None` when the
/// whole value is too long for one record (over 65,535 bytes of RDATA), which
/// validation rejects, so only a hand-built [`Local`] can hit it.
fn txt_data(s: &str) -> Option<TXT> {
    if s.is_empty() {
        return TXT::try_new(std::iter::once(&b""[..])).ok();
    }
    TXT::try_new(s.as_bytes().chunks(TXT_CHUNK)).ok()
}

/// Parses a config name as an absolute (fully-qualified) name.
fn absolute(s: &str) -> Option<Name> {
    let mut n = Name::from_ascii(s).ok()?;
    n.set_fqdn(true);
    Some(n)
}

fn to_rdata(data: &RecordData) -> Option<RData> {
    let name = absolute;
    Some(match data {
        RecordData::A(ip) => RData::A(A::from(*ip)),
        RecordData::Aaaa(ip) => RData::AAAA(AAAA::from(*ip)),
        RecordData::Cname(t) => RData::CNAME(CNAME(name(t)?)),
        RecordData::Ptr(t) => RData::PTR(PTR(name(t)?)),
        RecordData::Txt(s) => RData::TXT(txt_data(s)?),
        RecordData::Mx {
            preference,
            exchange,
        } => RData::MX(MX::new(*preference, name(exchange)?)),
        RecordData::Srv {
            priority,
            weight,
            port,
            target,
        } => RData::SRV(SRV::new(*priority, *weight, *port, name(target)?)),
    })
}

impl LocalRecords {
    /// Builds the record set from the validated config, including automatic
    /// PTRs. Validation stores every name and name-valued target in ASCII
    /// (IDNA) form, so conversion succeeds for a validated config; a
    /// hand-built [`Local`] with an invalid name or a TXT value too long for
    /// one record has that record skipped.
    pub fn from_config(local: &Local) -> LocalRecords {
        let mut matcher: NameMatcher<Vec<Entry>> = NameMatcher::new();
        let mut explicit_ptr: HashSet<String> = HashSet::new();
        let push = |m: &mut NameMatcher<Vec<Entry>>, p: Pattern, e: Entry| {
            // Insert returns the old value; merge it back.
            let mut v = m.insert(p.clone(), Vec::new()).unwrap_or_default();
            // Exact duplicates (same rdata) merge; the first one's TTL wins.
            if !v.iter().any(|x| x.data == e.data) {
                v.push(e);
            }
            m.insert(p, v);
        };

        for r in &local.records {
            // Validation guarantees this succeeds; skip only for a
            // hand-built `Local`.
            let (Ok(pat), Some(data)) = (Pattern::parse(&r.name), to_rdata(&r.data)) else {
                continue;
            };
            if matches!(r.data, RecordData::Ptr(_)) {
                explicit_ptr.insert(pat.to_string());
            }
            let ttl = r.ttl.unwrap_or(local.default_ttl);
            push(&mut matcher, pat, Entry { ttl, data });
        }

        for r in &local.records {
            if !r.ptr || r.name.starts_with('*') {
                continue;
            }
            let rev = match &r.data {
                RecordData::A(ip) => reverse_v4(*ip),
                RecordData::Aaaa(ip) => reverse_v6(*ip),
                _ => continue,
            };
            let (Ok(pat), Ok(owner)) = (Pattern::parse(&rev), absolute(&r.name).ok_or(())) else {
                continue;
            };
            if explicit_ptr.contains(&pat.to_string()) {
                continue;
            }
            let ttl = r.ttl.unwrap_or(local.default_ttl);
            let data = RData::PTR(PTR(owner));
            push(&mut matcher, pat, Entry { ttl, data });
        }

        LocalRecords {
            matcher,
            default_ttl: local.default_ttl,
        }
    }

    /// The TTL (and SOA MINIMUM) of a local NODATA answer: `local.default_ttl`.
    pub fn default_ttl(&self) -> u32 {
        self.default_ttl
    }

    /// Looks up `name`/`qtype`.
    ///
    /// - `None`: the name is not defined locally.
    /// - `Records`: matching records, owner = the queried name (case kept).
    /// - `NoData`: the name is defined but has nothing of this type.
    /// - `Cname`: see [`LocalAnswer::Cname`].
    ///
    /// CNAME handling for non-CNAME queries follows local CNAMEs up to 8 hops.
    /// A loop (the closing CNAME is included) or exceeding 8 hops returns the
    /// chain collected so far as `Records` (a CNAME-only answer, no final data). A chain that ends at a
    /// local name without records of the requested type also returns the
    /// chain as `Records`. Only the first CNAME at a name is followed.
    /// `ANY` follows RFC 8482: a single record set, preferring A, then AAAA,
    /// then the first-defined type (config order); CNAMEs are not chased.
    pub fn lookup(&self, name: &Name, qtype: RecordType) -> Option<LocalAnswer> {
        let first = self.entries(name)?;
        if qtype == RecordType::ANY {
            // RFC 8482: one record set; A, then AAAA, then the first defined type.
            let has = |t| first.iter().any(|e| e.data.record_type() == t);
            let t = [RecordType::A, RecordType::AAAA]
                .into_iter()
                .find(|t| has(*t))
                .or_else(|| first.first().map(|e| e.data.record_type()))?;
            return Some(LocalAnswer::Records(
                first
                    .iter()
                    .filter(|e| e.data.record_type() == t)
                    .map(|e| Record::from_rdata(name.clone(), e.ttl, e.data.clone()))
                    .collect(),
            ));
        }
        let mut chain: Vec<Record> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut owner = name.clone();
        let mut entries = first;

        loop {
            let of_type: Vec<Record> = entries
                .iter()
                .filter(|e| e.data.record_type() == qtype)
                .map(|e| Record::from_rdata(owner.clone(), e.ttl, e.data.clone()))
                .collect();
            if !of_type.is_empty() {
                chain.extend(of_type);
                return Some(LocalAnswer::Records(chain));
            }
            let cname = if qtype == RecordType::CNAME {
                None
            } else {
                entries.iter().find_map(|e| match &e.data {
                    RData::CNAME(c) => Some((e.ttl, c.0.clone())),
                    _ => None,
                })
            };
            let Some((ttl, target)) = cname else {
                return Some(if chain.is_empty() {
                    LocalAnswer::NoData
                } else {
                    LocalAnswer::Records(chain)
                });
            };
            seen.insert(owner.to_ascii().to_ascii_lowercase());
            if chain.len() >= MAX_CNAME_HOPS {
                return Some(LocalAnswer::Records(chain));
            }
            let loops = seen.contains(&target.to_ascii().to_ascii_lowercase());
            chain.push(Record::from_rdata(
                owner,
                ttl,
                RData::CNAME(CNAME(target.clone())),
            ));
            if loops {
                return Some(LocalAnswer::Records(chain));
            }
            match self.entries(&target) {
                Some(e) => {
                    entries = e;
                    owner = target;
                }
                None => return Some(LocalAnswer::Cname { chain, target }),
            }
        }
    }

    fn entries(&self, name: &Name) -> Option<&[Entry]> {
        self.matcher.lookup_name(name).map(|m| m.value().as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_config::LocalRecord;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn rec(name: &str, data: RecordData) -> LocalRecord {
        LocalRecord {
            name: name.into(),
            data,
            ttl: None,
            ptr: true,
        }
    }

    fn build(records: Vec<LocalRecord>) -> LocalRecords {
        LocalRecords::from_config(&Local {
            default_ttl: 300,
            private_zones: Vec::new(),
            records,
        })
    }

    /// Builds the record set from config text, as the server does.
    fn from_toml(records: &str) -> LocalRecords {
        let text =
            format!("[upstreams.default]\nservers = [{{ url = \"udp://10.9.9.9\" }}]\n{records}");
        let cfg = burrow_config::Config::from_toml_str(&text).unwrap();
        LocalRecords::from_config(&cfg.local)
    }

    fn records(a: Option<LocalAnswer>) -> Vec<Record> {
        match a {
            Some(LocalAnswer::Records(r)) => r,
            other => panic!("expected Records, got {other:?}"),
        }
    }

    fn a(ip: &str) -> RecordData {
        RecordData::A(ip.parse().unwrap())
    }

    #[test]
    fn local_a_aaaa() {
        let l = build(vec![
            rec("nas.lan", a("10.0.0.5")),
            rec("nas.lan", RecordData::Aaaa("fd00::5".parse().unwrap())),
        ]);
        let r = records(l.lookup(&n("nas.lan."), RecordType::A));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, n("nas.lan."));
        assert_eq!(r[0].ttl, 300);
        assert_eq!(r[0].data, RData::A(A::new(10, 0, 0, 5)));
        let r = records(l.lookup(&n("nas.lan."), RecordType::AAAA));
        assert_eq!(
            r[0].data,
            RData::AAAA(AAAA::from("fd00::5".parse::<Ipv6Addr>().unwrap()))
        );
    }

    #[test]
    fn non_ascii_name_answers_punycode_query() {
        let l = from_toml(
            "[[local.records]]\nname = \"bücher.lan\"\ntype = \"A\"\nvalue = \"10.0.0.5\"\n",
        );
        let r = records(l.lookup(&n("xn--bcher-kva.lan."), RecordType::A));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, n("xn--bcher-kva.lan."));
        assert_eq!(r[0].data, RData::A(A::new(10, 0, 0, 5)));
    }

    #[test]
    fn non_ascii_cname_target_is_kept_in_ascii() {
        let l = from_toml(
            "[[local.records]]\nname = \"alias.lan\"\ntype = \"CNAME\"\nvalue = \"bücher.example\"\n",
        );
        let r = records(l.lookup(&n("alias.lan."), RecordType::CNAME));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data, RData::CNAME(CNAME(n("xn--bcher-kva.example."))));
    }

    #[test]
    fn local_undefined_is_none() {
        let l = build(vec![rec("nas.lan", a("10.0.0.5"))]);
        assert_eq!(l.lookup(&n("other.lan."), RecordType::A), None);
    }

    #[test]
    fn local_mx_srv_ptr_txt() {
        let l = build(vec![
            rec(
                "lan",
                RecordData::Mx {
                    preference: 10,
                    exchange: "mail.lan".into(),
                },
            ),
            rec(
                "_sip._tcp.lan",
                RecordData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 5060,
                    target: "pbx.lan".into(),
                },
            ),
            rec("5.0.0.10.in-addr.arpa", RecordData::Ptr("x.lan".into())),
            rec("t.lan", RecordData::Txt("hello".into())),
        ]);
        let r = records(l.lookup(&n("lan."), RecordType::MX));
        assert_eq!(r[0].data, RData::MX(MX::new(10, n("mail.lan."))));
        let r = records(l.lookup(&n("_sip._tcp.lan."), RecordType::SRV));
        assert_eq!(r[0].data, RData::SRV(SRV::new(1, 2, 5060, n("pbx.lan."))));
        let r = records(l.lookup(&n("5.0.0.10.in-addr.arpa."), RecordType::PTR));
        assert_eq!(r[0].data, RData::PTR(PTR(n("x.lan."))));
        let r = records(l.lookup(&n("t.lan."), RecordType::TXT));
        assert_eq!(
            r[0].data,
            RData::TXT(TXT::try_from("hello".to_string()).unwrap())
        );
    }

    #[test]
    fn local_txt_split_at_255() {
        let l = build(vec![rec("t.lan", RecordData::Txt("x".repeat(600)))]);
        let r = records(l.lookup(&n("t.lan."), RecordType::TXT));
        let RData::TXT(t) = &r[0].data else { panic!() };
        let lens: Vec<usize> = t.txt_data.iter().map(|c| c.len()).collect();
        assert_eq!(lens, vec![255, 255, 90]);
    }

    #[test]
    fn local_txt_of_the_longest_valid_value_is_served() {
        // 65,279 bytes is the longest value validation accepts; it fills the
        // record data exactly: 256 strings, each with its length byte.
        let l = build(vec![rec("t.lan", RecordData::Txt("x".repeat(65_279)))]);
        let r = records(l.lookup(&n("t.lan."), RecordType::TXT));
        let RData::TXT(t) = &r[0].data else { panic!() };
        let rdata: usize = t.txt_data.iter().map(|c| 1 + c.len()).sum();
        assert_eq!((t.txt_data.len(), rdata), (256, 65_535));
    }

    #[test]
    fn local_txt_empty_is_one_empty_string() {
        let l = build(vec![rec("t.lan", RecordData::Txt(String::new()))]);
        let r = records(l.lookup(&n("t.lan."), RecordType::TXT));
        let RData::TXT(t) = &r[0].data else { panic!() };
        let lens: Vec<usize> = t.txt_data.iter().map(|c| c.len()).collect();
        assert_eq!(lens, vec![0]);
    }

    #[test]
    fn local_wildcard_synthesises_queried_name_and_case() {
        let l = build(vec![rec("*.apps.lan", a("10.0.0.9"))]);
        let r = records(l.lookup(&n("Foo.Apps.LAN."), RecordType::A));
        assert_eq!(r[0].name.to_ascii(), "Foo.Apps.LAN.");
        // Wildcard does not match its own apex.
        assert_eq!(l.lookup(&n("apps.lan."), RecordType::A), None);
    }

    #[test]
    fn local_exact_beats_wildcard() {
        let l = build(vec![
            rec("*.lan", a("10.0.0.1")),
            rec("nas.lan", a("10.0.0.2")),
        ]);
        let r = records(l.lookup(&n("nas.lan."), RecordType::A));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data, RData::A(A::new(10, 0, 0, 2)));
        // The exact name hides the wildcard for other types too.
        assert_eq!(
            l.lookup(&n("nas.lan."), RecordType::TXT),
            Some(LocalAnswer::NoData)
        );
        let r = records(l.lookup(&n("other.lan."), RecordType::A));
        assert_eq!(r[0].data, RData::A(A::new(10, 0, 0, 1)));
    }

    #[test]
    fn local_default_ttl_is_exposed_for_nodata_soa() {
        assert_eq!(build(vec![]).default_ttl(), 300);
    }

    #[test]
    fn local_nodata_for_other_types() {
        let l = build(vec![rec("nas.lan", a("10.0.0.5"))]);
        assert_eq!(
            l.lookup(&n("nas.lan."), RecordType::AAAA),
            Some(LocalAnswer::NoData)
        );
    }

    #[test]
    fn local_auto_ptr_v4_and_v6() {
        let l = build(vec![
            rec("nas.lan", a("10.0.0.5")),
            rec("nas.lan", RecordData::Aaaa("2001:db8::1".parse().unwrap())),
        ]);
        let r = records(l.lookup(&n("5.0.0.10.in-addr.arpa."), RecordType::PTR));
        assert_eq!(r[0].data, RData::PTR(PTR(n("nas.lan."))));
        let rev6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.";
        let r = records(l.lookup(&n(rev6), RecordType::PTR));
        assert_eq!(r[0].data, RData::PTR(PTR(n("nas.lan."))));
    }

    #[test]
    fn local_auto_ptr_opt_out_and_wildcard() {
        let mut off = rec("nas.lan", a("10.0.0.5"));
        off.ptr = false;
        let l = build(vec![off, rec("*.w.lan", a("10.0.0.6"))]);
        assert_eq!(
            l.lookup(&n("5.0.0.10.in-addr.arpa."), RecordType::PTR),
            None
        );
        assert_eq!(
            l.lookup(&n("6.0.0.10.in-addr.arpa."), RecordType::PTR),
            None
        );
    }

    #[test]
    fn local_explicit_ptr_wins() {
        let l = build(vec![
            rec("nas.lan", a("10.0.0.5")),
            rec(
                "5.0.0.10.in-addr.arpa",
                RecordData::Ptr("custom.lan".into()),
            ),
        ]);
        let r = records(l.lookup(&n("5.0.0.10.in-addr.arpa."), RecordType::PTR));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data, RData::PTR(PTR(n("custom.lan."))));
    }

    #[test]
    fn local_ttl_override_vs_default() {
        let mut r1 = rec("a.lan", a("10.0.0.1"));
        r1.ttl = Some(42);
        let l = build(vec![r1, rec("b.lan", a("10.0.0.2"))]);
        assert_eq!(records(l.lookup(&n("a.lan."), RecordType::A))[0].ttl, 42);
        assert_eq!(records(l.lookup(&n("b.lan."), RecordType::A))[0].ttl, 300);
        // Generated PTR inherits the record's TTL.
        let p = records(l.lookup(&n("1.0.0.10.in-addr.arpa."), RecordType::PTR));
        assert_eq!(p[0].ttl, 42);
    }

    #[test]
    fn local_cname_chain_to_records() {
        let l = build(vec![
            rec("a.lan", RecordData::Cname("b.lan".into())),
            rec("b.lan", RecordData::Cname("c.lan".into())),
            rec("c.lan", a("10.0.0.3")),
        ]);
        let r = records(l.lookup(&n("A.lan."), RecordType::A));
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].name.to_ascii(), "A.lan.");
        assert_eq!(r[0].data, RData::CNAME(CNAME(n("b.lan."))));
        assert_eq!(r[1].name, n("b.lan."));
        assert_eq!(r[2].name, n("c.lan."));
        assert_eq!(r[2].data, RData::A(A::new(10, 0, 0, 3)));
        // CNAME query returns just the CNAME.
        let r = records(l.lookup(&n("a.lan."), RecordType::CNAME));
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn local_cname_external_target() {
        let l = build(vec![
            rec("a.lan", RecordData::Cname("b.lan".into())),
            rec("b.lan", RecordData::Cname("example.com".into())),
        ]);
        match l.lookup(&n("a.lan."), RecordType::A) {
            Some(LocalAnswer::Cname { chain, target }) => {
                assert_eq!(chain.len(), 2);
                assert_eq!(target, n("example.com."));
            }
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn local_cname_loop_returns_chain() {
        let l = build(vec![
            rec("a.lan", RecordData::Cname("b.lan".into())),
            rec("b.lan", RecordData::Cname("a.lan".into())),
        ]);
        let r = records(l.lookup(&n("a.lan."), RecordType::A));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn local_cname_hop_limit() {
        let recs: Vec<_> = (0..20)
            .map(|i| {
                rec(
                    &format!("h{i}.lan"),
                    RecordData::Cname(format!("h{}.lan", i + 1)),
                )
            })
            .collect();
        let l = build(recs);
        let r = records(l.lookup(&n("h0.lan."), RecordType::A));
        assert_eq!(r.len(), MAX_CNAME_HOPS);
    }

    #[test]
    fn local_cname_to_name_without_type_returns_chain() {
        let l = build(vec![
            rec("a.lan", RecordData::Cname("b.lan".into())),
            rec("b.lan", a("10.0.0.3")),
        ]);
        let r = records(l.lookup(&n("a.lan."), RecordType::AAAA));
        assert_eq!(r.len(), 1);
    }

    fn types(r: &[Record]) -> Vec<RecordType> {
        r.iter().map(|r| r.data.record_type()).collect()
    }

    #[test]
    fn local_any_prefers_a() {
        let l = build(vec![
            rec("h.lan", RecordData::Txt("t".into())),
            rec("h.lan", RecordData::Aaaa("fd00::1".parse().unwrap())),
            rec("h.lan", a("10.0.0.1")),
            rec("h.lan", a("10.0.0.2")),
        ]);
        let r = records(l.lookup(&n("h.lan."), RecordType::ANY));
        assert_eq!(types(&r), vec![RecordType::A, RecordType::A]);
    }

    #[test]
    fn local_any_aaaa_without_a() {
        let l = build(vec![
            rec("h.lan", RecordData::Txt("t".into())),
            rec("h.lan", RecordData::Aaaa("fd00::1".parse().unwrap())),
        ]);
        let r = records(l.lookup(&n("h.lan."), RecordType::ANY));
        assert_eq!(types(&r), vec![RecordType::AAAA]);
    }

    #[test]
    fn local_any_first_defined_type() {
        let l = build(vec![
            rec(
                "h.lan",
                RecordData::Mx {
                    preference: 1,
                    exchange: "m.lan".into(),
                },
            ),
            rec("h.lan", RecordData::Txt("t".into())),
        ]);
        let r = records(l.lookup(&n("h.lan."), RecordType::ANY));
        assert_eq!(types(&r), vec![RecordType::MX]);
    }

    #[test]
    fn local_any_cname_only_not_chased() {
        let l = build(vec![
            rec("a.lan", RecordData::Cname("b.lan".into())),
            rec("b.lan", a("10.0.0.3")),
        ]);
        let r = records(l.lookup(&n("a.lan."), RecordType::ANY));
        assert_eq!(types(&r), vec![RecordType::CNAME]);
    }

    #[test]
    fn local_any_wildcard() {
        let l = build(vec![rec("*.w.lan", a("10.0.0.9"))]);
        let r = records(l.lookup(&n("X.w.lan."), RecordType::ANY));
        assert_eq!(types(&r), vec![RecordType::A]);
        assert_eq!(r[0].name.to_ascii(), "X.w.lan.");
    }

    #[test]
    fn local_any_undefined_is_none() {
        let l = build(vec![rec("h.lan", a("10.0.0.1"))]);
        assert_eq!(l.lookup(&n("zzz.lan."), RecordType::ANY), None);
    }

    fn ips(r: &[Record]) -> Vec<RData> {
        r.iter().map(|x| x.data.clone()).collect()
    }

    fn multi_a() -> Vec<LocalRecord> {
        vec![rec("m.lan", a("10.0.0.1")), rec("m.lan", a("10.0.0.2"))]
    }

    #[test]
    fn local_multi_a_together() {
        let l = build(multi_a());
        let r = records(l.lookup(&n("m.lan."), RecordType::A));
        assert_eq!(
            ips(&r),
            vec![RData::A(A::new(10, 0, 0, 1)), RData::A(A::new(10, 0, 0, 2))]
        );
    }

    #[test]
    fn local_multi_separate_entries_merge() {
        let l = build(vec![
            rec("m.lan", a("10.0.0.1")),
            rec("m.lan", RecordData::Txt("t".into())),
            rec("m.lan", a("10.0.0.2")),
        ]);
        let r = records(l.lookup(&n("m.lan."), RecordType::A));
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].data, RData::A(A::new(10, 0, 0, 2)));
    }

    #[test]
    fn local_multi_duplicates_merged_first_ttl_kept() {
        let mut first = rec("m.lan", a("10.0.0.1"));
        first.ttl = Some(60);
        let l = build(vec![
            first,
            rec("m.lan", a("10.0.0.1")),
            rec("m.lan", a("10.0.0.2")),
        ]);
        let r = records(l.lookup(&n("m.lan."), RecordType::A));
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].ttl, 60);
        assert_eq!(r[1].ttl, 300);
    }

    #[test]
    fn local_multi_txt_two_strings() {
        let l = build(vec![
            rec("t.lan", RecordData::Txt("one".into())),
            rec("t.lan", RecordData::Txt("two".into())),
        ]);
        let r = records(l.lookup(&n("t.lan."), RecordType::TXT));
        assert_eq!(r.len(), 2);
        assert_eq!(types(&r), vec![RecordType::TXT, RecordType::TXT]);
    }

    #[test]
    fn local_multi_auto_ptr_per_value() {
        let l = build(multi_a());
        for (rev, host) in [
            ("1.0.0.10.in-addr.arpa.", "m.lan."),
            ("2.0.0.10.in-addr.arpa.", "m.lan."),
        ] {
            let r = records(l.lookup(&n(rev), RecordType::PTR));
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].data, RData::PTR(PTR(absolute(host).unwrap())));
        }
    }

    #[test]
    fn local_multi_any_returns_all_a() {
        let mut recs = vec![rec("m.lan", RecordData::Txt("x".into()))];
        recs.extend(multi_a());
        let l = build(recs);
        let r = records(l.lookup(&n("m.lan."), RecordType::ANY));
        assert_eq!(types(&r), vec![RecordType::A, RecordType::A]);
    }

    fn wire(labels: &[&[u8]]) -> Name {
        let mut n = Name::from_labels(labels.iter().map(|l| l.to_vec())).expect("wire-valid");
        n.set_fqdn(true);
        n
    }

    #[test]
    fn local_wildcard_matches_binary_and_escaped_labels_by_wire() {
        let l = build(vec![
            rec("*.apps.lan", a("10.0.0.9")),
            rec("*.lan", a("10.0.0.1")),
            rec("apps.lan", a("10.0.0.2")),
        ]);
        let q = wire(&[&[0u8; 20], b"Apps", b"lan"]);
        let r = records(l.lookup(&q, RecordType::A));
        assert_eq!(r[0].name, q);
        assert_eq!(r[0].data, RData::A(A::new(10, 0, 0, 9)));
        // One label `x.apps` under `lan`: the `*.lan` records, not `*.apps.lan`.
        let r = records(l.lookup(&wire(&[b"x.apps", b"lan"]), RecordType::A));
        assert_eq!(r[0].data, RData::A(A::new(10, 0, 0, 1)));
        // A single label `apps.lan` is not the exact name `apps.lan`.
        assert_eq!(l.lookup(&wire(&[b"apps.lan"]), RecordType::A), None);
    }

    #[test]
    fn local_records_is_send_sync() {
        fn ok<T: Send + Sync>() {}
        ok::<LocalRecords>();
    }
}
