//! Blocking decisions: allowlist, inline deny rules and compact blocklist storage.
//!
//! Semantics (PRD § Blocking): a list entry blocks exactly that name, never its
//! subdomains; inline deny rules may be exact or `*.` wildcards; the allowlist
//! beats every block, however specific.
//!
//! # List storage
//!
//! [`BlockSet`] is one string arena plus an open-addressing table of `u32`
//! arena offsets (linear probing, load factor <= 0.5, power-of-two size). Each
//! arena record is `[len: u8][source: u16 LE][name bytes]`; offset 0 is padding
//! so 0 can mean "empty slot". Cost per entry is `name + 3 + 4/load` bytes, so
//! about 22 + 3 + 8 = 33 bytes: 1M names take ~33 MB, against ~40 bytes plus
//! malloc overhead per `Box<str>` for a sorted `Vec<Box<str>>`. Lookup is
//! expected O(1): one SipHash of the name and a few probes, each comparing a
//! short byte slice, with no allocation for lowercase input. The trade-off is
//! that the table is sized up front (from the sum of input entry counts) and the
//! build is slower than a sort; the build also holds the parsed inputs and the
//! arena at once, which is acceptable off the hot path. Arena offsets are `u32`,
//! so the arena is capped at 4 GiB (about 150M names).

use std::borrow::Borrow;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use burrow_config::{BlockResponse, Blocking, ListSource};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::rdata::{A, AAAA, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::matcher::{Folded, MatchedPattern, NameMatcher, Pattern, PatternError};

/// Identifies a blocklist source (an index into the configured list order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceId(pub u16);

/// The result of parsing one blocklist file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedList {
    names: Vec<Box<str>>,
    invalid: usize,
}

impl ParsedList {
    /// Number of valid names (duplicates within the file are kept here and removed when stored).
    pub fn entries(&self) -> usize {
        self.names.len()
    }

    /// Number of skipped invalid names or lines.
    pub fn invalid(&self) -> usize {
        self.invalid
    }

    /// The normalised names.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(|n| &**n)
    }

    /// A list made of `names`, for reinstating a source's previous names when its fetch fails.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            names: names.into_iter().map(Box::from).collect(),
            invalid: 0,
        }
    }

    /// The names of this list that `set` attributes to another source (because an earlier list
    /// contains them too), as a [`Shadowed`] form.
    ///
    /// Together with `set.entries_for(id)` this is the source's own contents: a failed refresh
    /// rebuilds from both, and a name the earlier list also has is not lost.
    pub fn shadowed(&self, set: &BlockSet, id: SourceId) -> Shadowed {
        let mut names = String::new();
        for name in self.names() {
            if set.contains(name) != Some(id) {
                names.push_str(name);
                names.push('\n');
            }
        }
        names.shrink_to_fit();
        Shadowed { names }
    }
}

/// The names a source lists that the live [`BlockSet`] attributes to an earlier source, kept
/// compactly: one string of names separated by `\n` (a name never contains one).
///
/// This is the refresh state's keep-previous copy. It holds only the names another list shadows,
/// so a source no other list overlaps costs nothing, and the rest of a failed source's contents is
/// read back from the set (`entries_for`). A retained `Box<str>` per name would cost 16 bytes of
/// pointer and length plus allocator rounding on top of the name; here it is the name plus one
/// separator byte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shadowed {
    names: String,
}

impl Shadowed {
    /// Number of names.
    pub fn len(&self) -> usize {
        self.names().count()
    }

    /// True when no other source shadows this one (nothing is retained).
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The names, in the order the list had them.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.split('\n').filter(|name| !name.is_empty())
    }

    /// Heap bytes held: the arena's capacity.
    pub fn heap_bytes(&self) -> usize {
        self.names.capacity()
    }
}

fn is_local_name(name: &str) -> bool {
    matches!(
        name,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "localhost4"
            | "localhost6"
            | "localhost4.localdomain4"
            | "localhost6.localdomain6"
    ) || name.starts_with("ip6-")
}

/// Normalises a list token: lowercase, no trailing dot. `None` when invalid.
fn normalise(token: &str) -> Option<String> {
    let ok = token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !ok || token.parse::<IpAddr>().is_ok() {
        return None;
    }
    match Pattern::parse(token) {
        Ok(Pattern::Exact(n)) => Some(n),
        _ => None,
    }
}

/// Parses a blocklist in hosts format, plain-name format, or a mix of both.
pub fn parse_list(text: &str) -> ParsedList {
    let mut out = ParsedList::default();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else { continue };
        let rest: Vec<&str> = tokens.collect();
        let names: Vec<&str> = if first.parse::<IpAddr>().is_ok() {
            if rest.is_empty() {
                out.invalid += 1;
            }
            rest
        } else if rest.is_empty() {
            vec![first]
        } else {
            out.invalid += 1;
            continue;
        };
        for token in names {
            match normalise(token) {
                Some(n) if is_local_name(&n) => {}
                Some(n) => out.names.push(n.into_boxed_str()),
                None => out.invalid += 1,
            }
        }
    }
    out
}

/// Compact exact-name set with per-name source attribution. See the module docs.
#[derive(Debug)]
pub struct BlockSet {
    arena: Vec<u8>,
    table: Vec<u32>,
    mask: usize,
    len: usize,
    hasher: RandomState,
    source_names: Vec<String>,
}

impl Default for BlockSet {
    fn default() -> Self {
        Self::build(std::iter::empty::<(SourceId, ParsedList)>())
    }
}

impl BlockSet {
    /// Builds the set; the first list that contains a name keeps its attribution. Each list may be
    /// owned, borrowed or shared, so a caller can keep its parse for a later rebuild.
    pub fn build<L: Borrow<ParsedList>>(lists: impl IntoIterator<Item = (SourceId, L)>) -> Self {
        let lists: Vec<_> = lists.into_iter().collect();
        let total: usize = lists.iter().map(|(_, l)| l.borrow().names.len()).sum();
        let slots = (total * 2).max(2).next_power_of_two();
        let mut set = BlockSet {
            arena: vec![0],
            table: vec![0; slots],
            mask: slots - 1,
            len: 0,
            hasher: RandomState::new(),
            source_names: Vec::new(),
        };
        for (id, list) in lists {
            for name in &list.borrow().names {
                set.insert(id, name);
            }
        }
        set.arena.shrink_to_fit();
        set
    }

    /// Attaches display names (URL or path) indexed by `SourceId`.
    pub fn with_source_names(mut self, names: Vec<String>) -> Self {
        self.source_names = names;
        self
    }

    fn record(&self, off: u32) -> (SourceId, &[u8]) {
        let o = off as usize;
        let len = self.arena[o] as usize;
        let src = u16::from_le_bytes([self.arena[o + 1], self.arena[o + 2]]);
        (SourceId(src), &self.arena[o + 3..o + 3 + len])
    }

    fn insert(&mut self, id: SourceId, name: &str) {
        let bytes = name.as_bytes();
        let Ok(len) = u8::try_from(bytes.len()) else {
            return;
        };
        let mut i = self.hasher.hash_one(bytes) as usize & self.mask;
        loop {
            let off = self.table[i];
            if off == 0 {
                let off = u32::try_from(self.arena.len()).expect("blocklist arena exceeds 4 GiB");
                self.arena.push(len);
                self.arena.extend_from_slice(&id.0.to_le_bytes());
                self.arena.extend_from_slice(bytes);
                self.table[i] = off;
                self.len += 1;
                return;
            }
            if self.record(off).1 == bytes {
                return;
            }
            i = (i + 1) & self.mask;
        }
    }

    /// The names attributed to `id`, in insertion order, read straight from the arena.
    ///
    /// Cost is one pass over the whole arena, with no allocation.
    pub fn entries_for(&self, id: SourceId) -> impl Iterator<Item = &str> {
        let mut off = 1usize; // offset 0 is padding
        std::iter::from_fn(move || {
            while off < self.arena.len() {
                let (src, name) = self.record(off as u32);
                off += 3 + name.len();
                if src == id {
                    // Names are stored from `&str`, so they are valid UTF-8.
                    return std::str::from_utf8(name).ok();
                }
            }
            None
        })
    }

    /// Number of distinct names attributed to `id`.
    pub fn count_for(&self, id: SourceId) -> usize {
        self.entries_for(id).count()
    }

    /// Number of distinct names stored.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no names are stored.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Heap bytes held by the set (arena and table capacity).
    pub fn heap_bytes(&self) -> usize {
        self.arena.capacity() + self.table.capacity() * 4
    }

    /// Exact-name membership; returns the first source that listed the name.
    /// `name` is in presentation form; escapes are decoded and the name is
    /// compared by its wire labels (see [`crate::matcher`]). Case-insensitive;
    /// one trailing dot is ignored. Input without escapes does not allocate.
    pub fn contains(&self, name: &str) -> Option<SourceId> {
        self.contains_folded(&Folded::from_text(name)?)
    }

    /// Exact-name membership of a wire name. Case-insensitive, allocation-free.
    pub fn contains_name(&self, name: &Name) -> Option<SourceId> {
        self.contains_folded(&Folded::from_name(name)?)
    }

    fn contains_folded(&self, name: &Folded) -> Option<SourceId> {
        // A label no list name can hold means no list name is equal.
        let bytes = name.whole()?.as_bytes();
        let mut i = self.hasher.hash_one(bytes) as usize & self.mask;
        loop {
            let off = self.table[i];
            if off == 0 {
                return None;
            }
            let (id, stored) = self.record(off);
            if stored == bytes {
                return Some(id);
            }
            i = (i + 1) & self.mask;
        }
    }

    /// Display name (URL or path) for a source, if names were attached.
    pub fn source_name(&self, id: SourceId) -> Option<&str> {
        self.source_names.get(usize::from(id.0)).map(String::as_str)
    }
}

/// Display names for configured list sources, in `SourceId` order.
///
/// Each is the list's configured `name`, or, without one, its URL without the
/// query or fragment (or its file path); see [`ListSource::display_name`].
pub fn source_names(lists: &[ListSource]) -> Vec<String> {
    lists.iter().map(ListSource::display_name).collect()
}

/// Why a name was blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockSource {
    /// An entry of a blocklist.
    List(SourceId),
    /// An inline deny rule.
    Deny(Pattern),
}

/// The outcome of checking a name against the blocking rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockDecision {
    /// Matched the allowlist, which overrides all blocks.
    Allowed,
    /// Blocked, with the matching source.
    Blocked { source: BlockSource },
    /// No rule matched.
    NotBlocked,
}

/// Allowlist, inline deny rules and parsed lists, swapped atomically via `Arc`.
#[derive(Debug, Default)]
pub struct BlockRules {
    pub allow: NameMatcher<()>,
    pub deny: NameMatcher<()>,
    pub lists: Arc<BlockSet>,
}

fn matcher_from(patterns: &[String]) -> Result<NameMatcher<()>, PatternError> {
    let mut m = NameMatcher::new();
    for p in patterns {
        m.insert(Pattern::parse(p)?, ());
    }
    Ok(m)
}

impl BlockRules {
    /// Builds the rules from the `[blocking]` allow and deny patterns and the parsed lists.
    pub fn from_config(cfg: &Blocking, lists: Arc<BlockSet>) -> Result<Self, PatternError> {
        Ok(Self {
            allow: matcher_from(&cfg.allow)?,
            deny: matcher_from(&cfg.deny)?,
            lists,
        })
    }

    /// Order: allowlist (beats everything), inline deny, then lists.
    ///
    /// `name` is in presentation form, such as [`Name::to_ascii`] output;
    /// escapes are decoded and every rule matches by wire labels (see
    /// [`crate::matcher`]). Text that is not a valid name is not blocked.
    /// Prefer [`Self::check_name`] when a [`Name`] is at hand.
    pub fn check(&self, name: &str) -> BlockDecision {
        match Folded::from_text(name) {
            Some(f) => self.check_folded(&f),
            None => BlockDecision::NotBlocked,
        }
    }

    /// [`Self::check`] for a wire name; allocation-free unless blocked.
    pub fn check_name(&self, name: &Name) -> BlockDecision {
        match Folded::from_name(name) {
            Some(f) => self.check_folded(&f),
            None => BlockDecision::NotBlocked,
        }
    }

    fn check_folded(&self, name: &Folded) -> BlockDecision {
        if self.allow.lookup_folded(name).is_some() {
            return BlockDecision::Allowed;
        }
        if let Some(m) = self.deny.lookup_folded(name) {
            let pattern = match m.pattern() {
                MatchedPattern::Exact(n) => Pattern::Exact(n.to_owned()),
                MatchedPattern::Wildcard(s) => Pattern::Wildcard(s.to_owned()),
            };
            return BlockDecision::Blocked {
                source: BlockSource::Deny(pattern),
            };
        }
        match self.lists.contains_folded(name) {
            Some(id) => BlockDecision::Blocked {
                source: BlockSource::List(id),
            },
            None => BlockDecision::NotBlocked,
        }
    }

    /// Human-readable attribution for telemetry (list URL/path, or the deny pattern).
    pub fn describe(&self, source: &BlockSource) -> String {
        match source {
            BlockSource::Deny(p) => format!("deny:{p}"),
            BlockSource::List(id) => self
                .lists
                .source_name(*id)
                .map_or_else(|| format!("list#{}", id.0), str::to_owned),
        }
    }
}

/// Synthesises the response for a blocked query.
///
/// `Null`: A gets `0.0.0.0`, AAAA gets `::`, other types NOERROR with no records.
/// `Nxdomain`: NXDOMAIN with no records.
///
/// Record-less answers (NXDOMAIN, and NODATA for other types) carry a [`synthetic_soa`] in the
/// authority section.
pub fn blocked_answer(
    name: &Name,
    qtype: RecordType,
    mode: BlockResponse,
    ttl: u32,
) -> BlockedAnswer {
    match mode {
        BlockResponse::Nxdomain => BlockedAnswer {
            rcode: ResponseCode::NXDomain,
            answers: Vec::new(),
            authority: vec![synthetic_soa(name, ttl)],
        },
        BlockResponse::Null => {
            let rdata = match qtype {
                RecordType::A => Some(RData::A(A(Ipv4Addr::UNSPECIFIED))),
                RecordType::AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED))),
                _ => None,
            };
            match rdata {
                Some(r) => BlockedAnswer {
                    rcode: ResponseCode::NoError,
                    answers: vec![Record::from_rdata(name.clone(), ttl, r)],
                    authority: Vec::new(),
                },
                None => BlockedAnswer {
                    rcode: ResponseCode::NoError,
                    answers: Vec::new(),
                    authority: vec![synthetic_soa(name, ttl)],
                },
            }
        }
    }
}

/// A blocked answer: response code, answer records and authority records.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockedAnswer {
    pub rcode: ResponseCode,
    pub answers: Vec<Record>,
    /// The synthetic SOA of a record-less answer (empty when `answers` is not).
    pub authority: Vec<Record>,
}

/// SOA refresh, retry and expire (seconds). Fixed: the zone is synthetic and
/// never transferred, so only `minimum` (the negative-cache TTL) matters.
const SOA_REFRESH: i32 = 3600;
const SOA_RETRY: i32 = 600;
const SOA_EXPIRE: i32 = 86_400;

/// The synthetic SOA for a record-less negative answer (RFC 2308), owned by
/// `owner`: mname `burrowdns.invalid.`, rname `hostmaster.burrowdns.invalid.`,
/// serial 1, refresh/retry/expire 3600/600/86400 s, and record TTL and
/// MINIMUM both `ttl` so clients cache the answer for `ttl`.
pub fn synthetic_soa(owner: &Name, ttl: u32) -> Record {
    let soa = SOA::new(
        Name::from_ascii("burrowdns.invalid.").expect("valid name"),
        Name::from_ascii("hostmaster.burrowdns.invalid.").expect("valid name"),
        1,
        SOA_REFRESH,
        SOA_RETRY,
        SOA_EXPIRE,
        ttl,
    );
    Record::from_rdata(owner.clone(), ttl, RData::SOA(soa))
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_config::Url;

    fn set(lists: &[&str]) -> BlockSet {
        BlockSet::build(
            lists
                .iter()
                .enumerate()
                .map(|(i, t)| (SourceId(i as u16), parse_list(t))),
        )
    }

    fn rules(allow: &[&str], deny: &[&str], lists: &[&str]) -> BlockRules {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        BlockRules {
            allow: matcher_from(&v(allow)).unwrap(),
            deny: matcher_from(&v(deny)).unwrap(),
            lists: Arc::new(set(lists)),
        }
    }

    #[test]
    fn block_parse_hosts_and_plain() {
        let p = parse_list("0.0.0.0 a.com b.com\n127.0.0.1 c.com\n:: d.com\nplain.com\n");
        assert_eq!(
            p.names().collect::<Vec<_>>(),
            ["a.com", "b.com", "c.com", "d.com", "plain.com"]
        );
        assert_eq!((p.entries(), p.invalid()), (5, 0));
    }

    #[test]
    fn block_parse_comments_blank_crlf() {
        let p = parse_list("# header\r\n\r\n0.0.0.0 a.com # trailing\r\nb.com#x\r\n   \r\n");
        assert_eq!(p.names().collect::<Vec<_>>(), ["a.com", "b.com"]);
        assert_eq!(p.invalid(), 0);
    }

    #[test]
    fn block_parse_normalises() {
        let p = parse_list("Ads.Example.COM.\n");
        assert_eq!(p.names().collect::<Vec<_>>(), ["ads.example.com"]);
    }

    #[test]
    fn block_parse_invalid_counted_not_fatal() {
        let p = parse_list(
            "good.com\nhttp://bad/x\na..b\n*.wild.com\n1.2.3.4\ntwo words\n0.0.0.0 ok.com bad!.com\n",
        );
        assert_eq!(p.names().collect::<Vec<_>>(), ["good.com", "ok.com"]);
        assert_eq!(p.invalid(), 6);
    }

    #[test]
    fn block_parse_skips_localhost() {
        let p = parse_list(
            "127.0.0.1 localhost\n127.0.0.1 localhost.localdomain\n255.255.255.255 broadcasthost\n\
             ::1 ip6-localhost ip6-loopback\n0.0.0.0 local\nlocalhost\nreal.com\n",
        );
        assert_eq!(p.names().collect::<Vec<_>>(), ["real.com"]);
        assert_eq!(p.invalid(), 0);
    }

    #[test]
    fn block_set_exact_only() {
        let r = rules(&[], &[], &["ads.com\n"]);
        assert!(matches!(r.check("ads.com"), BlockDecision::Blocked { .. }));
        assert!(matches!(r.check("ADS.com."), BlockDecision::Blocked { .. }));
        assert_eq!(r.check("x.ads.com"), BlockDecision::NotBlocked);
        assert_eq!(r.check("com"), BlockDecision::NotBlocked);
    }

    #[test]
    fn block_deny_wildcard_blocks_subdomains() {
        let r = rules(&[], &["*.ads.com", "exact.com"], &[]);
        let deny = |p| BlockDecision::Blocked {
            source: BlockSource::Deny(Pattern::parse(p).unwrap()),
        };
        assert_eq!(r.check("x.y.ads.com"), deny("*.ads.com"));
        assert_eq!(r.check("exact.com"), deny("exact.com"));
        assert_eq!(r.check("ads.com"), BlockDecision::NotBlocked);
        assert_eq!(r.check("sub.exact.com"), BlockDecision::NotBlocked);
    }

    #[test]
    fn block_allow_beats_deny_and_lists() {
        let r = rules(
            &["*.example.com", "listed.org"],
            &["ads.example.com"],
            &["listed.org\nother.example.com\n"],
        );
        assert_eq!(r.check("ads.example.com"), BlockDecision::Allowed);
        assert_eq!(r.check("other.example.com"), BlockDecision::Allowed);
        assert_eq!(r.check("listed.org"), BlockDecision::Allowed);
        assert_eq!(r.check("unrelated.net"), BlockDecision::NotBlocked);
    }

    #[test]
    fn block_attribution() {
        let lists = set(&["a.com\nshared.com\n", "b.com\n"])
            .with_source_names(vec!["https://x/list".into(), "/etc/b.txt".into()]);
        let mut r = rules(&[], &["d.com"], &[]);
        r.lists = Arc::new(lists);
        let src = |n| match r.check(n) {
            BlockDecision::Blocked { source } => r.describe(&source),
            other => panic!("{other:?}"),
        };
        assert_eq!(src("a.com"), "https://x/list");
        assert_eq!(src("b.com"), "/etc/b.txt");
        assert_eq!(src("d.com"), "deny:d.com");
        assert_eq!(r.lists.contains("b.com"), Some(SourceId(1)));
    }

    #[test]
    fn block_dedup_across_lists() {
        let s = set(&["dup.com\nuniq1.com\ndup.com\n", "dup.com\nuniq2.com\n"]);
        assert_eq!(s.len(), 3);
        assert_eq!(s.contains("dup.com"), Some(SourceId(0)));
        assert_eq!(s.contains("uniq2.com"), Some(SourceId(1)));
        assert!(BlockSet::default().is_empty());
    }

    #[test]
    fn block_entries_for_per_source() {
        let s = set(&["a.com\nshared.com\nb.com\n", "shared.com\nc.com\n", ""]);
        let v = |i| s.entries_for(SourceId(i)).collect::<Vec<_>>();
        assert_eq!(v(0), ["a.com", "shared.com", "b.com"]);
        assert_eq!(v(1), ["c.com"]); // shared.com is attributed to source 0
        assert!(v(2).is_empty() && v(9).is_empty());
        assert_eq!(s.count_for(SourceId(0)), 3);
        assert_eq!(s.count_for(SourceId(1)), 1);
        assert!(
            BlockSet::default()
                .entries_for(SourceId(0))
                .next()
                .is_none()
        );
    }

    #[test]
    fn block_source_names_redact_url_secrets() {
        let lists = vec![
            ListSource::url(
                Url::parse(
                    "https://alice:s3cret@lists.example.com:8443/a/list.txt?token=hunter2#frag",
                )
                .unwrap(),
            ),
            ListSource::url(Url::parse("https://lists.example.com/plain.txt").unwrap()),
            ListSource::url(Url::parse("https://[::1]:8080/v6.txt").unwrap()),
            ListSource::file("/etc/hosts.block"),
        ];
        let names = source_names(&lists);
        // Query and fragment become `?…`/`#…`, and nothing derived from either is shown.
        assert_eq!(names[0], "https://lists.example.com:8443/a/list.txt?…#…");
        assert_eq!(names[1], "https://lists.example.com/plain.txt");
        assert_eq!(names[2], "https://[::1]:8080/v6.txt");
        assert_eq!(names[3], "/etc/hosts.block");
        for n in &names {
            for secret in ["alice", "s3cret", "hunter2", "token=", "frag"] {
                assert!(!n.contains(secret), "{n} leaks {secret}");
            }
        }
    }

    #[test]
    fn block_source_names_prefer_the_configured_name() {
        // Two lists that differ only in the query redact to the same name; `check` rejects that
        // unless they have names, and a name wins over the URL.
        let unnamed = [
            ListSource::url(Url::parse("https://host/list.php?type=ads").unwrap()),
            ListSource::url(Url::parse("https://host/list.php?type=malware").unwrap()),
        ];
        let names = source_names(&unnamed);
        assert_eq!(names[0], "https://host/list.php?…");
        assert_eq!(names[0], names[1]);

        let named = vec![
            ListSource::url(Url::parse("https://host/list.php?type=ads").unwrap())
                .with_name(Some("ads".into())),
            ListSource::url(Url::parse("https://host/list.php?type=malware").unwrap())
                .with_name(Some("malware".into())),
        ];
        assert_eq!(source_names(&named), ["ads", "malware"]);
        // Stable across calls (hence across refreshes and restarts).
        assert_eq!(source_names(&named), ["ads", "malware"]);
        // No query and no fragment: the redacted URL is the whole name.
        assert_eq!(
            source_names(&[ListSource::url(
                Url::parse("https://host/list.php").unwrap()
            )]),
            ["https://host/list.php"]
        );
    }

    #[test]
    fn block_shadowed_holds_only_the_names_an_earlier_source_has() {
        let a = parse_list("a.com\nshared.com\n");
        let b = parse_list("shared.com\nb.com\n");
        let set = BlockSet::build([(SourceId(0), &a), (SourceId(1), &b)]);
        assert_eq!(set.contains("shared.com"), Some(SourceId(0)));

        // B keeps only the name the set attributes to A; its other name reads back from the set.
        let kept = b.shadowed(&set, SourceId(1));
        assert_eq!(kept.names().collect::<Vec<_>>(), ["shared.com"]);
        assert_eq!(kept.len(), 1);
        assert!(!kept.is_empty());
        // A is shadowed by nothing, so nothing is retained for it.
        let nothing = a.shadowed(&set, SourceId(0));
        assert!(nothing.is_empty());
        assert_eq!(nothing.heap_bytes(), 0);

        let own: Vec<&str> = set.entries_for(SourceId(1)).chain(kept.names()).collect();
        assert_eq!(own, ["b.com", "shared.com"]);

        // A drops shared.com: rebuilding B from entries_for + shadowed keeps it blocked.
        let a2 = parse_list("a.com\n");
        let b2 = ParsedList::from_names(set.entries_for(SourceId(1)).chain(kept.names()));
        let rebuilt = BlockSet::build([(SourceId(0), &a2), (SourceId(1), &b2)]);
        assert_eq!(rebuilt.contains("shared.com"), Some(SourceId(1)));
        assert_eq!(rebuilt.count_for(SourceId(1)), 2);
        assert_eq!(rebuilt.len(), 3);
    }

    #[test]
    fn block_answer_modes() {
        let n = Name::from_ascii("ads.com.").unwrap();
        let a = blocked_answer(&n, RecordType::A, BlockResponse::Null, 30);
        assert_eq!(a.rcode, ResponseCode::NoError);
        assert_eq!(a.answers.len(), 1);
        assert_eq!(a.answers[0].ttl, 30);
        assert_eq!(a.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));
        assert_eq!(a.answers[0].name, n);
        assert!(a.authority.is_empty(), "address answers carry no SOA");

        let a = blocked_answer(&n, RecordType::AAAA, BlockResponse::Null, 30);
        assert_eq!(a.rcode, ResponseCode::NoError);
        assert_eq!(a.answers[0].data, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)));
        assert!(a.authority.is_empty());
    }

    #[test]
    fn block_null_nodata_carries_soa() {
        let n = Name::from_ascii("ads.com.").unwrap();
        for t in [RecordType::MX, RecordType::TXT, RecordType::HTTPS] {
            let a = blocked_answer(&n, t, BlockResponse::Null, 30);
            assert_eq!(a.rcode, ResponseCode::NoError);
            assert!(a.answers.is_empty());
            assert_eq!(a.authority, vec![synthetic_soa(&n, 30)]);
        }
    }

    #[test]
    fn block_nxdomain_carries_soa_for_every_type() {
        let n = Name::from_ascii("ads.com.").unwrap();
        for t in [RecordType::A, RecordType::AAAA, RecordType::MX] {
            let a = blocked_answer(&n, t, BlockResponse::Nxdomain, 30);
            assert_eq!(a.rcode, ResponseCode::NXDomain);
            assert!(a.answers.is_empty());
            assert_eq!(a.authority, vec![synthetic_soa(&n, 30)]);
        }
    }

    #[test]
    fn block_synthetic_soa_shape() {
        let n = Name::from_ascii("ads.com.").unwrap();
        let r = synthetic_soa(&n, 42);
        assert_eq!(r.name, n);
        assert_eq!(r.ttl, 42);
        assert_eq!(r.dns_class, hickory_proto::rr::DNSClass::IN);
        let RData::SOA(soa) = &r.data else {
            panic!("not an SOA: {:?}", r.data)
        };
        assert_eq!(soa.mname.to_ascii(), "burrowdns.invalid.");
        assert_eq!(soa.rname.to_ascii(), "hostmaster.burrowdns.invalid.");
        assert_eq!(soa.serial, 1);
        assert_eq!(soa.minimum, 42);
    }

    /// A fully-qualified name made of raw wire labels.
    fn wire(labels: &[&[u8]]) -> Name {
        let mut n = Name::from_labels(labels.iter().map(|l| l.to_vec())).expect("wire-valid");
        n.set_fqdn(true);
        n
    }

    fn deny_of(p: &str) -> BlockDecision {
        BlockDecision::Blocked {
            source: BlockSource::Deny(Pattern::parse(p).unwrap()),
        }
    }

    #[test]
    fn block_binary_label_cannot_evade_deny_wildcard() {
        let r = rules(&[], &["*.tracker.example"], &[]);
        for labels in [
            &[&[0u8; 20][..], b"tracker", b"example"][..],
            &[&[0xffu8; 63][..], b"tracker", b"example"],
            &[b"a", &[0u8; 20], b"Tracker", b"EXAMPLE"],
            &[
                &[0x80u8; 63],
                &[0x80; 63],
                &[0x80; 63],
                &[1; 45],
                b"tracker",
                b"example",
            ],
        ] {
            let text = wire(labels).to_ascii();
            assert_eq!(r.check(&text), deny_of("*.tracker.example"), "{text}");
        }
        // Still not the apex.
        assert_eq!(
            r.check(&wire(&[b"tracker", b"example"]).to_ascii()),
            BlockDecision::NotBlocked
        );
    }

    #[test]
    fn block_escaped_dot_neither_blocks_nor_allows_by_mistake() {
        // Deny: one label `x.tracker` under `example` is not below `tracker.example`.
        let r = rules(
            &[],
            &["*.tracker.example", "x.tracker.example"],
            &["x.tracker.example\n"],
        );
        assert_eq!(
            r.check(&wire(&[b"x.tracker", b"example"]).to_ascii()),
            BlockDecision::NotBlocked
        );
        // Allow: the allowlist must not open a hole either.
        let r = rules(&["*.ok.example"], &["*.example"], &[]);
        assert_eq!(
            r.check(&wire(&[b"x.ok", b"example"]).to_ascii()),
            deny_of("*.example")
        );
        assert_eq!(
            r.check(&wire(&[&[0u8; 20], b"ok", b"example"]).to_ascii()),
            BlockDecision::Allowed
        );
    }

    #[test]
    fn block_check_name_agrees_with_text_for_every_byte() {
        let r = rules(
            &["*.ok.tracker.example"],
            &["*.tracker.example"],
            &["ads.example\n"],
        );
        for b in 0..=255u8 {
            for labels in [
                &[&[b][..], b"tracker", b"example"][..],
                &[&[b; 63][..], b"ok", b"tracker", b"example"],
                &[&[b, b'x'][..], b"example"],
            ] {
                let name = wire(labels);
                assert_eq!(r.check_name(&name), r.check(&name.to_ascii()), "{name}");
            }
            let name = wire(&[&[b], b"tracker", b"example"]);
            assert_eq!(r.check_name(&name), deny_of("*.tracker.example"), "{name}");
            let name = wire(&[&[b; 63], b"ok", b"tracker", b"example"]);
            assert_eq!(r.check_name(&name), BlockDecision::Allowed, "{name}");
        }
        assert_eq!(
            r.lists.contains_name(&wire(&[b"ADS", b"example"])),
            Some(SourceId(0))
        );
        assert_eq!(r.lists.contains_name(&wire(&[b"ads.example"])), None);
    }

    #[test]
    fn block_escaped_leading_hyphen_matches_list_and_deny() {
        // Lists accept a leading hyphen; hickory renders it `\-`.
        let r = rules(&[], &["-deny.example"], &["-ads.example\n"]);
        assert!(matches!(
            r.check(&wire(&[b"-ads", b"example"]).to_ascii()),
            BlockDecision::Blocked {
                source: BlockSource::List(SourceId(0))
            }
        ));
        assert_eq!(
            r.check(&wire(&[b"-DENY", b"example"]).to_ascii()),
            deny_of("-deny.example")
        );
    }

    #[test]
    fn block_send_sync() {
        fn ok<T: Send + Sync>() {}
        ok::<BlockRules>();
        ok::<BlockSet>();
    }
}
