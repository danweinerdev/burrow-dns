//! Generic DNS name matcher: exact names and `*.suffix` wildcards.
//!
//! Semantics: an exact match beats any wildcard; among wildcards the longest
//! matching suffix wins; `*.x` matches names below `x` but never `x` itself.
//! The result never depends on insertion order.
//!
//! Design: two hash maps (exact names, wildcard suffixes). A lookup probes the
//! exact map with the full name, then the wildcard map with each parent suffix
//! from longest to shortest, so the cost is O(labels in the query).
//!
//! # Matching is on wire labels
//!
//! A query name is matched by its wire labels, never by its escaped
//! presentation text. A label on the wire may hold any byte, including `.`,
//! `\` and bytes that render as three-character escapes, so the text of a
//! valid name can exceed 63 bytes per label or 253 bytes in all, and an
//! escaped `\.` is not a label boundary. Patterns only ever hold letters,
//! digits, `-` and `_` (see [`Pattern::parse`]), so a query label holding any
//! other byte can never equal a pattern label: it ends the part of the name a
//! pattern can name exactly, but the clean labels to its right are still a
//! suffix a wildcard can claim (the unmatchable label is then the child
//! below that suffix). Lookups fold the query into a stack buffer and do not
//! allocate, except that a text query containing a `\` escape is first
//! parsed back to its wire labels.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use hickory_proto::rr::Name;

const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 253;
/// Most labels a name of [`MAX_NAME`] text bytes can hold.
const MAX_LABELS: usize = MAX_NAME / 2 + 1;

/// Why a pattern string was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    /// The name (or the part after `*.`) is empty.
    Empty,
    /// A label between dots is empty.
    EmptyLabel,
    /// A label is longer than 63 bytes.
    LabelTooLong,
    /// The name is longer than 253 bytes.
    NameTooLong,
    /// `*` is bare or not the whole first label followed by a dot.
    BadWildcard,
    /// A label holds a byte other than a letter, digit, `-` or `_`.
    BadCharacter,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty name",
            Self::EmptyLabel => "empty label",
            Self::LabelTooLong => "label longer than 63 bytes",
            Self::NameTooLong => "name longer than 253 bytes",
            Self::BadWildcard => "`*` is only allowed as a leading `*.` label",
            Self::BadCharacter => "labels may only hold letters, digits, `-` and `_`",
        })
    }
}

impl std::error::Error for PatternError {}

/// A normalised (lowercase, no trailing dot) exact or wildcard name pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Pattern {
    /// `nas.lan`
    Exact(String),
    /// `*.lan`; holds the suffix `lan`.
    Wildcard(String),
}

/// Strips one trailing dot and checks length and label rules.
fn validate(name: &str) -> Result<&str, PatternError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return Err(PatternError::Empty);
    }
    if name.len() > MAX_NAME {
        return Err(PatternError::NameTooLong);
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err(PatternError::EmptyLabel);
        }
        if label.len() > MAX_LABEL {
            return Err(PatternError::LabelTooLong);
        }
    }
    Ok(name)
}

/// A byte a pattern label may hold. Every other byte makes a query label
/// unmatchable (see the module docs).
fn pattern_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Rejects `*` anywhere, then any byte a pattern label may not hold.
fn pattern_bytes(name: &str) -> Result<(), PatternError> {
    if name.contains('*') {
        return Err(PatternError::BadWildcard);
    }
    if !name.bytes().all(|b| b == b'.' || pattern_byte(b)) {
        return Err(PatternError::BadCharacter);
    }
    Ok(())
}

impl Pattern {
    /// Parses `nas.lan` or `*.lan`. Labels may hold letters, digits, `-` and
    /// `_` only (config validation is stricter still: no leading `-`).
    pub fn parse(s: &str) -> Result<Self, PatternError> {
        if let Some(rest) = s.strip_prefix('*') {
            let suffix = rest.strip_prefix('.').ok_or(PatternError::BadWildcard)?;
            let suffix = validate(suffix)?;
            pattern_bytes(suffix)?;
            // `*.` plus the suffix must also fit in a name.
            if suffix.len() + 2 > MAX_NAME {
                return Err(PatternError::NameTooLong);
            }
            return Ok(Self::Wildcard(suffix.to_ascii_lowercase()));
        }
        let name = validate(s)?;
        pattern_bytes(name)?;
        Ok(Self::Exact(name.to_ascii_lowercase()))
    }
}

/// A query name folded for matching: its labels lowercased into a stack
/// buffer, from the root end, up to the first label no pattern can hold.
#[derive(Clone)]
pub(crate) struct Folded {
    /// Dotted labels, right-aligned: the folded part is `buf[starts[count - 1]..]`.
    buf: [u8; MAX_NAME],
    /// Where each folded suffix starts, shortest first (`starts[0]` is the
    /// last label alone).
    starts: [u8; MAX_LABELS],
    count: usize,
    /// Every label was folded, so the whole name can match exactly.
    whole: bool,
}

impl Folded {
    /// Folds labels given from the root end.
    fn fold<'a>(labels: impl Iterator<Item = &'a [u8]>) -> Option<Self> {
        let mut f = Folded {
            buf: [0; MAX_NAME],
            starts: [0; MAX_LABELS],
            count: 0,
            whole: true,
        };
        let mut pos = MAX_NAME;
        for label in labels {
            if label.is_empty()
                || label.len() > MAX_LABEL
                || !label.iter().copied().all(pattern_byte)
            {
                f.whole = false;
                break;
            }
            let dot = usize::from(f.count > 0);
            // Cannot happen for a wire-valid name (at most 253 text bytes
            // without escapes); a longer one matches nothing.
            if label.len() + dot > pos || f.count == MAX_LABELS {
                return None;
            }
            if dot == 1 {
                pos -= 1;
                f.buf[pos] = b'.';
            }
            pos -= label.len();
            for (d, s) in f.buf[pos..].iter_mut().zip(label) {
                *d = s.to_ascii_lowercase();
            }
            f.starts[f.count] = u8::try_from(pos).expect("pos < 253");
            f.count += 1;
        }
        Some(f)
    }

    /// Folds a wire name.
    pub(crate) fn from_name(name: &Name) -> Option<Self> {
        Self::fold(name.iter().rev())
    }

    /// Folds a name in presentation form (`a.b`, `a.b.`, or hickory's
    /// [`Name::to_ascii`] output). Text without a `\` is its own wire form
    /// and must obey the text length rules; text with escapes is decoded to
    /// its wire labels first (see [`Self::from_escaped`]). Invalid text
    /// folds to `None`.
    pub(crate) fn from_text(name: &str) -> Option<Self> {
        if name.contains('\\') {
            return Self::from_escaped(name);
        }
        let name = validate(name).ok()?;
        Self::fold(name.rsplit('.').map(str::as_bytes))
    }

    /// Decodes escaped presentation text to wire labels, then folds them.
    ///
    /// The text form is hickory's ([`Name::to_ascii`]): `\X` is the byte `X`
    /// (so `\.` is a dot inside a label and `\\` a backslash), and `\DDD` is
    /// the byte with **octal** value `DDD` (`\141` is `a`), which is how
    /// hickory both writes and reads it. RFC 1035 uses decimal here; text in
    /// that convention is not this API's input. An escape that is not three
    /// octal digits of at most `\377`, or is cut short, makes the text
    /// invalid, and invalid text matches nothing. (Hickory's own
    /// [`Name::from_ascii`] rejects labels holding bytes it escapes, so it
    /// cannot read this text back; hence this decoder.) Each label is
    /// 1..=63 bytes and the wire name at most 255 bytes, as on the wire.
    fn from_escaped(text: &str) -> Option<Self> {
        const WIRE: usize = 255;
        // Decoded label bytes back to back; `ends[i]` is where label `i` ends.
        let mut buf = [0u8; WIRE];
        let mut ends = [0u8; WIRE / 2 + 1];
        let (mut len, mut start, mut count) = (0usize, 0usize, 0usize);
        let mut bytes = text.bytes();
        while let Some(b) = bytes.next() {
            let byte = match b {
                b'.' => {
                    if len == start || count == ends.len() {
                        return None;
                    }
                    ends[count] = u8::try_from(len).ok()?;
                    count += 1;
                    start = len;
                    continue;
                }
                b'\\' => match bytes.next()? {
                    d if d.is_ascii_digit() => {
                        let octal = |c: u8| (b'0'..=b'7').contains(&c).then(|| u32::from(c - b'0'));
                        let value =
                            octal(d)? * 64 + octal(bytes.next()?)? * 8 + octal(bytes.next()?)?;
                        u8::try_from(value).ok()?
                    }
                    c => c,
                },
                _ => b,
            };
            if len - start == MAX_LABEL || len == WIRE {
                return None;
            }
            buf[len] = byte;
            len += 1;
        }
        if len > start {
            if count == ends.len() {
                return None;
            }
            ends[count] = u8::try_from(len).ok()?;
            count += 1;
        }
        // Length bytes plus the root byte.
        if count == 0 || len + count + 1 > WIRE {
            return None;
        }
        let label = |i: usize| {
            let from = if i == 0 { 0 } else { usize::from(ends[i - 1]) };
            &buf[from..usize::from(ends[i])]
        };
        Self::fold((0..count).rev().map(label))
    }

    fn suffix(&self, i: usize) -> &str {
        std::str::from_utf8(&self.buf[usize::from(self.starts[i])..])
            .expect("pattern bytes are ASCII")
    }

    /// The whole name, lowercase, when every label is one a pattern can hold.
    pub(crate) fn whole(&self) -> Option<&str> {
        (self.whole && self.count > 0).then(|| self.suffix(self.count - 1))
    }

    /// The suffixes a wildcard may hold for this name, longest first: each
    /// proper parent of the name. When a label could not be folded it is
    /// the child, so the folded part itself is the longest candidate.
    fn wildcard_suffixes(&self) -> impl Iterator<Item = &str> {
        let n = if self.whole {
            self.count.saturating_sub(1)
        } else {
            self.count
        };
        (0..n).rev().map(|i| self.suffix(i))
    }
}

impl FromStr for Pattern {
    type Err = PatternError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(n) => f.write_str(n),
            Self::Wildcard(s) => write!(f, "*.{s}"),
        }
    }
}

/// The pattern that produced a match, borrowed from the matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchedPattern<'a> {
    /// An exact name.
    Exact(&'a str),
    /// A wildcard; holds the suffix after `*.`.
    Wildcard(&'a str),
}

/// A successful lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match<'a, T> {
    value: &'a T,
    pattern: MatchedPattern<'a>,
}

impl<'a, T> Match<'a, T> {
    /// The value stored for the matched pattern.
    pub fn value(&self) -> &'a T {
        self.value
    }

    /// The pattern that matched (exact, or wildcard with its suffix).
    pub fn pattern(&self) -> MatchedPattern<'a> {
        self.pattern
    }
}

/// Maps name patterns to values; lookups return the most specific match.
#[derive(Debug)]
pub struct NameMatcher<T> {
    exact: HashMap<Box<str>, T>,
    wildcard: HashMap<Box<str>, T>,
}

impl<T> Default for NameMatcher<T> {
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            wildcard: HashMap::new(),
        }
    }
}

impl<T> NameMatcher<T> {
    /// An empty matcher.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of patterns stored.
    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len()
    }

    /// True when no patterns are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Inserts a pattern; an identical pattern is replaced and its old value returned.
    pub fn insert(&mut self, pattern: Pattern, value: T) -> Option<T> {
        match pattern {
            Pattern::Exact(n) => self.exact.insert(n.into_boxed_str(), value),
            Pattern::Wildcard(s) => self.wildcard.insert(s.into_boxed_str(), value),
        }
    }

    /// Finds the most specific pattern matching `name`, given in presentation
    /// form (escapes such as `\.` and `\000` as [`Name::to_ascii`] writes
    /// them are decoded, and matching follows the wire labels; see the module
    /// docs). Case-insensitive; one trailing dot is ignored. Invalid names
    /// match nothing. Prefer [`Self::lookup_name`] when a [`Name`] is at hand.
    pub fn lookup(&self, name: &str) -> Option<Match<'_, T>> {
        if self.is_empty() {
            return None;
        }
        self.lookup_folded(&Folded::from_text(name)?)
    }

    /// Finds the most specific pattern matching the wire name `name`.
    /// Case-insensitive and allocation-free.
    pub fn lookup_name(&self, name: &Name) -> Option<Match<'_, T>> {
        if self.is_empty() {
            return None;
        }
        self.lookup_folded(&Folded::from_name(name)?)
    }

    pub(crate) fn lookup_folded(&self, name: &Folded) -> Option<Match<'_, T>> {
        if let Some((k, v)) = name.whole().and_then(|w| self.exact.get_key_value(w)) {
            return Some(Match {
                value: v,
                pattern: MatchedPattern::Exact(k),
            });
        }
        if self.wildcard.is_empty() {
            return None;
        }
        // Parent suffixes, longest first; the name itself is never probed.
        name.wildcard_suffixes().find_map(|s| {
            self.wildcard.get_key_value(s).map(|(k, v)| Match {
                value: v,
                pattern: MatchedPattern::Wildcard(k),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Pattern {
        Pattern::parse(s).unwrap()
    }

    fn build(items: &[(&str, u32)]) -> NameMatcher<u32> {
        let mut m = NameMatcher::new();
        for (s, v) in items {
            m.insert(p(s), *v);
        }
        m
    }

    fn val(m: &NameMatcher<u32>, q: &str) -> Option<u32> {
        m.lookup(q).map(|x| *x.value())
    }

    #[test]
    fn exact_match() {
        let m = build(&[("nas.lan", 1)]);
        let r = m.lookup("nas.lan").unwrap();
        assert_eq!(*r.value(), 1);
        assert_eq!(r.pattern(), MatchedPattern::Exact("nas.lan"));
        assert!(m.lookup("other.lan").is_none());
        assert!(m.lookup("a.nas.lan").is_none());
    }

    #[test]
    fn wildcard_matches_below_not_apex() {
        let m = build(&[("*.x", 1)]);
        assert_eq!(val(&m, "a.x"), Some(1));
        assert_eq!(val(&m, "b.a.x"), Some(1));
        assert_eq!(val(&m, "x"), None);
        assert_eq!(val(&m, "ax"), None);
        assert_eq!(val(&m, "a.y"), None);
        assert_eq!(
            m.lookup("b.a.x").unwrap().pattern(),
            MatchedPattern::Wildcard("x")
        );
    }

    #[test]
    fn exact_beats_wildcard() {
        let m = build(&[("*.lan", 1), ("nas.lan", 2)]);
        assert_eq!(val(&m, "nas.lan"), Some(2));
        assert_eq!(val(&m, "tv.lan"), Some(1));
        // An exact apex entry does not make the wildcard match it, nor vice versa.
        let m = build(&[("*.lan", 1), ("lan", 3)]);
        assert_eq!(val(&m, "lan"), Some(3));
    }

    #[test]
    fn longest_wildcard_wins() {
        let m = build(&[("*.lan", 1), ("*.iot.lan", 2)]);
        let r = m.lookup("cam.iot.lan").unwrap();
        assert_eq!(*r.value(), 2);
        assert_eq!(r.pattern(), MatchedPattern::Wildcard("iot.lan"));
        assert_eq!(val(&m, "deep.cam.iot.lan"), Some(2));
        assert_eq!(val(&m, "iot.lan"), Some(1));
        assert_eq!(val(&m, "tv.lan"), Some(1));
    }

    #[test]
    fn insertion_order_independent() {
        let items = [("*.lan", 1), ("*.iot.lan", 2), ("cam.iot.lan", 3)];
        let fwd = build(&items);
        let mut rev_items = items;
        rev_items.reverse();
        let rev = build(&rev_items);
        for q in ["cam.iot.lan", "x.iot.lan", "x.lan", "iot.lan", "lan", "z"] {
            assert_eq!(val(&fwd, q), val(&rev, q), "{q}");
        }
        assert_eq!(val(&fwd, "cam.iot.lan"), Some(3));
        assert_eq!(val(&fwd, "x.iot.lan"), Some(2));
    }

    #[test]
    fn insert_replaces() {
        let mut m = NameMatcher::new();
        assert_eq!(m.insert(p("*.lan"), 1), None);
        assert_eq!(m.insert(p("*.LAN."), 2), Some(1));
        assert_eq!(m.insert(p("lan"), 5), None);
        assert_eq!(m.len(), 2);
        assert_eq!(val(&m, "a.lan"), Some(2));
    }

    #[test]
    fn invalid_patterns() {
        for bad in [
            "", ".", "*", "*.", "a.*", "*.*.lan", "a*.lan", "*a.lan", "**.lan", "a..b", ".a",
            "*..lan", "a.*.lan", "*lan",
        ] {
            assert!(Pattern::parse(bad).is_err(), "{bad:?} should be invalid");
        }
        assert_eq!(Pattern::parse("*"), Err(PatternError::BadWildcard));
        assert_eq!(Pattern::parse("a..b"), Err(PatternError::EmptyLabel));
        assert_eq!(Pattern::parse(""), Err(PatternError::Empty));
        let l63 = "a".repeat(63);
        let l64 = "a".repeat(64);
        assert!(Pattern::parse(&format!("{l63}.lan")).is_ok());
        assert_eq!(
            Pattern::parse(&format!("{l64}.lan")),
            Err(PatternError::LabelTooLong)
        );
        assert_eq!(
            Pattern::parse(&format!("*.{l64}.lan")),
            Err(PatternError::LabelTooLong)
        );
        // 253 bytes ok, 254 not.
        let name253 = [l63.as_str(); 3].join(".") + "." + &"b".repeat(61);
        assert_eq!(name253.len(), 253);
        assert!(Pattern::parse(&name253).is_ok());
        assert_eq!(
            Pattern::parse(&format!("{name253}b")),
            Err(PatternError::NameTooLong)
        );
        assert!(Pattern::parse(&format!("{name253}.")).is_ok());
    }

    #[test]
    fn normalisation_and_display() {
        assert_eq!(p("NAS.Lan."), Pattern::Exact("nas.lan".into()));
        assert_eq!(p("*.Lan."), Pattern::Wildcard("lan".into()));
        assert_eq!(p("*.lan").to_string(), "*.lan");
        assert_eq!("a.b".parse::<Pattern>().unwrap().to_string(), "a.b");
    }

    #[test]
    fn case_and_trailing_dot() {
        let m = build(&[("nas.lan", 1), ("*.iot.lan", 2)]);
        assert_eq!(val(&m, "NAS.LAN"), Some(1));
        assert_eq!(val(&m, "nas.lan."), Some(1));
        assert_eq!(val(&m, "Cam.IoT.Lan."), Some(2));
        assert_eq!(val(&m, "iot.lan."), None);
    }

    #[test]
    fn invalid_queries_match_nothing() {
        let m = build(&[("*.lan", 1)]);
        assert_eq!(val(&m, ""), None);
        assert_eq!(val(&m, "."), None);
        assert_eq!(val(&m, "a..lan"), None);
        assert_eq!(val(&m, "a.lan.."), None);
    }

    #[test]
    fn empty_matcher() {
        let m: NameMatcher<u32> = NameMatcher::default();
        assert!(m.is_empty());
        assert!(m.lookup("a.lan").is_none());
    }

    #[test]
    fn config_deny_wildcard_is_ascii_and_matches() {
        let cfg = burrow_config::Config::from_toml_str(
            "[upstreams.default]\nservers = [{ url = \"udp://10.9.9.9\" }]\n\
             [blocking]\ndeny = [\"*.bücher.example\"]\n",
        )
        .unwrap();
        let pattern = cfg.blocking.deny[0].clone();
        assert_eq!(pattern, "*.xn--bcher-kva.example");
        let m = build(&[(pattern.as_str(), 1)]);
        assert_eq!(val(&m, "x.xn--bcher-kva.example"), Some(1));
        assert_eq!(val(&m, "xn--bcher-kva.example"), None);
    }

    /// A fully-qualified name made of raw wire labels.
    fn wire(labels: &[&[u8]]) -> hickory_proto::rr::Name {
        let mut n = hickory_proto::rr::Name::from_labels(labels.iter().map(|l| l.to_vec()))
            .expect("wire-valid name");
        n.set_fqdn(true);
        n
    }

    /// Looks a wire name up the way callers do: through its rendered text.
    fn wval(m: &NameMatcher<u32>, labels: &[&[u8]]) -> Option<u32> {
        val(m, &wire(labels).to_ascii())
    }

    #[test]
    fn wire_binary_label_matches_wildcard_by_wire_length() {
        let m = build(&[("*.tracker.example", 1), ("*.example", 2)]);
        let zero20 = [0u8; 20];
        // 20 wire bytes render as 80 bytes of `\000`, past the 63-byte text limit.
        assert!(wire(&[&zero20, b"tracker", b"example"]).to_ascii().len() > 63 + 17);
        assert_eq!(wval(&m, &[&zero20, b"tracker", b"example"]), Some(1));
        assert_eq!(wval(&m, &[&[0xff; 63], b"tracker", b"example"]), Some(1));
        assert_eq!(wval(&m, &[b"a", &zero20, b"tracker", b"example"]), Some(1));
        // Case folding still applies to the clean labels.
        assert_eq!(wval(&m, &[&zero20, b"TRACKER", b"Example"]), Some(1));
        // The apex is not below itself, a binary sibling is not below it either.
        assert_eq!(wval(&m, &[b"tracker", b"example"]), Some(2));
        assert_eq!(wval(&m, &[&zero20, b"example"]), Some(2));
        // A binary label at the top matches nothing.
        assert_eq!(wval(&m, &[b"x", &zero20]), None);
    }

    #[test]
    fn wire_max_length_name_matches() {
        let m = build(&[("*.tracker.example", 1)]);
        // 3 * (1 + 63) + (1 + 45) + (1 + 7) + (1 + 7) + 1 = 255 wire bytes.
        let (big, last) = ([0x80u8; 63], [0x01u8; 45]);
        let labels: [&[u8]; 6] = [&big, &big, &big, &last, b"tracker", b"example"];
        assert!(wire(&labels).to_ascii().len() > 253);
        assert_eq!(wval(&m, &labels), Some(1));
        let ascii = [b'a'; 63];
        let labels: [&[u8]; 6] = [&ascii, &ascii, &ascii, &[b'b'; 45], b"tracker", b"example"];
        assert_eq!(wval(&m, &labels), Some(1));
        // One more byte does not fit in a DNS name at all.
        assert!(
            hickory_proto::rr::Name::from_labels(
                [&big[..], &big, &big, &[1u8; 46], b"tracker", b"example"]
                    .iter()
                    .map(|l| l.to_vec())
            )
            .is_err()
        );
    }

    #[test]
    fn wire_escaped_dot_is_inside_one_label() {
        let m = build(&[
            ("*.tracker.example", 1),
            ("*.example", 2),
            ("x.tracker.example", 3),
            ("*.y.tracker.example", 4),
        ]);
        // One label `x.tracker` under `example`: neither below `tracker.example`
        // nor the exact name `x.tracker.example`.
        assert_eq!(
            wire(&[b"x.tracker", b"example"]).to_ascii(),
            "x\\.tracker.example."
        );
        assert_eq!(wval(&m, &[b"x.tracker", b"example"]), Some(2));
        // `x.y` is one label below `tracker.example`, not below `y.tracker.example`.
        assert_eq!(wval(&m, &[b"a", b"x.y", b"tracker", b"example"]), Some(1));
        // A dotted label as the apex side never matches the dotted pattern.
        assert_eq!(wval(&m, &[b"q", b"tracker.example"]), None);
    }

    #[test]
    fn wire_escaped_backslash_and_hyphen() {
        let m = build(&[("*.tracker.example", 1), ("-ads.example", 5)]);
        assert_eq!(wval(&m, &[b"a\\b", b"tracker", b"example"]), Some(1));
        assert_eq!(wval(&m, &[b"tracker\\", b"example"]), None);
        // A leading hyphen renders escaped (`\-ads`) yet is the same label.
        assert_eq!(wire(&[b"-ads", b"example"]).to_ascii(), "\\-ads.example.");
        assert_eq!(wval(&m, &[b"-ads", b"example"]), Some(5));
        assert_eq!(wval(&m, &[b"-ADS", b"example"]), Some(5));
    }

    #[test]
    fn wire_every_byte_in_every_position_round_trips_text() {
        let m = build(&[("*.tracker.example", 1), ("*.example", 2)]);
        let mut wild = NameMatcher::new();
        wild.insert(p("*.tracker.example"), 1u32);
        for b in 0..=255u8 {
            for label in [vec![b], vec![b'a', b], vec![b, b'a'], vec![b; 63]] {
                let ok = [&label[..], b"tracker", b"example"];
                let name = wire(&ok);
                let text = name.to_ascii();
                assert_eq!(val(&m, &text), Some(1), "{text}");
                assert_eq!(m.lookup_name(&name).map(|x| *x.value()), Some(1), "{text}");
                // The same label as the apex side is below `example` only, and
                // as the top label it matches nothing.
                assert_eq!(wval(&m, &[&label[..], b"example"]), Some(2), "{text}");
                assert_eq!(wval(&wild, &[b"x", &label[..]]), None, "{text}");
            }
        }
    }

    #[test]
    fn wire_name_and_text_lookups_agree() {
        let m = build(&[
            ("nas.lan", 1),
            ("*.lan", 2),
            ("*.iot.lan", 3),
            ("-x.lan", 4),
            ("lan", 5),
        ]);
        let cases: [&[&[u8]]; 10] = [
            &[b"nas", b"LAN"],
            &[b"cam", b"iot", b"lan"],
            &[b"iot", b"lan"],
            &[b"lan"],
            &[&b"-X"[..], b"lan"],
            &[&b"nas.lan"[..]],
            &[&b"cam.iot"[..], b"lan"],
            &[&b"*"[..], b"lan"],
            &[&b"\xff"[..], b"iot", b"lan"],
            &[&b"x"[..], b"lan\x00"],
        ];
        for labels in cases {
            let name = wire(labels);
            assert_eq!(
                m.lookup_name(&name).map(|x| *x.value()),
                val(&m, &name.to_ascii()),
                "{name}"
            );
        }
        assert_eq!(
            m.lookup_name(&wire(&[b"nas", b"LAN"])).map(|x| *x.value()),
            Some(1)
        );
        assert_eq!(
            m.lookup_name(&wire(&[b"*", b"lan"])).map(|x| *x.value()),
            Some(2)
        );
        assert_eq!(
            m.lookup_name(&wire(&[b"nas.lan"])).map(|x| *x.value()),
            None
        );
        assert!(m.lookup_name(&hickory_proto::rr::Name::root()).is_none());
    }

    #[test]
    fn escaped_text_obeys_wire_limits() {
        let m = build(&[("*.lan", 1)]);
        let e = |n: usize| "\\000".repeat(n);
        assert_eq!(val(&m, &format!("{}.lan.", e(63))), Some(1));
        assert_eq!(
            val(&m, &format!("{}.lan.", e(64))),
            None,
            "label of 64 wire bytes"
        );
        assert_eq!(val(&m, "a\\..lan"), Some(1), "label `a.` under lan");
        assert_eq!(val(&m, "\\\\.lan"), Some(1), "label `\\` under lan");
        for bad in [
            "a\\",
            "a\\0.lan",
            "a\\01.lan",
            "a\\0x1.lan",
            "\\...lan",
            "\\000..lan",
            ".\\000.lan",
        ] {
            assert_eq!(val(&m, bad), None, "{bad:?}");
        }
        // 255 wire bytes is the limit; one more label is past it.
        let big = [0x80u8; 63];
        let max = wire(&[&big, &big, &big, &[1; 57], b"lan"]).to_ascii();
        assert_eq!(val(&m, &max), Some(1));
        assert_eq!(val(&m, &format!("\\000.{max}")), None);
    }

    /// `\DDD` is octal, as hickory both writes and reads it.
    #[test]
    fn numeric_escapes_are_hickory_octal() {
        // The contract is hickory's: its own parser reads `\141` as `a`.
        let h = hickory_proto::rr::Name::from_ascii("\\141.lan.").unwrap();
        assert_eq!(h.iter().next(), Some(&b"a"[..]));
        let m = build(&[
            ("a.lan", 1),
            ("*.a.lan", 2),
            ("-ads.example", 3),
            ("*.tracker.example", 4),
            ("5.lan", 5),
        ]);
        assert_eq!(val(&m, "\\141.lan."), Some(1), "octal 141 is `a`");
        assert_eq!(val(&m, "\\101.LAN"), Some(1), "octal 101 is `A`, folded");
        assert_eq!(val(&m, "x.\\141.lan"), Some(2));
        assert_eq!(val(&m, "\\055ads.example"), Some(3), "octal 055 is `-`");
        assert_eq!(
            val(&m, "\\065.lan"),
            Some(5),
            "octal, not decimal: 065 is `5`"
        );
        // An escaped dot or backslash stays inside its label.
        assert_eq!(val(&m, "x\\056tracker.example"), None);
        assert_eq!(val(&m, "\\134.tracker.example"), Some(4));
        assert_eq!(val(&m, "\\000.tracker.example"), Some(4));
        assert_eq!(val(&m, "\\377.tracker.example"), Some(4));
    }

    #[test]
    fn numeric_escapes_agree_with_wire_for_every_byte() {
        let m = build(&[
            ("*.tracker.example", 1),
            ("*.example", 2),
            ("a.tracker.example", 3),
        ]);
        for b in 0..=255u8 {
            let label = [b];
            let want = m.lookup_name(&wire(&[&label, b"tracker", b"example"]));
            let text = format!("\\{b:03o}.tracker.example.");
            assert_eq!(val(&m, &text), want.map(|x| *x.value()), "{text}");
        }
    }

    #[test]
    fn malformed_numeric_escapes_match_nothing() {
        // Not octal (decimal-looking `\097`, digits 8/9), past 255, or short.
        // Hickory's own parser rejects every one of these, and `to_ascii`
        // never writes them, so no wire name reaches the matcher this way.
        let m = build(&[("*.lan", 1), ("a.lan", 2)]);
        for bad in [
            "\\097.lan",
            "\\008.lan",
            "\\190.lan",
            "\\400.lan",
            "\\777.lan",
            "\\1.lan",
            "\\14.lan",
            "\\14x.lan",
        ] {
            assert_eq!(val(&m, bad), None, "{bad:?}");
            assert!(hickory_proto::rr::Name::from_ascii(bad).is_err(), "{bad:?}");
        }
        // A truncated escape at the end is malformed too (hickory silently
        // drops it; here it matches nothing rather than guess).
        assert_eq!(val(&m, "a.lan\\1"), None);
        assert_eq!(val(&m, "a.lan\\"), None);
    }

    #[test]
    fn patterns_hold_only_pattern_bytes() {
        for bad in [
            "a\\.b",
            "a b.lan",
            "*.a\\b",
            "a/b.lan",
            "b\u{fc}cher.lan",
            "a@b",
        ] {
            assert_eq!(
                Pattern::parse(bad),
                Err(PatternError::BadCharacter),
                "{bad:?}"
            );
        }
        assert!(Pattern::parse("_sip._tcp.lan").is_ok());
        assert!(Pattern::parse("-ads.example").is_ok());
    }

    #[test]
    fn send_sync() {
        fn assert_ss<X: Send + Sync>() {}
        assert_ss::<NameMatcher<String>>();
        assert_ss::<Pattern>();
    }
}
