//! Private-name detection (PRD § Forwarding and Upstreams, "Private names
//! never leave the LAN").
//!
//! A name is private when it is a single label; sits under `home.arpa` or
//! `local`; is a reverse name in an RFC 6303 zone for a private, loopback or
//! link-local range; or sits under a configured zone. The one exception is a
//! **single label** queried for DS, DNSKEY, NS or SOA: that query is forwarded
//! so DNSSEC validators behind the server can reach the TLD apexes. The root
//! name has no labels and is never private. Matching is pure, case-insensitive
//! and allocation-free: it walks the name's labels from the root end and
//! compares bytes.

use hickory_proto::rr::{Name, RecordType};

/// The configured private zones (`local.private_zones`) plus the built-in rules.
#[derive(Debug, Default, Clone)]
pub struct PrivateNames {
    /// Each zone's labels, lowercase, root end first.
    zones: Vec<Vec<Box<[u8]>>>,
}

impl PrivateNames {
    /// `zones` are names like `lan` (dots separate labels, a trailing dot is
    /// ignored). Empty names are skipped: the root is never private.
    pub fn new<S: AsRef<str>>(zones: &[S]) -> Self {
        let zones = zones
            .iter()
            .filter_map(|z| {
                let z = z.as_ref().trim_end_matches('.');
                if z.is_empty() {
                    return None;
                }
                Some(
                    z.rsplit('.')
                        .map(|l| l.to_ascii_lowercase().into_bytes().into_boxed_slice())
                        .collect(),
                )
            })
            .collect();
        Self { zones }
    }

    /// Whether `name` is private.
    pub fn is_private(&self, name: &Name) -> bool {
        let n = name.num_labels() as usize;
        if n == 0 {
            return false;
        }
        if n == 1 {
            return true;
        }
        if self.zones.iter().any(|z| under(name, z)) {
            return true;
        }
        builtin(name, n)
    }

    /// Whether a query for `name`/`qtype` is answered here as a private name
    /// (NXDOMAIN, never forwarded).
    ///
    /// The rules of [`Self::is_private`], except that a query for a **single**
    /// label of type DS, DNSKEY, NS or SOA is forwarded, so a DNSSEC validator
    /// behind the server can reach the TLD apexes. The exception covers the
    /// single-label rule only: a name below one label (`x.lan`) and the other
    /// private families (`home.arpa`, `local`, the RFC 6303 reverse zones, the
    /// configured zones) stay local whatever the type.
    pub fn stays_local(&self, name: &Name, qtype: RecordType) -> bool {
        let n = name.num_labels() as usize;
        if n == 0 {
            return false;
        }
        if n == 1 && !apex_query(qtype) {
            return true;
        }
        if self.zones.iter().any(|z| under(name, z)) {
            return true;
        }
        builtin(name, n)
    }
}

/// A single label's DS, DNSKEY, NS and SOA queries are forwarded: the query
/// types a validator behind the server uses to reach a TLD apex.
fn apex_query(qtype: RecordType) -> bool {
    matches!(
        qtype,
        RecordType::DS | RecordType::DNSKEY | RecordType::NS | RecordType::SOA
    )
}

/// Whether `name` is at or below the zone whose labels (root end first) are `zone`.
fn under(name: &Name, zone: &[Box<[u8]>]) -> bool {
    (name.num_labels() as usize) >= zone.len()
        && name
            .iter()
            .rev()
            .zip(zone)
            .all(|(l, z)| l.eq_ignore_ascii_case(z))
}

fn is(label: &[u8], s: &str) -> bool {
    label.eq_ignore_ascii_case(s.as_bytes())
}

/// A canonical decimal octet label in `lo..=hi`.
fn in_range(label: &[u8], lo: u8, hi: u8) -> bool {
    if label.is_empty() || label.len() > 3 || (label.len() > 1 && label[0] == b'0') {
        return false;
    }
    let mut v: u16 = 0;
    for &b in label {
        if !b.is_ascii_digit() {
            return false;
        }
        v = v * 10 + u16::from(b - b'0');
    }
    (u16::from(lo)..=u16::from(hi)).contains(&v)
}

/// `.local`, `home.arpa` and the RFC 6303 reverse zones.
fn builtin(name: &Name, n: usize) -> bool {
    // Up to the first five labels from the root end; `get` is None past the name.
    let mut r: [&[u8]; 5] = [&[]; 5];
    for (slot, l) in r.iter_mut().zip(name.iter().rev()) {
        *slot = l;
    }
    let get = |i: usize| (i < n).then(|| r[i]);
    let at = |i: usize, s: &str| get(i).is_some_and(|l| is(l, s));
    if at(0, "local") {
        return true;
    }
    if !at(0, "arpa") {
        return false;
    }
    if at(1, "home") {
        return true;
    }
    if at(1, "in-addr") {
        let Some(a) = get(2) else { return false };
        return is(a, "10")
            || is(a, "127")
            || (is(a, "192") && at(3, "168"))
            || (is(a, "169") && at(3, "254"))
            || (is(a, "172") && get(3).is_some_and(|b| in_range(b, 16, 31)));
    }
    if !at(1, "ip6") {
        return false;
    }
    // fc00::/7 (fc, fd) and fe80::/10 (fe8..feb), as nibbles from the top.
    if at(2, "f") {
        if at(3, "c") || at(3, "d") {
            return true;
        }
        if at(3, "e") && ["8", "9", "a", "b"].iter().any(|d| at(4, d)) {
            return true;
        }
    }
    // ::1 only: 32 nibbles + ip6 + arpa, 31 zeros then a one, root end first.
    n == 34
        && name
            .iter()
            .rev()
            .enumerate()
            .skip(2)
            .all(|(i, l)| is(l, if i == 33 { "1" } else { "0" }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn p(zones: &[&str], name: &str) -> bool {
        PrivateNames::new(zones).is_private(&Name::from_str(name).unwrap())
    }

    fn d(name: &str) -> bool {
        p(&[], name)
    }

    fn local(zones: &[&str], name: &str, qtype: RecordType) -> bool {
        PrivateNames::new(zones).stays_local(&Name::from_str(name).unwrap(), qtype)
    }

    const ZERO31: &str = "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0";

    #[test]
    fn private_single_label() {
        assert!(d("myhost."));
        assert!(d("MyHost."));
        assert!(!d("."));
        assert!(!d("example.com."));
    }

    #[test]
    fn private_home_arpa_and_local() {
        assert!(d("home.arpa."));
        assert!(d("printer.home.arpa."));
        assert!(d("a.b.HOME.ARPA."));
        assert!(d("local."));
        assert!(d("nas.local."));
        assert!(d("arpa."), "single label");
        assert!(!d("x.arpa."));
        assert!(!d("home.example."));
        assert!(!d("local.example."));
    }

    #[test]
    fn private_v4_reverse_zones() {
        for n in [
            "10.in-addr.arpa.",
            "5.2.1.10.in-addr.arpa.",
            "16.172.in-addr.arpa.",
            "31.172.in-addr.arpa.",
            "9.9.20.172.in-addr.arpa.",
            "168.192.in-addr.arpa.",
            "1.1.168.192.IN-ADDR.ARPA.",
            "127.in-addr.arpa.",
            "1.0.0.127.in-addr.arpa.",
            "254.169.in-addr.arpa.",
            "1.2.254.169.in-addr.arpa.",
        ] {
            assert!(d(n), "{n}");
        }
        for n in [
            "in-addr.arpa.",
            "8.8.8.8.in-addr.arpa.",
            "11.in-addr.arpa.",
            "15.172.in-addr.arpa.",
            "32.172.in-addr.arpa.",
            "172.in-addr.arpa.",
            "016.172.in-addr.arpa.",
            "169.in-addr.arpa.",
            "1.169.in-addr.arpa.",
            "192.in-addr.arpa.",
            "1.1.169.192.in-addr.arpa.",
            "0.0.0.0.in-addr.arpa.",
        ] {
            assert!(!d(n), "{n}");
        }
    }

    #[test]
    fn private_v6_reverse_zones() {
        for n in [
            "c.f.ip6.arpa.",
            "d.f.ip6.arpa.",
            "1.0.0.0.d.f.ip6.arpa.",
            "8.e.f.ip6.arpa.",
            "9.e.f.ip6.arpa.",
            "A.e.f.ip6.arpa.",
            "b.e.f.ip6.arpa.",
            "5.5.b.e.f.ip6.arpa.",
        ] {
            assert!(d(n), "{n}");
        }
        for n in [
            "ip6.arpa.",
            "f.ip6.arpa.",
            "e.f.ip6.arpa.",
            "c.e.f.ip6.arpa.",
            "7.e.f.ip6.arpa.",
            "b.f.f.ip6.arpa.",
            "8.b.d.0.1.0.0.2.ip6.arpa.",
        ] {
            assert!(!d(n), "{n}");
        }
    }

    #[test]
    fn private_v6_loopback_is_exact() {
        assert!(d(&format!("1.{ZERO31}.ip6.arpa.")));
        assert!(!d(&format!("0.{ZERO31}.ip6.arpa.")));
        assert!(!d(&format!("2.{ZERO31}.ip6.arpa.")));
        // Only the exact name, not names below it or a shorter prefix.
        assert!(!d(&format!("0.1.{ZERO31}.ip6.arpa.")));
        assert!(!d(&format!("{ZERO31}.ip6.arpa.")));
    }

    #[test]
    fn private_configured_zones() {
        assert!(p(&["lan"], "lan."));
        assert!(p(&["lan"], "nas.lan."));
        assert!(p(&["lan"], "a.b.LAN."));
        assert!(!p(&["lan"], "example.lan.com."));
        assert!(!p(&["lan"], "nas.example."));
        assert!(p(&["Corp.Internal."], "x.corp.internal."));
        assert!(p(&["corp.internal"], "corp.internal."));
        assert!(!p(&["corp.internal"], "internal.example."));
        assert!(!p(&["corp.internal"], "x.internal."), "not under the zone");
        assert!(!p(&["lan"], "nas.lan2."));
        assert!(!p(&["a.lan"], "lan.example."));
    }

    #[test]
    fn private_root_zone_is_ignored() {
        let pn = PrivateNames::new(&["", "."]);
        assert!(!pn.is_private(&Name::root()));
        assert!(!pn.is_private(&Name::from_str("example.com.").unwrap()));
    }

    #[test]
    fn private_single_label_apex_dnssec_queries_are_forwarded() {
        // DS, DNSKEY, NS and SOA for a single label reach the TLD apexes, and
        // the label need not be a real TLD.
        for qtype in [
            RecordType::DS,
            RecordType::DNSKEY,
            RecordType::NS,
            RecordType::SOA,
        ] {
            for name in ["com.", "Printer."] {
                assert!(!local(&[], name, qtype), "{name}/{qtype}");
            }
        }
        // Every other type of a single label stays local.
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::MX,
            RecordType::TXT,
            RecordType::PTR,
            RecordType::ANY,
        ] {
            assert!(local(&[], "printer.", qtype), "{qtype}");
        }
    }

    #[test]
    fn private_apex_exception_is_single_label_only() {
        // Below a single label there is no exception, even inside a zone.
        assert!(local(&["lan"], "x.lan.", RecordType::DS));
        // A configured zone's own apex is a single label, and `private_zones`
        // is unchanged by the exception.
        assert!(local(&["lan"], "lan.", RecordType::DS));
        // Neither are the other private families: `home.arpa`, `local` and the
        // RFC 6303 reverse zones.
        assert!(local(&[], "printer.home.arpa.", RecordType::SOA));
        assert!(local(&[], "local.", RecordType::DNSKEY));
        assert!(local(&[], "5.2.1.10.in-addr.arpa.", RecordType::NS));
    }

    fn wire(labels: &[&[u8]]) -> Name {
        let mut n = Name::from_labels(labels.iter().map(|l| l.to_vec())).expect("wire-valid");
        n.set_fqdn(true);
        n
    }

    #[test]
    fn private_matches_wire_labels() {
        let pn = PrivateNames::new(&["lan", "corp.internal"]);
        let zero20: &[u8] = &[0; 20];
        assert!(pn.is_private(&wire(&[zero20, b"LAN"])));
        assert!(pn.is_private(&wire(&[&[0xff; 63], b"corp", b"internal"])));
        assert!(pn.is_private(&wire(&[zero20, b"1", b"168", b"192", b"in-addr", b"arpa"])));
        // A dotted label is one label: `nas.lan` under `example` is public,
        // `corp.internal` as one label is not the zone.
        assert!(!pn.is_private(&wire(&[b"nas.lan", b"example"])));
        assert!(!pn.is_private(&wire(&[b"x", b"corp.internal"])));
    }

    #[test]
    fn private_root_is_never_local() {
        // Zero labels: not private, so every query type is forwarded.
        for qtype in [
            RecordType::A,
            RecordType::DS,
            RecordType::DNSKEY,
            RecordType::NS,
            RecordType::SOA,
            RecordType::PTR,
        ] {
            assert!(!local(&["lan"], ".", qtype), "{qtype}");
        }
    }
}
