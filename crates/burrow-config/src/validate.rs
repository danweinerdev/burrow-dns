//! Conversion of the raw file into the typed [`Config`], collecting errors.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::path::join;
use crate::raw;
use crate::{
    BlockResponse, Blocking, Cache, Config, ConfigError, ConfigErrors, Elasticsearch, EsAuth,
    Export, ForwardRule, Influx, IpNet, ListSource, Local, LocalRecord, RecordData, Server, Stats,
    Tls, UpstreamGroup, UpstreamServer, UpstreamUrl, Url, defaults, is_private_ip,
};

/// Where the TOML paths of the config being validated were written, for the
/// rules that compare two definitions (PRD § Local Records, one record set;
/// § Forwarding and Upstreams, groups).
pub(crate) trait Origin {
    /// Index of the file `path` was set in; `None` when it is not known.
    fn file(&self, path: &str) -> Option<usize>;
    /// `path`'s location as a message names it: `file:line`, or, with no
    /// file, the path itself.
    fn at(&self, path: &str) -> String;
    /// Load order of `path` (file, then line), when known.
    fn order(&self, path: &str) -> Option<(usize, usize)>;
}

/// A config read from one text with no file ([`Config::from_toml_str`]).
pub(crate) struct NoFile;

impl Origin for NoFile {
    fn file(&self, _: &str) -> Option<usize> {
        Some(0)
    }

    fn at(&self, path: &str) -> String {
        path.to_owned()
    }

    fn order(&self, _: &str) -> Option<(usize, usize)> {
        None
    }
}

/// Collected errors, and non-fatal warnings (reported only when there are no errors).
struct Errs<'a> {
    errors: Vec<ConfigError>,
    warnings: Vec<ConfigError>,
    origin: &'a dyn Origin,
}

fn diag(path: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError {
        path: path.into(),
        message: message.into(),
    }
}

impl Errs<'_> {
    fn push(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.errors.push(diag(path, message));
    }

    fn warn(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.warnings.push(diag(path, message));
    }

    /// Run a parser; record its error under `path` and yield `None` on failure.
    fn check<T>(&mut self, path: impl Into<String>, r: Result<T, String>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(m) => {
                self.push(path, m);
                None
            }
        }
    }

    /// `"{what} is defined in both <a> and <b>"`, reported at whichever of
    /// the two comes later in load order (else at `b`).
    fn twice(&mut self, what: &str, a: &str, b: &str, why: &str) {
        let (first, second) = match (self.origin.order(a), self.origin.order(b)) {
            (Some(x), Some(y)) if y < x => (b, a),
            _ => (a, b),
        };
        let (at_first, at_second) = (self.origin.at(first), self.origin.at(second));
        // Two definitions on one line (an inline array, say) would name the
        // same place twice: name the two paths there instead.
        let message = if at_first == at_second {
            format!("{what} is defined twice at {at_first}, as {first} and {second}{why}")
        } else {
            format!("{what} is defined in both {at_first} and {at_second}{why}")
        };
        self.push(second, message);
    }
}

/// Parse and validate a text with no file ([`Config::from_toml_str`]): a TOML
/// error carries its line and column in the message.
pub fn build(text: &str) -> Result<Config, ConfigErrors> {
    build_with_warnings(text).map(|(cfg, _)| cfg)
}

/// Like [`build`], also returning the non-fatal warnings (for example a
/// zone-block record target without a dot).
pub(crate) fn build_with_warnings(text: &str) -> Result<(Config, Vec<ConfigError>), ConfigErrors> {
    let root: raw::Root = toml::from_str(text).map_err(|e| {
        let t = crate::sources::toml_error(text, &e);
        let message = match t.pos {
            Some((line, col)) => format!("{} (line {line}, column {col})", t.message),
            None => t.message,
        };
        ConfigErrors(vec![diag(t.path, message)])
    })?;
    convert_root(root, &NoFile)
}

/// Validate a parsed config whose paths were written where `origin` says.
pub(crate) fn convert_root(
    root: raw::Root,
    origin: &dyn Origin,
) -> Result<(Config, Vec<ConfigError>), ConfigErrors> {
    let mut errs = Errs {
        errors: Vec::new(),
        warnings: Vec::new(),
        origin,
    };
    let cfg = convert(root, &mut errs);
    if errs.errors.is_empty() {
        Ok((cfg, errs.warnings))
    } else {
        Err(ConfigErrors(errs.errors))
    }
}

fn convert(r: raw::Root, e: &mut Errs) -> Config {
    let server = server(r.server, r.tls.is_some(), e);
    let mut plaintext_allowed = Vec::new();
    let tls = r.tls.map(|t| Tls {
        cert: t.cert.into(),
        key: t.key.into(),
    });
    let cache = cache(r.cache, e);

    let mut upstreams = BTreeMap::new();
    for (name, g) in r.upstreams {
        let path = join("upstreams", &name);
        if g.servers.is_empty() {
            e.push(format!("{path}.servers"), "must list at least one server");
        }
        let servers = g
            .servers
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                let srv = upstream_server(s, &format!("{path}.servers[{i}]"), e)?;
                if let UpstreamUrl::Udp(addr) = srv.url
                    && s.allow_plaintext
                    && !is_private_ip(addr.ip())
                {
                    plaintext_allowed.push((name.clone(), addr));
                }
                Some(srv)
            })
            .collect();
        upstreams.insert(name, UpstreamGroup { servers });
    }
    if !upstreams.contains_key("default") {
        e.push(
            "upstreams.default",
            "the default upstream group must be defined",
        );
    }

    let mut forward = Vec::new();
    // Normalised rule name to the path of the rule that defined it first.
    let mut rules: HashMap<String, String> = HashMap::new();
    for (i, f) in r.forward.iter().enumerate() {
        let np = format!("forward[{i}].name");
        let name = e.check(&np, name(&f.name));
        if let Some(n) = &name {
            if let Some(first) = rules.get(n) {
                let what = format!("a forwarding rule for `{n}`");
                e.twice(&what, &first.clone(), &np, "");
            } else {
                rules.insert(n.clone(), np);
            }
        }
        if !upstreams.contains_key(&f.group) {
            e.push(
                format!("forward[{i}].group"),
                format!("unknown upstream group `{}`", f.group),
            );
        }
        if let Some(name) = name {
            forward.push(ForwardRule {
                name,
                group: f.group.clone(),
            });
        }
    }

    let local = local(r.local, e);
    let mut plaintext_lists = Vec::new();
    let blocking = blocking(r.blocking, &mut plaintext_lists, e);

    let mut plaintext_exporters = Vec::new();

    let mut client_names = BTreeMap::new();
    // Keys compare as parsed addresses: `::1` and `0::1` are one client.
    let mut client_at: HashMap<IpAddr, String> = HashMap::new();
    for (text, n) in r.clients.names {
        let p = join("clients.names", &text);
        let Some(ip) = e.check(
            &p,
            text.parse::<IpAddr>().map_err(|x| format!("bad IP: {x}")),
        ) else {
            continue;
        };
        if let Some(first) = client_at.get(&ip) {
            e.twice(&format!("a name for client `{ip}`"), &first.clone(), &p, "");
            continue;
        }
        client_at.insert(ip, p);
        client_names.insert(ip, n);
    }

    let export = Export {
        elasticsearch: r
            .export
            .elasticsearch
            .and_then(|x| elasticsearch(x, &mut plaintext_exporters, e)),
        influxdb: r
            .export
            .influxdb
            .and_then(|x| influx(x, &mut plaintext_exporters, e)),
    };

    let stats = r.stats.and_then(|s| {
        let listen = match s.listen {
            None => Some(defaults::stats_listen()),
            Some(l) => e.check("stats.listen", sock(&l)),
        };
        listen.map(|listen| Stats { listen })
    });

    Config {
        plaintext_allowed,
        plaintext_lists,
        plaintext_exporters,
        server,
        tls,
        cache,
        upstreams,
        forward,
        local,
        blocking,
        client_names,
        export,
        stats,
    }
}

fn sock(s: &str) -> Result<SocketAddr, String> {
    s.parse()
        .map_err(|x| format!("bad socket address `{s}`: {x}"))
}

fn socks(list: Option<Vec<String>>, def: &[&str], path: &str, e: &mut Errs) -> Vec<SocketAddr> {
    match list {
        None => def
            .iter()
            .map(|s| s.parse().expect("default address"))
            .collect(),
        Some(v) => v
            .iter()
            .enumerate()
            .filter_map(|(i, s)| e.check(format!("{path}[{i}]"), sock(s)))
            .collect(),
    }
}

/// Address of a configured listener, remembered with its key and index.
struct Listener {
    key: &'static str,
    index: usize,
    addr: SocketAddr,
}

fn listeners(key: &'static str, list: &Option<Vec<String>>, def: &[&str]) -> Vec<Listener> {
    match list {
        None => def
            .iter()
            .enumerate()
            .map(|(index, s)| Listener {
                key,
                index,
                addr: s.parse().expect("default address"),
            })
            .collect(),
        Some(v) => v
            .iter()
            .enumerate()
            .filter_map(|(index, s)| sock(s).ok().map(|addr| Listener { key, index, addr }))
            .collect(),
    }
}

/// Reject duplicates and overlaps within one protocol group. IPv6 sockets are
/// V6ONLY, so the unspecified address only covers its own family.
fn check_listen_overlap(proto: &str, group: &[Listener], e: &mut Errs) {
    for (j, b) in group.iter().enumerate() {
        for a in &group[..j] {
            if a.addr.port() != b.addr.port() || a.addr.is_ipv4() != b.addr.is_ipv4() {
                continue;
            }
            let what = if a.addr == b.addr {
                "duplicates"
            } else if a.addr.ip().is_unspecified() || b.addr.ip().is_unspecified() {
                "overlaps"
            } else {
                continue;
            };
            e.push(
                format!("{}[{}]", b.key, b.index),
                format!(
                    "listen address `{}` {what} `{}` at {}[{}] ({proto} listeners; \
                     listen_tcp, listen_dot and listen_doh all bind TCP sockets)",
                    b.addr, a.addr, a.key, a.index
                ),
            );
            break;
        }
    }
}

fn server(s: raw::Server, has_tls: bool, e: &mut Errs) -> Server {
    let udp: Vec<Listener> = listeners("server.listen_udp", &s.listen_udp, defaults::LISTEN_PLAIN);
    let mut tcp = listeners("server.listen_tcp", &s.listen_tcp, defaults::LISTEN_PLAIN);
    tcp.extend(listeners("server.listen_dot", &s.listen_dot, &[]));
    tcp.extend(listeners("server.listen_doh", &s.listen_doh, &[]));
    check_listen_overlap("UDP", &udp, e);
    check_listen_overlap("TCP", &tcp, e);
    let listen_udp = socks(s.listen_udp, defaults::LISTEN_PLAIN, "server.listen_udp", e);
    let listen_tcp = socks(s.listen_tcp, defaults::LISTEN_PLAIN, "server.listen_tcp", e);
    let listen_dot = socks(s.listen_dot, &[], "server.listen_dot", e);
    let listen_doh = socks(s.listen_doh, &[], "server.listen_doh", e);
    if !has_tls {
        if !listen_dot.is_empty() {
            e.push("server.listen_dot", "DoT listeners require a [tls] section");
        }
        if !listen_doh.is_empty() {
            e.push("server.listen_doh", "DoH listeners require a [tls] section");
        }
    }
    let doh_path = s.doh_path.unwrap_or_else(|| defaults::DOH_PATH.to_string());
    if !doh_path.starts_with('/') {
        e.push("server.doh_path", "must start with `/`");
    }
    let allow_clients = match s.allow_clients {
        None => defaults::ALLOW_CLIENTS
            .iter()
            .map(|c| c.parse().expect("default CIDR"))
            .collect(),
        Some(v) => v
            .iter()
            .enumerate()
            .filter_map(|(i, c)| {
                e.check(
                    format!("server.allow_clients[{i}]"),
                    c.parse::<IpNet>()
                        .map_err(|x| format!("bad CIDR `{c}`: {x}")),
                )
            })
            .collect(),
    };
    let refusal_summary_capacity = match s.refusal_summary_capacity {
        None => defaults::REFUSAL_SUMMARY_CAPACITY,
        Some(n) => {
            let range = crate::REFUSAL_SUMMARY_CAPACITY_RANGE;
            e.check(
                "server.refusal_summary_capacity",
                usize::try_from(n)
                    .ok()
                    .filter(|n| range.contains(n))
                    .ok_or_else(|| {
                        format!(
                            "{n} is out of range, expected {} to {}",
                            range.start(),
                            range.end()
                        )
                    }),
            )
            .unwrap_or(defaults::REFUSAL_SUMMARY_CAPACITY)
        }
    };
    Server {
        instance: s.instance.unwrap_or_else(|| defaults::INSTANCE.to_string()),
        listen_udp,
        listen_tcp,
        listen_dot,
        listen_doh,
        doh_path,
        allow_clients,
        refusal_summary_capacity,
    }
}

/// Parse a PRD duration (`ms`, `s`, `m`, `h`, `d`; terms summed, e.g. `1h30m`).
fn dur(s: &str) -> Result<Duration, String> {
    let bad = || {
        format!(
            "bad duration `{s}`: expected one or more <integer><unit> terms (units ms, s, m, h or d), optionally summed like \"1h30m\""
        )
    };
    if s.is_empty() {
        return Err(bad());
    }
    let mut rest = s;
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return Err(bad());
        }
        let n: u64 = rest[..digits].parse().map_err(|_| bad())?;
        rest = &rest[digits..];
        let term = if let Some(r) = rest.strip_prefix("ms") {
            rest = r;
            Duration::from_millis(n)
        } else if let Some(r) = rest.strip_prefix('s') {
            rest = r;
            Duration::from_secs(n)
        } else if let Some(r) = rest.strip_prefix('m') {
            rest = r;
            Duration::from_secs(n.checked_mul(60).ok_or_else(bad)?)
        } else if let Some(r) = rest.strip_prefix('h') {
            rest = r;
            Duration::from_secs(n.checked_mul(3_600).ok_or_else(bad)?)
        } else if let Some(r) = rest.strip_prefix('d') {
            rest = r;
            Duration::from_secs(n.checked_mul(86_400).ok_or_else(bad)?)
        } else {
            return Err(bad());
        };
        total = total.checked_add(term).ok_or_else(bad)?;
    }
    Ok(total)
}

fn positive_dur(s: &str) -> Result<Duration, String> {
    let d = dur(s)?;
    if d.is_zero() {
        Err("must be greater than zero".into())
    } else {
        Ok(d)
    }
}

fn cache(c: raw::Cache, e: &mut Errs) -> Cache {
    let capacity = c.capacity.unwrap_or(defaults::CACHE_CAPACITY);
    if capacity == 0 {
        e.push("cache.capacity", "must be greater than zero");
    }
    let min_ttl = c.min_ttl.unwrap_or(defaults::CACHE_MIN_TTL);
    let max_ttl = c.max_ttl.unwrap_or(defaults::CACHE_MAX_TTL);
    if min_ttl > max_ttl {
        e.push(
            "cache.min_ttl",
            format!("must not exceed max_ttl ({max_ttl})"),
        );
    }
    let stale_window = match c.stale_window {
        None => defaults::STALE_WINDOW,
        Some(s) => e.check("cache.stale_window", dur(&s)).unwrap_or_default(),
    };
    Cache {
        capacity,
        min_ttl,
        max_ttl,
        stale_window,
    }
}

/// Validate and normalise an exact or `*.`-wildcard name to its ASCII form:
/// IDNA (punycode) encoded, lowercased, no trailing dot.
fn name(s: &str) -> Result<String, String> {
    let n = s.trim_end_matches('.');
    let (prefix, body) = match n.strip_prefix("*.") {
        Some(rest) => ("*.", rest),
        None => ("", n),
    };
    let body = ascii_name(body).map_err(|m| {
        format!("invalid name `{s}`: {m} (only a leading `*.` wildcard is allowed)")
    })?;
    Ok(format!("{prefix}{body}"))
}

/// Convert a non-wildcard name to the ASCII form queries are matched in.
fn ascii_name(n: &str) -> Result<String, String> {
    let ascii = idna::domain_to_ascii(n).map_err(|_| "a label is not valid IDNA")?;
    let ascii = ascii.trim_end_matches('.');
    plain_name(ascii)?;
    Ok(ascii.to_owned())
}

/// Check that an ASCII name is one a DNS query can carry: labels of 1-63
/// letters, digits, `-` (not first) and `_`, 253 bytes at most.
fn plain_name(n: &str) -> Result<(), String> {
    if n.is_empty() {
        return Err("empty name".into());
    }
    if n.len() > 253 {
        return Err("longer than 253 bytes".into());
    }
    for label in n.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("labels must be 1-63 bytes".into());
        }
        let ok = label
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphanumeric() || b == b'_' || (b == b'-' && i > 0));
        if !ok {
            return Err("illegal character in label".into());
        }
    }
    Ok(())
}

fn target(s: &str) -> Result<String, String> {
    ascii_name(s.trim_end_matches('.')).map_err(|m| format!("invalid name `{s}`: {m}"))
}

fn upstream_server(s: &raw::UpstreamServer, path: &str, e: &mut Errs) -> Option<UpstreamServer> {
    let ips: Vec<IpAddr> = s
        .ips
        .iter()
        .enumerate()
        .filter_map(|(i, ip)| {
            e.check(
                format!("{path}.ips[{i}]"),
                ip.parse().map_err(|x| format!("bad IP `{ip}`: {x}")),
            )
        })
        .collect();
    let url = e.check(format!("{path}.url"), parse_upstream_url(&s.url))?;
    match url {
        UpstreamUrl::Udp(_) if !s.ips.is_empty() => {
            e.push(
                format!("{path}.ips"),
                "udp:// upstreams take an IP literal and no `ips`",
            );
        }
        UpstreamUrl::Tls { .. } | UpstreamUrl::Https { .. } if s.ips.is_empty() => {
            e.push(
                format!("{path}.ips"),
                "tls:// and https:// upstreams require bootstrap `ips`",
            );
        }
        _ => {}
    }
    match url {
        UpstreamUrl::Udp(addr) if !is_private_ip(addr.ip()) && !s.allow_plaintext => {
            e.push(
                format!("{path}.url"),
                format!(
                    "`udp://{addr}` is plaintext and its host is not a private IP literal; use tls://, a private IP, or set `allow_plaintext = true` on this server to allow it"
                ),
            );
        }
        UpstreamUrl::Tls { .. } | UpstreamUrl::Https { .. } if s.allow_plaintext => {
            e.push(
                format!("{path}.allow_plaintext"),
                "only applies to udp:// upstreams; remove it from tls:// and https:// servers",
            );
        }
        _ => {}
    }
    Some(UpstreamServer { url, ips })
}

/// `localhost`, case-insensitively and with at most one trailing dot. It counts
/// as loopback and is never looked up, so `udp://localhost` means
/// `127.0.0.1:53`. (Two or more trailing dots are a different name, as the
/// pipeline's resolver reads them too.)
fn is_localhost(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
}

/// Parse `udp://ip[:port]`, `tls://host[:port]`, `https://host[:port]/path`.
pub(crate) fn parse_upstream_url(s: &str) -> Result<UpstreamUrl, String> {
    let (scheme, rest) = s
        .split_once("://")
        .ok_or("expected udp://, tls:// or https://")?;
    match scheme {
        "udp" => {
            if let Ok(sa) = rest.parse::<SocketAddr>() {
                return Ok(UpstreamUrl::Udp(sa));
            }
            // `udp://localhost[:port]` counts as loopback and is never looked up.
            if let Some((host, port)) = rest.rsplit_once(':')
                && !host.contains(':')
                && is_localhost(host)
            {
                let port: u16 = port
                    .parse()
                    .map_err(|_| format!("bad port `{port}` in `udp://{rest}`"))?;
                return Ok(UpstreamUrl::Udp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port,
                )));
            }
            if is_localhost(rest) {
                return Ok(UpstreamUrl::Udp(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    53,
                )));
            }
            let ip_text = rest
                .strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .unwrap_or(rest);
            ip_text
                .parse::<IpAddr>()
                .map(|ip| UpstreamUrl::Udp(SocketAddr::new(ip, 53)))
                .map_err(|_| {
                    format!(
                        "udp:// needs an IP literal with an optional port, or `localhost` \
                         (which means 127.0.0.1), got `{rest}`"
                    )
                })
        }
        "tls" | "https" => {
            let u = Url::parse(&format!("https://{rest}")).map_err(|x| format!("bad URL: {x}"))?;
            if !u.username().is_empty() || u.password().is_some() {
                return Err("credentials are not allowed".into());
            }
            if u.query().is_some() || u.fragment().is_some() {
                return Err("query and fragment are not allowed".into());
            }
            let host = u.host_str().ok_or("missing host")?.to_string();
            if host.is_empty() {
                return Err("missing host".into());
            }
            if scheme == "tls" {
                if u.path() != "/" {
                    return Err("tls:// takes no path".into());
                }
                Ok(UpstreamUrl::Tls {
                    host,
                    port: u.port().unwrap_or(853),
                })
            } else {
                Ok(UpstreamUrl::Https {
                    host,
                    port: u.port().unwrap_or(443),
                    path: u.path().to_string(),
                })
            }
        }
        other => Err(format!(
            "unsupported scheme `{other}`, expected udp, tls or https"
        )),
    }
}

/// Where a name's records are defined (PRD § Local Records, one record set,
/// three forms). `[[local.records]]` entries of one file are one place, so
/// they combine; each `[local.hosts]` name and each `[local.zone]` entry is
/// a place of its own.
#[derive(Clone, PartialEq, Eq)]
enum Place {
    /// `[[local.records]]` of a file (index from [`Origin::file`]).
    Records(Option<usize>),
    /// A hosts name or zone entry, by its path.
    Def(String),
}

/// One `[[local.records]]` entry, or the equivalent expansion of a hosts
/// name or a zone-block type key. All three forms run through the same rules.
struct Entry {
    place: Place,
    /// Path for name, place and CNAME-conflict diagnostics.
    name_path: String,
    /// Normalised owner name, or `None` when already reported as invalid.
    name: Option<String>,
    kind: String,
    kind_path: String,
    values: Vec<String>,
    listed: bool,
    /// Path of the value (a list element appends `[j]`).
    value_path: String,
    ttl: Option<u32>,
    ptr: bool,
    /// Warn when a name in the value has no dot (zone blocks only).
    warn_dotless: bool,
}

fn record_entries(l: &raw::Local, e: &mut Errs) -> Vec<Entry> {
    l.records
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let p = format!("local.records[{i}]");
            let (values, listed) = match &r.value {
                raw::Value::One(s) => (vec![s.clone()], false),
                raw::Value::Many(v) => (v.clone(), true),
            };
            Entry {
                place: Place::Records(e.origin.file(&p)),
                name: e.check(format!("{p}.name"), name(&r.name)),
                name_path: format!("{p}.name"),
                kind: r.kind.clone(),
                kind_path: format!("{p}.type"),
                values,
                listed,
                value_path: format!("{p}.value"),
                ttl: r.ttl,
                ptr: r.ptr.unwrap_or(true),
                warn_dotless: false,
            }
        })
        .collect()
}

/// `[local.hosts]`: one A or AAAA entry per address, family inferred.
fn host_entries(l: &raw::Local, e: &mut Errs) -> Vec<Entry> {
    let mut out = Vec::new();
    for (host, v) in &l.hosts {
        let p = join("local.hosts", host);
        let nm = e.check(&p, name(host));
        let (addrs, listed) = match v {
            raw::Value::One(s) => (vec![s.as_str()], false),
            raw::Value::Many(v) => (v.iter().map(String::as_str).collect(), true),
        };
        if listed && addrs.is_empty() {
            e.push(&p, "address list must not be empty");
        }
        for (j, a) in addrs.iter().enumerate() {
            let path = if listed {
                format!("{p}[{j}]")
            } else {
                p.clone()
            };
            let Some(ip) = e.check(
                &path,
                a.parse::<IpAddr>()
                    .map_err(|_| format!("`{a}` is not an IP address")),
            ) else {
                continue;
            };
            out.push(Entry {
                place: Place::Def(p.clone()),
                name_path: p.clone(),
                name: nm.clone(),
                kind: if ip.is_ipv4() { "A" } else { "AAAA" }.into(),
                kind_path: path.clone(),
                values: vec![a.to_string()],
                listed: false,
                value_path: path,
                ttl: None,
                ptr: true,
                warn_dotless: false,
            });
        }
    }
    out
}

/// `[local.zone."<zone>"]`: names relative to the zone, each a table of
/// record type to value(s) plus optional `ttl` and `ptr`.
fn zone_entries(l: &raw::Local, e: &mut Errs) -> Vec<Entry> {
    let mut out = Vec::new();
    // Normalised zone name to the path of the block that defined it first.
    let mut zones: HashMap<String, String> = HashMap::new();
    for (zone, names) in &l.zone {
        let zp = join("local.zone", zone);
        let Some(zone_name) = e.check(&zp, target(zone)) else {
            continue;
        };
        if let Some(first) = zones.get(&zone_name) {
            e.twice(&format!("zone `{zone_name}`"), &first.clone(), &zp, "");
            continue;
        }
        zones.insert(zone_name.clone(), zp.clone());
        for (rel, table) in names {
            let p = join(&zp, rel);
            let full = if rel == "@" {
                zone_name.clone()
            } else {
                format!("{}.{zone_name}", rel.trim_end_matches('.'))
            };
            let nm = e.check(&p, name(&full));
            let (mut ttl, mut ptr) = (None, true);
            let mut types = Vec::new();
            for (k, item) in table {
                let kp = join(&p, k);
                match (k.as_str(), item) {
                    ("ttl", raw::ZoneItem::Int(n)) => {
                        ttl = e.check(
                            &kp,
                            u32::try_from(*n).map_err(|_| format!("{n} is out of range for a TTL")),
                        );
                    }
                    ("ttl", _) => e.push(&kp, "must be a whole number of seconds"),
                    ("ptr", raw::ZoneItem::Bool(b)) => ptr = *b,
                    ("ptr", _) => e.push(&kp, "must be true or false"),
                    (_, raw::ZoneItem::One(s)) => types.push((k, kp, vec![s.clone()], false)),
                    (_, raw::ZoneItem::Many(v)) => types.push((k, kp, v.clone(), true)),
                    _ => e.push(&kp, "expected a string or a list of strings"),
                }
            }
            for (k, kp, values, listed) in types {
                out.push(Entry {
                    place: Place::Def(p.clone()),
                    name_path: p.clone(),
                    name: nm.clone(),
                    kind: k.clone(),
                    kind_path: kp.clone(),
                    values,
                    listed,
                    value_path: kp,
                    ttl,
                    ptr,
                    warn_dotless: true,
                });
            }
        }
    }
    out
}

/// What is known about one owner name while its entries are read.
struct Owner {
    place: Place,
    /// Name path of the first entry, for the one-place error.
    at: String,
    /// Record values so far.
    count: usize,
    /// Type path of the first record and of the first CNAME, for RFC 1034 3.6.2.
    first: Option<String>,
    cname: Option<String>,
    /// The single CNAME target, so an identical repeat merges.
    cname_data: Option<RecordData>,
}

fn local(l: raw::Local, e: &mut Errs) -> Local {
    let mut records = Vec::new();
    let mut owners: HashMap<String, Owner> = HashMap::new();
    // Name paths already reported as a second place, so a hosts list or a
    // zone entry with several types is reported once.
    let mut misplaced: HashSet<String> = HashSet::new();
    let mut entries = record_entries(&l, e);
    entries.extend(host_entries(&l, e));
    entries.extend(zone_entries(&l, e));
    for r in entries {
        let values: Vec<&str> = r.values.iter().map(String::as_str).collect();
        if r.listed && values.is_empty() {
            e.push(&r.value_path, "value list must not be empty");
        }
        let mut datas = Vec::new();
        if is_known_type(&r.kind) {
            for (j, v) in values.iter().enumerate() {
                let path = if r.listed {
                    format!("{}[{j}]", r.value_path)
                } else {
                    r.value_path.clone()
                };
                let data = e.check(&path, record_data(&r.kind, v));
                if let Some(d) = &data
                    && r.warn_dotless
                    && let Some(t) = data_target(d)
                    && !t.contains('.')
                {
                    e.warn(
                        path,
                        format!(
                            "target `{t}` has no dot; names in values are absolute, \
                             did you mean a name inside the zone?"
                        ),
                    );
                }
                datas.extend(data);
            }
        } else {
            e.push(
                &r.kind_path,
                format!(
                    "unsupported record type `{}` (A, AAAA, CNAME, TXT, MX, SRV, PTR)",
                    r.kind
                ),
            );
        }
        let Some(name) = r.name.clone() else { continue };
        let o = owners.entry(name.clone()).or_insert_with(|| Owner {
            place: r.place.clone(),
            at: r.name_path.clone(),
            count: 0,
            first: None,
            cname: None,
            cname_data: None,
        });
        if o.place != r.place {
            if misplaced.insert(r.name_path.clone()) {
                let first = o.at.clone();
                e.twice(
                    &format!("`{name}`"),
                    &first,
                    &r.name_path,
                    "; a name gets its records from one form \
                     ([[local.records]], [local.hosts] or [local.zone]) in one file",
                );
            }
            continue;
        }
        let is_cname = r.kind.eq_ignore_ascii_case("CNAME");
        if is_cname && values.len() > 1 {
            e.push(
                &r.value_path,
                "a CNAME takes exactly one value (RFC 1034 section 3.6.2)",
            );
        }
        if is_cname
            && values.len() == 1
            && datas.len() == 1
            && o.cname_data.as_ref() == Some(&datas[0])
            && o.count == 1
        {
            // Exact duplicate of the owner's CNAME: merges into the first.
            continue;
        }
        if is_known_type(&r.kind) && !values.is_empty() {
            let clash = match (&o.cname, &o.first) {
                (Some(c), _) => Some((c.clone(), r.kind_path.clone())),
                (None, Some(f)) if is_cname => Some((r.kind_path.clone(), f.clone())),
                _ => None,
            };
            if let Some((c, other)) = clash {
                let message = format!(
                    "`{name}` has a CNAME and cannot hold any other record \
                     (RFC 1034 section 3.6.2): CNAME at {}, other record at {}",
                    e.origin.at(&c),
                    e.origin.at(&other)
                );
                e.push(&r.name_path, message);
            }
            o.count += values.len();
            o.first.get_or_insert_with(|| r.kind_path.clone());
            if is_cname && o.cname.is_none() {
                o.cname = Some(r.kind_path.clone());
                if values.len() == 1 && datas.len() == 1 && o.count == 1 {
                    o.cname_data = Some(datas[0].clone());
                }
            }
        }
        for data in datas {
            records.push(LocalRecord {
                name: name.clone(),
                data,
                ttl: r.ttl,
                ptr: r.ptr,
            });
        }
    }
    let private_zones = match &l.private_zones {
        Some(zones) => zones
            .iter()
            .enumerate()
            .filter_map(|(i, z)| e.check(format!("local.private_zones[{i}]"), target(z)))
            .collect(),
        None => defaults::PRIVATE_ZONES
            .iter()
            .map(|z| z.to_string())
            .collect(),
    };
    Local {
        default_ttl: l.default_ttl.unwrap_or(defaults::LOCAL_TTL),
        private_zones,
        records,
    }
}

/// The absolute name a record's value points at, if it has one.
fn data_target(d: &RecordData) -> Option<&str> {
    match d {
        RecordData::Cname(t) | RecordData::Ptr(t) => Some(t),
        RecordData::Mx { exchange, .. } => Some(exchange),
        RecordData::Srv { target, .. } => Some(target),
        _ => None,
    }
}

fn is_known_type(t: &str) -> bool {
    matches!(
        t.to_ascii_uppercase().as_str(),
        "A" | "AAAA" | "CNAME" | "PTR" | "TXT" | "MX" | "SRV"
    )
}

/// Bytes per TXT character-string; a value is sent split into strings of at
/// most this many bytes, each with a one-byte length prefix.
pub const TXT_CHUNK: usize = 255;
/// The largest record data of one record (RDLENGTH is 16 bits).
const MAX_RDATA: usize = 65_535;

/// A TXT value, if its record data fits in one record (PRD § Local Records ›
/// TXT size). A value of n UTF-8 bytes needs n + ⌈n/255⌉ bytes of record data,
/// or 1 when empty (a single empty string), so 65,279 bytes is the longest.
fn txt(v: &str) -> Result<String, String> {
    let n = v.len();
    let rdata = if n == 0 { 1 } else { n + n.div_ceil(TXT_CHUNK) };
    if rdata > MAX_RDATA {
        let max = MAX_RDATA - MAX_RDATA.div_ceil(TXT_CHUNK + 1);
        return Err(format!(
            "TXT value is {n} bytes; its record data would be {rdata} bytes, over the \
             {MAX_RDATA}-byte limit for one record (at most {max} bytes per value)"
        ));
    }
    Ok(v.to_string())
}

fn record_data(kind: &str, v: &str) -> Result<RecordData, String> {
    let num = |s: &str, what: &str| {
        s.parse::<u16>()
            .map_err(|_| format!("bad {what} `{s}` (expected 0-65535)"))
    };
    match kind.to_ascii_uppercase().as_str() {
        "A" => v
            .parse()
            .map(RecordData::A)
            .map_err(|_| format!("`{v}` is not an IPv4 address")),
        "AAAA" => v
            .parse()
            .map(RecordData::Aaaa)
            .map_err(|_| format!("`{v}` is not an IPv6 address")),
        "CNAME" => target(v).map(RecordData::Cname),
        "PTR" => target(v).map(RecordData::Ptr),
        "TXT" => txt(v).map(RecordData::Txt),
        "MX" => {
            let p: Vec<&str> = v.split_whitespace().collect();
            let [pref, ex] = p[..] else {
                return Err(format!("MX value must be \"preference name\", got `{v}`"));
            };
            Ok(RecordData::Mx {
                preference: num(pref, "preference")?,
                exchange: target(ex)?,
            })
        }
        "SRV" => {
            let p: Vec<&str> = v.split_whitespace().collect();
            let [pr, w, po, t] = p[..] else {
                return Err(format!(
                    "SRV value must be \"priority weight port target\", got `{v}`"
                ));
            };
            Ok(RecordData::Srv {
                priority: num(pr, "priority")?,
                weight: num(w, "weight")?,
                port: num(po, "port")?,
                target: target(t)?,
            })
        }
        other => Err(format!("unsupported record type `{other}`")),
    }
}

fn blocking(b: raw::Blocking, plaintext_lists: &mut Vec<Url>, e: &mut Errs) -> Blocking {
    let response = match b.response.as_deref() {
        None | Some("null") => BlockResponse::Null,
        Some("nxdomain") => BlockResponse::Nxdomain,
        Some(o) => {
            e.push(
                "blocking.response",
                format!("`{o}` is not one of \"null\", \"nxdomain\""),
            );
            BlockResponse::Null
        }
    };
    let refresh = match b.refresh {
        None => defaults::BLOCK_REFRESH,
        Some(s) => e
            .check("blocking.refresh", positive_dur(&s))
            .unwrap_or_default(),
    };
    let max_redirects = match b.max_redirects {
        None => defaults::BLOCK_MAX_REDIRECTS,
        Some(n) => e
            .check(
                "blocking.max_redirects",
                u32::try_from(n).map_err(|_| format!("{n} is out of range, expected 0 or more")),
            )
            .unwrap_or_default(),
    };
    // Display names must be unique: they key the per-list gauge, the block source of a query event
    // and a list's kept previous names. A duplicate also catches a list configured twice.
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let lists: Vec<ListSource> = b
        .lists
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            let path = format!("blocking.lists[{i}]");
            let (s, allow, table, name) = match l {
                raw::List::Plain(s) => (s.as_str(), false, false, None),
                raw::List::Table(t) => (t.url.as_str(), t.allow_plaintext, true, t.name.as_deref()),
            };
            let src = e.check(&path, list_source(s, allow, table))?;
            let name = match name {
                None => None,
                Some(n) => Some(e.check(format!("{path}.name"), list_name(n))?),
            };
            let src = src.with_name(name);
            if let Some(u) = src.as_url()
                && allow
            {
                plaintext_lists.push(u.clone());
            }
            let display = src.display_name();
            if let Some(first) = seen.get(&display).cloned() {
                e.twice(
                    &format!("list display name `{display}`"),
                    &first,
                    &path,
                    "; give one of the lists a `name`",
                );
                return None;
            }
            seen.insert(display, path);
            Some(src)
        })
        .collect();
    let names = |v: &[String], key: &str, e: &mut Errs| -> Vec<String> {
        v.iter()
            .enumerate()
            .filter_map(|(i, n)| e.check(format!("blocking.{key}[{i}]"), name(n)))
            .collect()
    };
    Blocking {
        response,
        refresh,
        blocked_ttl: b.blocked_ttl.unwrap_or(defaults::BLOCKED_TTL),
        max_redirects,
        lists,
        deny: names(&b.deny, "deny", e),
        allow: names(&b.allow, "allow", e),
    }
}

/// True when a URL's host is a private IP literal (RFC 1918, ULA, loopback,
/// link-local or CGNAT) or `localhost`. Any other host name is never assumed
/// private.
fn private_host(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(a)) => is_private_ip(a.into()),
        Some(url::Host::Ipv6(a)) => is_private_ip(a.into()),
        Some(url::Host::Domain(h)) => is_localhost(h),
        None => false,
    }
}

/// The longest display `name` `check` accepts. Names are log fields and metric
/// labels, so they stay short enough to read in one line.
pub(crate) const LIST_NAME_MAX: usize = 64;

/// A list's display `name`: trimmed, non-empty, at most [`LIST_NAME_MAX`]
/// characters and no control characters. Returns the trimmed name.
fn list_name(s: &str) -> Result<String, String> {
    let name = s.trim();
    if name.is_empty() {
        return Err("must not be empty".into());
    }
    if name.chars().any(char::is_control) {
        return Err("must not contain control characters".into());
    }
    if name.chars().count() > LIST_NAME_MAX {
        return Err(format!("is longer than {LIST_NAME_MAX} characters"));
    }
    Ok(name.to_owned())
}

fn list_source(s: &str, allow_plaintext: bool, table: bool) -> Result<ListSource, String> {
    if s.is_empty() {
        return Err("empty list source".into());
    }
    if table && !s.contains("://") {
        return Err("the table form takes a URL; write a file path as a plain string".into());
    }
    if s.contains("://") {
        let u = Url::parse(s).map_err(|x| format!("bad URL: {x}"))?;
        if !matches!(u.scheme(), "http" | "https") {
            return Err(format!(
                "unsupported scheme `{}`, expected http or https",
                u.scheme()
            ));
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(format!(
                "`{}` must not carry a user name or password; use a query token instead",
                crate::redacted_url(&u)
            ));
        }
        if u.scheme() == "https" && allow_plaintext {
            return Err("`allow_plaintext` only applies to http:// lists; remove it".into());
        }
        if u.scheme() == "http" && !private_host(&u) && !allow_plaintext {
            return Err(format!(
                "`{}` is plaintext and its host is not a private IP literal; use https://, a private IP, or set `allow_plaintext = true`",
                crate::redacted_url(&u)
            ));
        }
        Ok(ListSource::url(u).with_allow_plaintext(allow_plaintext))
    } else {
        Ok(ListSource::file(s))
    }
}

fn http_url(s: &str) -> Result<Url, String> {
    let u = Url::parse(s).map_err(|x| format!("bad URL: {x}"))?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(format!(
            "`{}` must be an http:// or https:// URL",
            crate::redacted_url(&u)
        ));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(format!(
            "`{}` must not carry a user name or password; use the exporter's auth settings instead",
            crate::redacted_url(&u)
        ));
    }
    Ok(u)
}

fn nonzero(v: Option<usize>, def: usize, path: &str, e: &mut Errs) -> usize {
    let v = v.unwrap_or(def);
    if v == 0 {
        e.push(path, "must be greater than zero");
    }
    v
}

/// Validate an exporter URL against the plaintext policy (PRD § Telemetry,
/// Exporter transport): `https://` is required unless the host is a private IP
/// literal (or `localhost`) or the exporter sets `allow_plaintext = true`. An
/// allowed plaintext exporter is recorded in `plaintext` for the start/reload
/// warning.
fn exporter_url(
    s: &str,
    allow_plaintext: bool,
    kind: &str,
    path: &str,
    plaintext: &mut Vec<(String, Url)>,
    e: &mut Errs,
) -> Option<Url> {
    let url = e.check(format!("{path}.url"), http_url(s))?;
    if url.scheme() == "https" {
        if allow_plaintext {
            e.push(
                format!("{path}.allow_plaintext"),
                "only applies to http:// exporters; remove it",
            );
        }
    } else if !private_host(&url) && !allow_plaintext {
        e.push(
            format!("{path}.url"),
            format!(
                "`{}` is plaintext and its host is not a private IP literal; use https://, a private IP, or set `allow_plaintext = true`",
                crate::redacted_url(&url)
            ),
        );
    } else if allow_plaintext {
        plaintext.push((kind.to_string(), url.clone()));
    }
    Some(url)
}

/// Largest bulk batch; keeps requests and replies well inside the exporter's size limits.
const ES_MAX_BATCH_SIZE: usize = 10_000;

fn elasticsearch(
    x: raw::Elasticsearch,
    plaintext: &mut Vec<(String, Url)>,
    e: &mut Errs,
) -> Option<Elasticsearch> {
    let p = "export.elasticsearch";
    let url = exporter_url(&x.url, x.allow_plaintext, "elasticsearch", p, plaintext, e);
    let queue = nonzero(x.queue, defaults::ES_QUEUE, &format!("{p}.queue"), e);
    let batch_size = nonzero(
        x.batch_size,
        defaults::ES_BATCH_SIZE,
        &format!("{p}.batch_size"),
        e,
    );
    if batch_size > ES_MAX_BATCH_SIZE {
        e.push(
            format!("{p}.batch_size"),
            format!("must be at most {ES_MAX_BATCH_SIZE}"),
        );
    }
    let batch_interval = match &x.batch_interval {
        None => defaults::ES_BATCH_INTERVAL,
        Some(s) => e
            .check(format!("{p}.batch_interval"), positive_dur(s))
            .unwrap_or_default(),
    };
    let auth = match (x.api_key_file, x.username, x.password_file) {
        (Some(k), None, None) => Some(EsAuth::ApiKeyFile(k.into())),
        (None, Some(username), Some(pw)) => Some(EsAuth::Basic {
            username,
            password_file: pw.into(),
        }),
        (None, Some(_), None) => {
            e.push(
                format!("{p}.password_file"),
                "required when `username` is set",
            );
            None
        }
        (None, None, Some(_)) => {
            e.push(
                format!("{p}.username"),
                "required when `password_file` is set",
            );
            None
        }
        (None, None, None) => {
            e.push(
                p,
                "needs exactly one auth method: `api_key_file` or `username` + `password_file`",
            );
            None
        }
        _ => {
            e.push(p, "`api_key_file` and `username`/`password_file` are mutually exclusive; use exactly one auth method");
            None
        }
    };
    Some(Elasticsearch {
        url: url?,
        data_stream: x
            .data_stream
            .unwrap_or_else(|| defaults::ES_DATA_STREAM.to_string()),
        queue,
        batch_size,
        batch_interval,
        auth: auth?,
        ca: x.ca.map(PathBuf::from),
    })
}

fn influx(x: raw::Influx, plaintext: &mut Vec<(String, Url)>, e: &mut Errs) -> Option<Influx> {
    let p = "export.influxdb";
    let url = exporter_url(&x.url, x.allow_plaintext, "influxdb", p, plaintext, e);
    let interval = match &x.interval {
        None => defaults::INFLUX_INTERVAL,
        Some(s) => e
            .check(format!("{p}.interval"), positive_dur(s))
            .unwrap_or_default(),
    };
    let queue = nonzero(x.queue, defaults::INFLUX_QUEUE, &format!("{p}.queue"), e);
    Some(Influx {
        url: url?,
        org: x.org,
        bucket: x.bucket,
        interval,
        token_file: x.token_file.into(),
        ca: x.ca.map(PathBuf::from),
        queue,
    })
}
