//! Owns the TOML schema, defaults, validation and `check` diagnostics.
//!
//! Parsing is two-phase: the file is deserialised into an untyped mirror
//! (`raw`), then converted into the typed [`Config`] with every problem
//! collected and reported together, each naming its TOML path.
//!
//! File references (cert, key, secrets, CA, local blocklists) are kept as
//! paths; their existence is checked only by [`Config::check_files`]. A
//! config loaded from a file has every relative one resolved against the
//! main file's directory; [`Config::from_toml_str`] has no file and keeps
//! them as written.

pub mod defaults;
mod files;
mod path;
mod raw;
mod sources;
mod tls_provider;
mod validate;

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use ipnet::IpNet;
pub use sources::{Location, Sources};
pub use tls_provider::tls_provider;
pub use url::Url;
pub use validate::TXT_CHUNK;

/// A URL for a warning, log or error line, without its secrets:
/// `scheme://host[:port]/path`, with any userinfo (user name, password) removed
/// and a query string or fragment replaced by `?…` or `#…`.
pub fn redacted_url(u: &Url) -> String {
    let mut out = String::from(u.scheme());
    out.push_str("://");
    if let Some(host) = u.host() {
        out.push_str(&host.to_string());
    }
    if let Some(port) = u.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(u.path());
    if u.query().is_some() {
        out.push_str("?…");
    }
    if u.fragment().is_some() {
        out.push_str("#…");
    }
    out
}

/// A redirect `Location` for a log or error line, without its secrets. An
/// absolute URL is redacted as [`redacted_url`], and a scheme-relative `//…`
/// is parsed against a dummy base first. Anything else keeps its path, with
/// any userinfo dropped and a query or fragment replaced by `?…` or `#…`.
pub fn redacted_location(loc: &str) -> String {
    let parsed = Url::parse(loc).ok().or_else(|| {
        if loc.starts_with("//") {
            Url::parse(&format!("https:{loc}")).ok()
        } else {
            None
        }
    });
    if let Some(u) = parsed {
        return redacted_url(&u);
    }
    let end = loc.find(['?', '#']).unwrap_or(loc.len());
    let before = &loc[..end];
    let tail = &loc[end..];
    let mut out = before.to_string();
    // Still unparseable: a scheme-relative reference keeps its authority, so
    // drop userinfo up to the last '@' before the path.
    if let Some(rest) = before.strip_prefix("//") {
        let slash = rest.find('/').unwrap_or(rest.len());
        if let Some(at) = rest[..slash].rfind('@') {
            out = format!("//{}", &rest[at + 1..]);
        }
    }
    if tail.starts_with('?') {
        out.push_str("?…");
    }
    if tail.contains('#') {
        out.push_str("#…");
    }
    out
}

/// True for an address outside the public internet: loopback, RFC 1918, ULA,
/// link-local or CGNAT `100.64.0.0/10` (the PRD's private set).
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || (u32::from(a) & 0xffc0_0000) == 0x6440_0000
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// True for an address a redirect chain that started at a public address may
/// not move to (PRD § Blocking, Refresh): everything [`is_private_ip`] calls
/// private, also when written as an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`),
/// plus `0.0.0.0/8`, the unspecified address `::` and the whole NAT64 prefix
/// `64:ff9b::/96`. Loopback `::1` is private already; the rest of `::/96`
/// (the deprecated IPv4-compatible forms) is not refused.
///
/// This is a *rejection* set, wider than the PRD's private set on purpose. It
/// never grants anything: the plaintext allowance and a chain's starting point
/// use [`is_private_ip`], so an address in this set but outside that one (say
/// `64:ff9b::808:808`) is treated as public there.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.octets()[0] == 0 || is_private_ip(ip),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_non_public_ip(v4.into());
            }
            let nat64 = a.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
            a.is_unspecified() || nat64 || is_private_ip(ip)
        }
    }
}

/// A single validation problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// TOML path, e.g. `local.records[2].value`. Empty for file-level errors.
    pub path: String,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

/// All problems found in a config; displays one per line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigErrors(pub Vec<ConfigError>);

impl ConfigErrors {
    pub fn iter(&self) -> impl Iterator<Item = &ConfigError> {
        self.0.iter()
    }
}

impl fmt::Display for ConfigErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{e}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigErrors {}

/// A validated configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub server: Server,
    pub tls: Option<Tls>,
    pub cache: Cache,
    /// Upstream groups by name; `default` is guaranteed to exist.
    pub upstreams: BTreeMap<String, UpstreamGroup>,
    pub forward: Vec<ForwardRule>,
    pub local: Local,
    pub blocking: Blocking,
    /// Optional client IP to display name map.
    pub client_names: BTreeMap<IpAddr, String>,
    pub export: Export,
    pub stats: Option<Stats>,
    /// `(group, address)` of each public `udp://` upstream allowed by `allow_plaintext`.
    pub plaintext_allowed: Vec<(String, SocketAddr)>,
    /// Each public `http://` blocklist URL allowed by `allow_plaintext`.
    pub plaintext_lists: Vec<Url>,
    /// `(exporter, url)` of each `http://` exporter allowed by `allow_plaintext`.
    pub plaintext_exporters: Vec<(String, Url)>,
}

impl Config {
    /// One warning line per public plaintext upstream, blocklist or exporter
    /// allowed by `allow_plaintext`.
    pub fn plaintext_warnings(&self) -> Vec<String> {
        let upstreams = self.plaintext_allowed.iter().map(|(group, addr)| {
            format!(
                "upstream group `{group}` sends DNS in plaintext to public resolver udp://{addr} (allow_plaintext = true)"
            )
        });
        let lists = self.plaintext_lists.iter().map(|u| {
            format!(
                "blocklist {} is fetched over plaintext http:// (allow_plaintext = true)",
                redacted_url(u)
            )
        });
        let exporters = self.plaintext_exporters.iter().map(|(kind, u)| {
            format!(
                "{kind} exporter {} is contacted over plaintext http:// (allow_plaintext = true)",
                redacted_url(u)
            )
        });
        upstreams.chain(lists).chain(exporters).collect()
    }

    /// Parse and validate TOML text. There is no file, so no `include` is
    /// followed, relative file paths are kept exactly as written (relative to
    /// whatever the caller later resolves them against), and a TOML error
    /// names its line and column in the message.
    pub fn from_toml_str(s: &str) -> Result<Config, ConfigErrors> {
        validate::build(s)
    }

    /// Read, parse and validate a file and the files it includes. Relative
    /// file paths resolve against the directory of `path` as given (no
    /// symlink is resolved). The errors carry TOML paths only; use
    /// [`Config::load_with_sources`] for their files and lines.
    pub fn load(path: &Path) -> Result<Config, ConfigErrors> {
        Config::load_with_sources(path).0
    }

    /// As [`Config::load`], also returning the files read and the located
    /// errors and warnings (see [`Sources::errors`]), on success or failure.
    pub fn load_with_sources(path: &Path) -> (Result<Config, ConfigErrors>, Sources) {
        sources::load(path)
    }

    /// Resolve every relative file path against `base` (PRD § Configuration
    /// and Operation, Relative paths). Covers each path field of `raw`: the
    /// TLS cert and key, exporter `*_file` secrets and `ca` bundles, and
    /// local blocklist files.
    pub(crate) fn resolve_paths(&mut self, base: &Path) {
        let fix = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        if let Some(tls) = &mut self.tls {
            fix(&mut tls.cert);
            fix(&mut tls.key);
        }
        if let Some(es) = &mut self.export.elasticsearch {
            match &mut es.auth {
                EsAuth::ApiKeyFile(f) => fix(f),
                EsAuth::Basic { password_file, .. } => fix(password_file),
            }
            if let Some(ca) = &mut es.ca {
                fix(ca);
            }
        }
        if let Some(inf) = &mut self.export.influxdb {
            fix(&mut inf.token_file);
            if let Some(ca) = &mut inf.ca {
                fix(ca);
            }
        }
        for l in &mut self.blocking.lists {
            if let ListSourceKind::File(f) = &mut l.kind {
                fix(f);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Server {
    pub instance: String,
    pub listen_udp: Vec<SocketAddr>,
    pub listen_tcp: Vec<SocketAddr>,
    pub listen_dot: Vec<SocketAddr>,
    pub listen_doh: Vec<SocketAddr>,
    pub doh_path: String,
    pub allow_clients: Vec<IpNet>,
    /// Most distinct client addresses a refusal summary counts per interval
    /// (PRD § Listeners, Refusal logging); within
    /// [`REFUSAL_SUMMARY_CAPACITY_RANGE`].
    pub refusal_summary_capacity: usize,
}

/// Allowed values of `server.refusal_summary_capacity` (PRD § Listeners,
/// Refusal logging).
pub const REFUSAL_SUMMARY_CAPACITY_RANGE: std::ops::RangeInclusive<usize> = 1..=65_536;

#[derive(Debug, Clone, PartialEq)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cache {
    pub capacity: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
    pub stale_window: Duration,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UpstreamGroup {
    pub servers: Vec<UpstreamServer>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UpstreamServer {
    pub url: UpstreamUrl,
    /// Bootstrap IPs; empty for `udp://`, non-empty otherwise.
    pub ips: Vec<IpAddr>,
}

/// A parsed upstream URL with default ports applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamUrl {
    Udp(SocketAddr),
    Tls {
        host: String,
        port: u16,
    },
    Https {
        host: String,
        port: u16,
        path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRule {
    /// Exact or `*.`-prefixed name in ASCII (IDNA) form, lowercased, no
    /// trailing dot.
    pub name: String,
    pub group: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Local {
    pub default_ttl: u32,
    /// Zones whose names are private (answered NXDOMAIN, never forwarded):
    /// ASCII (IDNA) form, lowercased, no trailing dot. Default `["lan"]`.
    pub private_zones: Vec<String>,
    pub records: Vec<LocalRecord>,
}

/// One local record. A config entry with a list `value` expands into one
/// `LocalRecord` per element (in order), each carrying the entry's `ttl`/`ptr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRecord {
    /// Exact or `*.`-prefixed name in ASCII (IDNA) form, lowercased, no
    /// trailing dot.
    pub name: String,
    pub data: RecordData,
    /// Per-record TTL override.
    pub ttl: Option<u32>,
    /// Generate the reverse PTR (A/AAAA only); default true.
    pub ptr: bool,
}

/// Record data. Name-valued fields (CNAME, PTR, the MX exchange and the SRV
/// target) are in ASCII (IDNA) form, lowercased, with no trailing dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Ptr(String),
    Txt(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockResponse {
    Null,
    Nxdomain,
}

/// A blocklist source: a URL or a local file, with the optional display
/// `name` from the config.
///
/// The display name is the configured `name`, or, without one, the URL redacted
/// (see [`ListSource::display_name`]) or the file path. It is what logs,
/// metrics and query events call the list, and it is unique among the
/// configured lists (`check` rejects duplicates). Because it never depends on
/// a URL's query or fragment, a rotated token does not rename the list. A file
/// list is displayed by its path as written, even after a load has resolved
/// the path it is read from against the main file's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSource {
    kind: ListSourceKind,
    name: Option<String>,
    /// A file list's path as written; [`ListSourceKind::File`] holds the path
    /// read, which a load resolves.
    written: Option<PathBuf>,
    /// The entry's `allow_plaintext`: every `http` hop of a download to a
    /// public address needs it.
    allow_plaintext: bool,
}

/// Where a blocklist's contents come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListSourceKind {
    /// Fetched over http:// or https://.
    Url(Url),
    /// Read from a local file.
    File(PathBuf),
}

impl ListSource {
    /// A list fetched from `url`.
    pub fn url(url: Url) -> Self {
        Self {
            kind: ListSourceKind::Url(url),
            name: None,
            written: None,
            allow_plaintext: false,
        }
    }

    /// A list read from a local file, displayed by `path` as given.
    pub fn file(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        Self {
            kind: ListSourceKind::File(path.clone()),
            name: None,
            written: Some(path),
            allow_plaintext: false,
        }
    }

    /// Attaches a display name (already validated and trimmed by `check`).
    pub fn with_name(mut self, name: Option<String>) -> Self {
        self.name = name;
        self
    }

    /// Sets the entry's `allow_plaintext` (validated by `check`: only an
    /// `http://` list may set it).
    pub fn with_allow_plaintext(mut self, allow: bool) -> Self {
        self.allow_plaintext = allow;
        self
    }

    /// The entry's `allow_plaintext`: whether a download may make an `http`
    /// hop to a public address. An `http` hop to a private address
    /// ([`is_private_ip`]) never needs it.
    pub fn allow_plaintext(&self) -> bool {
        self.allow_plaintext
    }

    /// The configured display name, if any.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Where the contents come from.
    pub fn kind(&self) -> &ListSourceKind {
        &self.kind
    }

    /// Takes the kind, dropping the name.
    pub fn into_kind(self) -> ListSourceKind {
        self.kind
    }

    /// The URL, when this is a URL list.
    pub fn as_url(&self) -> Option<&Url> {
        match &self.kind {
            ListSourceKind::Url(u) => Some(u),
            ListSourceKind::File(_) => None,
        }
    }

    /// The file, when this is a file list.
    pub fn as_file(&self) -> Option<&Path> {
        match &self.kind {
            ListSourceKind::File(p) => Some(p),
            ListSourceKind::Url(_) => None,
        }
    }

    /// The name shown in logs, metrics and query events: the configured `name`,
    /// or, without one, the URL as `scheme://host[:port]/path` with any query
    /// shown as `?…` and any fragment as `#…` (nothing derived from either is
    /// shown), or the file path as written in the config.
    pub fn display_name(&self) -> String {
        match (&self.kind, &self.name) {
            (_, Some(name)) => name.clone(),
            (ListSourceKind::Url(u), None) => redacted_url(u),
            (ListSourceKind::File(p), None) => {
                self.written.as_ref().unwrap_or(p).display().to_string()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Blocking {
    pub response: BlockResponse,
    pub refresh: Duration,
    /// TTL in seconds on blocked answers.
    pub blocked_ttl: u32,
    /// Redirects followed per list download (0 disables).
    pub max_redirects: u32,
    pub lists: Vec<ListSource>,
    /// Exact or `*.`-prefixed names in ASCII (IDNA) form, lowercased, no
    /// trailing dot.
    pub deny: Vec<String>,
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Export {
    pub elasticsearch: Option<Elasticsearch>,
    pub influxdb: Option<Influx>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EsAuth {
    ApiKeyFile(PathBuf),
    Basic {
        username: String,
        password_file: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Elasticsearch {
    pub url: Url,
    pub data_stream: String,
    pub queue: usize,
    pub batch_size: usize,
    pub batch_interval: Duration,
    pub auth: EsAuth,
    pub ca: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Influx {
    pub url: Url,
    pub org: String,
    pub bucket: String,
    pub interval: Duration,
    pub token_file: PathBuf,
    pub ca: Option<PathBuf>,
    pub queue: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    pub listen: SocketAddr,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod files_tests;

#[cfg(test)]
mod sources_tests;

#[cfg(test)]
mod review_fix_tests;

#[cfg(test)]
mod refusal_summary_tests;
