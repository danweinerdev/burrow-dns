//! Untyped mirror of the TOML file. Values stay strings so validation can
//! report every problem with its path.
//!
//! When adding a field, check the include merge in `sources.rs`: a new list
//! that should append across files goes in `APPEND`, a new table of whole
//! named definitions in `NAMED`, and a new file path in
//! `Config::resolve_paths` (lib.rs) and `Config::check_files` (files.rs).

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Root {
    #[serde(default)]
    pub server: Server,
    pub tls: Option<Tls>,
    #[serde(default)]
    pub cache: Cache,
    #[serde(default)]
    pub upstreams: BTreeMap<String, Group>,
    #[serde(default)]
    pub forward: Vec<Forward>,
    #[serde(default)]
    pub local: Local,
    #[serde(default)]
    pub blocking: Blocking,
    #[serde(default)]
    pub clients: Clients,
    #[serde(default)]
    pub export: Export,
    pub stats: Option<Stats>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub instance: Option<String>,
    pub listen_udp: Option<Vec<String>>,
    pub listen_tcp: Option<Vec<String>>,
    pub listen_dot: Option<Vec<String>>,
    pub listen_doh: Option<Vec<String>>,
    pub doh_path: Option<String>,
    pub allow_clients: Option<Vec<String>>,
    pub refusal_summary_capacity: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: String,
    pub key: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    pub capacity: Option<usize>,
    pub min_ttl: Option<u32>,
    pub max_ttl: Option<u32>,
    pub stale_window: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    #[serde(default)]
    pub servers: Vec<UpstreamServer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamServer {
    pub url: String,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub allow_plaintext: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub name: String,
    pub group: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Local {
    pub default_ttl: Option<u32>,
    pub private_zones: Option<Vec<String>>,
    #[serde(default)]
    pub records: Vec<Record>,
    /// `[local.hosts]`: name to an address or a list of addresses.
    #[serde(default)]
    pub hosts: BTreeMap<String, Value>,
    /// `[local.zone."<zone>"]`: zone to relative name to type/option table.
    #[serde(default)]
    pub zone: BTreeMap<String, BTreeMap<String, BTreeMap<String, ZoneItem>>>,
}

/// One key of a zone-block name table: a record type's value(s), or the
/// `ttl` / `ptr` options. Kept loose so validation can report the key's path.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum ZoneItem {
    Bool(bool),
    Int(i64),
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: Value,
    pub ttl: Option<u32>,
    pub ptr: Option<bool>,
}

/// A record `value`: one string or a list of strings.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Value {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Blocking {
    pub response: Option<String>,
    pub refresh: Option<String>,
    pub blocked_ttl: Option<u32>,
    /// Signed so a negative value reaches validation and is reported with its key.
    pub max_redirects: Option<i64>,
    #[serde(default)]
    pub lists: Vec<List>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Clients {
    #[serde(default)]
    pub names: BTreeMap<String, String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub elasticsearch: Option<Elasticsearch>,
    pub influxdb: Option<Influx>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Elasticsearch {
    pub url: String,
    #[serde(default)]
    pub allow_plaintext: bool,
    pub data_stream: Option<String>,
    pub queue: Option<usize>,
    pub batch_size: Option<usize>,
    pub batch_interval: Option<String>,
    pub api_key_file: Option<String>,
    pub username: Option<String>,
    pub password_file: Option<String>,
    pub ca: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Influx {
    pub url: String,
    #[serde(default)]
    pub allow_plaintext: bool,
    pub org: String,
    pub bucket: String,
    pub interval: Option<String>,
    pub token_file: String,
    pub ca: Option<String>,
    pub queue: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub listen: Option<String>,
}

/// A `blocking.lists` entry: a string, or `{ url, name?, allow_plaintext? }`.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum List {
    Plain(String),
    Table(ListTable),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTable {
    pub url: String,
    /// Display name; trimmed and validated in `validate`.
    pub name: Option<String>,
    #[serde(default)]
    pub allow_plaintext: bool,
}
