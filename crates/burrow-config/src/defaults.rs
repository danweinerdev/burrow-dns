//! Every default value in one place. Values stated by the PRD are marked `PRD`;
//! the rest are chosen here and are open to the user's decision.

use std::net::SocketAddr;
use std::time::Duration;

/// PRD § Listeners: client ACL default.
pub const ALLOW_CLIENTS: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
];
/// PRD § Listeners: DoH path.
pub const DOH_PATH: &str = "/dns-query";
/// PRD § Listeners: distinct addresses a refusal summary counts per interval.
pub const REFUSAL_SUMMARY_CAPACITY: usize = 4096;
/// PRD § Cache: capacity.
pub const CACHE_CAPACITY: usize = 100_000;
/// PRD § Cache: serve-stale window (1 day).
pub const STALE_WINDOW: Duration = Duration::from_secs(86_400);
/// PRD § Local Records: default TTL in seconds.
pub const LOCAL_TTL: u32 = 300;
/// PRD § Forwarding and Upstreams: default `local.private_zones`.
pub const PRIVATE_ZONES: &[&str] = &["lan"];
/// PRD § Telemetry: Elasticsearch data stream.
pub const ES_DATA_STREAM: &str = "logs-burrowdns-default";
/// PRD § Telemetry: Influx write interval.
pub const INFLUX_INTERVAL: Duration = Duration::from_secs(10);

// ---- Not stated by the PRD (chosen here) ----

/// Instance name used when `server.instance` is omitted.
pub const INSTANCE: &str = "burrowdns";
/// Default UDP and TCP listen addresses (IPv4 and IPv6 on port 53).
pub const LISTEN_PLAIN: &[&str] = &["0.0.0.0:53", "[::]:53"];
/// Cache `min_ttl` in seconds (PRD example shows 30).
pub const CACHE_MIN_TTL: u32 = 30;
/// Cache `max_ttl` in seconds (PRD example shows 86400).
pub const CACHE_MAX_TTL: u32 = 86_400;
/// TTL in seconds on blocked answers ("short, configurable").
pub const BLOCKED_TTL: u32 = 10;
/// Blocklist refresh interval (PRD example shows 24h).
pub const BLOCK_REFRESH: Duration = Duration::from_secs(86_400);
/// Redirects followed per blocklist download.
pub const BLOCK_MAX_REDIRECTS: u32 = 3;
/// Elasticsearch queue capacity (PRD example shows 50000).
pub const ES_QUEUE: usize = 50_000;
/// Elasticsearch bulk batch size in events.
pub const ES_BATCH_SIZE: usize = 1_000;
/// Elasticsearch bulk flush interval.
pub const ES_BATCH_INTERVAL: Duration = Duration::from_secs(5);
/// Influx queue capacity in write batches.
pub const INFLUX_QUEUE: usize = 1_000;
/// Stats endpoint address when `[stats]` is present without `listen`.
pub fn stats_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9153))
}
