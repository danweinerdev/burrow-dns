---
title: Burrow
summary: Forwarding, caching DNS server for a home LAN (UDP/TCP 53, DoT, DoH) with config-defined local records, wildcard conditional forwarding, Pi-hole-style blocklists, and stats exported to Elasticsearch and InfluxDB.
status: active
tags: [dns, doh, dot, rust, tokio, blocklist, metrics, elasticsearch, influxdb]
code:
  - Cargo.toml
  - crates
parent: null
children: []
related: []
updated: 2026-12-05
---

# Burrow

## Overview

Burrow is the DNS server for a home LAN. LAN clients query it over plain DNS (UDP/TCP 53), DNS-over-TLS (853) or DNS-over-HTTPS. It answers from config where it can, blocks ad/tracker domains Pi-hole-style, and forwards everything else to upstream resolvers over UDP, DoT or DoH, caching the results. It is privacy-first: DNS that leaves the LAN is encrypted (DoT or DoH). Plaintext DNS goes only to private-network resolvers, such as the LAN router for local zones.

Every query is recorded as one event. Events feed in-memory counters, a per-query log shipped to Elasticsearch, and periodic aggregates written to InfluxDB. The server keeps no local state on disk: stats live in memory and leave the process through the exporters and a read-only stats endpoint.

The two exporters have distinct jobs:
- **InfluxDB + Grafana are the operational dashboards:** query rates, cache hit ratio, block rate, upstream latency and health, and exporter drops.
- **Elasticsearch is for hostname visibility:** Kibana aggregations answer which names are looked up, by which clients, which are blocked, and what a device did at a given time.

Per-name and per-client breakdowns therefore live only in Elasticsearch.

It runs as a systemd service on two small, independent VMs (2 vCPU, 2 GB RAM each). Clients are given both instances as their DNS servers; each instance is fully self-sufficient.

### Non-Goals

- **Recursive resolution.** It is forward-only; it never walks the DNS tree from the roots.
- **DNSSEC validation.** DO/AD/CD bits pass through between client and upstream; nothing is validated locally.
- **Web UI / admin panel.** The only HTTP surface besides DoH is the read-only stats endpoint.
- **DHCP**, and **config or state sync between instances.** Keeping the two instances' config identical is the deployment's job.
- **Local persistence.** No database, query history, or on-disk queues; a restart resets counters and the cache.

## How It Works

```mermaid
flowchart LR
  subgraph Listeners
    U[UDP 53] & T[TCP 53] & D[DoT 853] & H[DoH HTTPS]
  end
  Listeners --> P[Query pipeline]
  P --> L{Local record?}
  L -- yes --> A[Answer from config]
  L -- no --> W{Allowlisted?}
  W -- no --> B{Blocklisted?}
  B -- yes --> BA[Blocked answer]
  W -- yes --> C
  B -- no --> C{Cache}
  C -- hit --> CA[Cached answer]
  C -- miss --> F[Forwarding rule<br/>most specific match<br/>else private-name NXDOMAIN<br/>else default group]
  F --> UP[Upstream group<br/>fastest healthy<br/>udp:// tls:// https://]
  UP --> C
  P -- one event per query --> E[Telemetry]
  E --> M[In-memory counters]
  E --> ES[Elasticsearch<br/>per-query docs]
  M --> IF[InfluxDB<br/>aggregates every N s]
  M --> SE[Stats endpoint<br/>Prometheus / JSON]
```

1. A listener receives a query and hands it to the pipeline with the client address and transport.
2. The pipeline evaluates, in order, the first match winning: **local records → allowlist → blocklist/deny rules → cache → forwarding rules → private names → default upstreams**. Within each rule kind the **most specific name match wins**, independent of file order.
3. Forwarded queries go to the selected upstream group; the answer is cached and returned.
4. When the pipeline finishes, it emits one query event (non-blocking) to telemetry.
5. On SIGHUP the config is re-read; if valid, rules, records, blocklist sources and upstreams swap atomically with no dropped queries.

## Layout

A Cargo workspace. Each crate is testable on its own; only `apps/burrowdns` wires them together.

| Component | Location | Owns |
|---|---|---|
| Config | `crates/burrow-config` | TOML schema, defaults, validation, `check` diagnostics |
| Build profiles | `Cargo.toml` | Three profiles. `dev` (also used by tests) carries basic debug info: line tables only for workspace crates and none for dependencies. `release` is Cargo's optimised build with line tables, for local testing and profiling; it is not what ships. `shipping` is the deployed binary: it inherits `release`, adds fat LTO and `codegen-units = 1`, sets `debug = false` and `strip = "debuginfo"` (no DWARF; the symbol table stays so panic backtraces keep function names), and panics unwind. The README's build and install steps and the § Performance targets use `shipping`. |

The seam between `burrow-rules`/`burrow-cache` (pure, synchronous data structures) and `burrow-server`/`burrow-upstream` (async I/O) is deliberate: matching, blocking and caching are unit-tested without sockets.

DNS wire format (parsing, serialisation, record types, EDNS) comes from `hickory-proto`. Listeners, the query pipeline, upstream clients, health tracking and caching are this project's own code. Hickory's server and resolver crates are not used, so pipeline order, upstream selection and serve-stale stay under this project's control.

## Features

### Configuration and Operation

- **Format:** one main TOML file (see Interfaces), optionally split with includes. A top-level `include = ["conf.d/*.toml"]` in the main file lists paths or globs relative to the main file's directory. They are loaded after the main file, pattern by pattern, with each glob's matches in sorted order. A file matched twice is loaded once. Only the main file may `include`, and the main file is never loaded twice. Relative paths resolve against the main file's directory as written, without resolving symlinks; a file reached twice, by any path or symlink, is loaded once. Durations are an integer followed by `ms`, `s`, `m`, `h` or `d`, optionally summed (`"1h30m"`); anything else is a `check` error. A glob that matches no files is allowed, but `check` and the logs (at start and on reload) warn about it. Globs skip dot-files and dot-directories. A literal path is never filtered, but it must exist and be a regular file. A glob match that can't be read or stat'ed, such as a dangling symlink or a permission error, is an error.
  - **Merging:** tables merge across files. `[[local.records]]`, `[[forward]]`, `blocking.lists`, `blocking.deny` and `blocking.allow` append. Any other value set in two files is an error naming both files and lines, and so is a `[local.hosts]` name or a `[local.zone]` name defined in two files. Names are compared case-insensitively, with any trailing dot ignored; `[clients.names]` keys are compared as parsed IP addresses.
  - **Relative paths:** every relative file path in any file (blocklist files, TLS cert and key, `ca`, `*_file` secrets) resolves against the main file's directory, the same base as `include`.
  - SIGHUP re-expands the globs and re-reads every file; any invalid file keeps the running config. `check` validates them all, names the file and line in each diagnostic, and lists the files it loaded, even when it fails. A required key missing from every file is reported against the main file, with no line. Errors are reported in phases: problems loading or merging files hide later validation errors until they are fixed.
- **Check:** `burrowdns check --config <file>` validates without starting and exits non-zero with diagnostics on error. Besides structure and meaning, it verifies that every referenced file exists and is readable by the running user: the TLS cert and key (which must also parse as a matching pair), `*_file` secrets, `ca` bundles and local blocklist files. `--no-files` skips the file checks, for validating a config away from its host. It also rejects a listen address that appears twice, or that overlaps another listener of the same protocol: UDP is one protocol, while `listen_tcp`, `listen_dot` and `listen_doh` all bind TCP and count as one protocol (e.g. `0.0.0.0:53` and `192.168.1.2:53` on UDP, or the same address on `listen_tcp` and `listen_dot`).

## Interfaces

### Configuration (illustrative)

```toml
include = ["conf.d/*.toml"]   # optional; see Configuration and Operation › Format

[server]
instance = "dns-a"
listen_udp = ["0.0.0.0:53", "[::]:53"]
listen_tcp = ["0.0.0.0:53", "[::]:53"]
listen_dot = ["0.0.0.0:853"]
listen_doh = ["0.0.0.0:443"]
doh_path = "/dns-query"
allow_clients = ["192.168.0.0/16", "fc00::/7", "127.0.0.0/8", "::1/128"]

[tls]
cert = "/etc/burrowdns/tls/fullchain.pem"
key  = "/etc/burrowdns/tls/privkey.pem"

[cache]
capacity = 100000
min_ttl = 30
max_ttl = 86400
stale_window = "1d"

[upstreams.default]
servers = [
  { url = "https://cloudflare-dns.com/dns-query", ips = ["1.1.1.1", "1.0.0.1"] },
  { url = "tls://dns.quad9.net", ips = ["9.9.9.9", "149.112.112.112"] },
]

[upstreams.router]
servers = [{ url = "udp://192.168.1.1" }]

[[forward]]
name = "*.iot.lan"
group = "router"

[local]
default_ttl = 300
private_zones = ["lan"]

[local.hosts]
"printer.lan" = ["192.168.1.20", "fd00::20"]

[local.zone."lab.lan"]
web = { A = "192.168.1.30", TXT = "v=1" }
"*.dev" = { CNAME = "web.lab.lan" }

[[local.records]]
name = "nas.lan"
type = "A"
value = "192.168.1.10"

[[local.records]]
name = "*.dev.lan"
type = "A"
value = "192.168.1.50"
ptr = false

[[local.records]]
name = "nas.lan"
type = "A"
value = ["192.168.1.10", "192.168.1.11"]

[[local.records]]
name = "nas.lan"
type = "TXT"
value = ["v=spf1 -all", "owner=homelab"]

[blocking]
response = "null"          # "null" | "nxdomain"
blocked_ttl = 10
refresh = "24h"
lists = ["https://example.org/hosts.txt", "/etc/burrowdns/lists/custom.txt"]
deny  = ["*.doubleclick.net"]
allow = ["s.youtube.com"]

[clients.names]
"192.168.1.20" = "kitchen-tv"

[export.elasticsearch]
url = "https://es.lan:9200"
data_stream = "logs-burrowdns-default"
queue = 50000
api_key_file = "/etc/burrowdns/secrets/es.key"
ca = "/etc/burrowdns/tls/lan-ca.pem"

[export.influxdb]
url = "https://influx.lan:8086"
org = "home"
bucket = "dns"
interval = "10s"
token_file = "/etc/burrowdns/secrets/influx.token"
ca = "/etc/burrowdns/tls/lan-ca.pem"

[stats]
listen = "127.0.0.1:9153"
```

#### Defaults and constraints

| Key | Default | Constraint |
|---|---|---|
| `server.instance` | `"burrowdns"` | |
| `server.listen_udp` / `listen_tcp` | `["0.0.0.0:53", "[::]:53"]` | |
| `server.listen_dot` / `listen_doh` | none (disabled) | require `[tls]` |
| `server.doh_path` | `/dns-query` | starts with `/` |
| `server.allow_clients` | loopback, RFC 1918, ULA, link-local `fe80::/10` (see Listeners) | valid CIDRs |
| `cache.capacity` | 100000 | > 0 |
| `cache.min_ttl` / `max_ttl` | 30 s / 86400 s (integer seconds) | `min_ttl` ≤ `max_ttl` |
| `cache.stale_window` | `1d` | |
| `local.default_ttl` | 300 s | |
| `blocking.response` | `null` | `null` or `nxdomain` |
| `blocking.blocked_ttl` | 10 s | |
| `blocking.refresh` | `24h` | > 0 |
| `blocking.max_redirects` | 3 | ≥ 0 (0 disables redirects) |
| `export.elasticsearch.data_stream` | `logs-burrowdns-default` | |
| `export.elasticsearch.queue` / `batch_size` / `batch_interval` | 50000 events / 1000 / `5s` | > 0 |
| `export.influxdb.interval` | `10s` | > 0 |
| `export.influxdb.queue` | 1000 write batches | > 0 |
| `stats.listen` | `127.0.0.1:9153` (when `[stats]` is present) | |

Unknown keys are an error. A `blocking.lists` entry containing `://` must be an http(s) URL; anything else is a file path. `[clients.names]` keys are single IPs.

