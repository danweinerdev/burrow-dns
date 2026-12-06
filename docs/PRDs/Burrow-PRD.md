---
title: Burrow
summary: Forwarding, caching DNS server for a home LAN (UDP/TCP 53, DoT, DoH) with config-defined local records, wildcard conditional forwarding, Pi-hole-style blocklists, and stats exported to Elasticsearch and InfluxDB.
status: active
tags: [dns, doh, dot, rust, tokio, blocklist, metrics, elasticsearch, influxdb]
code:
  - Cargo.toml
  - crates
  - apps/burrowdns
  - deploy
  - apps/burrow-bench
  - README.md
  - .github/workflows
  - .github/dependabot.yml
  - tools/opencode/Containerfile
  - .containerignore
  - .opencode-sandbox.json
  - tools/claude
  - claude-container.sh
  - deny.toml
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
| Names & rules | `crates/burrow-rules` | Name matching (exact + `*.` wildcard, most-specific), local record set, allow/deny sets, blocklist parsing and compact storage. Query names are matched on their wire labels: a label containing a dot, a backslash or binary bytes is one label, so it can neither stand in for a name boundary nor slip past a wildcard. |
| Cache | `crates/burrow-cache` | LRU answer cache, TTL clamping, negative caching, serve-stale |
| Upstreams | `crates/burrow-upstream` | UDP (+TCP fallback), DoT and DoH clients, bootstrap IPs, health tracking, fastest-healthy selection |
| Server | `crates/burrow-server` | Listeners (UDP, TCP, DoT, DoH), query pipeline, TLS cert loading and reload, blocklist fetching and refresh (feeding `burrow-rules`) |
| Telemetry | `crates/burrow-telemetry` | Query events, counters, the process-wide panic hook, Elasticsearch and InfluxDB exporters, stats endpoint |
| Binary | `apps/burrowdns` | CLI, runtime setup (data-plane and control-plane runtimes, thread budget), signal handling, sd_notify, config reload orchestration |
| Deployment | `deploy/` | systemd unit, sysusers and sysctl drop-ins; `config.example.toml` (every option) and `config.minimal.toml` (passes `check` with no certs or secrets); `conf.d/` example drop-ins; `grafana/` dashboard for the InfluxDB measurements; `elasticsearch/` operator-applied index template and ILM policy (delete after 30 days) for the query data stream |
| Bench | `apps/burrow-bench` | Load generator that runs the server against fake upstreams with a 1M-entry blocklist and asserts the § Performance targets. It is a development tool and is not deployed. |
| Build profiles | `Cargo.toml` | Three profiles. `dev` (also used by tests) carries basic debug info: line tables only for workspace crates and none for dependencies. `release` is Cargo's optimised build with line tables, for local testing and profiling; it is not what ships. `shipping` is the deployed binary: it inherits `release`, adds fat LTO and `codegen-units = 1`, sets `debug = false` and `strip = "debuginfo"` (no DWARF; the symbol table stays so panic backtraces keep function names), and panics unwind. The README's build and install steps and the § Performance targets use `shipping`. |
| Dev sandbox | `tools/opencode/Containerfile`, `.containerignore`, `.opencode-sandbox.json`; `tools/claude/`, `claude-container.sh` | Two development images, neither deployed. The OpenCode image (`tools/opencode/Containerfile`, built with the repository root as the build context, so `.containerignore` stays at the root) is layered on a local base image, with the toolchain from `rust-toolchain.toml` and the CI tools (gcc, clippy, rustfmt, cargo-deny, cargo-audit, systemd-analyze); its base is local, so Dependabot does not track it. `.opencode-sandbox.json` stays at the root and points at it. The Claude Code image (`tools/claude/Containerfile`, started by `claude-container.sh`) is built from a public Fedora base, which Dependabot does track. Both run as an unprivileged user, not root, and mount the repository's `.cache/cargo` and `.cache/target` as caches. The OpenCode sandbox mounts the repository's `.cache` at `/cache` (its `cargo` and `target` subdirectories are the caches, shared with `claude-container.sh`) and runs a nested rootless Podman engine (`"containers": "nested"`); `.cache` must exist before the launcher starts. |
| CI | `.github/workflows/ci.yml`, `.github/dependabot.yml`, `deny.toml` | Runs on every pull request (and on pushes to main), on Linux only, on the newest GitHub Linux runner named explicitly (`ubuntu-26.04`), with the toolchain pinned in `rust-toolchain.toml`. Jobs: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo build --workspace --all-targets` (dev) and `cargo test --workspace`; `cargo build --profile shipping -p burrowdns`, which also checks that the binary carries no DWARF sections; `cargo test --release` of the ignored 1M-entry blocklist memory test (`block_1m`); `burrowdns check --no-files` on both example configs; `systemd-analyze verify` of the unit; a JSON lint of `deploy/grafana` and `deploy/elasticsearch`; `cargo deny check` (licences, bans, sources, advisories); `cargo audit`. cargo-deny and cargo-audit are pinned to exact versions, the same in `ci.yml` and the sandbox `tools/opencode/Containerfile`, and are bumped by hand together with the `rust-toolchain.toml` channel (Dependabot can't update them). Every `cargo` build, clippy and test step runs with `--locked`. Tests that need IPv6 fail on a host without it unless `BURROW_TEST_NO_IPV6=1` is set. Tests that depend on file permissions fail with a clear message when the suite runs as root, rather than being skipped. The benchmark is never run in CI. Dependabot opens weekly version-update PRs for the Cargo crates, the `rust-toolchain.toml` channel, the GitHub Actions (pinned by commit SHA) and the base images of `tools/claude/Containerfile`; minor and patch crate bumps and all action bumps are grouped, and each major crate bump gets its own PR. |

`README.md` is the operator guide: install, client setup, certificates, reload, exporters and the privacy model.

The seam between `burrow-rules`/`burrow-cache` (pure, synchronous data structures) and `burrow-server`/`burrow-upstream` (async I/O) is deliberate: matching, blocking and caching are unit-tested without sockets.

DNS wire format (parsing, serialisation, record types, EDNS) comes from `hickory-proto`. Listeners, the query pipeline, upstream clients, health tracking and caching are this project's own code. Hickory's server and resolver crates are not used, so pipeline order, upstream selection and serve-stale stay under this project's control.

## Features

### Listeners

- **UDP and TCP on 53:** standard DNS on configurable addresses (IPv4 and IPv6). UDP responses are limited to the smaller of the client's EDNS payload size and 1232 bytes (512 without EDNS); larger answers are truncated with TC set so the client retries over TCP. The server advertises 1232 as its own EDNS payload size. TCP uses RFC 1035 length-prefixed framing and supports multiple pipelined queries per connection, with an idle timeout.
- **DoT:** RFC 7858 on 853 (configurable), TLS 1.2+.
- **DoH:** RFC 8484 on a configurable address and path (default `/dns-query`), HTTP/2 and HTTP/1.1, GET and POST with `application/dns-message`.
- **Shared TLS material:** DoT and DoH use operator-provided certificate and key files. When either file changes on disk the server reloads them; new connections use the new cert, existing ones are unaffected. An invalid replacement is logged and the old cert keeps serving.
- **Reply address:** a UDP answer is sent from the address the query was sent to, so wildcard listeners work on hosts with several addresses (VIPs, secondary or temporary IPv6 addresses). The reply is pinned to the receiving interface only for an IPv6 link-local destination; otherwise routing chooses it. If the queried address can't be used as the source, the kernel picks one. A UDP datagram larger than the receive buffer is dropped unanswered.
- **Client ACL:** queries are accepted only from clients whose address falls within `server.allow_clients` (CIDR list). The default is `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` and `fe80::/10`. IPv6 clients that use global addresses need the LAN's own prefix added to `allow_clients`; no global prefix is allowed by default. On UDP any other client gets REFUSED. On TCP, DoT and DoH its connection is closed at accept, before any TLS handshake or request is read, and counted as one refused query. Every refused query or connection is counted. Query events for refused queries (Elasticsearch documents, action `refused`) are limited to 10 per second across the server; the rest are dropped and counted in `refused_suppressed`. The limit is per one-second window, so up to 20 can pass across a window boundary.
- **Refusal logging:** the first refusal of each client address is logged at warn, naming the address and `allow_clients`; after that, at most once per address per hour, and at most one such line per second across the server. Once a minute, if any were left out, one line says how many refusals from how many addresses were not logged. Refusal summaries count distinct client addresses exactly, storing full addresses in a collision-resolving hash set with randomly keyed hashing. `server.refusal_summary_capacity` configures the maximum tracked addresses per reporting interval, defaulting to **4096**. Its allowed range is **1–65,536**; `check` rejects values outside that range. SIGHUP applies a changed capacity from the next counting interval; the current interval finishes with its original capacity. Once exceeded, the summary reports “more than N addresses,” where N is the configured capacity. Tracking resets each interval. Summaries are emitted about once a minute, even after refusals stop. The server remembers the 4096 most recently warned addresses, so beyond that an address can be logged again sooner; this table is shared with the per-client connection-limit warnings. The summary-counting capacity does not change this warning-rate-limit table or connection limits. The once-a-minute summary is not counted against the one-line-per-second limit. Every refusal is still counted.
- **Client attribution:** every query carries the client IP and transport (`udp`, `tcp`, `dot`, `doh`, `internal`) into the pipeline and its event.

### Local Records

- **Several records per name:** a name can hold any mix of types and several values per type. All values for a name and type are returned together as one record set; exact duplicates are merged. `value` takes a string or a list (`value = ["192.168.1.10", "192.168.1.11"]`), and separate entries for the same name and type merge into the same set. A CNAME can't share its name with any other record; `check` rejects it (RFC 1034 §3.6.2).
- **Types:** A, AAAA, CNAME, TXT, MX, SRV, PTR.
- **TXT size:** `check` rejects local TXT values whose encoded TXT record data exceeds DNS's 65,535-byte limit (65,279 UTF-8 bytes per value with 255-byte chunks). An invalid replacement configuration is rejected on reload; the running configuration remains unchanged.
- **Wildcards:** names may be exact (`nas.lan`) or wildcard (`*.dev.lan`); `*.x` matches any name below `x` but not `x` itself; most specific wins.
- **Names are ASCII:** every name, and every name inside a value, is stored in its IDNA (punycode) form, lowercased, without a trailing dot. `bücher.lan` matches the query `xn--bcher-kva.lan`. This also applies to deny, allow and forward names. `check` rejects a name that isn't valid IDNA or isn't DNS-safe (letters, digits, `-` not first, `_`; labels of 1–63 bytes; 253 bytes at most).
- **Authoritative names:** once any record is defined for a name, queries for other types of that name return NODATA (NOERROR, empty answer) and are never forwarded. A local NODATA answer carries a synthetic SOA in the authority section, the same shape as for blocked answers (owner = the queried name, primary server `burrowdns.invalid.`), with TTL and MINIMUM equal to `local.default_ttl`.
- **Automatic PTR:** each A/AAAA record produces the matching reverse record unless disabled for that record.
- **TTL:** a global default (300 s) that each record may override.
- **CNAME chasing:** a local CNAME whose target is not local is resolved through the normal pipeline (blocking, forwarding and the private-name rule apply) and the full chain is returned. Local chains are followed for at most 8 hops; a loop or a longer chain returns the CNAMEs collected so far. A local chain that ends at a defined name without the requested type returns the CNAME chain alone.
- **Exact beats wildcard per name:** if an exact name is defined, a matching wildcard's records never apply to it, for any type. Types the exact name lacks get NODATA.
- **Generated PTR details:** a generated PTR inherits the TTL of the A or AAAA record it comes from. It is skipped whenever any explicit PTR exists at the same reverse name.
- **Unsigned:** local, blocked and private-name answers carry no RRSIGs and always have AD clear, whatever DO or CD the client sent. Blocked and private-name NXDOMAIN answers have AA clear. A local CNAME chain that ends in a blocked or private name keeps AA set, because the chain itself is local data.
- **Hosts shorthand:** `[local.hosts]` maps a name to an address or a list of addresses, e.g. `"nas.lan" = "192.168.1.10"`. The type (A or AAAA) is inferred from the address, PTR records are generated, and the TTL is `local.default_ttl`.
- **Zone blocks:** `[local.zone."lab.lan"]` holds names relative to the zone (`web`, `"*.dev"`, and `"@"` for the apex), each mapped to a table of type = value or list, e.g. `web = { A = "192.168.1.30", TXT = "v=1" }`. Value formats are the same as in `[[local.records]]`. Names in values (CNAME, MX, SRV and PTR targets) are always absolute; `check` warns when one has no dot. Optional `ttl` and `ptr = false` keys apply to that name's records.
- **One record set, three forms:** a name gets its records from exactly one form (records, hosts or zone) and one file; anything else is an error naming both locations. Each `[local.hosts]` key and each `[local.zone]` entry is its own place. Several `[[local.records]]` entries for the same name within one file combine into one set; duplicates merge, and a CNAME stands alone.
- **ANY queries:** answered per RFC 8482. For a locally defined name, a single record set is returned, preferring A, then AAAA, then the first defined type. ANY for any other name is forwarded unchanged.

### Blocking

- **Sources:** blocklists are URLs or local files in hosts format (`0.0.0.0 domain`) or plain domain-per-line format; comments and blank lines are ignored. A list entry blocks exactly that name, not its subdomains. Inline deny rules in config support exact and wildcard names; wildcards are how subdomains are blocked. A list entry is a string (a URL or a file path), or, for a URL, a table `{ url = "…", name = "…", allow_plaintext = true }` (both keys optional).
- **List transport:** a URL list must use `https://`, unless its host is a private IP literal (RFC 1918, ULA, loopback, link-local or CGNAT `100.64.0.0/10`) or `localhost` (counted as loopback and never looked up), or the entry sets `allow_plaintext = true`. Any other host name is never assumed private, so an `http://` list on a LAN host name needs the flag too. `check` rejects a public `http://` list without the flag, and `allow_plaintext` on an `https://` list. An allowed one logs a warning at every start and reload, like a plaintext upstream. A redirect never downgrades from `https` to `http`, and every `http` hop to a public address needs the list's `allow_plaintext`; an `http` hop to a private address stays allowed. A list URL must not carry a user name or password (`check` error); a private list can authenticate with a query token.
- **List names:** a file list is displayed by its path as written. A list is displayed in logs, metrics and query events by its `name`, or, without one, by its URL as `scheme://host[:port]/path` with any query shown as `?…` and any fragment as `#…`. Nothing derived from a query or fragment is ever shown. Two lists with the same display name are a `check` error that suggests a `name`; this also catches a list configured twice with the same URL or path text. A list keeps its display name, and its previous names, when only its token changes. A failed fetch keeps that list's own previous names, including names another list also contains.
- **Refresh:** URL lists are fetched at startup and on a configurable interval. A list whose last fetch failed, either never loaded or keeping its previous contents, is retried on its own backoff: after 1 minute, doubling each failure up to `blocking.refresh`; only those failed lists are fetched on a retry, and a success returns the list to the normal schedule. Downloads follow up to `blocking.max_redirects` redirects (default 3); each redirect target is resolved through the server's own pipeline, and a redirect from `https` to `http` is refused. A download that starts at a public address may not be redirected to a loopback, private, link-local or CGNAT address, whether written as an IP literal or reached by resolving the target; this covers IPv4-mapped IPv6 forms, NAT64 (`64:ff9b::/96`), the `0.0.0.0/8` block and the unspecified address `::`. A download that starts at a private address may stay within private addresses. Downloads request `Accept-Encoding: gzip` and decompress gzip bodies; the size limit applies to the decompressed text. A failed fetch keeps that list's previous contents. A previously loaded list whose download yields zero valid entries is such a failure: it keeps its previous contents and names, is reported as `no valid entries`, and warns; a never-loaded list whose download yields zero valid entries loads empty with a warning. A list never fetched successfully contributes nothing and is reported. The rebuilt set swaps in atomically without stalling queries.
- **Allowlist:** exact and wildcard names in config that bypass all blocking.
- **Blocked answer:** configurable per server: `null` (A → `0.0.0.0`, AAAA → `::`, other types NODATA; default) or `nxdomain`. Blocked answers carry a short TTL (`blocking.blocked_ttl`). Blocked answers without records (NXDOMAIN, and NODATA for non-address types) carry a synthetic SOA in the authority section. Its owner is the blocked name, its primary server `burrowdns.invalid.`, and its TTL and MINIMUM equal `blocked_ttl`, so clients cache the negative answer for that long (RFC 2308).
- **Attribution:** each blocked query records which list or inline rule matched.
- **Footprint:** 1M blocklisted domains fit within the memory budget (see Performance).

### Forwarding and Upstreams

- **Upstream URLs:** `udp://ip[:port]` (or `udp://localhost[:port]`), `tls://host[:port]`, `https://host[:port]/path`. A `udp://` upstream must be a private address (RFC 1918, ULA `fc00::/7`, link-local, loopback, or CGNAT `100.64.0.0/10`; the host name `localhost` counts as loopback and is never looked up); `check` rejects a public address unless that server entry sets `allow_plaintext = true`, which also logs a warning at every start and reload; `allow_plaintext` on a `tls://` or `https://` upstream is a `check` error. TLS-based upstreams require **bootstrap IPs** in config; the server connects to those IPs and uses the hostname only for SNI and certificate verification. No upstream hostname is ever resolved via DNS.
- **Trust roots:** certificates of `tls://` and `https://` upstreams, and of exporters, are verified against the bundled Mozilla roots (webpki-roots), not the OS trust store. An exporter's `ca` bundle is trusted in addition.
- **UDP with TCP fallback:** `udp://` upstreams are queried over UDP; a truncated (TC) response is retried over TCP to the same upstream.
- **EDNS options:** no EDNS option a client sends is forwarded (ECS, cookies and any other). A forwarded query carries only the server's own EDNS: its payload size, the client's DO and CD bits, and padding on encrypted upstreams. Upstreams never see LAN addressing or per-device identifiers. A query from a client without EDNS is forwarded without EDNS, except that encrypted upstreams get the server's OPT record for padding.
- **Padding:** queries to encrypted upstreams (`tls://`, `https://`) carry an EDNS Padding option (RFC 7830) that pads each query to a multiple of 128 bytes (RFC 8467 block-length policy), which asks the upstream to pad its response too. Plaintext upstreams are not padded.
- **Connection reuse:** DoT and DoH upstream connections are kept open and reused (DoH over HTTP/2 multiplexes).
- **Groups:** the default upstream group handles anything no forwarding rule matches. Forwarding rules map an exact or wildcard name to their own group (e.g. `*.corp.example` → the corporate resolver); most specific wins. Two forwarding rules for the same name are an error, in one file or across files, naming both locations.
- **Private names never leave the LAN:** a query that no local record or forwarding rule matches is answered NXDOMAIN, never forwarded, when its name is one of these:
  - a single label (`myhost`), except that DS, DNSKEY, NS and SOA queries for a single label are forwarded so DNSSEC validators behind the server can reach the TLD apexes. The exception covers only this single-label rule: the apex of a configured private zone (such as `lan.`) stays local for these types too;
  - under `home.arpa` or `local`;
  - a reverse name for a private, loopback or link-local range (the RFC 6303 zones for 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, fc00::/7, fe80::/10, ::1);
  - under a zone in `local.private_zones` (default `["lan"]`).

  The answer carries the synthetic SOA used for local NODATA, with TTL `local.default_ttl`. It is not cached, and its event action is `local`. To resolve such names through the router, add a forwarding rule (e.g. `*.lan` → `router`, `*.168.192.in-addr.arpa` → `router`); a rule always wins.
- **Selection — fastest healthy:** each upstream keeps a smoothed latency; queries go to the fastest healthy member. Each attempt to an upstream times out after 2 s. A query that times out is retried once on the next-best upstream; if all fail, the server tries serve-stale, then answers SERVFAIL. If every attempt fails or returns SERVFAIL, the server tries serve-stale, then answers SERVFAIL.
- **Health:** after 3 consecutive failures an upstream is marked unhealthy and probed periodically until it recovers. A failure (a timeout, an error or a REFUSED answer) counts only if the upstream gave no successful answer since that attempt was sent: an upstream that answers other queries is alive, and a failure is then about that one name. A probe is a real client query sent to the unhealthy upstream at most every 10 s while another member of its group is healthy, and only when traffic arrives; there are no background probes. An answer with RCODE REFUSED counts as a failure: it adds to the upstream's consecutive-failure count, and the query is retried once on the next-best upstream. A SERVFAIL answer is retried once on the next-best upstream but does not count against health, because a validating upstream returns it for any domain whose DNSSEC is broken. Per-upstream error counters include REFUSED and SERVFAIL answers.
- **Dead groups:** when no member of a group is healthy, queries still go to the member whose probe is most overdue, so a working upstream answers at once and becomes healthy again on its first success; at most 32 of that group's queries are in flight at a time (a retry that finds the group dead needs one of those 32 as well), and any beyond that are answered at once from serve-stale, else SERVFAIL, so a dead group holds at most 32 of the forwarding budget.

### Cache

- **LRU** keyed by (name, type, class, DO, CD), default capacity 100k entries, split over 8 shards (a capacity below 8 rounds up to 8). A client asking for DNSSEC records (DO) or for unvalidated data (CD) never gets an entry cached for a client that asked differently.
- **Oversize answers:** an answer whose DNS wire size exceeds 4 KiB is served to the client but not cached; each such answer increments `cache_oversize` (stats, `/metrics` and `dns_cache`).
- **AD on hits:** each entry stores the upstream's AD bit. A hit returns it only to a client that set DO or AD in its query (RFC 6840 § 5.8); other clients get AD clear, the same as from the upstream. A serve-stale answer always has AD clear, because its signatures may have expired since it was validated.
- **TTLs:** upstream TTLs are honoured, clamped to configurable `min_ttl`/`max_ttl`; answers are returned with the remaining TTL.
- **Negative caching:** NXDOMAIN and NODATA are cached per RFC 2308 using the smaller of the SOA's TTL and its MINIMUM, clamped.
- **Serve-stale:** when all upstreams for a query fail, or the query cannot be forwarded because the forwarding budget is exhausted (see Performance), an expired entry within the configurable stale window (default 1 day) is returned with TTL 30 s (RFC 8767). Stale answers count as cache hits.
- Local records and blocked answers never enter the cache.
- **Reload keeps contents:** a reload applies new `[cache]` settings to the live cache without clearing it. A smaller `capacity` evicts least-recently-used entries down to the new size. New `min_ttl`/`max_ttl` apply to entries inserted afterwards; existing entries keep their expiry. A new `stale_window` applies at once. A reload that adds, removes or changes any `[[forward]]` rule, changes `local.private_zones`, or changes the servers of any upstream group clears the cache, because entries may have come from the old route; any other reload keeps it. Only a restart otherwise empties the cache.

### Telemetry

- **Query event:** one per query — timestamp, instance name, client IP, client name (from the optional config map), transport, qname, qtype, rcode, action (`local`, `blocked`, `cached`, `stale`, `forwarded`, `refused`, `error`), upstream (if forwarded or tried), latency, block source (if blocked), answer data. Answer data is at most 256 bytes per entry and 2 KiB in all; a cut entry ends with `…`.
- **Counters:** in memory, reset on restart — totals by transport, rcode and action; cache hits/misses; `cache_oversize` (answers over 4 KiB, served but not cached); per-upstream latency percentiles and errors; blocklist entry counts; exporter queue depth and drop counts; queries answered without forwarding because the forwarding budget was exhausted (`forward_budget_exhausted`); panics caught since start (`panics`); connections closed by the per-client limit (`conn_limited`). Each keyed counter (by upstream, block source, rcode) holds at most 64 distinct keys; further keys fold into `other`.
- **Elasticsearch exporter:** per-query events are sent with the bulk API in batches (size and interval configurable) to a configured data stream (default `logs-burrowdns-default`), using `create` operations. The operator owns the index template and ILM policy. The server never creates or changes templates, policies or indices, so its credentials need only write access to that data stream.
- **InfluxDB exporter:** aggregated counters written every N seconds (default 10) as line protocol through the v2 write API (org, bucket, token), tagged with the instance name.
- **Failure handling:** each exporter has a bounded in-memory queue and retries with exponential backoff. When full, the oldest events are dropped and a drop counter increments. The bounded channels that carry events to the control plane and to the Elasticsearch exporter drop the newest event when full, and count it. A whole-request 3xx, or a 4xx other than 429, is permanent (exporters never follow redirects; the logged reason names the `Location`, redacted like a list URL, and logged bodies are capped at 512 bytes): that batch is dropped and counted, not retried. Exporting never blocks or delays a DNS answer. Elasticsearch credentials that cannot be sent as a header (an API key with a line break or other control character inside) are logged once at error, without the secret; every batch is then dropped and counted as permanent until a reload supplies usable credentials.
- **Exporter auth:** Elasticsearch authenticates with an API key or basic auth (username and password). InfluxDB authenticates with a token.
- **Exporter transport:** an exporter URL must use `https://`, unless its host is a private IP literal (RFC 1918, ULA, loopback, link-local or CGNAT `100.64.0.0/10`) or `localhost` (counted as loopback and never looked up), or the exporter sets `allow_plaintext = true`, which logs a warning at every start and reload. Any other host name is never assumed private. `allow_plaintext` on an `https://` URL is a `check` error. `check` rejects a public `http://` exporter without the flag. An exporter URL must not carry a user name or password (`check` error); authentication uses the exporter’s dedicated settings, with secrets read from `*_file` keys.
- **Exporter TLS:** each exporter takes an optional `ca` path to a PEM bundle that is trusted in addition to the bundled Mozilla roots, for LAN servers with self-signed or private-CA certificates.
- **Secrets from files:** secrets are only ever read from files named by `*_file` keys (`api_key_file`, `password_file`, `token_file`). The main config holds no secrets. Secret files are re-read on SIGHUP.
- **Stats endpoint:** optional, read-only HTTP on a configurable address (default loopback): `/metrics` in Prometheus text format and `/stats` as JSON, both serving current counters.
- **Instance identity:** every exported document and point carries the configured instance name so the two VMs are distinguishable.
- **Internal lookups:** the server resolves host names it needs itself through its own pipeline in-process, with no sockets and no system resolver. That covers exporter URLs and blocklist URLs. Local records, rules, the cache and forwarding apply as for any client.
  - They are not subject to the client ACL.
  - They emit normal query events with transport `internal`, client IP `127.0.0.1`, and a client name naming the component (e.g. `burrowdns:influxdb`, `burrowdns:blocklist`).
  - They are counted like any other query.
  - Upstreams never need this path, because they connect to their bootstrap IPs.

### Configuration and Operation

- **Format:** one main TOML file (see Interfaces), optionally split with includes. A top-level `include = ["conf.d/*.toml"]` in the main file lists paths or globs relative to the main file's directory. They are loaded after the main file, pattern by pattern, with each glob's matches in sorted order. A file matched twice is loaded once. Only the main file may `include`, and the main file is never loaded twice. Relative paths resolve against the main file's directory as written, without resolving symlinks; a file reached twice, by any path or symlink, is loaded once. Durations are an integer followed by `ms`, `s`, `m`, `h` or `d`, optionally summed (`"1h30m"`); anything else is a `check` error. A glob that matches no files is allowed, but `check` and the logs (at start and on reload) warn about it. Globs skip dot-files and dot-directories. A literal path is never filtered, but it must exist and be a regular file. A glob match that can't be read or stat'ed, such as a dangling symlink or a permission error, is an error.
  - **Merging:** tables merge across files. `[[local.records]]`, `[[forward]]`, `blocking.lists`, `blocking.deny` and `blocking.allow` append. Any other value set in two files is an error naming both files and lines, and so is a `[local.hosts]` name or a `[local.zone]` name defined in two files. Names are compared case-insensitively, with any trailing dot ignored; `[clients.names]` keys are compared as parsed IP addresses.
  - **Relative paths:** every relative file path in any file (blocklist files, TLS cert and key, `ca`, `*_file` secrets) resolves against the main file's directory, the same base as `include`.
  - SIGHUP re-expands the globs and re-reads every file; any invalid file keeps the running config. `check` validates them all, names the file and line in each diagnostic, and lists the files it loaded, even when it fails. A required key missing from every file is reported against the main file, with no line. Errors are reported in phases: problems loading or merging files hide later validation errors until they are fixed.
- **Reload:** SIGHUP (`systemctl reload`) re-parses the file. If valid, local records, rules, allowlist, blocklist sources, upstreams, `[clients.names]`, exporter settings and cache settings apply atomically; if invalid, the running config stays and the error is logged. Listener addresses, `server.doh_path` and TLS file *paths* need a restart. `[stats]` and `server.instance` also need a restart; a changed value is logged as ignored at each reload. Certificate and key contents are re-read on SIGHUP and polled every 30 s. Exporter secrets are applied in place. Any other exporter change (URL, org/bucket or data stream, queue or batch settings, CA) replaces the exporter. The replaced one keeps sending its queued data to its old destination for up to 10 s, then drops the rest.
- **Check:** `burrowdns check --config <file>` validates without starting and exits non-zero with diagnostics on error. Besides structure and meaning, it verifies that every referenced file exists and is readable by the running user: the TLS cert and key (which must also parse as a matching pair), `*_file` secrets, `ca` bundles and local blocklist files. `--no-files` skips the file checks, for validating a config away from its host. It also rejects a listen address that appears twice, or that overlaps another listener of the same protocol: UDP is one protocol, while `listen_tcp`, `listen_dot` and `listen_doh` all bind TCP and count as one protocol (e.g. `0.0.0.0:53` and `192.168.1.2:53` on UDP, or the same address on `listen_tcp` and `listen_dot`).
- **systemd:** runs as an unprivileged user with `CAP_NET_BIND_SERVICE`, signals readiness with sd_notify, logs structured lines to stdout/journald. An example unit ships in `deploy/`.
- **Shutdown:** on SIGTERM or SIGINT the server sends `STOPPING=1` via sd_notify and stops accepting new queries and connections. It drains in-flight work for up to 3 seconds, gives the exporters up to 2 seconds to flush, and shuts the data plane down within 1 second. Exporter data still unsent at its deadline is dropped, and the number of dropped events is logged.
- **Panics:** a malformed request or a failed network read or write is handled as an error, never by a panic, and never takes the process down. If a panic happens anyway inside a spawned task, it ends only that task (one connection or one query), and the server keeps serving. A process-wide panic hook logs every panic at error level with its message, `file:line`, thread name and a backtrace, and increments `panics`. The backtrace is always captured, whatever `RUST_BACKTRACE` says; the cost is paid only when a panic happens. If the log filter would drop the event (for example a `RUST_LOG` that names other targets), the hook writes the same line to stderr instead, so a panic is never silent. A panic outside a spawned task (startup, or the control plane's main loop) still ends the process, and systemd restarts it.

### Performance

Targets per instance on 2 vCPU / 2 GB, measured on the `shipping` build:

- **Throughput:** ≥ 20k queries/s for cache hits over UDP.
- **Latency:** p99 < 1 ms added by the server for cache hits and local answers.
- **Memory:** RSS < 512 MB with 1M blocklist entries and a full 100k-entry cache.
- **No stalls:** blocklist refresh, config reload and exporter outages never pause query handling.
- **Upstream outages never stall local answers:** forwarding has its own budget: 512 queries at once, plus up to 512 more queued for at most 250 ms. A query that finds the budget exhausted is answered as if every upstream had failed: serve-stale, else SERVFAIL. Local, blocked and cached answers never wait behind upstreams, and the listeners keep reading during an outage.
- **Fixed limits:** not configurable. 2048 queries in flight per server; 256 connections per TCP, DoT or DoH listener, at most 32 of them from one client address (IPv4 or IPv6), exempting the local host's own loopback addresses (`127.0.0.1` and `::1`) (a further connection is closed at accept, counted in `conn_limited`, and logged at warn at most once per address per minute; connections beyond 256 wait in the accept backlog, one of them possibly already accepted); 32 queries in flight per connection; a connection idle for 10 s is closed; a frame must arrive within 5 s of its first byte; a response write that takes over 10 s closes the connection. TLS handshakes (DoT, DoH) must finish within 5 s. DoH: 30 s idle, request headers within 10 s on HTTP/1.1 only, request body within 10 s (both versions), 32 streams per HTTP/2 connection. Blocklist downloads: 4 at once, 120 s each, 64 MiB decompressed at most. A query event keeps at most 16 answers.
- **Thread budget:** at most 5 threads in total.
  - **Data plane:** a tokio multi-threaded runtime with exactly 2 worker threads runs the listeners and the query pipeline, including upstream I/O and cache. Its blocking pool is capped at 2 threads.
  - **Control plane:** the main thread runs a single-threaded tokio runtime. It handles signals (SIGHUP, SIGTERM), config and TLS reload orchestration, sd_notify, blocklist download timers, both exporters, and the stats endpoint.
  - **Async first; the blocking pool is for bulk CPU work only.**
    - Nothing calls the system resolver (getaddrinfo). The server's own host-name lookups, for exporter and blocklist URLs, go through its own async DNS pipeline.
    - Small local files (config, certs, secrets, CA bundles) are read inline on the control plane, which never serves queries.
    - Bulk blocklist work runs on the data plane's blocking pool (capped at 2), off both planes' async threads: parsing downloaded or local list text and building the `BlockSet`. This includes reading local blocklist files.
    - The data plane itself does only async I/O.
    - No other runtimes or thread pools exist.
  - **Crossing planes:** the planes exchange only bounded channels and atomically swapped snapshots (rules, records, upstreams, certs). The data plane never waits on the control plane.
- **Async:** the query path does no blocking I/O and no unbounded per-query allocation.

## Interfaces

### CLI

```
burrowdns run   --config /etc/burrowdns/config.toml
burrowdns check --config /etc/burrowdns/config.toml [--no-files]
```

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

### Query event (Elasticsearch document)

```json
{
  "@timestamp": "2026-11-02T21:14:03.120Z",
  "instance": "dns-a",
  "client": { "ip": "192.168.1.20", "name": "kitchen-tv" },
  "transport": "doh",
  "query": { "name": "example.com", "type": "AAAA" },
  "rcode": "NOERROR",
  "action": "forwarded",
  "upstream": "https://cloudflare-dns.com/dns-query",
  "latency_ms": 12.4,
  "block_source": null,
  "answers": ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]
}
```

### InfluxDB measurements

Line protocol, tagged `instance`: `dns_queries` (fields per action/transport/rcode), `dns_cache` (hits, misses, entries, `cache_oversize`), `dns_upstream` (tagged `upstream`: p50/p95/p99 latency, errors, healthy), `dns_blocklist` (entries per source), `dns_export` (tagged `exporter`: queue depth, dropped). `dns_queries` also carries `refused_suppressed`, `forward_budget_exhausted` and `conn_limited`. `dns_process` carries `panics`.

Tags are limited to low-cardinality values (instance, transport, rcode, action, upstream, block source). Query names and client IPs are never InfluxDB tags or fields.

## Open Questions

- **Long-lived tasks that panic:** if a listener, exporter or blocklist timer task panics, it is logged and counted, but it is not restarted, so that transport or exporter stays down until a restart. Should those tasks be supervised and restarted?
- **Reload status:** the server already sends `RELOADING=1` when a reload starts and `READY=1` when it finishes, even when the new config is rejected. `systemctl reload` still returns before the reload is applied and reports success even when the new config is rejected; should the unit use `Type=notify-reload` so the command waits for the outcome?
- **List hosts blocked by lists:** a list that blocks another list's host makes that list's refresh fail on every later refresh, keeping its previous contents; should list hosts be exempt from blocking?
- **Panic lints (follow-up):** turn on `clippy::unwrap_used`, `expect_used`, `indexing_slicing` and `panic` for non-test code, and replace the panics they flag with error handling.
