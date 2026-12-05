# Burrow

A forwarding, caching DNS server for a home LAN, written in Rust. Clients
query it over plain DNS (UDP/TCP 53), DNS-over-TLS (853) or DNS-over-HTTPS.
It answers local records from config, blocks ad and tracker domains
(Pi-hole style), forwards the rest to upstream resolvers and caches results.
Run two instances on two small VMs; each is fully self-sufficient.

It is forward-only (no recursion), does no DNSSEC validation, has no web UI
and keeps no state on disk. The full specification is
[docs/PRDs/Burrow-PRD.md](docs/PRDs/Burrow-PRD.md).

## Privacy model

What leaves the LAN, by default:

- **Encrypted upstreams only.** Queries for internet names go out over DoT
  (`tls://`) or DoH (`https://`). Upstream host names are never resolved via
  DNS; you give bootstrap IPs and the server connects to those.
- **Plaintext only to private addresses.** A `udp://` upstream must be a
  private address (RFC 1918, ULA, loopback, link-local or CGNAT
  `100.64.0.0/10`), or `localhost`. `check` rejects a public one unless that
  server sets `allow_plaintext = true`, which logs a warning at every start
  and reload. Exporter URLs follow the same rule: `https://`, or a private IP
  literal (RFC 1918, ULA, loopback, link-local or CGNAT `100.64.0.0/10`), or
  `localhost`, or `allow_plaintext = true` on the exporter.
- **No client EDNS options forwarded.** No EDNS option a client sends (ECS,
  cookies or any other) is forwarded; a forwarded query carries only the
  server's own payload size, the client's DO and CD bits, and padding on
  encrypted upstreams. Upstreams never see LAN addressing.
- **Padding.** Queries to encrypted upstreams are padded to a multiple of 128
  bytes (RFC 7830 / RFC 8467).
- **Private names never forwarded.** Single labels (except DS, DNSKEY, NS and
  SOA queries, which are forwarded so DNSSEC validators can reach the TLD
  apexes; a configured private zone's own apex, such as `lan.`, stays local
  for those types too), `home.arpa`, `local`, private reverse zones (RFC
  6303) and everything under `local.private_zones` (default `lan`) get
  NXDOMAIN locally unless a local record or a `[[forward]]` rule matches.
- **Blocklists over HTTPS.** A public `http://` list is rejected unless the
  entry sets `allow_plaintext = true`; a list may be `https://`, or `http://`
  to a private address or `localhost`, the same rule as upstreams and
  exporters, and `allow_plaintext` on an `https://` list is a `check` error. A
  list URL must not carry a user name or password; use a query token instead.
  A list is shown in logs, metrics and query events by its `name`, or without
  one by its URL with any query shown as `?…`, so a token never reaches them.

What does leave: the names your clients look up that are not local or
blocked, sent to the upstream you chose (Cloudflare and Quad9 in the sample
configs). Those operators see the names and your public IP. Choose upstreams
you trust. Per-query logs go to your own Elasticsearch, if you enable it.

Only clients inside `server.allow_clients` (loopback, RFC 1918, ULA and
link-local `fe80::/10` by default) are served. On UDP others get REFUSED; on
TCP, DoT and DoH the connection is closed at accept. IPv6 clients that use
global addresses need the LAN's own prefix added; no global prefix is allowed
by default. The first refusal of each client address is logged at warn, then at
most once per address per hour, and at most one refusal line a second across
the server overall; once a minute, if any were left out, one line says how many
refusals from how many addresses were not logged, even after the refusals stop.
Addresses are counted exactly up to `server.refusal_summary_capacity` (default
4096, 1 to 65536); beyond that the line says "more than N addresses". A reload
applies a changed capacity from the next minute. Connections closed by the
per-client connection limit are counted in `conn_limited`. Do not expose the
server to the internet.

## Build

```sh
cargo build --profile shipping   # binary: target/shipping/burrowdns
```

`shipping` is the deployed profile: fat LTO, one codegen unit, no DWARF, and
the symbol table kept so panic backtraces keep function names. `release` is
Cargo's optimised build with line tables, for local testing and profiling
only.

## Port 53 and systemd-resolved

The defaults for `server.listen_udp` and `server.listen_tcp` are both
`["0.0.0.0:53", "[::]:53"]`, so an unmodified config binds port 53 on the
wildcard address for UDP and TCP. On many distributions systemd-resolved runs
a stub listener on `127.0.0.53:53` and `127.0.0.54:53`. Binding `0.0.0.0:53`
conflicts with it, so the unit fails to start until it is resolved. Either
disable the stub, or bind specific addresses instead of `0.0.0.0`. To disable
it:

```sh
install -d /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/no-stub.conf
systemctl restart systemd-resolved
```

## Install (per VM)

Run these as root from the repository root. The unit runs as the unprivileged
user `burrowdns` with only `CAP_NET_BIND_SERVICE`, and the service writes
nothing to disk.

```sh
install -m 0755 target/shipping/burrowdns /usr/local/bin/burrowdns

# system user
install -m 0644 deploy/sysusers.d/burrowdns.conf /etc/sysusers.d/
systemd-sysusers

# config directory: root-owned, readable by the service group
install -d -m 0750 -o root -g burrowdns /etc/burrowdns
install -d -m 0750 -o root -g burrowdns /etc/burrowdns/{tls,secrets,lists,conf.d}
install -m 0640 -o root -g burrowdns deploy/config.minimal.toml /etc/burrowdns/config.toml
# edit /etc/burrowdns/config.toml (instance name, router address)

# larger UDP receive buffer (raises net.core.rmem_max)
install -m 0644 deploy/sysctl.d/90-burrowdns.conf /etc/sysctl.d/
sysctl --system

# validate as the service user (not root), then start
sudo -u burrowdns burrowdns check --config /etc/burrowdns/config.toml
# free port 53 first if systemd-resolved's stub is enabled (see above)
install -m 0644 deploy/burrowdns.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now burrowdns
```

After an upgrade, run `burrowdns check --config /etc/burrowdns/config.toml`
before `systemctl restart`; after install, verify from a LAN client with
`dig @192.168.1.2 example.com`.

Encrypted upstreams and exporters check TLS certificates against the system
clock. On a VM that boots without a battery-backed clock, the first queries
after boot can fail until NTP (for example systemd-timesyncd) has set the
time; once it has, the next query works. Local records, blocked answers and
forwarding to a plain `udp://` upstream are unaffected.

Files you add under `tls/`, `secrets/`, `lists/` and `conf.d/` should be `root:burrowdns`,
mode `0640`. Give each VM its own `server.instance` (`dns-a`, `dns-b`).
Keeping the two configs otherwise identical is up to you; there is no sync.
Logs go to journald (`journalctl -u burrowdns`).

Config samples:

- `deploy/config.minimal.toml`: UDP/TCP, encrypted upstreams, router group, one blocklist.
- `deploy/config.example.toml`: every option, with comments.
- `deploy/conf.d/`: example drop-ins for `include` (see Splitting the config).

## Check a config

```sh
burrowdns check --config /etc/burrowdns/config.toml
burrowdns check --config config.toml --no-files   # skip file checks, e.g. off-host
```

Prints any warnings, the list of files it loaded, then `config OK`; or
diagnostics, each as `file:line: path: message`, and exits non-zero. Besides structure it verifies that the cert and key parse as a matching pair, and that every
`*_file` secret, `ca` bundle and local blocklist file exists and is readable
by the user running the check. Unknown keys are errors. Durations are an
integer followed by `ms`, `s`, `m`, `h` or `d`, optionally summed (`"1h30m"`);
anything else is a check error. It also rejects a listen address that appears
twice, or that overlaps another listener of the same protocol (e.g.
`0.0.0.0:53` and `192.168.1.2:53` on UDP). `listen_tcp`, `listen_dot` and
`listen_doh` all bind TCP sockets and count as one protocol.

Run it as the service user, not as root, so the readability checks reflect
what the service can actually read:
`sudo -u burrowdns burrowdns check --config /etc/burrowdns/config.toml`.

## Certificates for DoT and DoH

DoT (`listen_dot`) and DoH (`listen_doh`) are off unless listed, and need a
`[tls]` section with `cert` (full chain) and `key` (PEM). **You provide the
certificate**, for example from your own CA or an ACME client on another
host; the server does not obtain or renew certificates. Clients must trust
the issuer and the name they connect to must be in the certificate.

When either file changes, the server reloads them (on SIGHUP and by polling
every 30 s). New connections use the new certificate; existing ones are
unaffected. An invalid replacement is logged and the old one keeps serving,
so rotate by replacing the files in place. Changing the *paths* needs a
restart.

## Pointing clients at it

Give clients both servers, for example in your router's DHCP DNS settings:
primary `192.168.1.2` (dns-a), secondary `192.168.1.3` (dns-b). Use your own
addresses. Each instance answers on its own, so either can go down. For DoT
or DoH, configure the client with the host name in the certificate
(`dns-a.example.com`, DoH path `/dns-query` by default).

## Reload and restart

```sh
systemctl reload burrowdns      # SIGHUP
```

Reload re-reads the main file and every included file (re-expanding the
globs), secret files and CA bundles. If the file is
valid, these apply with no dropped queries: local records, forwarding rules,
allow/deny rules, blocklist sources, upstreams, client names, exporter
settings and `[cache]`. A reload keeps the cache, except one that adds,
removes or changes a `[[forward]]` rule, changes `local.private_zones`, or
changes the servers of any upstream group: those clear it, because cached
answers may have come from the old route. Otherwise only a restart empties
the cache. If the file is invalid, the error is logged and the running config
stays.

**Needs `systemctl restart`:** listener addresses, `doh_path`, `[tls]` paths,
`[stats]` and `server.instance`. A changed value is logged as ignored at
each reload.

## Cache

Answers are cached by name, type, class and DNSSEC bits, with upstream TTLs
clamped to `min_ttl` and `max_ttl` (default 30 s to 86400 s). An answer over
4 KiB on the wire is served but not cached, and counted in `cache_oversize`.

## Blocking

```toml
[blocking]
response = "null"           # "null" (0.0.0.0 / ::) or "nxdomain"
blocked_ttl = 10
refresh = "24h"
lists = [
  "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
  "/etc/burrowdns/lists/custom.txt",
]
deny  = ["*.doubleclick.net"]
allow = ["s.youtube.com"]
```

- `lists` take URLs (`https://`) or local file paths, in hosts format
  (`0.0.0.0 domain`) or one domain per line. Comments and blank lines are ignored.
- A URL entry may be a table with a `name`: `{ url = "…", name = "ads" }`. A
  list is shown in logs, metrics and query events by its `name`, or without one
  by its URL as `scheme://host[:port]/path` with any query shown as `?…` (and
  any fragment as `#…`): nothing from a query or fragment is ever shown. Two
  lists with the same display name are a `check` error that suggests a `name`,
  which also catches a list configured twice. Because a token is not part of
  the display name, rotating it keeps the list's name and its previous names.
- A list URL must not carry a user name or password (`check` error); use a
  query token instead. A list may be `https://`, or `http://` to a private
  address (RFC 1918, ULA, loopback, link-local or CGNAT `100.64.0.0/10`) or
  `localhost`; `allow_plaintext = true` is needed only for other hosts, and is
  a `check` error on an `https://` list.
- A list entry blocks exactly that name, **not its subdomains**. Use a
  wildcard in `deny` (`*.example.com`) for subdomains.
- URL lists are fetched at start and every `refresh`. A failed fetch keeps
  the list's previous contents and is retried on its own backoff: after 1
  minute, doubling on each failure up to `refresh`; only failed lists are
  retried, and a success returns the list to the normal schedule. A list that
  has loaded before and now downloads zero valid entries counts as a failed
  fetch (`no valid entries`); a never-loaded list that downloads zero valid
  entries loads empty with a warning. Redirects are followed up to
  `max_redirects` (default 3) and never downgrade to `http`.
- `allow` bypasses all blocking and wins over lists and `deny`.
- Blocked queries are logged with the list or rule that matched.

## Local records and forwarding

Local records are answered from config and are authoritative for their names:

```toml
[[local.records]]
name = "nas.lan"
type = "A"
value = ["192.168.1.10", "192.168.1.11"]   # several values form one set

[[local.records]]
name = "*.dev.lan"      # matches below dev.lan, not dev.lan itself
type = "A"
value = "192.168.1.50"
ptr = false             # skip the automatic reverse record
```

Types: A, AAAA, CNAME, TXT, MX, SRV, PTR. Each A/AAAA record also creates its
PTR unless `ptr = false`. Once a name has any record, other types return
empty NOERROR and are never forwarded. See `deploy/config.example.toml` for
every type's value format.

Forwarding rules send a name to an upstream group, most specific match wins:

```toml
[upstreams.router]
servers = [{ url = "udp://192.168.1.1" }]

[[forward]]
name = "*.lan"
group = "router"

[[forward]]
name = "*.168.192.in-addr.arpa"     # reverse lookups for 192.168.0.0/16
group = "router"
```

Without a rule, `*.lan` and the private reverse zones are answered NXDOMAIN
locally. Add rules like those above so the router can answer for its DHCP
clients. A rule always wins over the private-name check.

Query order: local records, allowlist, blocklist, cache, forwarding rules,
private names, default upstreams.

## Splitting the config

A top-level `include` in the main file loads more files after it:

```toml
include = ["conf.d/*.toml"]   # paths or globs, relative to the main file's directory
```

Put `include` before the first `[table]` header: TOML puts a key after a
header into that table.

- Matches of each glob load in sorted order, pattern by pattern; a file
  matched twice loads once. A glob that matches nothing is fine; a literal
  path that does not exist is an error. Only the main file may `include`.
- Tables merge across files. `[[local.records]]`, `[[forward]]`,
  `blocking.lists`, `blocking.deny` and `blocking.allow` append. Any other
  value set in two files is an error naming both files and lines, and so is a
  `[local.hosts]` or `[local.zone]` name defined twice.
- Each name lives in one place: one form (record, `[local.hosts]` or
  `[local.zone]`) in one file. Forward names must be unique across files.
  Names are compared case-insensitively.
- Relative paths resolve against the main file's directory; symlinks are not
  resolved. An empty glob warns. Dot-files and dot-directories are skipped.
- Write drop-ins atomically: write to a dot-file such as
  `conf.d/.20-hosts.toml.tmp` (the glob skips it), then `mv` it into place
  before `systemctl reload`.
- `systemctl reload` re-expands the globs and re-reads every file; if any is
  invalid the running config stays. `check` validates them all, names the
  file and line of each problem, and lists the files it loaded.

Two shorthands for local names work in any file. `[local.hosts]` maps a name
to an address or a list (A or AAAA is inferred, PTR records are generated):

```toml
[local.hosts]
"nas.lan" = "192.168.1.10"
"nas6.lan" = ["192.168.1.11", "fd00::11"]
```

A `[local.zone."..."]` block holds names relative to the zone (`@` is the
apex), each a table of type = value. Names in values are absolute, and
`check` warns about one without a dot:

```toml
[local.zone."lab.lan"]
web = { A = "192.168.1.30", TXT = "v=1" }
wiki = { CNAME = "web.lab.lan" }
```

Example drop-ins are in `deploy/conf.d/` (`*.toml.example`, so the glob does
not load them until you rename them).

## Stats and exporters

Everything below is optional.

**Stats endpoint.** Add `[stats]` (default `127.0.0.1:9153`) for a read-only
HTTP endpoint: `GET /metrics` (Prometheus text) and `GET /stats` (JSON).
Bind it to loopback or a trusted address; it has no authentication.

```sh
curl -s http://127.0.0.1:9153/stats
```

**InfluxDB (v2) and Grafana** for dashboards. Aggregated counters are written
every `interval` (default 10 s) through the v2 write API, tagged with the
instance name. Import `deploy/grafana/burrow.json` into Grafana: it needs
an InfluxDB datasource using the Flux query language and has a bucket field
(default `dns`) and a multi-select instance variable, so both servers show on
one board. Counters are cumulative since process start, so panels show rates.

**Elasticsearch** for per-query visibility (which names, which clients, what was
blocked). Events are sent in bulk to a data stream (default
`logs-burrowdns-default`). The server never creates templates, policies or
indices: apply the files in `deploy/elasticsearch/` yourself, see its
[README](deploy/elasticsearch/README.md) for the template, 30-day ILM policy,
a write-only API key and a Kibana data view.

Both exporter URLs must use `https://` unless the host is a private IP
literal (RFC 1918, ULA, loopback, link-local or CGNAT `100.64.0.0/10`) or
`localhost`, or the exporter sets `allow_plaintext = true`, which logs a
warning at every start and reload. `allow_plaintext` on an `https://` URL is a
`check` error.

**Secrets** never go in the main config. Each is a path to a file
(`api_key_file`, `password_file`, `token_file`), re-read on reload. Keep them
`root:burrowdns` `0640`. Each exporter can take a `ca` PEM bundle trusted in
addition to the bundled Mozilla roots (webpki-roots), for LAN servers with a
private CA.

Exporters have bounded in-memory queues with retry and backoff. If a backend
is down the oldest data is dropped and counted; DNS answers are never
delayed. Changing exporter secrets applies on reload; other exporter changes
replace the exporter (the old one drains for up to 10 s).

## More

[docs/PRDs/Burrow-PRD.md](docs/PRDs/Burrow-PRD.md) is the
specification: behaviour, defaults, event and measurement shapes, performance
targets.
