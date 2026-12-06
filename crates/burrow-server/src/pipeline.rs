//! The query pipeline: one entry point for every listener and for the
//! server's own lookups.
//!
//! Listeners call [`Pipeline::handle_wire`] (or [`Pipeline::handle`] when they
//! already hold a parsed message) and never look inside. The server's own
//! host-name lookups (exporter and blocklist URLs) call
//! [`Pipeline::lookup_internal`] or [`Pipeline::resolve_addrs`]. Every path
//! runs the stages in [`Pipeline::process`] and emits exactly one event.
//!
//! # Stages (PRD § How It Works)
//!
//! 1. Client ACL (skipped for [`Transport::Internal`]): REFUSED.
//! 2. Shape checks: FORMERR / NOTIMP.
//! 3. EDNS Client Subnet stripped from the request, so no later stage (and no
//!    upstream) ever sees it.
//! 4. Local records: answer, NODATA, or a local CNAME chain whose external
//!    target is resolved by stages 5–7 (see *CNAME chasing*).
//! 5. Allowlist, then deny rules and blocklists: blocked answer. An allowlist
//!    match skips blocking only and continues to the cache.
//! 6. Cache, fresh entries only.
//! 7. Forwarding rule (most specific); else, for a private name (single
//!    label, except that its DS, DNSKEY, NS and SOA queries are forwarded;
//!    `home.arpa`, `local`, RFC 6303 reverse zones, `local.private_zones`),
//!    NXDOMAIN with the synthetic SOA, uncached and never forwarded; else the
//!    default group. A success is cached (unless truncated, or refused by the
//!    cache); a failure serves a stale entry if there is one, else SERVFAIL.
//!    Forwarding is admitted by the forwarding budget (see *Admission*).
//!
//! # Admission
//!
//! Only stage 7 waits on the network, so only stage 7 is bounded here. A
//! query that reaches it needs a permit from the pipeline's forwarding
//! budget ([`DEFAULT_MAX_FORWARDING`] at once) and holds it for its upstream
//! attempts:
//!
//! - A free permit is taken at once.
//! - Otherwise the query queues for one, for at most
//!   [`FORWARD_ADMISSION_WAIT`], if fewer than [`DEFAULT_MAX_FORWARD_WAITERS`]
//!   queries are already queued.
//! - Otherwise (queue full, or no permit in time) the query is answered as if
//!   every upstream had failed: a stale entry if there is one, else SERVFAIL.
//!   Its event has no upstream and no attempts.
//!
//! So stages 1–6 never wait behind upstreams, and a query occupies the
//! listeners' in-flight bound for at most `FORWARD_ADMISSION_WAIT` longer
//! than its own upstream attempts. At most `forwarding + waiters` queries are
//! in stage 7 at once; the listeners' bound
//! ([`DEFAULT_MAX_INFLIGHT`](crate::DEFAULT_MAX_INFLIGHT)) is kept well above
//! that, so local and cached answers keep flowing during an upstream outage.
//! Internal lookups share the same budget.
//!
//! # CNAME chasing
//!
//! [`LocalRecords::lookup`] follows local CNAMEs itself and returns
//! [`LocalAnswer::Cname`] only when it reaches a target that is **not** local
//! in the same snapshot. The pipeline then resolves that target, for the
//! original qtype, through stages 5–7 only: re-checking local records would
//! always miss, so it is skipped. The local chain is prepended to the
//! target's answer; the rcode, action, upstream and block source are the
//! target's. Upstream answers are never chased further, so a query makes at
//! most one external resolution and there is no recursion to bound. Only the
//! target's own answer enters the cache, under the target's key; the local
//! chain never does.
//!
//! # DNSSEC bits
//!
//! Nothing is validated here (PRD § Non-Goals): the client's DO, CD and AD
//! bits go upstream unchanged. Cache keys carry the query's DO and CD bits
//! ([`DnssecBits`]), on every cache path: fresh, stale, negative, and the
//! chased CNAME target, whose sub-query keeps the client's bits. An entry
//! stores the upstream's AD bit; an answer from the cache (fresh or stale)
//! carries it only when the client set DO or AD (RFC 6840 § 5.8), and its CD
//! mirrors the query.
//!
//! # State
//!
//! Everything a stage reads from config is in a [`Snapshot`] behind an
//! [`ArcSwap`]. A config reload builds a new snapshot on the control plane and
//! swaps it in with [`Pipeline::swap`]. In-flight queries finish on the
//! snapshot they started with, and no query waits on a swap.
//!
//! The answer cache is **not** in the snapshot. It is one long-lived
//! `Arc<Cache>` given to [`Pipeline::new`], so a reload never empties it by
//! itself. What the snapshot carries is the cache *epoch* its queries read and
//! write in (see `burrow_cache`, *Epochs*):
//!
//! - [`Pipeline::swap`] keeps the cache: the new snapshot gets the current
//!   epoch, so entries cached before the reload keep serving.
//! - [`Pipeline::swap_routes`] is for a reload that changes where names are
//!   routed (forwarding rules, private zones, upstream servers). It empties
//!   the cache and starts a new epoch *before* the new snapshot is published.
//!   A query still running on an older snapshot then misses on every lookup
//!   (fresh and stale) and its upstream answer is not stored, so an answer
//!   from the old route can never repopulate the cache the new routes use,
//!   however late it arrives.
//!
//! # Oversize answers
//!
//! An upstream answer the cache refuses for its size
//! ([`burrow_cache::MAX_CACHED_WIRE_SIZE`]) is still served, and counted in
//! [`Pipeline::cache_oversize`].

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use burrow_cache::{
    Cache, CacheConfig, CacheKey, CachedAnswer, DnssecBits, Inserted, ResponseParts,
};
use burrow_config::{BlockResponse, Blocking, Config, IpNet};
use burrow_rules::block::{BlockDecision, BlockRules, BlockSet, blocked_answer, synthetic_soa};
use burrow_rules::local::{LocalAnswer, LocalRecords};
use burrow_rules::matcher::{NameMatcher, Pattern};
use burrow_rules::private::PrivateNames;
use burrow_upstream::{Attempt, BuildError, Upstreams};
use hickory_proto::op::{
    Edns, Header, Message, MessageType, Metadata, OpCode, Query, ResponseCode,
};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::event::{
    Action, EventSink, MAX_EVENT_ANSWER_BYTES, MAX_EVENT_ANSWERS, MAX_EVENT_ANSWERS_BYTES,
    QueryOutcome,
};
use crate::refused::{Clock, RefusedGate, WarnLimiter};
use crate::wire::{self, Decoded};
use crate::{QueryContext, Transport};

/// Client IP recorded for internal lookups (PRD § Telemetry).
pub const INTERNAL_CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// CNAME hops [`Pipeline::resolve_addrs`] follows inside one answer.
const MAX_ANSWER_CHAIN: usize = 16;

/// Default bound on queries forwarding at once (stage 7), across every
/// listener and internal lookups. Each holds at most one upstream socket or
/// stream at a time (attempts are sequential), so this also bounds upstream
/// file descriptors. 512 concurrent forwards serve about 25k uncached
/// queries/s at a 20 ms upstream round trip, and saturate only when upstreams
/// are slow or down.
pub const DEFAULT_MAX_FORWARDING: usize = 512;

/// Default bound on queries queued for a forwarding permit. A query that
/// finds the queue full is answered stale or SERVFAIL at once.
pub const DEFAULT_MAX_FORWARD_WAITERS: usize = 512;

/// How long a queued query waits for a forwarding permit before it is
/// answered stale or SERVFAIL. Long enough for a burst on healthy upstreams
/// (each permit turns over every round trip), short against the 2 s attempt
/// timeout that keeps permits busy during an outage.
pub const FORWARD_ADMISSION_WAIT: Duration = Duration::from_millis(250);

/// The forwarding budget (see the module docs, *Admission*).
#[derive(Debug)]
struct ForwardBudget {
    permits: Semaphore,
    waiters: Semaphore,
    wait: Duration,
    /// Queries that found the budget exhausted and were answered without
    /// forwarding. Lock-free, so the data plane never waits on telemetry.
    exhausted: AtomicU64,
}

impl ForwardBudget {
    fn new(forwarding: usize, waiters: usize) -> ForwardBudget {
        ForwardBudget {
            permits: Semaphore::new(forwarding.max(1)),
            waiters: Semaphore::new(waiters),
            wait: FORWARD_ADMISSION_WAIT,
            exhausted: AtomicU64::new(0),
        }
    }

    /// A forwarding permit, or `None` when the budget is exhausted. Never
    /// waits longer than `wait`. Tokio's semaphore is fair: while queries are
    /// queued, `try_acquire` fails, so a newcomer never overtakes them.
    async fn admit(&self) -> Option<SemaphorePermit<'_>> {
        if let Ok(p) = self.permits.try_acquire() {
            return Some(p);
        }
        let permit = match self.waiters.try_acquire() {
            Ok(_queued) => tokio::time::timeout(self.wait, self.permits.acquire())
                .await
                .ok()
                .and_then(Result::ok),
            Err(_) => None,
        };
        if permit.is_none() {
            self.exhausted.fetch_add(1, Ordering::Relaxed);
        }
        permit
    }
}

/// Everything the pipeline's stages read from config, swapped as one unit on
/// reload. The cache is deliberately not here (see the module docs).
#[derive(Debug)]
pub struct Snapshot {
    /// `server.allow_clients`.
    pub allow_clients: Vec<IpNet>,
    /// `[local]` records.
    pub local: Arc<LocalRecords>,
    /// Allowlist, deny rules and the parsed blocklists.
    pub blocking: Arc<BlockRules>,
    /// Every upstream group and the forwarding rules.
    pub upstreams: Arc<Upstreams>,
    /// Built-in plus `local.private_zones` private-name rules.
    private: Arc<PrivateNames>,
    /// The `[[forward]]` names (no groups), to tell whether a rule matches a
    /// private name: a rule always wins over the private-name answer.
    forward_names: Arc<NameMatcher<()>>,
    /// `blocking.response`.
    pub blocked_response: BlockResponse,
    /// `blocking.blocked_ttl`, in seconds.
    pub blocked_ttl: u32,
    /// `[clients.names]`, keyed by canonical IP (IPv4-mapped IPv6 as IPv4).
    pub client_names: Arc<HashMap<IpAddr, Arc<str>>>,
    /// The `[blocking]` section, kept so [`Snapshot::with_block_set`] can
    /// rebuild the allow and deny matchers around a new list set.
    blocking_config: Arc<Blocking>,
    /// The cache epoch this snapshot's queries use. Set by the pipeline when
    /// the snapshot is installed (see the module docs, *State*).
    cache_epoch: u64,
}

impl Snapshot {
    /// Build from a validated config. `upstream_timeout` is the per-attempt
    /// upstream timeout (see [`burrow_upstream::DEFAULT_TIMEOUT`]).
    ///
    /// The blocklist set starts **empty**: lists are downloaded and parsed
    /// later by the [`crate::BlocklistManager`], which installs them with [`Pipeline::swap_block_set`]. A
    /// reload that should keep the lists already loaded passes the result
    /// through [`Snapshot::with_block_set`] with [`Pipeline::block_set`].
    pub fn from_config(
        config: &Config,
        upstream_timeout: Duration,
    ) -> Result<Snapshot, BuildError> {
        let upstreams = Upstreams::from_config(config, upstream_timeout)?;
        Snapshot::build(config, Arc::new(upstreams))
    }

    /// [`Snapshot::from_config`] with prebuilt upstreams, for example groups
    /// over fake upstreams in tests.
    pub fn build(config: &Config, upstreams: Arc<Upstreams>) -> Result<Snapshot, BuildError> {
        let blocking = BlockRules::from_config(&config.blocking, Arc::new(BlockSet::default()))
            .map_err(|e| BuildError(format!("blocking: {e}")))?;
        let client_names = config
            .client_names
            .iter()
            .map(|(ip, name)| (ip.to_canonical(), Arc::from(name.as_str())))
            .collect();
        let mut forward_names = NameMatcher::new();
        for rule in &config.forward {
            let pattern = Pattern::parse(&rule.name)
                .map_err(|e| BuildError(format!("forward name `{}`: {e}", rule.name)))?;
            forward_names.insert(pattern, ());
        }
        Ok(Snapshot {
            allow_clients: config.server.allow_clients.clone(),
            local: Arc::new(LocalRecords::from_config(&config.local)),
            private: Arc::new(PrivateNames::new(&config.local.private_zones)),
            forward_names: Arc::new(forward_names),
            blocking: Arc::new(blocking),
            upstreams,
            blocked_response: config.blocking.response,
            blocked_ttl: config.blocking.blocked_ttl,
            client_names: Arc::new(client_names),
            blocking_config: Arc::new(config.blocking.clone()),
            cache_epoch: 0,
        })
    }

    /// A copy of this snapshot whose blocklist set is `lists`. Everything
    /// else is shared (`Arc` clones); the allow and deny matchers are rebuilt
    /// from this snapshot's own `[blocking]` section.
    pub fn with_block_set(&self, lists: Arc<BlockSet>) -> Snapshot {
        let blocking = BlockRules::from_config(&self.blocking_config, lists)
            .expect("blocking patterns were validated when this snapshot was built");
        Snapshot {
            allow_clients: self.allow_clients.clone(),
            local: Arc::clone(&self.local),
            blocking: Arc::new(blocking),
            upstreams: Arc::clone(&self.upstreams),
            private: Arc::clone(&self.private),
            forward_names: Arc::clone(&self.forward_names),
            blocked_response: self.blocked_response,
            blocked_ttl: self.blocked_ttl,
            client_names: Arc::clone(&self.client_names),
            blocking_config: Arc::clone(&self.blocking_config),
            cache_epoch: self.cache_epoch,
        }
    }

    /// The blocklist set in use.
    pub fn block_set(&self) -> &Arc<BlockSet> {
        &self.blocking.lists
    }

    /// Whether `client` may query (PRD § Listeners, client ACL). IPv4-mapped
    /// IPv6 addresses are matched as IPv4.
    pub fn client_allowed(&self, client: IpAddr) -> bool {
        let client = client.to_canonical();
        self.allow_clients.iter().any(|net| net.contains(&client))
    }

    /// The `[clients.names]` entry for `client`, if any.
    pub fn client_name(&self, client: IpAddr) -> Option<Arc<str>> {
        if self.client_names.is_empty() {
            return None;
        }
        self.client_names.get(&client.to_canonical()).cloned()
    }
}

/// Cache settings from the `[cache]` config section.
pub fn cache_config(cache: &burrow_config::Cache) -> CacheConfig {
    CacheConfig {
        capacity: cache.capacity,
        min_ttl: Duration::from_secs(u64::from(cache.min_ttl)),
        max_ttl: Duration::from_secs(u64::from(cache.max_ttl)),
        stale_window: cache.stale_window,
    }
}

/// A response plus what a UDP listener needs to size it.
#[derive(Debug)]
pub struct Reply {
    pub response: Message,
    /// The client's UDP payload limit: its EDNS size, or 512 without EDNS.
    pub client_payload: u16,
}

/// The query pipeline. Shared by every listener as `Arc<Pipeline>`.
pub struct Pipeline {
    snapshot: ArcSwap<Snapshot>,
    cache: Arc<Cache>,
    sink: Arc<dyn EventSink>,
    forward: ForwardBudget,
    refused: RefusedGate,
    warns: WarnLimiter,
    /// Connections closed by the per-client limit, since start. Mirrored by
    /// the control plane into `conn_limited`.
    conn_limited: AtomicU64,
    /// Upstream answers served but not cached for their size, since start.
    /// Mirrored by the control plane into `cache_oversize`.
    cache_oversize: AtomicU64,
    /// Serialises [`Pipeline::swap`] and [`Pipeline::swap_routes`], so a
    /// snapshot is never published with an epoch another swap has ended.
    swapping: std::sync::Mutex<()>,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("snapshot", &self.snapshot.load())
            .field("cache_entries", &self.cache.len())
            .field("forward", &self.forward)
            .field("conn_limited", &self.conn_limited)
            .finish_non_exhaustive()
    }
}

/// What the stages decided.
struct Disposition {
    response: Message,
    action: Action,
    upstream: Option<Arc<str>>,
    attempts: Vec<Attempt>,
    block_source: Option<String>,
}

impl Pipeline {
    /// `cache` lives for the whole process: build it once (see
    /// [`cache_config`]) and keep it across reloads, which swap only the
    /// snapshot. The forwarding budget is [`DEFAULT_MAX_FORWARDING`] with
    /// [`DEFAULT_MAX_FORWARD_WAITERS`] queued; see
    /// [`Pipeline::with_forward_budget`].
    pub fn new(mut snapshot: Snapshot, cache: Arc<Cache>, sink: Arc<dyn EventSink>) -> Pipeline {
        snapshot.cache_epoch = cache.epoch();
        Pipeline {
            snapshot: ArcSwap::from_pointee(snapshot),
            cache,
            sink,
            forward: ForwardBudget::new(DEFAULT_MAX_FORWARDING, DEFAULT_MAX_FORWARD_WAITERS),
            refused: RefusedGate::new(),
            warns: WarnLimiter::new(),
            conn_limited: AtomicU64::new(0),
            cache_oversize: AtomicU64::new(0),
            swapping: std::sync::Mutex::new(()),
        }
    }

    /// Replace the forwarding budget: at most `forwarding` queries (at least
    /// one) forward at once, and at most `waiters` queue for a permit (see
    /// the module docs, *Admission*). Keep the listeners' in-flight bound
    /// ([`Server::new`](crate::Server::new)) well above
    /// `forwarding + waiters`, or forwarding can again starve local and
    /// cached answers.
    pub fn with_forward_budget(mut self, forwarding: usize, waiters: usize) -> Pipeline {
        self.forward = ForwardBudget::new(forwarding, waiters);
        self
    }

    /// Replace the clock of the refused-event limiter, so a test can step
    /// time. Not for production use.
    #[doc(hidden)]
    pub fn with_refused_clock(
        mut self,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Pipeline {
        self.refused = RefusedGate::with_clock(Box::new(clock) as Clock);
        self
    }

    /// Refused queries whose event was suppressed by the rate limit
    /// ([`REFUSED_EVENTS_PER_SECOND`](crate::REFUSED_EVENTS_PER_SECOND)), per
    /// transport. These queries are not in any event: the control plane adds
    /// them to its `refused` counters and to `refused_suppressed`.
    pub fn refused_suppressed(&self) -> [(Transport, u64); 5] {
        self.refused.suppressed()
    }

    /// Queries answered without forwarding because the forwarding budget was
    /// full (stale or SERVFAIL, whichever they got), since start. The control
    /// plane mirrors it into `forward_budget_exhausted`.
    pub fn forward_budget_exhausted(&self) -> u64 {
        self.forward.exhausted.load(Ordering::Relaxed)
    }

    /// Connections closed by the per-client limit
    /// (`MAX_CONNECTIONS_PER_CLIENT`), since start. The control plane mirrors
    /// it into `conn_limited`.
    pub fn conn_limited(&self) -> u64 {
        self.conn_limited.load(Ordering::Relaxed)
    }

    /// Upstream answers served but not cached because their DNS wire size
    /// exceeds [`burrow_cache::MAX_CACHED_WIRE_SIZE`], since start. The
    /// control plane mirrors it into `cache_oversize`.
    pub fn cache_oversize(&self) -> u64 {
        self.cache_oversize.load(Ordering::Relaxed)
    }

    /// Count one connection closed at accept by the per-client limit.
    pub(crate) fn note_conn_limited(&self) {
        self.conn_limited.fetch_add(1, Ordering::Relaxed);
    }

    /// Log, rate-limited, that `client` is not in `server.allow_clients`.
    fn warn_refused(&self, client: IpAddr) {
        crate::refused::log_refused(&self.warns, client);
    }

    /// Log the once-a-minute summary of refusals that were not logged when
    /// its counting interval has ended, whether or not refusals are still
    /// arriving. The control plane calls it on its gauge tick; it never takes
    /// a lock the data plane holds. Returns the number of summary lines.
    pub fn flush_refusal_summary(&self) -> usize {
        crate::refused::flush_refusal_summary(&self.warns)
    }

    /// Track at most `capacity` distinct addresses per counting interval of
    /// the refusal summary (`server.refusal_summary_capacity`). For a
    /// pipeline not yet serving: the current interval is replaced.
    pub fn with_refusal_summary_capacity(mut self, capacity: usize) -> Pipeline {
        self.warns = self.warns.with_summary_capacity(capacity);
        self
    }

    /// Apply a reloaded `server.refusal_summary_capacity` from the next
    /// counting interval; the current one finishes with its own capacity.
    pub fn set_refusal_summary_capacity(&self, capacity: usize) {
        self.warns.set_summary_capacity(capacity);
    }

    /// The `server.refusal_summary_capacity` the next counting interval will
    /// start with. For tests of the reload.
    #[doc(hidden)]
    pub fn next_refusal_summary_capacity(&self) -> usize {
        self.warns.next_summary_capacity()
    }

    /// Replace the clock of the refusal warnings and their summary, so a
    /// test can step time. Not for production use; call it before
    /// [`Pipeline::with_refusal_summary_capacity`].
    #[doc(hidden)]
    pub fn with_warn_clock(
        mut self,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Pipeline {
        self.warns = WarnLimiter::with_clock(Box::new(clock) as Clock);
        self
    }

    /// Log, rate-limited, that `key` hit the per-client connection limit.
    pub(crate) fn warn_conn_limited(&self, key: IpAddr) {
        crate::refused::log_conn_limited(&self.warns, key);
    }

    /// Whether the event for a query with this action may be emitted. Always
    /// true except for `refused`, which is rate limited; a refused query that
    /// is turned away is counted as suppressed.
    fn event_allowed(&self, transport: Transport, action: Action) -> bool {
        action != Action::Refused || self.refused.admit(transport)
    }

    /// Atomically replace the snapshot (config reload). The cache is
    /// kept. The new snapshot's blocklist set is whatever it was built with:
    /// see [`Snapshot::from_config`] for carrying the current one over.
    pub fn swap(&self, mut snapshot: Snapshot) {
        let _serial = self.swapping.lock().unwrap_or_else(|e| e.into_inner());
        snapshot.cache_epoch = self.cache.epoch();
        self.snapshot.store(Arc::new(snapshot));
    }

    /// [`Pipeline::swap`] for a reload that changes routing: forwarding
    /// rules, private zones or the servers of an upstream group. The cache is
    /// emptied and a new epoch started first, so no answer from the old
    /// routes, including one still in flight, is served or cached under the
    /// new ones (see the module docs, *State*). Settings and counters stay.
    pub fn swap_routes(&self, mut snapshot: Snapshot) {
        let _serial = self.swapping.lock().unwrap_or_else(|e| e.into_inner());
        snapshot.cache_epoch = self.cache.invalidate();
        self.snapshot.store(Arc::new(snapshot));
    }

    /// Atomically replace only the blocklist set (blocklist refresh),
    /// keeping everything else in the current snapshot. Implemented as a
    /// read-copy-update, so a concurrent [`Pipeline::swap`] is never lost:
    /// the lists are applied on top of whichever snapshot is current.
    pub fn swap_block_set(&self, lists: Arc<BlockSet>) {
        self.snapshot
            .rcu(|current| current.with_block_set(Arc::clone(&lists)));
    }

    /// The current snapshot (for health, counters and reload).
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    /// The blocklist set in the current snapshot.
    pub fn block_set(&self) -> Arc<BlockSet> {
        Arc::clone(self.snapshot.load().block_set())
    }

    /// The answer cache (for the cache-entries gauge).
    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }

    /// The ACL check alone. The TCP, DoT and DoH accept loop uses it to
    /// close a disallowed client's connection before any handshake.
    pub fn client_allowed(&self, client: IpAddr) -> bool {
        self.snapshot.load().client_allowed(client)
    }

    /// Record a query refused by a listener before the pipeline ran, for
    /// example a TCP, DoT or DoH connection closed at accept, which carries
    /// no DNS reply. Emits one event
    /// with action `refused` and rcode REFUSED, unless the refused-event
    /// limit is reached, in which case the query is counted as suppressed.
    /// `request` is called only if the event is emitted, and returns the
    /// query, if it can be had without waiting, so the event carries its name
    /// and type.
    pub fn refuse(&self, ctx: &QueryContext, request: impl FnOnce() -> Option<Message>) {
        self.warn_refused(ctx.client.ip());
        if !self.event_allowed(ctx.transport, Action::Refused) {
            return;
        }
        let request = request();
        let query = request.as_ref().and_then(|r| r.queries.first());
        let client = ctx.client.ip().to_canonical();
        self.sink.emit(QueryOutcome {
            client,
            transport: ctx.transport,
            qname: query.map(|q| q.name().clone()),
            qtype: query.map(|q| q.query_type()),
            rcode: ResponseCode::Refused,
            action: Action::Refused,
            upstream: None,
            attempts: Vec::new(),
            latency: ctx.received.elapsed(),
            client_name: self.snapshot.load().client_name(client),
            block_source: None,
            answers: Vec::new(),
            timestamp: SystemTime::now(),
        });
    }

    /// Decode a query from the wire and handle it.
    ///
    /// Returns `None` when the input is dropped without an answer: shorter
    /// than a header, or a response. No event is emitted for those. Every
    /// other input gets an answer and exactly one event. An unparsable body
    /// gets FORMERR, or REFUSED if the client is not allowed.
    pub async fn handle_wire(&self, ctx: &QueryContext, wire: &[u8]) -> Option<Reply> {
        match wire::decode_query(wire) {
            Decoded::Message(request) => {
                let response = self.handle(ctx, &request).await;
                Some(Reply {
                    response,
                    client_payload: request.max_payload(),
                })
            }
            Decoded::Malformed(header) => Some(Reply {
                response: self.malformed(ctx, &header),
                client_payload: 512,
            }),
            Decoded::Drop => {
                tracing::debug!(client = %ctx.client, "undecodable datagram dropped");
                None
            }
        }
    }

    /// Handle a parsed query and return the response for the client. Emits
    /// exactly one event.
    pub async fn handle(&self, ctx: &QueryContext, request: &Message) -> Message {
        self.run(ctx, request, None).await
    }

    /// Resolve `name`/`qtype` for the server itself (PRD § Telemetry,
    /// internal lookups), in-process with no socket.
    ///
    /// The query runs through the same stages as a client's, with the client
    /// ACL bypassed, and emits one event with transport `internal`, client
    /// [`INTERNAL_CLIENT`] and client name `burrowdns:<component>`. The
    /// result is the response message: failures are in its rcode (SERVFAIL
    /// when every upstream failed and nothing stale was cached), so there is
    /// no error case.
    ///
    /// The future is `Send`. To run it on the data plane from another runtime,
    /// move an `Arc<Pipeline>` into the spawned task:
    /// `data.spawn(async move { pipeline.lookup_internal(&n, t, "x").await })`.
    pub async fn lookup_internal(
        &self,
        name: &Name,
        qtype: RecordType,
        component: &str,
    ) -> Message {
        let mut name = name.clone();
        name.set_fqdn(true);
        let mut request = Message::new(0, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(name, qtype));
        let mut edns = Edns::new();
        edns.set_max_payload(wire::SERVER_UDP_PAYLOAD);
        request.edns = Some(edns);
        let ctx = QueryContext::new(SocketAddr::new(INTERNAL_CLIENT, 0), Transport::Internal);
        let client_name: Arc<str> = Arc::from(format!("burrowdns:{component}"));
        self.run(&ctx, &request, Some(client_name)).await
    }

    /// The addresses of `host` for the server's own connections (exporter
    /// and blocklist URLs), via [`Pipeline::lookup_internal`].
    ///
    /// - An IP literal (optionally in brackets) is returned as is, with no
    ///   lookup and no event.
    /// - `localhost` (case-insensitive, optional trailing dot) returns
    ///   `127.0.0.1` and `::1` with no lookup and no event: it counts as
    ///   loopback and is never resolved (PRD § Forwarding and Upstreams).
    /// - Otherwise A and AAAA are looked up concurrently (two events). Each
    ///   answer's CNAME chain is followed from `host`, up to 16 hops, and the
    ///   addresses at its end are returned, IPv4 first.
    /// - Unspecified addresses (`0.0.0.0`, `::`, which a blocked name gets in
    ///   `null` mode) are dropped, so a blocked host is never connected to.
    ///
    /// Fails with `InvalidInput` for an unparsable host and `NotFound` when
    /// no usable address remains.
    ///
    /// The returned future is `Send + 'static` (it owns a clone of the
    /// `Arc`), so the control plane can hand it straight to the data plane:
    /// `data.spawn(pipeline.resolve_addrs(host, "influxdb")).await`.
    pub fn resolve_addrs(
        self: &Arc<Self>,
        host: &str,
        component: &str,
    ) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static {
        let pipeline = Arc::clone(self);
        let host = host.to_owned();
        let component = component.to_owned();
        async move {
            let literal = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(&host);
            // `localhost` is loopback by rule and is never looked up
            // (PRD § Forwarding and Upstreams, plaintext rules).
            let bare = literal.strip_suffix('.').unwrap_or(literal);
            if bare.eq_ignore_ascii_case("localhost") {
                return Ok(vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ]);
            }
            if let Ok(ip) = literal.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            let mut name = Name::from_ascii(&host)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{host}: {e}")))?;
            name.set_fqdn(true);
            let (v4, v6) = tokio::join!(
                pipeline.lookup_internal(&name, RecordType::A, &component),
                pipeline.lookup_internal(&name, RecordType::AAAA, &component),
            );
            let mut addrs = chain_addresses(&name, &v4);
            addrs.extend(chain_addresses(&name, &v6));
            addrs.retain(|ip| !ip.is_unspecified());
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "{host}: no usable address (A: {}, AAAA: {})",
                        v4.metadata.response_code, v6.metadata.response_code
                    ),
                ));
            }
            Ok(addrs)
        }
    }

    /// Run the stages for one query, apply the header fix-ups and emit its
    /// single event. `client_name` overrides the `[clients.names]` lookup.
    async fn run(
        &self,
        ctx: &QueryContext,
        request: &Message,
        client_name: Option<Arc<str>>,
    ) -> Message {
        // `load_full` (an `Arc` clone), not `load`: the snapshot is held
        // across the upstream await.
        let snapshot = self.snapshot.load_full();
        let Disposition {
            mut response,
            action,
            upstream,
            attempts,
            block_source,
        } = self.process(&snapshot, ctx, request).await;
        finalize(request, &mut response);
        if !self.event_allowed(ctx.transport, action) {
            return response;
        }
        let query = request.queries.first();
        let client = ctx.client.ip().to_canonical();
        self.sink.emit(QueryOutcome {
            client,
            transport: ctx.transport,
            qname: query.map(|q| q.name().clone()),
            qtype: query.map(|q| q.query_type()),
            rcode: response.metadata.response_code,
            action,
            upstream,
            attempts,
            latency: ctx.received.elapsed(),
            client_name: client_name.or_else(|| snapshot.client_name(client)),
            block_source,
            answers: answer_strings(&response),
            timestamp: SystemTime::now(),
        });
        response
    }

    /// The stages, in order; the first that answers wins.
    async fn process(
        &self,
        snapshot: &Snapshot,
        ctx: &QueryContext,
        request: &Message,
    ) -> Disposition {
        // 1. Client ACL, on every listener transport, before anything else.
        //    Internal lookups are the server's own and bypass it.
        if ctx.transport != Transport::Internal && !snapshot.client_allowed(ctx.client.ip()) {
            self.warn_refused(ctx.client.ip());
            return server_answer(request, ResponseCode::Refused, Action::Refused);
        }
        // 2. Shape checks. Only standard queries with exactly one question
        //    are served.
        if request.metadata.message_type != MessageType::Query {
            return server_answer(request, ResponseCode::FormErr, Action::Error);
        }
        if request.metadata.op_code != OpCode::Query {
            return server_answer(request, ResponseCode::NotImp, Action::Error);
        }
        if request.queries.len() != 1 {
            return server_answer(request, ResponseCode::FormErr, Action::Error);
        }
        // 3. Strip ECS before any stage sees the request. The copy is made
        //    only when there is something to strip. Upstream queries are
        //    rebuilt without any client EDNS option anyway; this keeps ECS
        //    out of every earlier stage too.
        let stripped;
        let request = if burrow_upstream::has_ecs(request) {
            let mut copy = request.clone();
            burrow_upstream::strip_ecs(&mut copy);
            stripped = copy;
            &stripped
        } else {
            request
        };
        let query = &request.queries[0];
        // 4. Local records.
        match snapshot.local.lookup(query.name(), query.query_type()) {
            None => self.resolve(snapshot, request).await,
            Some(LocalAnswer::Records(records)) => local_records(request, records),
            Some(LocalAnswer::NoData) => {
                let mut d = local_records(request, Vec::new());
                d.response.authorities =
                    vec![synthetic_soa(query.name(), snapshot.local.default_ttl())];
                d
            }
            Some(LocalAnswer::Cname { chain, target }) => {
                self.chase(snapshot, request, chain, target).await
            }
        }
    }

    /// Resolve the external `target` of a local CNAME chain for the original
    /// qtype (stages 5–7; see the module docs) and prepend `chain`.
    async fn chase(
        &self,
        snapshot: &Snapshot,
        request: &Message,
        chain: Vec<Record>,
        target: Name,
    ) -> Disposition {
        let mut sub = request.clone();
        sub.queries[0].set_name(target);
        let mut d = self.resolve(snapshot, &sub).await;
        let mut answers = chain;
        answers.append(&mut d.response.answers);
        d.response.answers = answers;
        d.response.queries.clone_from(&request.queries);
        // The answer starts at a locally defined name (RFC 1035 § 4.1.1), and
        // the local part is unsigned, so AD cannot stand.
        d.response.metadata.authoritative = true;
        d.response.metadata.authentic_data = false;
        d
    }

    /// Stages 5–7 for the request's single question: blocking, cache,
    /// forwarding (with serve-stale and SERVFAIL on failure).
    async fn resolve(&self, snapshot: &Snapshot, request: &Message) -> Disposition {
        let query = &request.queries[0];
        let (name, qtype) = (query.name(), query.query_type());

        // 5. Allowlist, deny rules, blocklists.
        if let BlockDecision::Blocked { source } = snapshot.blocking.check_name(name) {
            let blocked =
                blocked_answer(name, qtype, snapshot.blocked_response, snapshot.blocked_ttl);
            let mut d = server_answer(request, blocked.rcode, Action::Blocked);
            d.response.answers = blocked.answers;
            d.response.authorities = blocked.authority;
            d.block_source = Some(snapshot.blocking.describe(&source));
            return d;
        }

        // 6. Cache: fresh entries only, in this snapshot's epoch.
        let epoch = snapshot.cache_epoch;
        let key =
            CacheKey::new(name, qtype, query.query_class()).with_dnssec(DnssecBits::of(request));
        if let Some(parts) = self.cache.get_in(epoch, &key, Instant::now()) {
            return from_cache(request, parts, Action::Cached);
        }

        // 7. Private names no forwarding rule claims stay on the LAN: NXDOMAIN
        //    with the synthetic SOA, not cached, never forwarded. A single
        //    label's DS, DNSKEY, NS and SOA queries are not private (see
        //    `PrivateNames::stays_local`). The cheap private test runs first so
        //    public names skip the rule lookup.
        if snapshot.private.stays_local(name, qtype)
            && snapshot.forward_names.lookup_name(name).is_none()
        {
            let mut d = server_answer(request, ResponseCode::NXDomain, Action::Local);
            d.response.authorities = vec![synthetic_soa(name, snapshot.local.default_ttl())];
            return d;
        }

        // Forward to the most specific rule's group, else the default,
        //    within the forwarding budget. The permit is held for the
        //    upstream attempts only.
        let Some(permit) = self.forward.admit().await else {
            return self.unanswered(
                request,
                epoch,
                &key,
                None,
                Vec::new(),
                &"forwarding budget exhausted",
            );
        };
        let result = snapshot.upstreams.route(name).query(request).await;
        drop(permit);
        match result {
            Ok(answer) => {
                // A truncated answer is incomplete; the client retries over
                // TCP and that answer is cached instead.
                if !answer.response.metadata.truncation {
                    let parts = ResponseParts {
                        rcode: answer.response.metadata.response_code,
                        authentic_data: answer.response.metadata.authentic_data,
                        answers: answer.response.answers.clone(),
                        authority: answer.response.authorities.clone(),
                        additional: answer.response.additionals.clone(),
                    };
                    let inserted = self.cache.insert_in(epoch, key, parts, Instant::now());
                    if inserted == Inserted::Oversize {
                        self.cache_oversize.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Disposition {
                    response: answer.response,
                    action: Action::Forwarded,
                    upstream: Some(answer.upstream),
                    attempts: answer.attempts,
                    block_source: None,
                }
            }
            Err(failure) => self.unanswered(
                request,
                epoch,
                &key,
                failure.upstream,
                failure.attempts,
                &failure.error,
            ),
        }
    }

    /// No upstream answer: every attempt failed, or none could be made
    /// within the forwarding budget. Serve a stale entry if there is one,
    /// else SERVFAIL.
    fn unanswered(
        &self,
        request: &Message,
        epoch: u64,
        key: &CacheKey,
        upstream: Option<Arc<str>>,
        attempts: Vec<Attempt>,
        error: &dyn std::fmt::Display,
    ) -> Disposition {
        let label = upstream.as_deref().unwrap_or("-");
        let mut d = if let Some(parts) = self.cache.get_stale_in(epoch, key, Instant::now()) {
            tracing::debug!(upstream = label, %error, "no upstream answer; serving stale");
            from_cache(request, parts, Action::Stale)
        } else {
            tracing::debug!(upstream = label, %error, "no upstream answer; answering SERVFAIL");
            server_answer(request, ResponseCode::ServFail, Action::Error)
        };
        d.upstream = upstream;
        d.attempts = attempts;
        d
    }

    /// FORMERR (or REFUSED for a disallowed client) for a query whose header
    /// parsed but whose body did not.
    fn malformed(&self, ctx: &QueryContext, header: &Header) -> Message {
        let snapshot = self.snapshot.load();
        let (rcode, action) = if snapshot.client_allowed(ctx.client.ip()) {
            (ResponseCode::FormErr, Action::Error)
        } else {
            self.warn_refused(ctx.client.ip());
            (ResponseCode::Refused, Action::Refused)
        };
        let mut response = Message::response(header.metadata.id, header.metadata.op_code);
        response.metadata = Metadata::response_from_request(&header.metadata);
        response.metadata.recursion_available = true;
        response.metadata.response_code = rcode;
        if !self.event_allowed(ctx.transport, action) {
            return response;
        }
        let client = ctx.client.ip().to_canonical();
        self.sink.emit(QueryOutcome {
            client,
            transport: ctx.transport,
            qname: None,
            qtype: None,
            rcode,
            action,
            upstream: None,
            attempts: Vec::new(),
            latency: ctx.received.elapsed(),
            client_name: snapshot.client_name(client),
            block_source: None,
            answers: Vec::new(),
            timestamp: SystemTime::now(),
        });
        response
    }
}

/// A response the server makes itself: the question echoed with `rcode`.
fn server_answer(request: &Message, rcode: ResponseCode, action: Action) -> Disposition {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata = Metadata::response_from_request(&request.metadata);
    response.metadata.response_code = rcode;
    response.queries.clone_from(&request.queries);
    Disposition {
        response,
        action,
        upstream: None,
        attempts: Vec::new(),
        block_source: None,
    }
}

/// An answer from local records (empty for NODATA): NOERROR, AA set.
fn local_records(request: &Message, records: Vec<Record>) -> Disposition {
    let mut d = server_answer(request, ResponseCode::NoError, Action::Local);
    d.response.metadata.authoritative = true;
    d.response.answers = records;
    d
}

/// A response rebuilt from a cache entry (TTLs already adjusted by the cache).
/// CD mirrors the query (via [`server_answer`]); the stored AD bit is shown
/// only to a client that set DO or AD (RFC 6840 § 5.8). A stale answer never
/// carries AD: its signatures may have expired since it was validated.
fn from_cache(request: &Message, parts: CachedAnswer, action: Action) -> Disposition {
    let mut d = server_answer(request, parts.rcode, action);
    d.response.metadata.authentic_data = parts.authentic_data
        && action != Action::Stale
        && (request.metadata.authentic_data || DnssecBits::of(request).dnssec_ok);
    d.response.answers = parts.answers;
    d.response.authorities = parts.authority;
    d.response.additionals = parts.additional;
    d
}

/// The answer section as text for the event: at most [`MAX_EVENT_ANSWERS`]
/// entries of at most [`MAX_EVENT_ANSWER_BYTES`] each, and at most
/// [`MAX_EVENT_ANSWERS_BYTES`] in all. A cut entry ends with
/// [`ELLIPSIS`]; entries that no longer fit are left out. Record data is
/// formatted into a bounded buffer, so even a 64 KB TXT costs no more than
/// the cap.
fn answer_strings(response: &Message) -> Vec<String> {
    let mut out = Vec::new();
    let mut left = MAX_EVENT_ANSWERS_BYTES;
    for record in response.answers.iter().take(MAX_EVENT_ANSWERS) {
        if left == 0 {
            break;
        }
        let Some(s) = bounded_text(&record.data, MAX_EVENT_ANSWER_BYTES.min(left)) else {
            break;
        };
        left -= s.len();
        out.push(s);
    }
    out
}

/// Marks an event answer string cut at its byte cap.
const ELLIPSIS: &str = "\u{2026}";

/// `value` as text in at most `cap` bytes, cut on a char boundary and ended
/// with [`ELLIPSIS`] when longer. `None` when `cap` cannot hold a cut entry.
fn bounded_text(value: &dyn std::fmt::Display, cap: usize) -> Option<String> {
    use std::fmt::Write;

    /// Keeps up to `cap` bytes, then fails the formatter so it stops.
    struct Bounded {
        buf: String,
        cap: usize,
        full: bool,
    }
    impl Write for Bounded {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let room = self.cap - self.buf.len();
            if s.len() <= room {
                self.buf.push_str(s);
                return Ok(());
            }
            self.buf.push_str(&s[..floor_boundary(s, room)]);
            self.full = true;
            Err(std::fmt::Error)
        }
    }

    // One byte past the cap tells "exactly `cap`" from "longer".
    let mut w = Bounded {
        buf: String::new(),
        cap: cap + 1,
        full: false,
    };
    let _ = write!(w, "{value}");
    if !w.full && w.buf.len() <= cap {
        return Some(w.buf);
    }
    let keep = cap.checked_sub(ELLIPSIS.len()).filter(|&k| k > 0)?;
    let mut s = w.buf;
    s.truncate(floor_boundary(&s, keep));
    s.push_str(ELLIPSIS);
    Some(s)
}

/// The largest char boundary of `s` at or below `at`.
fn floor_boundary(s: &str, at: usize) -> usize {
    let mut i = at.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// The A and AAAA addresses at the end of `name`'s CNAME chain in `response`.
fn chain_addresses(name: &Name, response: &Message) -> Vec<IpAddr> {
    let mut owner = name.clone();
    let mut out = Vec::new();
    for _ in 0..=MAX_ANSWER_CHAIN {
        let mut next = None;
        for record in response.answers.iter().filter(|r| r.name == owner) {
            match &record.data {
                RData::A(a) => out.push(IpAddr::V4(a.0)),
                RData::AAAA(a) => out.push(IpAddr::V6(a.0)),
                RData::CNAME(c) if next.is_none() => next = Some(c.0.clone()),
                _ => {}
            }
        }
        match next {
            Some(target) if out.is_empty() => owner = target,
            _ => break,
        }
    }
    out
}

/// Header and EDNS fix-ups applied to every response, whoever produced it:
/// the client's ID and RD bit, QR and RA set, and an OPT record exactly when
/// the query carried one (RFC 6891 § 6.1.1). Upstream EDNS options are never
/// passed through.
fn finalize(request: &Message, response: &mut Message) {
    let md = &mut response.metadata;
    md.id = request.metadata.id;
    md.message_type = MessageType::Response;
    md.op_code = request.metadata.op_code;
    md.recursion_desired = request.metadata.recursion_desired;
    md.recursion_available = true;
    response.edns = request.edns.as_ref().map(wire::response_edns);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transport;
    use burrow_upstream::{Group, QueryFuture, Upstream, UpstreamError};
    use hickory_proto::op::{Edns, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::net::SocketAddr;
    use std::str::FromStr;
    use std::sync::Mutex;

    #[derive(Debug)]
    struct Fake {
        label: Arc<str>,
        fail: bool,
    }

    impl Upstream for Fake {
        fn label(&self) -> &Arc<str> {
            &self.label
        }
        fn query<'a>(&'a self, request: &'a Message, _: Duration) -> QueryFuture<'a> {
            Box::pin(async move {
                if self.fail {
                    return Err(UpstreamError::Timeout);
                }
                let mut r = request.clone().into_response();
                r.edns = None; // finalize must restore OPT for an EDNS client
                Ok(r)
            })
        }
    }

    #[derive(Default)]
    struct Collect(Mutex<Vec<QueryOutcome>>);
    impl EventSink for Collect {
        fn emit(&self, o: QueryOutcome) {
            self.0.lock().unwrap().push(o);
        }
    }

    fn pipeline(allow: &[&str], fail: bool) -> (Pipeline, Arc<Collect>) {
        let up: Arc<dyn Upstream> = Arc::new(Fake {
            label: Arc::from("fake"),
            fail,
        });
        let allow = allow
            .iter()
            .map(|a| format!("\"{a}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let config = Config::from_toml_str(&format!(
            "[server]\nallow_clients = [{allow}]\n[upstreams.default]\nservers = [{{ url = \"udp://10.0.2.1\" }}]\n"
        ))
        .unwrap();
        let group = Group::new("default", vec![up], Duration::from_secs(1));
        let upstreams = Upstreams::from_groups([group], &[]).unwrap();
        let snap = Snapshot::build(&config, Arc::new(upstreams)).unwrap();
        let cache = Arc::new(Cache::new(&cache_config(&config.cache)));
        let sink = Arc::new(Collect::default());
        (Pipeline::new(snap, cache, sink.clone()), sink)
    }

    fn ctx(ip: &str) -> QueryContext {
        QueryContext::new(SocketAddr::new(ip.parse().unwrap(), 5353), Transport::Udp)
    }

    fn query() -> Message {
        let mut m = Message::new(4242, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(
            Name::from_str("a.example.").unwrap(),
            RecordType::A,
        ));
        m
    }

    #[test]
    fn bounded_text_cuts_on_a_char_boundary_with_an_ellipsis() {
        assert_eq!(bounded_text(&"short", 8).as_deref(), Some("short"));
        assert_eq!(bounded_text(&"exactly8", 8).as_deref(), Some("exactly8"));
        assert_eq!(
            bounded_text(&"ninechars", 8).as_deref(),
            Some("ninec\u{2026}")
        );
        // "é" is two bytes: a cut inside it backs off to the boundary before.
        let s = "aaaé".repeat(10);
        // Cap 7 keeps 4 bytes before the ellipsis: the 4th is inside "é".
        let cut = bounded_text(&s, 7).unwrap();
        assert!(cut.len() <= 7, "{cut:?}");
        assert!(cut.ends_with(ELLIPSIS));
        assert_eq!(cut, "aaa\u{2026}");
        // Too small to hold a cut entry, but a value that fits is kept.
        assert_eq!(bounded_text(&"abcdef", 3), None);
        assert_eq!(bounded_text(&"ab", 3).as_deref(), Some("ab"));
    }

    #[test]
    fn acl_matches_v4_mapped_v6() {
        let (p, _) = pipeline(&["192.168.0.0/16"], false);
        assert!(p.client_allowed("192.168.1.5".parse().unwrap()));
        assert!(p.client_allowed("::ffff:192.168.1.5".parse().unwrap()));
        assert!(!p.client_allowed("10.0.0.1".parse().unwrap()));
        assert!(!p.client_allowed("::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn forwarded_refused_and_servfail_each_emit_one_event() {
        let (p, ev) = pipeline(&["127.0.0.0/8"], false);
        let mut q = query();
        q.edns = Some(Edns::new());
        let r = p.handle(&ctx("127.0.0.1"), &q).await;
        assert_eq!(r.metadata.id, 4242);
        assert!(r.metadata.recursion_available && r.metadata.recursion_desired);
        assert!(r.edns.is_some(), "OPT echoed to an EDNS client");

        let r = p.handle(&ctx("10.1.1.1"), &query()).await;
        assert_eq!(r.metadata.response_code, ResponseCode::Refused);
        assert_eq!(r.queries.len(), 1);
        assert!(r.edns.is_none());

        let (pf, evf) = pipeline(&["127.0.0.0/8"], true);
        let r = pf.handle(&ctx("127.0.0.1"), &query()).await;
        assert_eq!(r.metadata.response_code, ResponseCode::ServFail);

        let ev = ev.0.lock().unwrap();
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].action, Action::Forwarded);
        assert_eq!(ev[0].upstream.as_deref(), Some("fake"));
        assert_eq!(ev[0].qtype, Some(RecordType::A));
        assert_eq!(ev[1].action, Action::Refused);
        assert_eq!(ev[1].rcode, ResponseCode::Refused);
        let evf = evf.0.lock().unwrap();
        assert_eq!(evf.len(), 1);
        assert_eq!(evf[0].action, Action::Error);
        assert_eq!(evf[0].rcode, ResponseCode::ServFail);
        assert_eq!(evf[0].upstream.as_deref(), Some("fake"));
    }

    /// An upstream that answers every query with one record built by
    /// `answer`, optionally only after a permit is added to `gate`.
    struct Scripted {
        label: Arc<str>,
        answer: fn(&Name) -> Option<Record>,
        gate: Option<Arc<tokio::sync::Semaphore>>,
        queries: AtomicU64,
    }

    impl std::fmt::Debug for Scripted {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Scripted")
                .field("label", &self.label)
                .finish()
        }
    }

    impl Upstream for Scripted {
        fn label(&self) -> &Arc<str> {
            &self.label
        }
        fn query<'a>(&'a self, request: &'a Message, _: Duration) -> QueryFuture<'a> {
            Box::pin(async move {
                self.queries.fetch_add(1, Ordering::Relaxed);
                if let Some(gate) = &self.gate {
                    gate.acquire().await.unwrap().forget();
                }
                let Some(record) = (self.answer)(request.queries[0].name()) else {
                    return Err(UpstreamError::Timeout);
                };
                let mut r = request.clone().into_response();
                r.answers.push(record);
                Ok(r)
            })
        }
    }

    fn scripted(
        label: &str,
        answer: fn(&Name) -> Option<Record>,
        gate: Option<Arc<tokio::sync::Semaphore>>,
    ) -> Arc<Scripted> {
        Arc::new(Scripted {
            label: Arc::from(label),
            answer,
            gate,
            queries: AtomicU64::new(0),
        })
    }

    fn old_route(name: &Name) -> Option<Record> {
        Some(Record::from_rdata(
            name.clone(),
            300,
            RData::A(hickory_proto::rr::rdata::A::new(192, 0, 2, 1)),
        ))
    }

    fn new_route(name: &Name) -> Option<Record> {
        Some(Record::from_rdata(
            name.clone(),
            300,
            RData::A(hickory_proto::rr::rdata::A::new(198, 51, 100, 7)),
        ))
    }

    fn dead_route(_: &Name) -> Option<Record> {
        None
    }

    /// A TXT answer of about 5000 bytes of wire, over the 4 KiB cache limit.
    fn big_txt(name: &Name) -> Option<Record> {
        let strings = vec!["x".repeat(250); 20];
        Some(Record::from_rdata(
            name.clone(),
            300,
            RData::TXT(
                hickory_proto::rr::rdata::TXT::try_new(strings.into_iter().map(String::into_bytes))
                    .unwrap(),
            ),
        ))
    }

    const TEST_CONFIG: &str = "[server]\nallow_clients = [\"127.0.0.0/8\"]\n\
                               [upstreams.default]\nservers = [{ url = \"udp://10.0.2.1\" }]\n";

    /// A snapshot whose default group is the single upstream `up`.
    fn snapshot_over(up: Arc<Scripted>) -> Snapshot {
        let config = Config::from_toml_str(TEST_CONFIG).unwrap();
        let group = Group::new("default", vec![up], Duration::from_secs(1));
        let upstreams = Upstreams::from_groups([group], &[]).unwrap();
        Snapshot::build(&config, Arc::new(upstreams)).unwrap()
    }

    fn pipeline_over(up: Arc<Scripted>) -> (Arc<Pipeline>, Arc<Collect>) {
        let config = Config::from_toml_str(TEST_CONFIG).unwrap();
        let cache = Arc::new(Cache::new(&cache_config(&config.cache)));
        let sink = Arc::new(Collect::default());
        let p = Pipeline::new(snapshot_over(up), cache, sink.clone());
        (Arc::new(p), sink)
    }

    fn first_ip(m: &Message) -> Option<String> {
        m.answers.iter().find_map(|r| match &r.data {
            RData::A(a) => Some(a.0.to_string()),
            _ => None,
        })
    }

    #[tokio::test]
    async fn oversize_answer_is_served_not_cached_and_counted() {
        let up = scripted("big", big_txt, None);
        let (p, ev) = pipeline_over(up.clone());
        let mut q = query();
        q.queries[0].set_query_type(RecordType::TXT);
        for round in 1..=2 {
            let r = p.handle(&ctx("127.0.0.1"), &q).await;
            assert_eq!(r.metadata.response_code, ResponseCode::NoError);
            assert_eq!(r.answers.len(), 1, "the oversize answer is served");
            assert!(r.to_vec().unwrap().len() > 4096);
            assert_eq!(p.cache_oversize(), round);
        }
        assert_eq!(
            up.queries.load(Ordering::Relaxed),
            2,
            "never answered from cache"
        );
        assert!(p.cache().is_empty());
        assert!(
            ev.0.lock()
                .unwrap()
                .iter()
                .all(|e| e.action == Action::Forwarded)
        );

        // A small answer is cached and not counted.
        let (p, _) = pipeline_over(scripted("small", old_route, None));
        p.handle(&ctx("127.0.0.1"), &query()).await;
        assert_eq!(p.cache().len(), 1);
        assert_eq!(p.cache_oversize(), 0);
    }

    #[tokio::test]
    async fn swap_keeps_the_cache_and_swap_routes_empties_it() {
        let (p, _) = pipeline_over(scripted("old", old_route, None));
        let ask = |p: Arc<Pipeline>| async move {
            first_ip(&p.handle(&ctx("127.0.0.1"), &query()).await)
        };
        assert_eq!(ask(p.clone()).await.as_deref(), Some("192.0.2.1"));

        // Same routes: the cached answer keeps serving after the swap.
        let new = scripted("new", new_route, None);
        p.swap(snapshot_over(new.clone()));
        assert_eq!(ask(p.clone()).await.as_deref(), Some("192.0.2.1"));
        assert_eq!(new.queries.load(Ordering::Relaxed), 0);

        // Changed routes: the next query goes to the new upstream.
        p.swap_routes(snapshot_over(new.clone()));
        assert!(p.cache().is_empty());
        assert_eq!(ask(p.clone()).await.as_deref(), Some("198.51.100.7"));
        assert_eq!(ask(p.clone()).await.as_deref(), Some("198.51.100.7"));
        assert_eq!(new.queries.load(Ordering::Relaxed), 1, "then cached again");
    }

    /// An answer from the old route that arrives after the routes changed is
    /// served to its own client but never cached for the new route.
    #[tokio::test]
    async fn in_flight_old_route_answer_does_not_repopulate_the_cache() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let old = scripted("old", old_route, Some(gate.clone()));
        let (p, ev) = pipeline_over(old.clone());

        let in_flight = tokio::spawn({
            let p = p.clone();
            async move { p.handle(&ctx("127.0.0.1"), &query()).await }
        });
        // Wait until the query is at the old upstream.
        while old.queries.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        let new = scripted("new", new_route, None);
        p.swap_routes(snapshot_over(new.clone()));
        gate.add_permits(1);
        let late = in_flight.await.unwrap();
        assert_eq!(first_ip(&late).as_deref(), Some("192.0.2.1"));
        assert!(p.cache().is_empty(), "the late old-route answer was cached");

        let r = p.handle(&ctx("127.0.0.1"), &query()).await;
        assert_eq!(first_ip(&r).as_deref(), Some("198.51.100.7"));
        assert_eq!(new.queries.load(Ordering::Relaxed), 1);
        let ev = ev.0.lock().unwrap();
        assert_eq!(ev.last().unwrap().action, Action::Forwarded);
    }

    /// A stale entry from the old route is not served after the routes
    /// changed; after a reload that kept the routes it still is.
    #[tokio::test]
    async fn stale_entry_survives_swap_but_not_swap_routes() {
        let past = Instant::now() - Duration::from_secs(400);
        let key = CacheKey::new(
            &Name::from_str("a.example.").unwrap(),
            RecordType::A,
            hickory_proto::rr::DNSClass::IN,
        );
        let parts = || ResponseParts {
            rcode: ResponseCode::NoError,
            authentic_data: false,
            answers: vec![old_route(&Name::from_str("a.example.").unwrap()).unwrap()],
            authority: vec![],
            additional: vec![],
        };

        let (p, ev) = pipeline_over(scripted("old", old_route, None));
        assert!(p.cache().insert(key.clone(), parts(), past));
        p.swap(snapshot_over(scripted("dead", dead_route, None)));
        let r = p.handle(&ctx("127.0.0.1"), &query()).await;
        assert_eq!(first_ip(&r).as_deref(), Some("192.0.2.1"), "stale kept");

        assert!(p.cache().insert(key, parts(), past));
        p.swap_routes(snapshot_over(scripted("dead", dead_route, None)));
        let r = p.handle(&ctx("127.0.0.1"), &query()).await;
        assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
        let ev = ev.0.lock().unwrap();
        let actions: Vec<_> = ev.iter().map(|e| e.action).collect();
        assert_eq!(actions, [Action::Stale, Action::Error]);
    }

    /// The blocklist refresh's read-copy-update keeps the epoch of the
    /// snapshot it copies, so the cache keeps serving after it.
    #[tokio::test]
    async fn block_set_swap_keeps_the_cache_epoch() {
        let up = scripted("old", old_route, None);
        let (p, _) = pipeline_over(up.clone());
        p.swap_routes(snapshot_over(up.clone()));
        p.handle(&ctx("127.0.0.1"), &query()).await;
        p.swap_block_set(Arc::new(BlockSet::default()));
        p.handle(&ctx("127.0.0.1"), &query()).await;
        assert_eq!(up.queries.load(Ordering::Relaxed), 1, "second query cached");
    }

    #[tokio::test]
    async fn shape_checks() {
        let (p, ev) = pipeline(&["127.0.0.0/8"], false);
        let mut two = query();
        two.add_query(Query::query(
            Name::from_str("b.example.").unwrap(),
            RecordType::A,
        ));
        let r = p.handle(&ctx("127.0.0.1"), &two).await;
        assert_eq!(r.metadata.response_code, ResponseCode::FormErr);

        let mut notify = query();
        notify.metadata.op_code = OpCode::Notify;
        let r = p.handle(&ctx("127.0.0.1"), &notify).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NotImp);

        // Malformed body: FORMERR for an allowed client, REFUSED otherwise.
        let hdr = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let r = p.handle_wire(&ctx("127.0.0.1"), &hdr).await.unwrap();
        assert_eq!(r.response.metadata.response_code, ResponseCode::FormErr);
        assert_eq!(r.response.metadata.id, 0x1234);
        let r = p.handle_wire(&ctx("10.0.0.1"), &hdr).await.unwrap();
        assert_eq!(r.response.metadata.response_code, ResponseCode::Refused);
        assert!(p.handle_wire(&ctx("127.0.0.1"), &hdr[..5]).await.is_none());

        let ev = ev.0.lock().unwrap();
        let actions: Vec<_> = ev.iter().map(|e| e.action).collect();
        assert_eq!(
            actions,
            [Action::Error, Action::Error, Action::Error, Action::Refused],
            "one event per answered query, none for a dropped one"
        );
    }
}
