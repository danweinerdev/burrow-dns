//! Blocklist loading and refresh (PRD § Blocking, § Performance › Thread budget).
//!
//! # Where things run
//!
//! [`BlocklistManager`] lives on the **control plane** (a current-thread runtime). It does the
//! downloads there, asynchronously, at most [`MAX_CONCURRENT_FETCHES`] at once. Everything that is
//! bulk CPU work or blocking IO (reading a local list file, parsing list text, building the
//! [`BlockSet`]) runs on the **data plane's blocking pool** through a [`Handle`]. The control plane
//! never calls `spawn_blocking` on its own runtime, and never calls `getaddrinfo`: list hosts are
//! resolved through the server's own pipeline by [`PipelineResolver`].
//!
//! # Keep previous
//!
//! A failed fetch keeps that list's own previous names, including names another list also
//! contains. A source's contents are the names the live set attributes to it
//! ([`BlockSet::entries_for`]) plus the names it lists that an earlier source shadows
//! ([`Shadowed`]): the set attributes a name that two lists share to the first one only, so a
//! read-back from the set alone would lose it for the second list. Only those shadowed names are
//! retained, keyed by the list's **display name** (its configured `name`, or its redacted URL or
//! path, see [`burrow_rules::block::source_names`]) rather than by index, so reordering, inserting
//! or removing lists (including through [`BlocklistManager::set_sources`]) keeps each list's own
//! contents, and a rotated URL token or fragment does not lose them either. `check` rejects two
//! lists with the same display name, so the key is unambiguous. A list that was never loaded
//! successfully, or is no longer configured, contributes nothing and is reported as
//! [`SourceStatus::NeverLoaded`].
//!
//! The rebuild reads a failed list back from the set **this manager last built**, not from
//! whatever is live: a config reload swaps a whole snapshot and may briefly put back the set it
//! read before a refresh published, and the manager must not lose names to that.
//!
//! # No valid entries
//!
//! A **download** that parses to zero valid names (an HTML error or login page, an empty body) is
//! a failure for a previously loaded list, one that has ever loaded successfully, even if it
//! loaded empty: it keeps its previous contents (possibly none), as above, is reported as
//! [`NO_VALID_ENTRIES`], and is retried. A never-loaded list loads empty and warns; from then on
//! it is previously loaded. There is no shrink threshold: one valid name is a success. A local
//! file is not a download: an emptied file is what the operator wrote, and loads empty.
//!
//! # Retry backoff
//!
//! A list whose last fetch failed (never loaded, or keeping its previous contents) is retried on
//! its own schedule, keyed by display name like the kept names: after
//! [`retry_delay`]`(1, refresh)` = min(1 minute, `refresh`), doubling with each consecutive
//! failure up to `refresh` (`blocking.refresh`, set with [`BlocklistManager::with_refresh`]).
//! [`BlocklistManager::retry_due`] fetches only the lists whose retry is due; every other list
//! keeps what it has (read back as for a failed fetch), and the whole set is rebuilt and swapped
//! like any refresh. A success, by retry or by the regular refresh, drops the list's retry, so it
//! returns to the regular schedule. The schedule is a few bytes per failed list.
//!
//! # Memory
//!
//! Idle, the manager holds the live set plus, per source, nothing for a list no other list
//! overlaps and otherwise one `\n`-separated string of the shadowed names (~33 B per 32-byte name,
//! see [`Shadowed`]). The rest of a failed source's contents is read back out of the live set, so
//! the retained copy is bounded by the overlap between lists, not by their size.
//!
//! Peak during a rebuild is the manager's last set + every source's own names (the fresh parses,
//! and a `Box<str>` per name for a reconstructed list: a failed source's, or on a retry every
//! source not fetched) + the copy of the retained
//! names handed to the rebuild + the new set. The fresh parses are dropped when the rebuild
//! returns and the reconstructed lists never outlive it. Raw list text is dropped right after
//! parsing, and a download holds its permit until its list is parsed, so at most
//! [`MAX_CONCURRENT_FETCHES`] raw bodies exist at once (of which at most 2 are parsed at a time, on
//! the blocking pool). The old set is freed when the last in-flight query drops it after the
//! swap.
//!
//! # Cancel safety
//!
//! Nothing is published until the final, synchronous step of [`BlocklistManager::refresh_all`]
//! and [`BlocklistManager::retry_due`] (swap and bookkeeping, retry schedule included, with no
//! `.await` in between), so dropping the future at any earlier point leaves the live set and the
//! manager untouched. [`BlocklistManager::run`] relies on this to stop
//! promptly at shutdown.

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use burrow_config::{ListSource, ListSourceKind};
use burrow_rules::block::{BlockSet, ParsedList, Shadowed, SourceId, parse_list, source_names};
use burrow_telemetry::http::{HttpClient, Resolve};
use flate2::read::GzDecoder;
use hyper::header::CONTENT_ENCODING;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::pipeline::Pipeline;
use crate::tcp::stopped;

/// A list body or file larger than this is a failure for that source.
pub const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Redirects followed per download unless [`BlocklistManager::with_max_redirects`] says otherwise
/// (the `blocking.max_redirects` default).
pub const DEFAULT_MAX_REDIRECTS: u32 = 3;

/// Downloads in flight at once. A download holds its permit until that list has been parsed, so at
/// most this many raw bodies are buffered.
pub const MAX_CONCURRENT_FETCHES: usize = 4;

/// Whole-request timeout for one list download (lists are large; the exporters' 10 s is too short).
pub const LIST_FETCH_TIMEOUT: Duration = Duration::from_secs(120);

/// The failure reported for a previously loaded list whose download has no valid names.
const NO_VALID_ENTRIES: &str = "no valid entries";

/// The first retry of a failed list comes this long after the failure (or after `refresh`, if
/// that is shorter).
const FIRST_RETRY: Duration = Duration::from_secs(60);

/// The `blocking.refresh` default, until [`BlocklistManager::with_refresh`] says otherwise.
const DEFAULT_REFRESH: Duration = Duration::from_secs(24 * 60 * 60);

/// Wait before retrying a list that has failed `failures` (≥ 1) times in a row: 1 minute,
/// doubling with each failure, never more than `refresh`.
fn retry_delay(failures: u32, refresh: Duration) -> Duration {
    let doublings = failures.saturating_sub(1).min(31);
    FIRST_RETRY
        .checked_mul(1 << doublings)
        .unwrap_or(Duration::MAX)
        .min(refresh)
}

/// A failed list's retry: consecutive failures, when it is due, and the last error.
#[derive(Debug, Clone)]
struct Retry {
    failures: u32,
    due: Instant,
    error: String,
}

/// Resolves host names through the pipeline's own lookup path (local records, allow/block, cache,
/// upstreams), on the data plane. Reported as internal queries with client name
/// `burrowdns:<component>`.
pub struct PipelineResolver {
    pipeline: Arc<Pipeline>,
    data: Handle,
    component: String,
}

impl PipelineResolver {
    /// `component` names the caller in telemetry, e.g. `"blocklist"`, `"influxdb"`.
    pub fn new(pipeline: Arc<Pipeline>, data: Handle, component: impl Into<String>) -> Self {
        Self {
            pipeline,
            data,
            component: component.into(),
        }
    }
}

impl Resolve for PipelineResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        let job = self
            .data
            .spawn(self.pipeline.resolve_addrs(host, &self.component));
        Box::pin(async move {
            let ips = job.await.map_err(io::Error::other)??;
            Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect())
        })
    }
}

/// What a refresh did for one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceStatus {
    /// Loaded now; the number of names attributed to this source in the new set.
    Fresh(usize),
    /// The fetch failed; the previous entries (count) were kept.
    KeptPrevious(usize, String),
    /// Never loaded successfully, so it contributes nothing.
    NeverLoaded(String),
}

/// One source's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReport {
    /// Display name: the URL or path, redacted (see `burrow_rules::block::display_name`), as in
    /// `BlockSet::source_name`.
    pub name: String,
    pub status: SourceStatus,
}

impl SourceReport {
    /// Names attributed to this source in the live set (0 when never loaded). A name listed by
    /// an earlier source too counts for that earlier source only.
    pub fn entries(&self) -> usize {
        match self.status {
            SourceStatus::Fresh(n) | SourceStatus::KeptPrevious(n, _) => n,
            SourceStatus::NeverLoaded(_) => 0,
        }
    }
}

/// Result of one [`BlocklistManager::refresh_all`], in configured source order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefreshReport {
    pub sources: Vec<SourceReport>,
}

impl RefreshReport {
    /// `(display name, entries)` per source, for the `dns_blocklist` gauge.
    pub fn entry_counts(&self) -> impl Iterator<Item = (&str, usize)> {
        self.sources.iter().map(|s| (s.name.as_str(), s.entries()))
    }

    /// Sources whose last fetch failed (kept previous or never loaded).
    pub fn failures(&self) -> impl Iterator<Item = &SourceReport> {
        self.sources
            .iter()
            .filter(|s| !matches!(s.status, SourceStatus::Fresh(_)))
    }
}

/// Fetches, parses and swaps blocklists. Control plane only; see the module docs.
pub struct BlocklistManager {
    sources: Vec<ListSource>,
    pipeline: Arc<Pipeline>,
    data: Handle,
    http: HttpClient,
    max_redirects: u32,
    max_list_bytes: usize,
    /// Per list, by display name: present once it has loaded successfully, holding the names the
    /// set attributes to an earlier source instead. See the module docs.
    shadowed: HashMap<String, Shadowed>,
    /// The set this manager last built and published. A failed list is rebuilt from this, never
    /// from whatever the pipeline happens to hold. See the module docs.
    last: Arc<BlockSet>,
    /// `blocking.refresh`: the cap on a failed list's retry backoff.
    refresh: Duration,
    /// Per list whose last fetch failed, by display name: its retry. See the module docs.
    retry: HashMap<String, Retry>,
}

/// Result of loading one source: the parsed list and whether it was downloaded (a URL list), or a
/// message.
type Loaded = Result<(ParsedList, bool), String>;

/// One source's input to a rebuild.
enum Input {
    /// Fetched now.
    Fetched(Loaded),
    /// Not fetched this time (a retry of other lists): it keeps what it has, and its last error
    /// if its last fetch failed.
    Unfetched(Option<String>),
}

impl BlocklistManager {
    /// `http` should resolve through a [`PipelineResolver`] with component `"blocklist"`. Its body
    /// cap and timeout are set here to [`MAX_LIST_BYTES`] and [`LIST_FETCH_TIMEOUT`].
    pub fn new(
        sources: Vec<ListSource>,
        pipeline: Arc<Pipeline>,
        data: Handle,
        http: HttpClient,
    ) -> Self {
        let http = http
            .with_max_response_bytes(MAX_LIST_BYTES)
            .with_timeout(LIST_FETCH_TIMEOUT);
        let last = pipeline.block_set();
        let mut m = Self {
            sources: Vec::new(),
            pipeline,
            data,
            http,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_list_bytes: MAX_LIST_BYTES,
            shadowed: HashMap::new(),
            last,
            refresh: DEFAULT_REFRESH,
            retry: HashMap::new(),
        };
        m.set_sources(sources);
        m
    }

    /// Redirects followed per download (`blocking.max_redirects`; 0 disables). Default
    /// `DEFAULT_MAX_REDIRECTS`.
    pub fn with_max_redirects(mut self, n: u32) -> Self {
        self.max_redirects = n;
        self
    }

    /// `blocking.refresh`, which caps a failed list's retry backoff. Default 24 h.
    pub fn with_refresh(mut self, refresh: Duration) -> Self {
        self.set_refresh(refresh);
        self
    }

    /// Changes `blocking.refresh` (config reload). Retries already scheduled further out than
    /// the new cap from `now` are brought forward to it.
    pub fn set_refresh(&mut self, refresh: Duration) {
        self.refresh = refresh;
        let latest = after(Instant::now(), refresh);
        for r in self.retry.values_mut() {
            r.due = r.due.min(latest);
        }
    }

    /// When the earliest failed list's retry is due, if any list's last fetch failed. Pass that
    /// instant (or any later one) to [`retry_due`](Self::retry_due) once it has come.
    pub fn next_retry(&self) -> Option<Instant> {
        self.retry.values().map(|r| r.due).min()
    }

    /// Lowers the size cap for list bodies (compressed on the wire, and decompressed text).
    /// Default [`MAX_LIST_BYTES`]; mainly for tests.
    pub fn with_max_list_bytes(mut self, max: usize) -> Self {
        self.max_list_bytes = max;
        self.http = self.http.with_max_response_bytes(max);
        self
    }

    /// Replaces the configured sources (config reload). Takes effect at the next
    /// [`refresh_all`](Self::refresh_all), which always rebuilds the whole set, so changed order or
    /// URLs (hence changed `SourceId`s) are handled. Previous contents are kept **by display
    /// name**: a list still present keeps its entries if its fetch fails, a removed or renamed
    /// list is dropped, a new list that fails is `NeverLoaded`. A list still present keeps its
    /// retry schedule; a removed list's retry is dropped. More than `u16::MAX` sources are
    /// truncated.
    pub fn set_sources(&mut self, mut sources: Vec<ListSource>) {
        if sources.len() > usize::from(u16::MAX) {
            tracing::warn!(
                count = sources.len(),
                "too many blocklist sources, truncating"
            );
            sources.truncate(usize::from(u16::MAX));
        }
        let names = source_names(&sources);
        self.retry.retain(|name, _| names.contains(name));
        self.sources = sources;
    }

    /// Re-installs the set this manager last built. A config reload swaps a whole snapshot, whose
    /// block set was read before a refresh could publish; this puts the manager's set back.
    pub fn republish(&self) {
        self.pipeline.swap_block_set(Arc::clone(&self.last));
    }

    /// Loads every source, rebuilds the set and swaps it into the pipeline. See the module docs.
    pub async fn refresh_all(&mut self) -> RefreshReport {
        let fetch = vec![true; self.sources.len()];
        self.refresh(fetch).await
    }

    /// Retries the failed lists whose retry is due at `now` (see
    /// [`next_retry`](Self::next_retry)): fetches only those, then rebuilds the set and swaps it
    /// in, every other list keeping what it has. `None`, fetching nothing, when no retry is due.
    pub async fn retry_due(&mut self, now: Instant) -> Option<RefreshReport> {
        let fetch: Vec<bool> = source_names(&self.sources)
            .iter()
            .map(|name| self.retry.get(name).is_some_and(|r| r.due <= now))
            .collect();
        if !fetch.contains(&true) {
            return None;
        }
        Some(self.refresh(fetch).await)
    }

    /// Loads the sources marked in `fetch`, rebuilds the set from them and every other source's
    /// current contents, swaps it in, and reschedules the fetched sources' retries.
    async fn refresh(&mut self, fetch: Vec<bool>) -> RefreshReport {
        let names = source_names(&self.sources);
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES));
        let mut tasks = JoinSet::new();
        let mut inputs: Vec<Input> = Vec::with_capacity(names.len());
        for (i, (source, name)) in self.sources.iter().zip(&names).enumerate() {
            if !fetch.get(i).copied().unwrap_or(false) {
                inputs.push(Input::Unfetched(
                    self.retry.get(name).map(|r| r.error.clone()),
                ));
                continue;
            }
            inputs.push(Input::Fetched(Err("refresh task failed".into())));
            let (http, data, permits) = (self.http.clone(), self.data.clone(), permits.clone());
            let (redirects, cap, source) =
                (self.max_redirects, self.max_list_bytes, source.clone());
            tasks
                .spawn(async move { (i, load(source, http, data, permits, redirects, cap).await) });
        }
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((i, r)) => inputs[i] = Input::Fetched(r),
                Err(e) => tracing::error!(error = %e, "blocklist load task failed"),
            }
        }

        let old = Arc::clone(&self.last);
        let build = {
            // Only the small bookkeeping is cloned into the rebuild (display names, shadowed
            // names); it comes back with the result, and stays put if the rebuild panics.
            let (names, shadowed) = (names.clone(), self.shadowed.clone());
            let old = Arc::clone(&old);
            self.data
                .spawn_blocking(move || rebuild(&old, names, inputs, shadowed))
        };
        let Rebuilt {
            set,
            report,
            shadowed,
            empty,
        } = match build.await {
            Ok(done) => done,
            Err(e) => {
                tracing::error!(error = %e, "blocklist rebuild failed, keeping the live set");
                // Nothing was published, so every list fetched now failed: it is retried on its
                // backoff (and a retry that was due is not due again at once).
                let now = Instant::now();
                for (name, _) in names.iter().zip(&fetch).filter(|(_, f)| **f) {
                    self.failed(name, "rebuild failed", now);
                }
                return self.fallback_report(&names, &old);
            }
        };

        // Publish: synchronous from here on, so cancellation cannot split these.
        let set = Arc::new(set);
        self.pipeline.swap_block_set(Arc::clone(&set));
        self.last = set;
        self.shadowed = shadowed;
        let now = Instant::now();
        for (i, s) in report.sources.iter().enumerate() {
            if !fetch.get(i).copied().unwrap_or(false) {
                continue;
            }
            match &s.status {
                SourceStatus::Fresh(n) => {
                    self.retry.remove(&s.name);
                    if empty.get(i).copied().unwrap_or(false) {
                        tracing::warn!(list = %s.name, "blocklist has no valid entries, loaded empty");
                    } else {
                        tracing::info!(list = %s.name, entries = n, "blocklist loaded");
                    }
                }
                SourceStatus::KeptPrevious(n, e) => {
                    let retry_in = self.failed(&s.name, e, now);
                    tracing::warn!(list = %s.name, entries = n, error = %e, ?retry_in, "blocklist refresh failed, kept previous entries");
                }
                SourceStatus::NeverLoaded(e) => {
                    let retry_in = self.failed(&s.name, e, now);
                    tracing::warn!(list = %s.name, error = %e, ?retry_in, "blocklist never loaded, contributes nothing");
                }
            }
        }
        report
    }

    /// Records a failed fetch of the list `name` at `now`: its retry is due after the next step of
    /// its backoff, which is returned.
    fn failed(&mut self, name: &str, error: &str, now: Instant) -> Duration {
        let failures = self.retry.get(name).map_or(0, |r| r.failures);
        let failures = failures.saturating_add(1);
        let delay = retry_delay(failures, self.refresh);
        self.retry.insert(
            name.to_owned(),
            Retry {
                failures,
                due: after(now, delay),
                error: error.to_owned(),
            },
        );
        delay
    }

    /// Report for a rebuild that panicked: the live set is unchanged.
    fn fallback_report(&self, names: &[String], old: &BlockSet) -> RefreshReport {
        let msg = "rebuild failed".to_string();
        let sources = names
            .iter()
            .map(|name| {
                let kept = self
                    .shadowed
                    .contains_key(name)
                    .then(|| find_source(old, name))
                    .flatten();
                let status = match kept {
                    Some(id) => SourceStatus::KeptPrevious(old.count_for(id), msg.clone()),
                    None => SourceStatus::NeverLoaded(msg.clone()),
                };
                SourceReport {
                    name: name.clone(),
                    status,
                }
            })
            .collect();
        RefreshReport { sources }
    }

    /// The refresh loop: one refresh immediately, then one `interval` after each finishes, and in
    /// between each failed list's retries, until `shutdown` becomes true. `interval` is
    /// `blocking.refresh`, and also caps the retry backoff.
    pub async fn run(mut self, interval: Duration, mut shutdown: watch::Receiver<bool>) {
        self.set_refresh(interval);
        let mut next = Instant::now();
        loop {
            let wake = self.next_retry().map_or(next, |r| r.min(next));
            tokio::select! {
                () = tokio::time::sleep_until(wake) => {}
                () = stopped(&mut shutdown) => return,
            }
            let now = Instant::now();
            let full = now >= next;
            tokio::select! {
                _ = async {
                    if full {
                        self.refresh_all().await;
                    } else {
                        self.retry_due(now).await;
                    }
                } => {}
                () = stopped(&mut shutdown) => return,
            }
            if full {
                next = after(Instant::now(), interval);
            }
        }
    }
}

/// `now + delay`, or as far ahead as the clock goes.
fn after(now: Instant, delay: Duration) -> Instant {
    now.checked_add(delay)
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 24 * 60 * 60)))
        .unwrap_or(now)
}

/// Downloads (control plane) or reads (blocking pool) one source and parses it on the blocking pool.
///
/// A URL download holds a [`MAX_CONCURRENT_FETCHES`] permit until its list is parsed, so raw bodies
/// cannot pile up behind the blocking pool.
async fn load(
    source: ListSource,
    http: HttpClient,
    data: Handle,
    permits: Arc<Semaphore>,
    max_redirects: u32,
    cap: usize,
) -> Loaded {
    // Read before `into_kind` consumes the source: the list's own plaintext allowance.
    let allow_plaintext = source.allow_plaintext();
    match source.into_kind() {
        ListSourceKind::Url(url) => {
            let _permit = permits.acquire().await.map_err(|e| e.to_string())?;
            let (body, gzip) = {
                let resp = http
                    .get_following_with(
                        &url,
                        &[("accept", "text/plain, */*"), ("accept-encoding", "gzip")],
                        max_redirects,
                        allow_plaintext,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                if !(200..300).contains(&resp.status) {
                    return Err(format!("HTTP status {}", resp.status));
                }
                let gzip = resp
                    .headers
                    .get(CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
                (resp.body, gzip)
            };
            // Decompression is CPU work, so it runs here on the blocking pool with the parse.
            data.spawn_blocking(move || {
                if !gzip {
                    return Ok((parse_list(&String::from_utf8_lossy(&body)), true));
                }
                let text = inflate_capped(&body, cap)?;
                Ok((parse_list(&String::from_utf8_lossy(&text)), true))
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e: io::Error| e.to_string())
        }
        ListSourceKind::File(path) => {
            let read = data.spawn_blocking(move || {
                let mut text = Vec::new();
                std::fs::File::open(&path)?
                    .take(cap as u64 + 1)
                    .read_to_end(&mut text)?;
                if text.len() > cap {
                    return Err(io::Error::other("list file too large"));
                }
                Ok((parse_list(&String::from_utf8_lossy(&text)), false))
            });
            read.await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }
}

/// Gunzips `body`, failing as soon as the output passes `cap` bytes, so a gzip bomb never grows
/// beyond `cap + 1` bytes of memory.
fn inflate_capped(body: &[u8], cap: usize) -> io::Result<Vec<u8>> {
    let mut text = Vec::new();
    GzDecoder::new(body)
        .take(cap as u64 + 1)
        .read_to_end(&mut text)?;
    if text.len() > cap {
        return Err(io::Error::other("list too large after decompression"));
    }
    Ok(text)
}

/// The `SourceId` of the source at index `i` (sources are truncated to `u16::MAX` + 1).
fn source_id(i: usize) -> SourceId {
    SourceId(u16::try_from(i).unwrap_or(u16::MAX))
}

/// The id of the source named `name` in `set`, if any.
fn find_source(set: &BlockSet, name: &str) -> Option<SourceId> {
    (0..=u16::MAX)
        .map(SourceId)
        .take_while(|id| set.source_name(*id).is_some())
        .find(|id| set.source_name(*id) == Some(name))
}

/// What a rebuild produced: the set, the report, each loaded source's new [`Shadowed`] names, and
/// per source whether it was fetched now and loaded empty (a never-loaded list with no valid
/// names).
struct Rebuilt {
    set: BlockSet,
    report: RefreshReport,
    shadowed: HashMap<String, Shadowed>,
    empty: Vec<bool>,
}

/// A source's outcome while its rebuild is pending.
enum Pending {
    Fresh,
    Kept(String),
    Never(String),
}

/// The names `old` attributes to the source named `name`, plus the ones it shadowed (`kept`):
/// the source's own previous contents.
fn previous(old: &BlockSet, name: &str, kept: &Shadowed) -> ParsedList {
    let attributed = find_source(old, name).map(|id| old.entries_for(id));
    ParsedList::from_names(attributed.into_iter().flatten().chain(kept.names()))
}

/// Builds the new set (blocking pool). Each source contributes its fresh parse, or — when the
/// fetch failed, a download of a previously loaded list had no valid names, or it was not
/// fetched this time — its previous contents: the names the live set attributes to it plus the
/// ones it shadowed. Sources that never loaded contribute nothing.
fn rebuild(
    old: &BlockSet,
    names: Vec<String>,
    inputs: Vec<Input>,
    shadowed: HashMap<String, Shadowed>,
) -> Rebuilt {
    let mut lists: Vec<ParsedList> = Vec::with_capacity(names.len());
    let mut pending: Vec<Pending> = Vec::with_capacity(names.len());
    let mut empty = vec![false; names.len()];
    for (i, (name, input)) in names.iter().zip(inputs).enumerate() {
        let kept = shadowed.get(name);
        let (list, p) = match input {
            Input::Fetched(Ok((list, downloaded))) if list.entries() == 0 => {
                // A download with nothing valid in it must not replace the contents of a list
                // that has ever loaded (`kept` present), even when those contents are empty.
                let prev = kept
                    .filter(|_| downloaded)
                    .map(|kept| previous(old, name, kept));
                match prev {
                    Some(prev) => (prev, Pending::Kept(NO_VALID_ENTRIES.into())),
                    None => {
                        empty[i] = true;
                        (list, Pending::Fresh)
                    }
                }
            }
            Input::Fetched(Ok((list, _))) => (list, Pending::Fresh),
            Input::Fetched(Err(e)) => match kept {
                Some(kept) => (previous(old, name, kept), Pending::Kept(e)),
                None => (ParsedList::default(), Pending::Never(e)),
            },
            Input::Unfetched(last_error) => match (kept, last_error) {
                (Some(kept), Some(e)) => (previous(old, name, kept), Pending::Kept(e)),
                (Some(kept), None) => (previous(old, name, kept), Pending::Fresh),
                (None, e) => (
                    ParsedList::default(),
                    Pending::Never(e.unwrap_or_else(|| "not fetched yet".into())),
                ),
            },
        };
        lists.push(list);
        pending.push(p);
    }
    let set = BlockSet::build(
        lists
            .iter()
            .enumerate()
            .map(|(i, list)| (source_id(i), list)),
    )
    .with_source_names(names.clone());
    let mut state: HashMap<String, Shadowed> = HashMap::with_capacity(names.len());
    for (i, ((name, list), p)) in names.iter().zip(&lists).zip(&pending).enumerate() {
        if !matches!(p, Pending::Never(_)) {
            state.insert(name.clone(), list.shadowed(&set, source_id(i)));
        }
    }
    let sources = names
        .into_iter()
        .zip(pending)
        .enumerate()
        .map(|(i, (name, p))| {
            let n = set.count_for(source_id(i));
            let status = match p {
                Pending::Fresh => SourceStatus::Fresh(n),
                Pending::Kept(e) => SourceStatus::KeptPrevious(n, e),
                Pending::Never(e) => SourceStatus::NeverLoaded(e),
            };
            SourceReport { name, status }
        })
        .collect();
    Rebuilt {
        set,
        report: RefreshReport { sources },
        shadowed: state,
        empty,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_config::Url;

    /// The fallback report looks a kept list's entries up in the live set by display name, so the
    /// manager's keys and the set's source names must agree.
    #[test]
    fn find_source_matches_a_list_by_its_display_name() {
        let lists = [
            ListSource::url(Url::parse("https://host/list.php?type=ads").unwrap())
                .with_name(Some("ads".into())),
            ListSource::url(Url::parse("https://host/plain.txt").unwrap()),
        ];
        let names = source_names(&lists);
        assert_eq!(names, ["ads", "https://host/plain.txt"]);
        let ads = parse_list("ads.example\n");
        let plain = parse_list("plain.example\n");
        let set = BlockSet::build([(SourceId(0), &ads), (SourceId(1), &plain)])
            .with_source_names(names.clone());
        assert_eq!(find_source(&set, &names[0]), Some(SourceId(0)));
        assert_eq!(find_source(&set, &names[1]), Some(SourceId(1)));
        assert_eq!(set.count_for(SourceId(1)), 1);
    }

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn retry_delay_doubles_from_a_minute_up_to_refresh() {
        let day = 24 * 60 * MIN;
        let got: Vec<_> = (1..=12).map(|k| retry_delay(k, day)).collect();
        let want: Vec<_> = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 1440]
            .map(|m| m * MIN)
            .to_vec();
        assert_eq!(got, want);
        // Never past refresh, even at the first retry, and no overflow however many failures.
        assert_eq!(
            retry_delay(1, Duration::from_secs(20)),
            Duration::from_secs(20)
        );
        assert_eq!(retry_delay(3, 3 * MIN), 3 * MIN);
        assert_eq!(retry_delay(u32::MAX, day), day);
        assert_eq!(retry_delay(u32::MAX, Duration::MAX), MIN * (1 << 31));
    }

    #[test]
    fn retry_deadline_saturates_instead_of_overflowing() {
        let now = Instant::now();
        assert_eq!(after(now, MIN), now + MIN);
        assert!(after(now, Duration::MAX) > now + 365 * 24 * 60 * MIN);
    }

    fn names(lists: &[&str]) -> Vec<String> {
        lists.iter().map(|s| (*s).to_owned()).collect()
    }

    fn fetched(text: &str, downloaded: bool) -> Input {
        Input::Fetched(Ok((parse_list(text), downloaded)))
    }

    /// `a` then `b`, both loaded, sharing `shared.example` (which the set attributes to `a`).
    fn loaded_pair() -> Rebuilt {
        rebuild(
            &BlockSet::default(),
            names(&["a", "b"]),
            vec![
                fetched("shared.example\na.example\n", true),
                fetched("shared.example\nb.example\n", true),
            ],
            HashMap::new(),
        )
    }

    fn statuses(r: &Rebuilt) -> Vec<SourceStatus> {
        r.report.sources.iter().map(|s| s.status.clone()).collect()
    }

    #[test]
    fn blocklist_rebuild_keeps_previous_names_on_a_download_with_no_valid_entries() {
        let first = loaded_pair();
        for body in [
            "",
            "<html><body>Sign in</body></html>\n",
            "# only comments\n",
        ] {
            let r = rebuild(
                &first.set,
                names(&["a", "b"]),
                vec![fetched("a.example\n", true), fetched(body, true)],
                first.shadowed.clone(),
            );
            assert_eq!(
                statuses(&r),
                [
                    SourceStatus::Fresh(1),
                    SourceStatus::KeptPrevious(2, NO_VALID_ENTRIES.into())
                ],
                "{body:?}"
            );
            assert_eq!(r.empty, [false, false]);
            assert_eq!(r.set.contains("shared.example"), Some(SourceId(1)));
            assert_eq!(r.set.contains("b.example"), Some(SourceId(1)));
        }
    }

    #[test]
    fn blocklist_rebuild_loads_empty_when_nothing_is_kept() {
        // Never loaded: loads empty, flagged for the warning.
        let r = rebuild(
            &BlockSet::default(),
            names(&["a"]),
            vec![fetched("<html></html>\n", true)],
            HashMap::new(),
        );
        assert_eq!(statuses(&r), [SourceStatus::Fresh(0)]);
        assert_eq!(r.empty, [true]);
        // Loaded (empty) before, so previously loaded: zero valid entries again is a failure
        // that keeps the empty previous contents, not another empty load.
        let again = rebuild(
            &r.set,
            names(&["a"]),
            vec![fetched("", true)],
            r.shadowed.clone(),
        );
        assert_eq!(
            statuses(&again),
            [SourceStatus::KeptPrevious(0, NO_VALID_ENTRIES.into())]
        );
        assert_eq!(again.empty, [false]);
        assert!(again.shadowed.contains_key("a"), "still previously loaded");
        // An emptied local file is not a download: it loads empty, dropping its names.
        let first = loaded_pair();
        let r = rebuild(
            &first.set,
            names(&["a", "b"]),
            vec![
                fetched("shared.example\na.example\n", true),
                fetched("", false),
            ],
            first.shadowed.clone(),
        );
        assert_eq!(
            statuses(&r),
            [SourceStatus::Fresh(2), SourceStatus::Fresh(0)]
        );
        assert_eq!(r.empty, [false, true]);
        assert_eq!(r.set.contains("b.example"), None);
    }

    #[test]
    fn blocklist_rebuild_keeps_unfetched_sources_on_a_retry() {
        let first = loaded_pair();
        // A retry of b alone while a keeps what it has: a stays Fresh with its names, and b's
        // shadowed copy of shared.example is still there for a later failure.
        let r = rebuild(
            &first.set,
            names(&["a", "b", "c"]),
            vec![
                Input::Unfetched(None),
                fetched("b2.example\nshared.example\n", true),
                Input::Unfetched(Some("HTTP status 500".into())),
            ],
            first.shadowed.clone(),
        );
        assert_eq!(
            statuses(&r),
            [
                SourceStatus::Fresh(2),
                SourceStatus::Fresh(1),
                SourceStatus::NeverLoaded("HTTP status 500".into())
            ]
        );
        assert_eq!(r.set.contains("a.example"), Some(SourceId(0)));
        assert_eq!(r.set.contains("b.example"), None);
        assert_eq!(
            r.shadowed["b"].names().collect::<Vec<_>>(),
            ["shared.example"]
        );
        // An unfetched list keeping previous names reports its last error.
        let r = rebuild(
            &r.set,
            names(&["a", "b"]),
            vec![
                Input::Unfetched(Some("timed out".into())),
                Input::Unfetched(None),
            ],
            r.shadowed.clone(),
        );
        assert_eq!(
            statuses(&r),
            [
                SourceStatus::KeptPrevious(2, "timed out".into()),
                SourceStatus::Fresh(1)
            ]
        );
    }
}
