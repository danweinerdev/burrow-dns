//! Elasticsearch exporter: per-query events as NDJSON through the bulk API.
//!
//! Runs on the control plane (current-thread runtime). [`ElasticExporter::push`] serialises an
//! event into a [`BoundedQueue`]; [`ElasticExporter::flush`] sends due batches and never blocks
//! anything but its own caller, so a slow or dead Elasticsearch cannot delay a DNS answer.
//!
//! Only `POST <url>/<data_stream>/_bulk` is ever called, with `create` actions (the only action
//! data streams accept). The operator owns the data stream's template and ILM policy: this
//! exporter never creates or changes templates, policies, indices or data streams.
//!
//! Scheduling: a batch (up to `batch_size` events) is due when the queue holds `batch_size`
//! events, or when `batch_interval` has passed since the last completed flush and at least one
//! event is queued. The control plane sleeps until `max(next_flush_at(), retry_at())` and calls
//! [`ElasticExporter::flush`]; `flush` itself is a no-op when nothing is due or while backing off.
//!
//! Secrets: credentials are passed to [`ElasticExporter::new`] already read. The binary reads the
//! key or password file (at start-up and again on SIGHUP), never this crate; apply a re-read
//! with [`ElasticExporter::set_credentials`].
//!
//! Failure handling:
//! - Network errors, whole-request 5xx and 429 keep the batch queued and back off (1 s doubling
//!   to 60 s, jittered).
//! - A whole-request 3xx is permanent: this client never follows redirects, so the bulk URL is
//!   wrong and retrying cannot help. The message names the `Location` when the reply carries one.
//! - Any other whole-request 4xx (401/403/404, e.g. a missing data stream) is permanent: retrying
//!   cannot help and would wedge the queue behind the batch, so it is logged and the batch is
//!   dropped and counted in [`ElasticExporter::dropped`]. The logged body is capped at 512 bytes.
//! - A 2xx reply with `"errors": true` is judged per item. Items answered 429 or 5xx stay at the
//!   head of the queue, in order, and the exporter backs off. Items with any other error status
//!   (mapping conflict, ...) are permanent: dropped and counted, with only the first reason logged.
//! - A 2xx reply that cannot be read (oversized or invalid JSON) counts as delivered: the batch
//!   was indexed, and resending would duplicate it.
//! - Credentials that cannot form an `Authorization` header (an API key with a line break inside)
//!   are logged once when set, without the secret; every batch is then permanent (dropped and
//!   counted, never sent or retried) until [`ElasticExporter::set_credentials`] replaces them.
//! - While the queue is full, new events evict the oldest ones (also counted).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use burrow_config::{Elasticsearch, redacted_location};
use hyper::Method;
use hyper::header::LOCATION;
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use crate::backoff::Backoff;
use crate::event::QueryEvent;
use crate::http::{HttpClient, HttpError};
use crate::queue::BoundedQueue;

/// Trims a bulk reply to what is judged: `{"errors":false}` when all is well, else per-item
/// `status`/`error` only (about 20 B per item instead of 200-250 B).
const BULK_FILTER: &str = "filter_path=errors,items.*.status,items.*.error";

/// Response cap for the bulk endpoint (the client default is 1 MiB). With [`BULK_FILTER`] a reply
/// for the largest allowed batch is far below this.
const MAX_REPLY_BYTES: usize = 8 << 20;

/// Most of a failed reply's body that a log line keeps, before a "… (N bytes)" note.
const MAX_LOGGED_BODY: usize = 512;

/// A whole-request failure verdict, shared with the InfluxDB exporter so both classify a reply
/// the same way.
pub(crate) enum Failure {
    /// Retrying cannot help; the batch is dropped and counted.
    Permanent(String),
    /// Transient; the batch stays queued and the exporter backs off.
    Retry(String),
}

/// Classify a non-2xx whole-request reply from an exporter endpoint.
///
/// 3xx is permanent because neither exporter follows redirects: only fixing the configured URL
/// can help, and the message says so (naming the `Location` when the reply carries one). 5xx and
/// 429 are transient; any other 4xx is permanent (bad credentials, missing data stream or
/// bucket). The returned message embeds the body capped at [`MAX_LOGGED_BODY`] bytes.
pub(crate) fn classify_failure(status: u16, headers: &hyper::HeaderMap, body: &[u8]) -> Failure {
    if (300..400).contains(&status) {
        let why = match headers.get(LOCATION).and_then(|v| v.to_str().ok()) {
            Some(location) => format!(
                "redirect (status {status}) to {}; exporters don't follow redirects — fix the URL",
                redacted_location(location)
            ),
            None => format!(
                "redirect (status {status}); exporters don't follow redirects — fix the URL"
            ),
        };
        return Failure::Permanent(why);
    }
    let why = format!("status {status}: {}", truncated_body(body));
    if (400..500).contains(&status) && status != 429 {
        Failure::Permanent(why)
    } else {
        Failure::Retry(why)
    }
}

/// `body` as text, capped at [`MAX_LOGGED_BODY`] bytes on a char boundary, with a
/// "… (N bytes)" note giving the body's full length when it was cut.
fn truncated_body(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    if text.len() <= MAX_LOGGED_BODY {
        return text.into_owned();
    }
    let mut end = MAX_LOGGED_BODY;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… ({} bytes)", &text[..end], body.len())
}

/// Exporter credentials, already read from their files.
#[derive(Clone, PartialEq, Eq)]
pub enum EsCredentials {
    ApiKey(String),
    Basic { user: String, password: String },
}

impl fmt::Debug for EsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EsCredentials::ApiKey(_) => f.write_str("ApiKey(<redacted>)"),
            EsCredentials::Basic { user, .. } => write!(f, "Basic {{ user: {user:?}, .. }}"),
        }
    }
}

impl EsCredentials {
    fn header(&self) -> String {
        match self {
            EsCredentials::ApiKey(k) => format!("ApiKey {}", k.trim()),
            EsCredentials::Basic { user, password } => {
                format!(
                    "Basic {}",
                    base64(format!("{user}:{}", password.trim()).as_bytes())
                )
            }
        }
    }
}

/// The `Authorization` value for `creds`, or, when it cannot be sent as a header (an API key with
/// a line break or another control character inside; only surrounding whitespace is trimmed),
/// why not. The reason never holds any part of the secret.
pub(crate) fn auth_header(creds: &EsCredentials) -> Result<String, String> {
    let header = creds.header();
    if hyper::header::HeaderValue::from_str(&header).is_ok() {
        return Ok(header);
    }
    Err(match creds {
        EsCredentials::ApiKey(_) => "the elasticsearch API key contains a line break or another \
             control character inside it; fix the key file (the key must be one line)"
            .to_owned(),
        // Base64 always forms a valid header; kept for completeness.
        EsCredentials::Basic { .. } => {
            "the elasticsearch basic-auth credentials cannot be sent as a header".to_owned()
        }
    })
}

/// [`auth_header`], logging an unusable credential once, when it is set.
fn checked_auth_header(creds: &EsCredentials) -> Result<String, String> {
    let header = auth_header(creds);
    if let Err(why) = &header {
        tracing::error!(%why, "elasticsearch credentials are unusable; every batch is dropped until they are fixed");
    }
    header
}

pub struct ElasticExporter {
    bulk_url: Url,
    /// The `Authorization` value, or why the configured credentials cannot form one: then every
    /// batch is permanently rejected without being sent.
    auth_header: Result<String, String>,
    http: HttpClient,
    queue: BoundedQueue<String>,
    permanent_drops: u64,
    batch_size: usize,
    batch_interval: Duration,
    last_flush: Instant,
    backoff: Backoff,
}

impl ElasticExporter {
    pub fn new(cfg: &Elasticsearch, auth: EsCredentials, http: HttpClient) -> Self {
        let mut bulk_url = cfg.url.clone();
        if let Ok(mut seg) = bulk_url.path_segments_mut() {
            seg.pop_if_empty().push(&cfg.data_stream).push("_bulk");
        }
        bulk_url.set_query(Some(BULK_FILTER));
        Self {
            bulk_url,
            auth_header: checked_auth_header(&auth),
            http: http.with_max_response_bytes(MAX_REPLY_BYTES),
            queue: BoundedQueue::new(cfg.queue),
            permanent_drops: 0,
            batch_size: cfg.batch_size.max(1),
            batch_interval: cfg.batch_interval,
            last_flush: Instant::now(),
            backoff: Backoff::new(),
        }
    }

    /// Override the backoff bounds (tests).
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.backoff = Backoff::new().with_bounds(initial, max);
        self
    }

    /// Replace the credentials after a SIGHUP re-read.
    pub fn set_credentials(&mut self, auth: EsCredentials) {
        self.auth_header = checked_auth_header(&auth);
    }

    /// Events waiting to be sent.
    pub fn queue_depth(&self) -> u64 {
        self.queue.len() as u64
    }

    /// Events lost: evicted by overflow plus permanently rejected.
    pub fn dropped(&self) -> u64 {
        self.queue.dropped() + self.permanent_drops
    }

    /// When the next send attempt is allowed, if backing off. `flush` before then is a no-op.
    pub fn retry_at(&self) -> Option<Instant> {
        self.backoff.retry_at()
    }

    /// When a batch is next due: now if a full batch is queued, the end of the batch interval
    /// otherwise, `None` with an empty queue. Ignores backoff; see [`Self::retry_at`].
    pub fn next_flush_at(&self) -> Option<Instant> {
        if self.queue.is_empty() {
            None
        } else if self.queue.len() >= self.batch_size {
            Some(Instant::now())
        } else {
            Some(self.last_flush + self.batch_interval)
        }
    }

    /// Enqueue one event; when the queue is full the oldest event is dropped and counted.
    pub fn push(&mut self, event: QueryEvent) {
        match serde_json::to_string(&event) {
            Ok(doc) => self.queue.push(doc),
            Err(e) => {
                tracing::error!(%e, "cannot serialise a query event; dropping it");
                self.permanent_drops += 1;
            }
        }
    }

    fn due(&self) -> bool {
        self.next_flush_at().is_some_and(|t| Instant::now() >= t)
    }

    /// Send everything queued in `batch_size` batches, ignoring `batch_interval` (shutdown, or
    /// draining a replaced exporter). Still returns at once while backing off, stops at the first
    /// failed send, and has the same cancel-safe settle semantics as [`Self::flush`].
    pub async fn flush_now(&mut self) {
        self.flush_inner(true).await;
    }

    /// Send due batches, oldest first, until nothing is due or a send fails. Returns at once
    /// while backing off.
    ///
    /// Cancel safe: a batch stays in the queue while its request is in flight and is removed
    /// only once the reply is classified, so dropping the future mid-request loses nothing (a
    /// request the server already took may be delivered again; that is at-least-once). The
    /// exporter is borrowed mutably for the whole call, so [`Self::push`] cannot overflow the
    /// queue during a request; the batch is nevertheless settled by sequence number, so members
    /// evicted meanwhile are never removed or counted twice.
    pub async fn flush(&mut self) {
        self.flush_inner(false).await;
    }

    async fn flush_inner(&mut self, force: bool) {
        while !self.backoff.blocked() && (self.due() || (force && !self.queue.is_empty())) {
            let seq = self.queue.head_seq();
            let mut body = String::new();
            let mut n = 0;
            for doc in self.queue.peek_batch(self.batch_size) {
                body.push_str("{\"create\":{}}\n");
                body.push_str(doc);
                body.push('\n');
                n += 1;
            }
            match self.send(body, n).await {
                Outcome::Done {
                    retry,
                    rejected,
                    reason,
                } => {
                    let removed = self
                        .queue
                        .settle_batch(seq, n, |i| retry.binary_search(&i).is_ok());
                    let lost = removed
                        .iter()
                        .filter(|i| rejected.binary_search(i).is_ok())
                        .count() as u64;
                    if let Some(reason) = reason {
                        tracing::error!(%reason, events = lost, "elasticsearch rejected events; dropping them");
                    }
                    self.permanent_drops += lost;
                    if retry.is_empty() {
                        self.last_flush = Instant::now();
                        self.backoff.success();
                    } else {
                        let delay = self.backoff.failure();
                        tracing::warn!(
                            items = retry.len(),
                            ?delay,
                            "elasticsearch bulk items failed; will retry"
                        );
                        return;
                    }
                }
                Outcome::Permanent(why) => {
                    let removed = self.queue.settle_batch(seq, n, |_| false).len();
                    tracing::error!(%why, events = removed, "elasticsearch rejected a bulk request; dropping the batch");
                    self.permanent_drops += removed as u64;
                    self.last_flush = Instant::now();
                }
                Outcome::Retry(why) => {
                    let delay = self.backoff.failure();
                    tracing::warn!(%why, ?delay, "elasticsearch bulk request failed; will retry");
                    return;
                }
            }
        }
    }

    /// POST `body` (NDJSON for `n` events) and classify the reply. Touches no queue state.
    async fn send(&self, body: String, n: usize) -> Outcome {
        let auth = match &self.auth_header {
            Ok(h) => h.as_str(),
            Err(why) => return Outcome::Permanent(why.clone()),
        };
        let headers = [
            ("authorization", auth),
            ("content-type", "application/x-ndjson"),
        ];
        let resp = self
            .http
            .request(Method::POST, &self.bulk_url, &headers, body.into_bytes())
            .await;
        match resp {
            Ok(r) if (200..300).contains(&r.status) => judge_items(n, &r.body),
            Ok(r) => match classify_failure(r.status, &r.headers, &r.body) {
                Failure::Permanent(why) => Outcome::Permanent(why),
                Failure::Retry(why) => Outcome::Retry(why),
            },
            Err(e @ HttpError::Config(_)) => Outcome::Permanent(e.to_string()),
            // A 2xx status arrived but the body was oversized or cut off: Elasticsearch already
            // indexed the batch, so resending would duplicate it. A non-2xx keeps the status
            // handling below.
            Err(HttpError::BodyTooLarge { status } | HttpError::Body { status, .. })
                if status.is_success() =>
            {
                tracing::warn!(%status, "unreadable bulk reply body; treating the batch as delivered");
                Outcome::Done {
                    retry: Vec::new(),
                    rejected: Vec::new(),
                    reason: None,
                }
            }
            Err(e) => Outcome::Retry(e.to_string()),
        }
    }
}

/// Read a 2xx bulk reply into per-item verdicts (batch indices, ascending).
fn judge_items(n: usize, body: &[u8]) -> Outcome {
    let done = |retry, rejected, reason| Outcome::Done {
        retry,
        rejected,
        reason,
    };
    let reply: BulkReply = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            // A 2xx means Elasticsearch took the request; resending could duplicate events.
            tracing::warn!(%e, "unreadable bulk reply; treating the batch as delivered");
            return done(Vec::new(), Vec::new(), None);
        }
    };
    if !reply.errors {
        return done(Vec::new(), Vec::new(), None);
    }
    let (mut retry, mut rejected, mut first_reason) = (Vec::new(), Vec::new(), None);
    for (i, item) in reply.items.iter().take(n).enumerate() {
        let Some(item) = item.values().next() else {
            continue;
        };
        match item.status {
            200..=299 => {}
            429 | 500..=599 => retry.push(i),
            status => {
                rejected.push(i);
                first_reason.get_or_insert_with(|| {
                    let reason = item
                        .error
                        .as_ref()
                        .map_or_else(String::new, |e| e.to_string());
                    format!("status {status}: {reason}")
                });
            }
        }
    }
    done(retry, rejected, first_reason)
}

enum Outcome {
    /// The request was accepted. `retry` lists the batch indices that must be sent again and
    /// `rejected` those permanently refused (both ascending); the rest were delivered.
    Done {
        retry: Vec<usize>,
        rejected: Vec<usize>,
        reason: Option<String>,
    },
    Permanent(String),
    Retry(String),
}

#[derive(Deserialize)]
struct BulkReply {
    errors: bool,
    #[serde(default)]
    items: Vec<BTreeMap<String, BulkItem>>,
}

#[derive(Deserialize)]
struct BulkItem {
    status: u16,
    error: Option<serde_json::Value>,
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for k in 0..4 {
            if k <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * k) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
