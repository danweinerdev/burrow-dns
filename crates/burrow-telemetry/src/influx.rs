//! InfluxDB v2 exporter: aggregated counters as line protocol through `/api/v2/write`.
//!
//! Runs on the control plane (current-thread runtime). [`InfluxExporter::tick`] renders a
//! [`Snapshot`] into one write batch and enqueues it in a [`BoundedQueue`]; [`InfluxExporter::flush`]
//! sends batches oldest first and never blocks anything but its own caller.
//!
//! Secrets: the token is passed to [`InfluxExporter::new`] as a string. The binary reads
//! `token_file` (at start-up and again on SIGHUP), never this crate. To apply a re-read token
//! call [`InfluxExporter::set_token`].
//!
//! Failure handling: network errors, 5xx and 429 leave the batch at the head of the queue and
//! back off exponentially (1 s doubling to 60 s, jittered). A 3xx is permanent: this client never
//! follows redirects, so the write URL is wrong and retrying cannot help (the message names the
//! `Location` when the reply carries one). Any other 4xx (bad token, bad org/bucket, malformed
//! body) is permanent too: retrying cannot help and would wedge the queue behind it, so the batch
//! is logged and dropped, and counted in [`InfluxExporter::dropped`]. The logged body is capped at
//! 512 bytes. While the queue is full, new batches evict the oldest ones (also counted).
//!
//! Own queue stats: the exporter reports them through getters ([`InfluxExporter::queue_depth`],
//! [`InfluxExporter::dropped`]) and overlays them as the `dns_export,exporter=influxdb` point in
//! every batch it renders. It does not write into `Counters`; the wiring may mirror the getters
//! with `set_export_queue_depth`/`set_export_dropped("influxdb", ..)` for `/metrics`.
//!
//! Cardinality: tags are only `instance`, `upstream`, `source`, `exporter`. Per-transport,
//! per-rcode and per-action counts are fields. Query names and client addresses never appear.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use burrow_config::Influx;
use hyper::Method;
use tokio::time::Instant;
use url::Url;

use crate::backoff::Backoff;
use crate::counters::{ExportSnapshot, Snapshot};
use crate::elastic::{Failure, classify_failure};
use crate::http::{HttpClient, HttpError};
use crate::queue::BoundedQueue;

/// Name under which this exporter reports in `dns_export`.
pub const EXPORTER_NAME: &str = "influxdb";

pub struct InfluxExporter {
    write_url: Url,
    token: String,
    instance: String,
    http: HttpClient,
    queue: BoundedQueue<String>,
    permanent_drops: u64,
    backoff: Backoff,
}

impl InfluxExporter {
    pub fn new(cfg: &Influx, instance: &str, token: String, http: HttpClient) -> Self {
        let mut write_url = cfg.url.clone();
        let path = format!("{}/api/v2/write", write_url.path().trim_end_matches('/'));
        write_url.set_path(&path);
        write_url
            .query_pairs_mut()
            .clear()
            .append_pair("org", &cfg.org)
            .append_pair("bucket", &cfg.bucket)
            .append_pair("precision", "ms");
        Self {
            write_url,
            token: token.trim().to_owned(),
            instance: instance.to_owned(),
            http,
            queue: BoundedQueue::new(cfg.queue),
            permanent_drops: 0,
            backoff: Backoff::new(),
        }
    }

    /// Override the backoff bounds (tests).
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.backoff = Backoff::new().with_bounds(initial, max);
        self
    }

    /// Replace the token after a SIGHUP re-read.
    pub fn set_token(&mut self, token: String) {
        self.token = token.trim().to_owned();
    }

    /// Batches waiting to be sent.
    pub fn queue_depth(&self) -> u64 {
        self.queue.len() as u64
    }

    /// Batches lost: evicted by overflow plus permanently rejected.
    pub fn dropped(&self) -> u64 {
        self.queue.dropped() + self.permanent_drops
    }

    /// When the next send attempt is allowed, if backing off. `flush` before then is a no-op.
    pub fn retry_at(&self) -> Option<Instant> {
        self.backoff.retry_at()
    }

    /// Render `snapshot` (timestamped `now`) and enqueue it as one batch.
    pub fn tick(&mut self, snapshot: &Snapshot, now: SystemTime) {
        let ts_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let mut snap = snapshot.clone();
        snap.instance.clone_from(&self.instance);
        snap.export.insert(
            EXPORTER_NAME.to_owned(),
            ExportSnapshot {
                queue_depth: self.queue_depth(),
                dropped: self.dropped(),
            },
        );
        self.queue.push(render(&snap, ts_ms));
    }

    /// Send queued batches oldest first until the queue is empty or a send fails. Returns at
    /// once while backing off.
    pub async fn flush(&mut self) {
        while let Some(body) = self.queue.front() {
            if self.backoff.blocked() {
                return;
            }
            match self.send(body.clone()).await {
                Outcome::Sent => {
                    self.queue.pop_front();
                    self.backoff.success();
                }
                Outcome::Permanent(why) => {
                    tracing::error!(%why, "influxdb rejected a write batch; dropping it");
                    self.queue.pop_front();
                    self.permanent_drops += 1;
                }
                Outcome::Retry(why) => {
                    let delay = self.backoff.failure();
                    tracing::warn!(%why, ?delay, "influxdb write failed; will retry");
                    return;
                }
            }
        }
    }

    async fn send(&self, body: String) -> Outcome {
        let auth = format!("Token {}", self.token);
        let headers = [
            ("authorization", auth.as_str()),
            ("content-type", "text/plain; charset=utf-8"),
        ];
        match self
            .http
            .request(Method::POST, &self.write_url, &headers, body.into_bytes())
            .await
        {
            Ok(r) if (200..300).contains(&r.status) => Outcome::Sent,
            Ok(r) => match classify_failure(r.status, &r.headers, &r.body) {
                Failure::Permanent(why) => Outcome::Permanent(why),
                Failure::Retry(why) => Outcome::Retry(why),
            },
            Err(e @ HttpError::Config(_)) => Outcome::Permanent(e.to_string()),
            Err(e) => Outcome::Retry(e.to_string()),
        }
    }
}

enum Outcome {
    Sent,
    Permanent(String),
    Retry(String),
}

fn clean(s: &str, escape: &[char], out: &mut String) {
    if s.is_empty() {
        out.push('_');
    }
    for c in s.chars() {
        match c {
            '\n' | '\r' => out.push(' '),
            c if escape.contains(&c) => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
}

/// Escape a measurement name (comma, space).
fn measurement(s: &str, out: &mut String) {
    clean(s, &[',', ' '], out);
}

/// Escape a tag key/value or field key (comma, equals, space). Empty values become `_` because
/// line protocol rejects empty tag values.
fn key(s: &str, out: &mut String) {
    clean(s, &[',', '=', ' '], out);
}

struct Point<'a> {
    out: &'a mut String,
    fields: usize,
}

fn point<'a>(out: &'a mut String, name: &str, tags: &[(&str, &str)]) -> Point<'a> {
    measurement(name, out);
    for (k, v) in tags {
        out.push(',');
        key(k, out);
        out.push('=');
        key(v, out);
    }
    out.push(' ');
    Point { out, fields: 0 }
}

impl Point<'_> {
    fn sep(&mut self, name: &str) {
        if self.fields > 0 {
            self.out.push(',');
        }
        self.fields += 1;
        key(name, self.out);
        self.out.push('=');
    }

    fn int(&mut self, name: &str, v: u64) {
        self.sep(name);
        let _ = write!(self.out, "{v}i");
    }

    fn float(&mut self, name: &str, v: Option<f64>) {
        if let Some(v) = v.filter(|v| v.is_finite()) {
            self.sep(name);
            let _ = write!(self.out, "{v}");
        }
    }

    fn boolean(&mut self, name: &str, v: Option<bool>) {
        if let Some(v) = v {
            self.sep(name);
            let _ = write!(self.out, "{v}");
        }
    }

    fn end(self, ts_ms: i64) {
        let _ = writeln!(self.out, " {ts_ms}");
    }
}

/// Render one snapshot as line protocol (one point per line, ms timestamps).
pub fn render(s: &Snapshot, ts_ms: i64) -> String {
    let mut out = String::new();
    let inst = ("instance", s.instance.as_str());

    let mut p = point(&mut out, "dns_queries", &[inst]);
    p.int("total", s.queries.total);
    p.int("events_dropped", s.queries.events_dropped);
    p.int("refused_suppressed", s.queries.refused_suppressed);
    p.int(
        "forward_budget_exhausted",
        s.queries.forward_budget_exhausted,
    );
    p.int("conn_limited", s.queries.conn_limited);
    for (prefix, map) in [
        ("transport_", &s.queries.by_transport),
        ("rcode_", &s.queries.by_rcode),
        ("action_", &s.queries.by_action),
    ] {
        for (k, v) in map {
            p.int(&format!("{prefix}{k}"), *v);
        }
    }
    p.end(ts_ms);

    let mut p = point(&mut out, "dns_cache", &[inst]);
    p.int("hits", s.cache.hits);
    p.int("misses", s.cache.misses);
    p.int("entries", s.cache.entries);
    p.int("cache_oversize", s.cache.cache_oversize);
    p.end(ts_ms);

    for (name, u) in &s.upstreams {
        let mut p = point(&mut out, "dns_upstream", &[inst, ("upstream", name)]);
        p.int("samples", u.samples);
        p.int("errors", u.errors);
        p.float("p50_ms", u.p50_ms);
        p.float("p95_ms", u.p95_ms);
        p.float("p99_ms", u.p99_ms);
        p.boolean("healthy", u.healthy);
        p.end(ts_ms);
    }
    for (src, entries) in &s.blocklist {
        let mut p = point(&mut out, "dns_blocklist", &[inst, ("source", src)]);
        p.int("entries", *entries);
        p.end(ts_ms);
    }
    for (name, e) in &s.export {
        let mut p = point(&mut out, "dns_export", &[inst, ("exporter", name)]);
        p.int("queue_depth", e.queue_depth);
        p.int("dropped", e.dropped);
        p.end(ts_ms);
    }

    let mut p = point(&mut out, "dns_process", &[inst]);
    p.int("panics", s.process.panics);
    p.end(ts_ms);
    out
}

#[cfg(test)]
mod tests;
