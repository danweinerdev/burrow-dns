//! The two exporter tasks on the control plane.
//!
//! Each task owns its exporter outright, so a `flush` (an HTTP request of up
//! to 10 s) is always awaited to completion, never raced in a `select!`
//! branch, and never holds a `RefCell` borrow another task could hit. While a
//! flush is in flight the task is not reading its inbox; queries are never
//! affected, and what does not fit is dropped and counted.
//!
//! # Reload
//!
//! The control loop sends commands:
//! - same destination (URL, org/bucket or data stream, queue and batch
//!   settings, CA path and CA contents) → the secret is applied in place
//!   (`set_token` / `set_credentials`) and the queue is kept;
//! - anything else → the exporter is **replaced**. The old one is not dropped
//!   on the spot: it moves to a background task that keeps flushing its queue
//!   to the *old* destination, where those events were bound, for at most
//!   [`REPLACED_DRAIN`], then is dropped. New data goes to the new exporter
//!   at once. (Carrying the queue over is not possible through the exporters'
//!   API, and would send already-rendered batches to a different bucket or
//!   stream.)
//! - section removed → as replaced, with nothing new.
//!
//! A replacement also brings a fresh inbox, sized from the new `queue`. What
//! the old inbox still holds was bound for the old destination, so it is
//! handed to the old exporter before that one retires.
//!
//! # Shutdown
//!
//! On `stop` each task makes a final attempt bounded by [`FINAL_FLUSH`]:
//! Influx renders one last batch from the counters and sends its queue;
//! Elasticsearch takes what is left in its inbox and force-flushes its queue
//! (`flush_now`, ignoring the batch interval). What cannot be sent in time is
//! counted in the shutdown log.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use burrow_server::burrow_telemetry::{ElasticExporter, EsCredentials, InfluxExporter, QueryEvent};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::inputs::{ElasticInput, InfluxInput};
use crate::telemetry::Telemetry;

/// Bound of the final flush at shutdown.
pub const FINAL_FLUSH: Duration = Duration::from_secs(2);
/// How long a replaced exporter keeps draining to its old destination.
pub const REPLACED_DRAIN: Duration = Duration::from_secs(10);

pub const INFLUX: &str = "influxdb";
pub const ELASTIC: &str = "elasticsearch";

pub enum InfluxCmd {
    Token(String),
    Replace(Option<Box<InfluxInput>>),
}

pub enum EsCmd {
    Credentials(EsCredentials),
    /// The new exporter (or none) and the fresh inbox the reload sized for
    /// it; the old inbox's remaining events go to the old exporter.
    Replace(Option<Box<ElasticInput>>, mpsc::Receiver<QueryEvent>),
}

struct Influx {
    exporter: InfluxExporter,
    interval: Duration,
}

fn build_influx(input: InfluxInput, instance: &str) -> Influx {
    Influx {
        interval: input.cfg.interval,
        exporter: InfluxExporter::new(&input.cfg, instance, input.token, input.http),
    }
}

fn build_elastic(input: ElasticInput) -> ElasticExporter {
    ElasticExporter::new(&input.cfg, input.auth, input.http)
}

/// The Influx loop: every `interval`, refresh the gauges, render the counters
/// into one batch and send the queue; between ticks, retry when the backoff
/// allows.
pub async fn influx_task(
    tele: Rc<Telemetry>,
    initial: Option<InfluxInput>,
    mut cmds: mpsc::UnboundedReceiver<InfluxCmd>,
    mut stop: watch::Receiver<bool>,
) {
    if let Some(i) = &initial {
        tracing::info!(url = %i.cfg.url, "influxdb exporter enabled");
    }
    let mut ex = initial.map(|i| build_influx(i, &tele.instance));
    let mut next_tick = Instant::now() + ex.as_ref().map_or(Duration::ZERO, |e| e.interval);
    loop {
        let wake = ex.as_ref().map(|e| match e.exporter.retry_at() {
            Some(r) if e.exporter.queue_depth() > 0 => r.min(next_tick),
            _ => next_tick,
        });
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break,
            cmd = cmds.recv() => {
                match cmd {
                    Some(InfluxCmd::Token(t)) => {
                        if let Some(e) = ex.as_mut() {
                            e.exporter.set_token(t);
                        }
                    }
                    Some(InfluxCmd::Replace(new)) => {
                        if let Some(old) = ex.take() {
                            retire_influx(old.exporter);
                        }
                        let url = new.as_ref().map(|i| i.cfg.url.to_string());
                        ex = new.map(|i| build_influx(*i, &tele.instance));
                        if let Some(e) = &ex {
                            next_tick = Instant::now() + e.interval;
                        }
                        tracing::info!(url = url.as_deref().unwrap_or("-"), "influxdb exporter (re)configured");
                    }
                    None => break,
                }
                continue;
            }
            () = sleep_until_opt(wake) => {}
        }
        let Some(e) = ex.as_mut() else { continue };
        if Instant::now() >= next_tick {
            tick(&tele, &mut e.exporter);
            next_tick += e.interval;
            if next_tick <= Instant::now() {
                // Fell behind (a long flush); skip missed ticks, don't burst.
                next_tick = Instant::now() + e.interval;
            }
        }
        e.exporter.flush().await;
        tele.set_export(INFLUX, e.exporter.queue_depth(), e.exporter.dropped());
    }
    if let Some(mut e) = ex {
        tick(&tele, &mut e.exporter);
        drain_influx(&mut e.exporter, Instant::now() + FINAL_FLUSH).await;
        tele.set_export(INFLUX, e.exporter.queue_depth(), e.exporter.dropped());
    }
}

fn tick(tele: &Telemetry, ex: &mut InfluxExporter) {
    tele.refresh_gauges();
    let snapshot = tele.counters.borrow().snapshot();
    ex.tick(&snapshot, SystemTime::now());
}

/// Send the queue until it is empty, the deadline passes, or the next retry
/// would fall after the deadline.
async fn drain_influx(ex: &mut InfluxExporter, deadline: Instant) {
    while ex.queue_depth() > 0 {
        if let Some(r) = ex.retry_at() {
            if r > deadline {
                return;
            }
            tokio::time::sleep_until(r).await;
        }
        let before = (ex.queue_depth(), ex.dropped(), ex.retry_at());
        if tokio::time::timeout_at(deadline, ex.flush()).await.is_err() {
            return;
        }
        if (ex.queue_depth(), ex.dropped(), ex.retry_at()) == before {
            return; // no progress possible
        }
    }
}

fn retire_influx(mut old: InfluxExporter) {
    if old.queue_depth() == 0 {
        return;
    }
    tokio::task::spawn_local(async move {
        drain_influx(&mut old, Instant::now() + REPLACED_DRAIN).await;
        if old.queue_depth() > 0 {
            tracing::warn!(
                batches = old.queue_depth(),
                "replaced influxdb exporter dropped unsent batches"
            );
        }
    });
}

/// The Elasticsearch loop: takes events from the drain's inbox and sends
/// batches when they are due (`max(next_flush_at, retry_at)`).
pub async fn elastic_task(
    tele: Rc<Telemetry>,
    initial: Option<ElasticInput>,
    mut inbox: mpsc::Receiver<QueryEvent>,
    enabled: Rc<Cell<bool>>,
    overflow: Rc<Cell<u64>>,
    mut cmds: mpsc::UnboundedReceiver<EsCmd>,
    mut stop: watch::Receiver<bool>,
) {
    if let Some(i) = &initial {
        tracing::info!(url = %i.cfg.url, "elasticsearch exporter enabled");
    }
    let mut ex = initial.map(build_elastic);
    enabled.set(ex.is_some());
    let report = |ex: &ElasticExporter| {
        tele.set_export(ELASTIC, ex.queue_depth(), ex.dropped() + overflow.get());
    };
    loop {
        let due = ex.as_ref().and_then(|e| {
            e.next_flush_at()
                .map(|t| e.retry_at().map_or(t, |r| r.max(t)))
        });
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break,
            cmd = cmds.recv() => {
                match cmd {
                    Some(EsCmd::Credentials(c)) => {
                        if let Some(e) = ex.as_mut() {
                            e.set_credentials(c);
                        }
                    }
                    Some(EsCmd::Replace(new, fresh)) => {
                        if let Some(mut old) = ex.take() {
                            while let Ok(ev) = inbox.try_recv() {
                                old.push(ev);
                            }
                            retire_elastic(old);
                        }
                        inbox = fresh;
                        let url = new.as_ref().map(|i| i.cfg.url.to_string());
                        ex = new.map(|i| build_elastic(*i));
                        enabled.set(ex.is_some());
                        tracing::info!(url = url.as_deref().unwrap_or("-"), "elasticsearch exporter (re)configured");
                    }
                    None => break,
                }
                continue;
            }
            // Before the inbox, so a busy inbox cannot starve flushing.
            () = sleep_until_opt(due) => {
                if let Some(e) = ex.as_mut() {
                    e.flush().await;
                    report(e);
                }
            }
            ev = inbox.recv() => {
                let Some(ev) = ev else { break };
                match ex.as_mut() {
                    Some(e) => {
                        e.push(ev);
                        while let Ok(ev) = inbox.try_recv() {
                            e.push(ev);
                        }
                        report(e);
                    }
                    None => while inbox.try_recv().is_ok() {},
                }
            }
        }
    }
    if let Some(mut e) = ex {
        while let Ok(ev) = inbox.try_recv() {
            e.push(ev);
        }
        drain_elastic(&mut e, Instant::now() + FINAL_FLUSH).await;
        report(&e);
        if e.queue_depth() > 0 {
            tracing::warn!(
                events = e.queue_depth(),
                dropped = e.dropped(),
                "elasticsearch events not sent before exit"
            );
        } else {
            tracing::info!(dropped = e.dropped(), "elasticsearch queue flushed at exit");
        }
    }
}

/// Send everything queued (`flush_now`, regardless of the batch interval)
/// until the queue is empty, the deadline passes, or the next retry would fall
/// after the deadline.
async fn drain_elastic(ex: &mut ElasticExporter, deadline: Instant) {
    while ex.queue_depth() > 0 {
        if let Some(r) = ex.retry_at() {
            if r > deadline {
                return;
            }
            tokio::time::sleep_until(r).await;
        }
        let before = (ex.queue_depth(), ex.dropped(), ex.retry_at());
        if tokio::time::timeout_at(deadline, ex.flush_now())
            .await
            .is_err()
        {
            return;
        }
        if (ex.queue_depth(), ex.dropped(), ex.retry_at()) == before {
            return;
        }
    }
}

fn retire_elastic(mut old: ElasticExporter) {
    if old.queue_depth() == 0 {
        return;
    }
    tokio::task::spawn_local(async move {
        drain_elastic(&mut old, Instant::now() + REPLACED_DRAIN).await;
        if old.queue_depth() > 0 {
            tracing::warn!(
                events = old.queue_depth(),
                "replaced elasticsearch exporter dropped unsent events"
            );
        }
    });
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}
