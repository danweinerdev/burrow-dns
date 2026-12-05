//! Control-plane telemetry glue: `QueryOutcome` → `QueryEvent`, the shared
//! counters and the gauges that are sampled rather than counted.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use burrow_server::burrow_telemetry::{Counters, QueryEvent, SharedCounters, panic_hook};
use burrow_server::hickory_proto::op::ResponseCode;
use burrow_server::{ChannelSink, Pipeline, QueryOutcome};
use tokio::sync::{mpsc, watch};

/// What the control-plane tasks share. Single-threaded (`Rc`).
pub struct Telemetry {
    pub counters: SharedCounters,
    pub pipeline: Arc<Pipeline>,
    pub sink: Arc<ChannelSink>,
    pub instance: String,
}

impl Telemetry {
    pub fn new(instance: &str, pipeline: Arc<Pipeline>, sink: Arc<ChannelSink>) -> Telemetry {
        Telemetry {
            counters: Rc::new(RefCell::new(Counters::new(instance))),
            pipeline,
            sink,
            instance: instance.to_owned(),
        }
    }

    /// Sample the gauges that live outside the counters: cache size, the
    /// answers too large to cache, upstream health, the event channel's drop count, the refused queries whose
    /// event the data plane's rate limit suppressed, and the connections the
    /// per-client limit closed.
    pub fn refresh_gauges(&self) {
        let snapshot = self.pipeline.snapshot();
        let mut c = self.counters.borrow_mut();
        c.set_cache_entries(self.pipeline.cache().len() as u64);
        c.set_cache_oversize(self.pipeline.cache_oversize());
        c.set_events_dropped(self.sink.dropped());
        for (t, n) in self.pipeline.refused_suppressed() {
            c.set_refused_suppressed(t, n);
        }
        c.set_forward_budget_exhausted(self.pipeline.forward_budget_exhausted());
        c.set_conn_limited(self.pipeline.conn_limited());
        mirror_panics(&mut c);
        let mut live = std::collections::BTreeSet::new();
        for group in snapshot.upstreams.groups() {
            for member in group.health() {
                c.set_upstream_health(&member.label, member.healthy);
                live.insert(member.label.to_string());
            }
        }
        // An upstream a reload removed stops reporting its last health.
        c.retain_upstreams(|label| live.contains(label));
    }

    /// Mirror an exporter's own queue gauges into the counters.
    pub fn set_export(&self, exporter: &str, depth: u64, dropped: u64) {
        let mut c = self.counters.borrow_mut();
        c.set_export_queue_depth(exporter, depth);
        c.set_export_dropped(exporter, dropped);
    }
}

/// Mirror the process-wide panic hook's count into the counters (it is a process total, not an
/// event the control plane sees).
fn mirror_panics(c: &mut Counters) {
    c.set_panics(panic_hook::count());
}

/// Hand-off from the event drain to the Elasticsearch task. Bounded: when the
/// Elasticsearch task is busy in a request and the inbox fills, events are
/// dropped and counted in `overflow` (reported as Elasticsearch drops).
///
/// The sender sits behind a shared cell so a reload can swap in a fresh
/// channel sized from the new config ([`EsInbox::replace`]); the drain and the
/// reloader share one cell. The control plane is single-threaded and no borrow
/// is held across an `.await`.
#[derive(Clone)]
pub struct EsInbox {
    pub tx: Rc<RefCell<mpsc::Sender<QueryEvent>>>,
    /// True while an Elasticsearch exporter is configured.
    pub enabled: Rc<Cell<bool>>,
    pub overflow: Rc<Cell<u64>>,
}

/// Capacity of [`EsInbox`] while no Elasticsearch exporter is configured.
pub const ES_INBOX: usize = 8192;

/// Capacity of the inbox for an exporter with `queue` slots (at least 1, as a
/// channel cannot hold 0); [`ES_INBOX`] when there is no exporter.
pub fn es_inbox_capacity(queue: Option<usize>) -> usize {
    queue.map_or(ES_INBOX, |q| q.max(1))
}

impl EsInbox {
    /// A new inbox and the receiver the Elasticsearch task reads.
    pub fn new(capacity: usize, enabled: bool) -> (EsInbox, mpsc::Receiver<QueryEvent>) {
        let (tx, rx) = mpsc::channel(capacity);
        let inbox = EsInbox {
            tx: Rc::new(RefCell::new(tx)),
            enabled: Rc::new(Cell::new(enabled)),
            overflow: Rc::new(Cell::new(0)),
        };
        (inbox, rx)
    }

    /// Point every holder of this inbox at a fresh channel of `capacity` and
    /// return its receiver. Synchronous: from this call on, events go to the
    /// new channel; the old receiver keeps what was already queued in it.
    pub fn replace(&self, capacity: usize) -> mpsc::Receiver<QueryEvent> {
        let (tx, rx) = mpsc::channel(capacity);
        *self.tx.borrow_mut() = tx;
        rx
    }
}

/// Most outcomes handled per wake-up before yielding to other tasks.
const DRAIN_BATCH: usize = 256;

/// The event drain: every outcome becomes a `QueryEvent`, is counted, and is
/// handed to Elasticsearch when that exporter is on. Runs until `stop` turns
/// true, then empties the channel and returns.
pub async fn drain_events(
    tele: Rc<Telemetry>,
    mut events: mpsc::Receiver<QueryOutcome>,
    es: EsInbox,
    mut stop: watch::Receiver<bool>,
) {
    let handle = |mut o: QueryOutcome| {
        let attempts = std::mem::take(&mut o.attempts);
        let ev = to_event(o, &tele.instance);
        {
            let mut counters = tele.counters.borrow_mut();
            counters.record(&ev);
            for a in &attempts {
                counters.record_attempt(&a.upstream, a.latency.as_secs_f64() * 1000.0, a.ok);
            }
        }
        if es.enabled.get() && es.tx.borrow().try_send(ev).is_err() {
            es.overflow.set(es.overflow.get() + 1);
        }
    };
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break,
            o = events.recv() => {
                let Some(o) = o else { return };
                handle(o);
                for _ in 1..DRAIN_BATCH {
                    match events.try_recv() {
                        Ok(o) => handle(o),
                        Err(_) => break,
                    }
                }
            }
        }
    }
    while let Ok(o) = events.try_recv() {
        handle(o);
    }
}

/// Build the exported event (PRD § Telemetry, query event).
pub fn to_event(o: QueryOutcome, instance: &str) -> QueryEvent {
    QueryEvent {
        timestamp: o.timestamp,
        instance: instance.to_owned(),
        client_ip: o.client,
        client_name: o.client_name.map(|n| n.to_string()),
        transport: o.transport,
        qname: o
            .qname
            .map(|n| display_name(&n.to_ascii()))
            .unwrap_or_default(),
        qtype: o.qtype.map(|t| t.to_string()).unwrap_or_default(),
        rcode: rcode_mnemonic(o.rcode),
        action: o.action,
        upstream: o.upstream.map(|u| u.to_string()),
        latency_ms: o.latency.as_secs_f64() * 1000.0,
        block_source: o.block_source,
        answers: o.answers,
    }
}

/// `example.com.` → `example.com`; the root stays `.`.
fn display_name(ascii: &str) -> String {
    match ascii.strip_suffix('.') {
        Some(s) if !s.is_empty() => s.to_owned(),
        _ => ascii.to_owned(),
    }
}

/// The IANA mnemonic (`NOERROR`, `NXDOMAIN`, ...). hickory's `Display` gives
/// prose ("No Error"), which is not what the PRD's documents show.
pub fn rcode_mnemonic(rcode: ResponseCode) -> String {
    let code = u16::from(rcode);
    let s = match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADVERS",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        n => return format!("RCODE{n}"),
    };
    s.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_count_is_mirrored_into_the_process_snapshot() {
        // With the hook installed, this test binary has no tracing subscriber, so a panic is
        // printed by the hook's stderr fallback and the other tests' failure output stays visible.
        panic_hook::install();
        let before = panic_hook::count();
        let panicked = std::thread::Builder::new()
            .name("mirror-panic".to_owned())
            .spawn(|| panic!("panic counted by the mirror test"))
            .expect("spawn the panicking thread")
            .join();
        assert!(panicked.is_err(), "the spawned thread panicked");
        assert_eq!(panic_hook::count(), before + 1);

        let mut c = Counters::new("dns-a");
        c.set_panics(999);
        mirror_panics(&mut c);
        let s = c.snapshot();
        assert_eq!(s.process.panics, panic_hook::count());
        assert!(s.process.panics > 0, "the mirror copies a non-zero count");
    }

    #[test]
    fn mnemonics_and_names() {
        assert_eq!(rcode_mnemonic(ResponseCode::NoError), "NOERROR");
        assert_eq!(rcode_mnemonic(ResponseCode::NXDomain), "NXDOMAIN");
        assert_eq!(rcode_mnemonic(ResponseCode::ServFail), "SERVFAIL");
        assert_eq!(rcode_mnemonic(ResponseCode::Unknown(3999)), "RCODE3999");
        assert_eq!(display_name("example.com."), "example.com");
        assert_eq!(display_name("."), ".");
    }
}
