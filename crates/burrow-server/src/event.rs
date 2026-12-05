//! The event seam: one [`QueryOutcome`] per handled query, delivered to the
//! control plane without ever blocking the data plane.
//!
//! [`QueryOutcome`] is owned by `burrow-server` and carries parsed values (names,
//! record types, rcodes). The control plane turns it into an
//! `burrow_telemetry::QueryEvent`; [`Action`] and [`Transport`] are the
//! telemetry crate's own types, so that conversion needs no mapping for them.
//! [`QueryOutcome`] is `#[non_exhaustive]` so fields can be added without
//! breaking consumers.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use burrow_upstream::Attempt;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{Name, RecordType};
use tokio::sync::mpsc;

use crate::Transport;

/// Defined in `burrow-telemetry`, which exports it in query events and
/// metrics; re-exported here because the pipeline decides it.
pub use burrow_telemetry::Action;

/// The record of one handled query.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct QueryOutcome {
    /// Client IP, with IPv4-mapped IPv6 addresses canonicalised to IPv4.
    pub client: IpAddr,
    pub transport: Transport,
    /// `None` only when the query could not be parsed (FORMERR).
    pub qname: Option<Name>,
    pub qtype: Option<RecordType>,
    pub rcode: ResponseCode,
    pub action: Action,
    /// Label of the upstream concerned: the one that answered (`forwarded`),
    /// or the last one tried when forwarding failed (`error`, and `stale`,
    /// which is served only after a failure). `None` for a `stale` or
    /// `error` answer given because the forwarding budget was exhausted, so
    /// nothing was tried.
    pub upstream: Option<Arc<str>>,
    /// Every upstream attempt made for this query, in order (at most two;
    /// empty when nothing was forwarded). Per-upstream statistics come from
    /// here, not from `upstream`/`latency`, which are the query-level view.
    pub attempts: Vec<Attempt>,
    /// From [`crate::QueryContext::received`] to the response being ready,
    /// excluding encoding and the send.
    pub latency: Duration,
    /// Client name: `burrowdns:<component>` for internal lookups, else the
    /// `[clients.names]` entry for the client IP from the pipeline's current
    /// snapshot, if any.
    pub client_name: Option<Arc<str>>,
    /// Which list or inline rule blocked the query (`blocked` only), as given
    /// by `BlockRules::describe`: a list URL or path, or `deny:<pattern>`.
    pub block_source: Option<String>,
    /// The answer section's record data as text, in order: at most
    /// [`MAX_EVENT_ANSWERS`] entries of at most [`MAX_EVENT_ANSWER_BYTES`]
    /// bytes each (a longer one is cut on a char boundary and ends with `…`),
    /// and at most [`MAX_EVENT_ANSWERS_BYTES`] bytes in all (entries that no
    /// longer fit are left out).
    pub answers: Vec<String>,
    /// Wall-clock time at which the outcome was emitted (the response was
    /// ready). Exported as the event's `@timestamp`.
    pub timestamp: SystemTime,
}

/// Cap on the number of [`QueryOutcome::answers`] entries.
pub const MAX_EVENT_ANSWERS: usize = 16;

/// Cap in bytes on one [`QueryOutcome::answers`] entry, ellipsis included.
/// Holds any A, AAAA, MX or CNAME text; long TXT or HTTPS data is cut.
pub const MAX_EVENT_ANSWER_BYTES: usize = 256;

/// Cap in bytes on all [`QueryOutcome::answers`] entries of one event. With
/// the count and entry caps it bounds what one event holds in the event
/// channel and the exporter queues, whatever the answer's size on the wire
/// (up to 64 KB over TCP), cache hits included.
pub const MAX_EVENT_ANSWERS_BYTES: usize = 2048;

/// Where the pipeline sends outcomes.
///
/// `emit` is called on the data plane once per query. It **must not block or
/// await**: drop the outcome and count the drop instead.
pub trait EventSink: Send + Sync {
    fn emit(&self, outcome: QueryOutcome);
}

/// An [`EventSink`] over a bounded channel to the control plane.
///
/// A full or closed channel drops the outcome and increments
/// [`ChannelSink::dropped`].
#[derive(Debug)]
pub struct ChannelSink {
    tx: mpsc::Sender<QueryOutcome>,
    dropped: AtomicU64,
}

impl ChannelSink {
    /// Outcomes dropped so far because the channel was full or closed.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl EventSink for ChannelSink {
    fn emit(&self, outcome: QueryOutcome) {
        if self.tx.try_send(outcome).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A bounded event channel: the sink for the pipeline and the receiver for
/// the control plane.
pub fn event_channel(capacity: usize) -> (Arc<ChannelSink>, mpsc::Receiver<QueryOutcome>) {
    let (tx, rx) = mpsc::channel(capacity);
    let sink = Arc::new(ChannelSink {
        tx,
        dropped: AtomicU64::new(0),
    });
    (sink, rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome() -> QueryOutcome {
        QueryOutcome {
            client: IpAddr::from([127, 0, 0, 1]),
            transport: Transport::Udp,
            qname: None,
            qtype: None,
            rcode: ResponseCode::NoError,
            action: Action::Error,
            upstream: None,
            attempts: Vec::new(),
            latency: Duration::ZERO,
            client_name: None,
            block_source: None,
            answers: Vec::new(),
            timestamp: SystemTime::now(),
        }
    }

    #[test]
    fn full_channel_drops_and_counts_without_blocking() {
        let (sink, mut rx) = event_channel(2);
        for _ in 0..5 {
            sink.emit(outcome());
        }
        assert_eq!(sink.dropped(), 3);
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
        drop(rx);
        sink.emit(outcome());
        assert_eq!(sink.dropped(), 4, "closed channel counts as a drop");
    }
}
