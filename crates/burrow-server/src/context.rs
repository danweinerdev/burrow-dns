//! What a listener knows about a query before the pipeline sees it.

use std::net::SocketAddr;
use std::time::Instant;

/// Defined in `burrow-telemetry`, which exports it in query events and
/// metrics; re-exported here because every listener stamps it on a query.
pub use burrow_telemetry::Transport;

/// Per-query context passed from a listener into the pipeline.
///
/// It is `Copy` and holds no references, so every listener (UDP datagram, TCP
/// or DoT stream, DoH request) can build one without the pipeline knowing
/// which listener it came from.
#[derive(Debug, Clone, Copy)]
pub struct QueryContext {
    /// Peer address as seen by the listener. For DoH behind no proxy this is
    /// the TCP peer.
    pub client: SocketAddr,
    pub transport: Transport,
    /// When the listener received the query; latency is measured from here.
    pub received: Instant,
}

impl QueryContext {
    pub fn new(client: SocketAddr, transport: Transport) -> QueryContext {
        QueryContext {
            client,
            transport,
            received: Instant::now(),
        }
    }
}
