//! Owns the UDP (with TCP fallback), DoT and DoH clients, bootstrap IPs, health tracking and fastest-healthy selection.
//!
//! # Seams
//!
//! - [`Upstream`] is one upstream server behind one transport: `udp://` is
//!   [`UdpUpstream`], `tls://` is [`TlsUpstream`] and `https://` is
//!   [`HttpsUpstream`]. The pipeline never sees a concrete upstream type.
//! - [`Group`] is what the pipeline forwards to. It owns member selection:
//!   fastest-healthy selection, health tracking and one retry on the
//!   next-best member.
//! - [`Upstreams`] holds every group and routes a query name to one by
//!   forwarding rule.
//!
//! Both take and return parsed [`Message`]s. Wire encoding is the
//! implementation's business, because it differs per transport (UDP datagram,
//! TCP length prefix, HTTP body).

mod bootstrap;
mod ecs;
mod group;
mod health;
mod https;
mod padding;
mod router;
mod tls;
mod udp;
mod wire;

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};

pub use ecs::{has_ecs, strip_ecs};
pub use group::Group;
pub use health::{EWMA_ALPHA, MemberHealth, PROBE_INTERVAL, UNHEALTHY_AFTER_FAILURES};
pub use https::HttpsUpstream;
pub use router::Upstreams;
pub use tls::{TlsUpstream, client_config_with_roots, default_client_config};
pub use udp::UdpUpstream;
pub use wire::{DNS_MESSAGE, EDNS_PAYLOAD, MAX_MESSAGE, UDP_RECV_BUF};

/// Per-attempt upstream timeout used when the caller has no better value.
///
/// It is not in the PRD's config schema. 2 s leaves room for the group's single
/// retry on the next-best upstream within a typical 5 s stub-resolver timeout.
///
/// This is the single definition of the attempt timeout. The server passes it
/// to every group, and the transports derive their own timeouts from it, so a
/// new value reaches all of them at once. A stall timeout must not be shorter
/// than it: a peer that goes silent has to look dead only once callers have
/// given up, or a shared connection would be torn down mid-attempt and every
/// caller on it would reconnect for nothing.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// Boxed future returned by [`Upstream::query`].
///
/// Boxed so that `dyn Upstream` works: a group mixes `udp://`, `tls://` and
/// `https://` members. That costs one allocation per forwarded query, which
/// is noise next to a network round trip.
pub type QueryFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Message, UpstreamError>> + Send + 'a>>;

/// One upstream server over one transport.
///
/// # Contract for implementations
///
/// - `query` sends `request` and resolves to the upstream's answer within
///   `timeout`. The timeout covers the whole exchange, including connection
///   setup and any transport fallback, such as UDP to TCP on TC.
/// - The returned message carries **the request's ID** and a question equal to
///   the request's. Any wire-level ID randomisation is undone before return.
/// - A response that does not belong to this request is never returned. The
///   implementation discards it and keeps waiting until the timeout.
/// - Dropping the future abandons the query and releases its resources.
/// - Implementations must not block the thread. They run on the data plane's
///   two workers.
pub trait Upstream: Send + Sync + fmt::Debug {
    /// Stable label for logs and query events, e.g. `udp://10.0.2.1:53`.
    fn label(&self) -> &Arc<str>;

    /// Forward `request` and await the matching response.
    fn query<'a>(&'a self, request: &'a Message, timeout: Duration) -> QueryFuture<'a>;
}

/// Why an upstream query failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum UpstreamError {
    /// No matching response arrived within the timeout.
    Timeout,
    /// Socket-level failure, e.g. ICMP port unreachable (`ConnectionRefused`).
    Io(io::Error),
    /// The query could not be encoded.
    Encode(String),
    /// The upstream answered with REFUSED or SERVFAIL, which [`Group::query`]
    /// treats as a failed attempt.
    Rcode(ResponseCode),
    /// No member of the group is healthy and no probe is due, so nothing was
    /// sent (PRD § Selection — fastest healthy). The caller answers from
    /// serve-stale, else SERVFAIL, without waiting.
    NoHealthyUpstream,
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpstreamError::Timeout => f.write_str("timed out"),
            UpstreamError::Io(e) => write!(f, "i/o error: {e}"),
            UpstreamError::Encode(e) => write!(f, "cannot encode query: {e}"),
            UpstreamError::Rcode(rcode) => write!(f, "upstream answered {rcode}"),
            UpstreamError::NoHealthyUpstream => f.write_str("no healthy upstream and no probe due"),
        }
    }
}

impl std::error::Error for UpstreamError {}

impl From<io::Error> for UpstreamError {
    fn from(e: io::Error) -> Self {
        UpstreamError::Io(e)
    }
}

/// One attempt on one upstream within a [`Group::query`], for per-upstream
/// latency and error statistics.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub upstream: Arc<str>,
    /// Time spent on this attempt alone (for a timeout, about the timeout).
    pub latency: Duration,
    /// False for a timeout, any error, or a REFUSED or SERVFAIL answer.
    pub ok: bool,
}

/// A successful forward: the response and which upstream produced it.
#[derive(Debug)]
pub struct Answer {
    pub response: Message,
    pub upstream: Arc<str>,
    /// Every attempt made, in order (at most two); the last one succeeded.
    pub attempts: Vec<Attempt>,
}

/// A failed forward: the last error and the last upstream tried, if any.
#[derive(Debug)]
pub struct Failure {
    pub error: UpstreamError,
    pub upstream: Option<Arc<str>>,
    /// Every attempt made, in order (at most two); all failed.
    pub attempts: Vec<Attempt>,
}

/// Error building a [`Group`] from config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError(pub String);

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}
