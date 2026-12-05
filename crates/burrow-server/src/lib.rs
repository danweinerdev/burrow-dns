//! Owns the listeners (UDP, TCP, DoT, DoH), the query pipeline, TLS certificate loading and reload, and blocklist fetching and refresh (feeding `burrow-rules`).
//!
//! # Seams
//!
//! - **Listeners → pipeline.** A listener builds a [`QueryContext`] (client,
//!   [`Transport`], receive instant) and calls [`Pipeline::handle_wire`]. The
//!   pipeline decodes, runs its stages and returns the response. The listener
//!   only frames and sends it: [`encode_udp`] for UDP, [`encode_tcp`] plus a
//!   length prefix for TCP and DoT, and HTTP for DoH.
//! - **Pipeline → upstreams.** The pipeline forwards to an
//!   [`burrow_upstream::Group`] and never sees a transport.
//! - **Pipeline → telemetry.** Exactly one [`QueryOutcome`] per answered
//!   query goes to an [`EventSink`]. The production sink is [`ChannelSink`],
//!   a bounded channel to the control plane that drops and counts rather than
//!   waits.
//! - **Reload.** [`Pipeline::swap`] replaces the [`Snapshot`] atomically.
//!   [`CertStore::reload_if_changed`], polled by the control plane, swaps the
//!   DoT and DoH TLS configs for new connections.

mod blocklists;
mod context;
mod doh;
mod dot;
pub mod event;
mod pipeline;
mod refused;
mod server;
mod tcp;
mod tls;
mod udp;
pub mod wire;

pub use blocklists::{
    BlocklistManager, LIST_FETCH_TIMEOUT, MAX_CONCURRENT_FETCHES, MAX_LIST_BYTES, PipelineResolver,
    RefreshReport, SourceReport, SourceStatus,
};
pub use context::{QueryContext, Transport};
pub use doh::{
    DNS_MESSAGE, DOH_BODY_TIMEOUT, DOH_CLOSE_GRACE, DOH_H1_HEADER_READ_TIMEOUT,
    DOH_H2_KEEPALIVE_INTERVAL, DOH_H2_KEEPALIVE_TIMEOUT, DOH_IDLE_TIMEOUT, DOH_MAX_MESSAGE,
    DOH_MAX_STREAMS,
};
pub use dot::DEFAULT_TLS_HANDSHAKE_TIMEOUT;
pub use event::{
    Action, ChannelSink, EventSink, MAX_EVENT_ANSWER_BYTES, MAX_EVENT_ANSWERS,
    MAX_EVENT_ANSWERS_BYTES, QueryOutcome, event_channel,
};
pub use pipeline::{
    DEFAULT_MAX_FORWARD_WAITERS, DEFAULT_MAX_FORWARDING, FORWARD_ADMISSION_WAIT, INTERNAL_CLIENT,
    Pipeline, Reply, Snapshot, cache_config,
};
pub use refused::REFUSED_EVENTS_PER_SECOND;
pub use server::{DEFAULT_MAX_INFLIGHT, Server};
pub use tcp::{
    DEFAULT_TCP_FRAME_TIMEOUT, DEFAULT_TCP_IDLE_TIMEOUT, DEFAULT_TCP_WRITE_TIMEOUT,
    MAX_CONN_INFLIGHT, MAX_TCP_CONNECTIONS, TcpListener,
};
pub use tls::{
    CertError, CertStore, DOH_ALPN, DOT_ALPN, MAX_TLS_FILE, RACY_WINDOW, ReloadOutcome, TlsConfigs,
};
pub use udp::UdpListener;
pub use wire::{SERVER_UDP_PAYLOAD, encode_tcp, encode_udp};

/// Re-exported: [`Pipeline::new`] takes an `Arc<burrow_cache::Cache>`.
pub use burrow_cache;
/// Re-exported: [`Snapshot::with_block_set`] takes an `burrow_rules::block::BlockSet`.
pub use burrow_rules;
/// Re-exported: [`BlocklistManager::new`] takes an `burrow_telemetry::http::HttpClient`.
pub use burrow_telemetry;
/// Re-exported so dependants (tests, the binary) use the same version.
pub use hickory_proto;
/// Re-exported for building TLS clients and inspecting configs with the same
/// version.
pub use rustls;
