//! Owns query events, counters, the Elasticsearch and InfluxDB exporters, and the stats endpoint.
//!
//! This crate's core is runtime-light: everything here runs on the control plane (a current-thread
//! tokio runtime). It spawns no threads, does no blocking work and resolves no host names itself: the HTTP client
//! resolves through an injected [`http::Resolve`] whose production form runs on the data plane's
//! blocking pool.

mod backoff;
pub mod counters;
pub mod elastic;
pub mod endpoint;
pub mod event;
pub mod histogram;
pub mod http;
pub mod influx;
pub mod panic_hook;
pub mod queue;

pub use counters::{
    CacheSnapshot, Counters, ExportSnapshot, ProcessSnapshot, QueriesSnapshot, Snapshot,
    UpstreamSnapshot,
};
pub use elastic::{ElasticExporter, EsCredentials};
pub use endpoint::{SharedCounters, serve};
pub use event::{Action, QueryEvent, Transport};
pub use histogram::LatencyHistogram;
pub use http::{FixedResolver, HttpClient, HttpError, HttpResponse, Resolve};
pub use influx::InfluxExporter;
pub use queue::BoundedQueue;
