//! Listener lifecycle: spawning, the in-flight bound, and graceful shutdown.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::doh::{self, DOH_IDLE_TIMEOUT, DohParams};
use crate::dot::{self, DEFAULT_TLS_HANDSHAKE_TIMEOUT, DotParams};
use crate::pipeline::{DEFAULT_MAX_FORWARD_WAITERS, DEFAULT_MAX_FORWARDING, Pipeline};
use crate::tcp::{ConnTimeouts, TcpListener};
use crate::tls::CertStore;
use crate::udp::UdpListener;

/// Default bound on queries being handled at once, across all listeners:
/// received and not yet answered, whatever stage they are in.
///
/// This is the cheap admission bound. Waiting on upstreams has its own,
/// smaller budget inside the pipeline ([`DEFAULT_MAX_FORWARDING`] forwarding
/// plus [`DEFAULT_MAX_FORWARD_WAITERS`] queued), so forwarded queries can
/// hold at most half of this bound. The other half stays free for local,
/// blocked and cached answers, which complete in microseconds, so an
/// upstream outage never stops the listeners from reading. Upstream sockets
/// are bounded by the forwarding budget, not by this.
pub const DEFAULT_MAX_INFLIGHT: usize = 2048;

const _: () = assert!(
    DEFAULT_MAX_INFLIGHT >= 2 * (DEFAULT_MAX_FORWARDING + DEFAULT_MAX_FORWARD_WAITERS),
    "the in-flight bound must leave room beside the forwarding budget"
);

/// The running listeners of the data plane.
#[derive(Debug)]
pub struct Server {
    pipeline: Arc<Pipeline>,
    inflight: Arc<Semaphore>,
    max_inflight: u32,
    shutdown: watch::Sender<bool>,
    /// Connection deadlines of TCP and DoT.
    tcp: ConnTimeouts,
    tls_handshake: Duration,
    doh_idle: Duration,
}

impl Server {
    pub fn new(pipeline: Arc<Pipeline>, max_inflight: usize) -> Server {
        let max_inflight = u32::try_from(max_inflight.max(1)).unwrap_or(u32::MAX);
        Server {
            pipeline,
            inflight: Arc::new(Semaphore::new(max_inflight as usize)),
            max_inflight,
            shutdown: watch::channel(false).0,
            tcp: ConnTimeouts::default(),
            tls_handshake: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            doh_idle: DOH_IDLE_TIMEOUT,
        }
    }

    /// Override the TCP idle timeout (default [`DEFAULT_TCP_IDLE_TIMEOUT`](crate::DEFAULT_TCP_IDLE_TIMEOUT)).
    /// For tests; call before `spawn_tcp`.
    pub fn with_tcp_idle_timeout(mut self, idle: Duration) -> Server {
        self.tcp.idle = idle;
        self
    }

    /// Override the TCP/DoT frame-completion timeout (default
    /// [`DEFAULT_TCP_FRAME_TIMEOUT`](crate::DEFAULT_TCP_FRAME_TIMEOUT)). For tests; call before spawning.
    pub fn with_tcp_frame_timeout(mut self, timeout: Duration) -> Server {
        self.tcp.frame = timeout;
        self
    }

    /// Override the TCP/DoT response write timeout (default
    /// [`DEFAULT_TCP_WRITE_TIMEOUT`](crate::DEFAULT_TCP_WRITE_TIMEOUT)). For tests; call before spawning.
    pub fn with_tcp_write_timeout(mut self, timeout: Duration) -> Server {
        self.tcp.write = timeout;
        self
    }

    /// Override the TLS handshake timeout of DoT and DoH (default
    /// [`DEFAULT_TLS_HANDSHAKE_TIMEOUT`]). For tests; call before spawning.
    pub fn with_tls_handshake_timeout(mut self, timeout: Duration) -> Server {
        self.tls_handshake = timeout;
        self
    }

    /// Override the DoH connection idle timeout (default
    /// [`DOH_IDLE_TIMEOUT`]). For tests; call before `spawn_doh`.
    pub fn with_doh_idle_timeout(mut self, idle: Duration) -> Server {
        self.doh_idle = idle;
        self
    }

    pub fn pipeline(&self) -> &Arc<Pipeline> {
        &self.pipeline
    }

    /// Start serving `listener` on the current runtime. Call it from the data
    /// plane, e.g. inside `Runtime::enter`.
    pub fn spawn_udp(&self, listener: UdpListener) -> JoinHandle<()> {
        tokio::spawn(listener.serve(
            self.pipeline.clone(),
            self.inflight.clone(),
            self.shutdown.subscribe(),
        ))
    }

    /// Start serving TCP `listener` on the current runtime. All its
    /// connections share the in-flight bound with UDP.
    pub fn spawn_tcp(&self, listener: TcpListener) -> JoinHandle<()> {
        tokio::spawn(listener.serve(
            self.pipeline.clone(),
            self.inflight.clone(),
            self.shutdown.subscribe(),
            self.tcp,
        ))
    }

    /// Start serving DNS over TLS on `listener` (bound with
    /// [`TcpListener::bind`]) on the current runtime. Each new connection
    /// uses the configs current in `certs` when it is accepted. The framing,
    /// pipelining, idle timeout and in-flight bound are those of TCP.
    pub fn spawn_dot(&self, listener: TcpListener, certs: Arc<CertStore>) -> JoinHandle<()> {
        let params = DotParams {
            pipeline: self.pipeline.clone(),
            inflight: self.inflight.clone(),
            certs,
            conn: self.tcp,
            handshake: self.tls_handshake,
        };
        tokio::spawn(dot::serve(listener, params, self.shutdown.subscribe()))
    }

    /// Start serving DNS over HTTPS at `path` (`server.doh_path`) on
    /// `listener` on the current runtime. HTTP connections and their streams
    /// run as tasks on this runtime. Requests share the in-flight bound.
    pub fn spawn_doh(
        &self,
        listener: TcpListener,
        certs: Arc<CertStore>,
        path: impl Into<String>,
    ) -> JoinHandle<()> {
        let params = DohParams {
            pipeline: self.pipeline.clone(),
            inflight: self.inflight.clone(),
            certs,
            path: path.into(),
            handshake: self.tls_handshake,
            idle: self.doh_idle,
        };
        tokio::spawn(doh::serve(listener, params, self.shutdown.subscribe()))
    }

    /// Stop accepting new queries. Queries already received still complete.
    /// Listeners stop accepting; TCP and DoT connections stop reading; DoH
    /// connections start a graceful close (HTTP/2 GOAWAY) and are dropped if
    /// still open [`DOH_CLOSE_GRACE`](crate::DOH_CLOSE_GRACE) later.
    /// This never blocks.
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Wait until no query is in flight, for at most `timeout`. Returns
    /// whether the server drained in time. A query holds its in-flight
    /// permit through every stage, forwarding included, so this also waits
    /// for upstream attempts in progress. The TCP/DoT response write happens
    /// after the in-flight permit is released, so draining does not wait for
    /// it; the write is bounded by the 10 s write timeout
    /// ([`DEFAULT_TCP_WRITE_TIMEOUT`](crate::DEFAULT_TCP_WRITE_TIMEOUT))
    /// instead.
    pub async fn drain(&self, timeout: Duration) -> bool {
        let all = self.inflight.acquire_many(self.max_inflight);
        match tokio::time::timeout(timeout, all).await {
            Ok(Ok(permits)) => {
                drop(permits);
                true
            }
            _ => false,
        }
    }
}
