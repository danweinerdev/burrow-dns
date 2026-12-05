//! DNS over TLS listener (RFC 7858).
//!
//! The accept loop is the TCP one. Each connection's task runs the TLS
//! handshake under [`DEFAULT_TLS_HANDSHAKE_TIMEOUT`], so a slow or silent
//! client never delays accept, then serves the stream with the TCP framing,
//! pipelining and idle timeout, attributed as [`Transport::Dot`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::Transport;
use crate::pipeline::Pipeline;
use crate::tcp::{ConnTimeouts, TcpListener, serve_conn, stopped};
use crate::tls::CertStore;

/// A DoT or DoH client must finish the TLS handshake within this long after
/// the TCP accept, or the connection is closed. Tests override it with
/// [`Server::with_tls_handshake_timeout`](crate::Server::with_tls_handshake_timeout).
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Run the TLS handshake for one accepted connection, with the configs that
/// are current *now*. `None` if it failed, timed out or shutdown came first.
pub(crate) async fn handshake(
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<rustls::ServerConfig>,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
    transport: Transport,
) -> Option<TlsStream<TcpStream>> {
    let accept = TlsAcceptor::from(config).accept(stream);
    tokio::select! {
        r = tokio::time::timeout(timeout, accept) => match r {
            Ok(Ok(tls)) => Some(tls),
            Ok(Err(e)) => {
                tracing::debug!(client = %peer, %transport, error = %e, "tls handshake failed");
                None
            }
            Err(_) => {
                tracing::debug!(client = %peer, %transport, "tls handshake timed out");
                None
            }
        },
        _ = stopped(shutdown) => None,
    }
}

pub(crate) struct DotParams {
    pub pipeline: Arc<Pipeline>,
    pub inflight: Arc<Semaphore>,
    pub certs: Arc<CertStore>,
    pub conn: ConnTimeouts,
    pub handshake: Duration,
}

pub(crate) async fn serve(
    listener: TcpListener,
    params: DotParams,
    shutdown: watch::Receiver<bool>,
) {
    let rx = shutdown.clone();
    let acl = Arc::clone(&params.pipeline);
    listener
        .accept_loop("dot", Transport::Dot, acl, shutdown, move |stream, peer| {
            // Read the configs at accept: a later reload never touches this
            // connection.
            let config = params.certs.current().dot();
            let pipeline = params.pipeline.clone();
            let inflight = params.inflight.clone();
            let (conn, timeout) = (params.conn, params.handshake);
            let mut shutdown = rx.clone();
            async move {
                let Some(tls) =
                    handshake(stream, peer, config, timeout, &mut shutdown, Transport::Dot).await
                else {
                    return;
                };
                serve_conn(
                    tls,
                    peer,
                    Transport::Dot,
                    pipeline,
                    inflight,
                    shutdown,
                    conn,
                )
                .await;
            }
        })
        .await;
}
