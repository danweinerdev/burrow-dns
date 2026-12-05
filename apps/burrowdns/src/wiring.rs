//! Binding the data-plane listeners.

use std::sync::Arc;

use burrow_config::Config;
use burrow_server::{CertStore, Server, TcpListener, UdpListener};

/// Bind every configured listener and start serving it on the current
/// runtime (call inside the data plane's `Runtime::enter`). Any bind failure
/// is fatal: the error names the listener and address.
pub fn bind_listeners(
    server: &Server,
    config: &Config,
    certs: Option<&Arc<CertStore>>,
) -> Result<(), String> {
    let s = &config.server;
    for addr in &s.listen_udp {
        let l = UdpListener::bind(*addr).map_err(|e| format!("udp {addr}: {e}"))?;
        server.spawn_udp(l);
        tracing::info!(%addr, "listening on udp");
    }
    for addr in &s.listen_tcp {
        let l = TcpListener::bind(*addr).map_err(|e| format!("tcp {addr}: {e}"))?;
        server.spawn_tcp(l);
        tracing::info!(%addr, "listening on tcp");
    }
    if s.listen_dot.is_empty() && s.listen_doh.is_empty() {
        return Ok(());
    }
    let certs = certs.ok_or("listen_dot/listen_doh need [tls]")?;
    for addr in &s.listen_dot {
        let l = TcpListener::bind(*addr).map_err(|e| format!("dot {addr}: {e}"))?;
        server.spawn_dot(l, Arc::clone(certs));
        tracing::info!(%addr, "listening on dot");
    }
    for addr in &s.listen_doh {
        let l = TcpListener::bind(*addr).map_err(|e| format!("doh {addr}: {e}"))?;
        server.spawn_doh(l, Arc::clone(certs), s.doh_path.clone());
        tracing::info!(%addr, path = %s.doh_path, "listening on doh");
    }
    Ok(())
}
