//! Shared TLS material for the DoT and DoH listeners, and its hot reload
//! (PRD § Listeners, shared TLS material).
//!
//! A [`CertStore`] holds one certified key and the two `rustls` server
//! configs built from it: DoT (ALPN `dot`) and DoH (ALPN `h2`, `http/1.1`).
//! Both are swapped together as one [`TlsConfigs`] behind an [`ArcSwap`].
//! A listener reads the current configs once per accepted connection, so a
//! reload affects only connections accepted after it; a connection already
//! open keeps the config it started with until it closes.
//!
//! # Reload
//!
//! The control plane calls [`CertStore::reload_if_changed`] on a timer. There
//! is no file watcher (watcher crates spawn threads; PRD § Performance,
//! thread budget). Each call:
//!
//! 1. Stats both files. If length, mtime and inode are unchanged since the
//!    last check, and both mtimes are older than [`RACY_WINDOW`] at that check,
//!    nothing is read and the result is [`ReloadOutcome::Unchanged`].
//!    The window covers filesystems with coarse timestamps, where a second
//!    write in the same tick would leave mtime and size unchanged.
//! 2. Otherwise it reads both files (at most [`MAX_TLS_FILE`] bytes each) and
//!    hashes their contents. The same contents as the serving pair, or as a
//!    pair already reported as invalid, give `Unchanged`.
//! 3. New contents are parsed and must be a matching certificate chain and
//!    private key. On success the configs are swapped in ([`Reloaded`]). On
//!    failure the old configs keep serving, a warning is logged, and
//!    [`Failed`] is returned.
//!
//! A replacement written non-atomically (cert first, key a moment later) may
//! be caught half-done: that check fails with a key mismatch, and the next
//! check, after the key has been written, reloads.
//!
//! [`Reloaded`]: ReloadOutcome::Reloaded
//! [`Failed`]: ReloadOutcome::Failed

use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};

/// Largest certificate or key file accepted. Real PEM chains are a few KB;
/// anything bigger is a mistake (or a device), and is a failed load.
pub const MAX_TLS_FILE: u64 = 1024 * 1024;

/// A file whose mtime was this close to the moment it was last checked is
/// re-read on the next check even if its metadata looks unchanged.
pub const RACY_WINDOW: Duration = Duration::from_secs(2);

/// ALPN protocol ids advertised by the DoT listener (RFC 7858 § 3.2).
pub const DOT_ALPN: &[&[u8]] = &[b"dot"];

/// ALPN protocol ids advertised by the DoH listener, preferred first.
pub const DOH_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// Why loading the certificate and key failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertError(String);

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CertError {}

/// Result of [`CertStore::reload_if_changed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// Nothing new on disk: the files are unchanged, or hold contents already
    /// serving or already reported as invalid.
    Unchanged,
    /// New certificate and key are now used for new connections.
    Reloaded,
    /// The files changed but could not be read or are not a valid, matching
    /// pair. The previous configs keep serving. Already logged.
    Failed(CertError),
}

/// The two server configs built from one certified key.
#[derive(Debug)]
pub struct TlsConfigs {
    dot: Arc<ServerConfig>,
    doh: Arc<ServerConfig>,
}

impl TlsConfigs {
    /// Config for DoT: TLS 1.2 and 1.3, ALPN `dot`.
    pub fn dot(&self) -> Arc<ServerConfig> {
        self.dot.clone()
    }

    /// Config for DoH: TLS 1.2 and 1.3, ALPN `h2` then `http/1.1`.
    pub fn doh(&self) -> Arc<ServerConfig> {
        self.doh.clone()
    }
}

/// What a stat of one file shows; equal stamps mean "probably unchanged".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    mtime: Option<SystemTime>,
    ino: u64,
    dev: u64,
}

impl Stamp {
    fn of(path: &Path) -> io::Result<Stamp> {
        let md = fs::metadata(path)?;
        #[cfg(unix)]
        let (ino, dev) = {
            use std::os::unix::fs::MetadataExt;
            (md.ino(), md.dev())
        };
        #[cfg(not(unix))]
        let (ino, dev) = (0, 0);
        Ok(Stamp {
            len: md.len(),
            mtime: md.modified().ok(),
            ino,
            dev,
        })
    }

    /// Whether a check at `checked` could have missed a later write in the
    /// same timestamp tick.
    fn racy(&self, checked: SystemTime) -> bool {
        match self.mtime {
            Some(m) => m + RACY_WINDOW > checked,
            None => true,
        }
    }
}

#[derive(Debug)]
struct ReloadState {
    /// Stamps of (cert, key) at the last check that read them, and when.
    stamps: Option<([Stamp; 2], SystemTime)>,
    /// Content hash of the pair now serving.
    serving: u64,
    /// Content hash of the last pair that failed to parse.
    rejected: Option<u64>,
    /// Last read error logged, to log a repeating one only once.
    last_error: Option<CertError>,
}

/// Operator-provided certificate and key, shared by DoT and DoH.
pub struct CertStore {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: ArcSwap<TlsConfigs>,
    state: Mutex<ReloadState>,
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertStore")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .finish_non_exhaustive()
    }
}

impl CertStore {
    /// Load the PEM certificate chain and private key. Synchronous: call it at
    /// startup, before the runtimes exist.
    pub fn load(
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Result<CertStore, CertError> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let stamps = [stamp(&cert_path)?, stamp(&key_path)?];
        let checked = SystemTime::now();
        let cert = read_capped(&cert_path)?;
        let key = read_capped(&key_path)?;
        let configs = build(&cert, &key)?;
        Ok(CertStore {
            current: ArcSwap::from_pointee(configs),
            state: Mutex::new(ReloadState {
                stamps: Some((stamps, checked)),
                serving: content_hash(&cert, &key),
                rejected: None,
                last_error: None,
            }),
            cert_path,
            key_path,
        })
    }

    /// [`CertStore::load`] from the `[tls]` config section.
    pub fn from_config(tls: &burrow_config::Tls) -> Result<CertStore, CertError> {
        CertStore::load(&tls.cert, &tls.key)
    }

    /// The configs new connections should use.
    pub fn current(&self) -> Arc<TlsConfigs> {
        self.current.load_full()
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// Reload the files if they changed on disk (see the module docs).
    ///
    /// This is a plain synchronous call that does its file I/O inline with
    /// `std::fs`, on purpose. It runs on the control-plane thread, which never
    /// serves queries. The cert and key are small local files, at most
    /// [`MAX_TLS_FILE`] each and usually a few KB. A stat costs microseconds,
    /// and so does a read when something changed. Sending that to the
    /// data plane's blocking pool would cost more than the work itself. The
    /// data plane never calls this.
    ///
    /// Concurrent calls are serialised. Failures are logged here, so callers
    /// need not log the outcome.
    pub fn reload_if_changed(&self) -> ReloadOutcome {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = self.check(&mut state);
        match &outcome {
            ReloadOutcome::Unchanged => {}
            ReloadOutcome::Reloaded => {
                state.last_error = None;
                tracing::info!(
                    cert = %self.cert_path.display(),
                    key = %self.key_path.display(),
                    "tls: certificate reloaded; new connections use it"
                );
            }
            ReloadOutcome::Failed(e) => {
                if state.last_error.as_ref() == Some(e) {
                    tracing::debug!(error = %e, "tls: reload still failing; old certificate keeps serving");
                } else {
                    tracing::warn!(
                        cert = %self.cert_path.display(),
                        key = %self.key_path.display(),
                        error = %e,
                        "tls: reload failed; old certificate keeps serving"
                    );
                }
                state.last_error = Some(e.clone());
            }
        }
        outcome
    }

    fn check(&self, state: &mut ReloadState) -> ReloadOutcome {
        let stamps = match (stamp(&self.cert_path), stamp(&self.key_path)) {
            (Ok(c), Ok(k)) => [c, k],
            (Err(e), _) | (_, Err(e)) => return ReloadOutcome::Failed(e),
        };
        let checked = SystemTime::now();
        if let Some((prev, prev_checked)) = state.stamps
            && prev == stamps
            && !stamps.iter().any(|s| s.racy(prev_checked))
        {
            return ReloadOutcome::Unchanged;
        }
        let (cert, key) = match (read_capped(&self.cert_path), read_capped(&self.key_path)) {
            (Ok(c), Ok(k)) => (c, k),
            (Err(e), _) | (_, Err(e)) => return ReloadOutcome::Failed(e),
        };
        // The stamps were taken before the read, so a write racing the read
        // shows up as a changed stamp next time and is read again.
        state.stamps = Some((stamps, checked));
        let hash = content_hash(&cert, &key);
        if hash == state.serving || state.rejected == Some(hash) {
            return ReloadOutcome::Unchanged;
        }
        match build(&cert, &key) {
            Ok(configs) => {
                self.current.store(Arc::new(configs));
                state.serving = hash;
                state.rejected = None;
                ReloadOutcome::Reloaded
            }
            Err(e) => {
                state.rejected = Some(hash);
                ReloadOutcome::Failed(e)
            }
        }
    }
}

fn stamp(path: &Path) -> Result<Stamp, CertError> {
    Stamp::of(path).map_err(|e| CertError(format!("{}: {e}", path.display())))
}

/// Read at most [`MAX_TLS_FILE`] bytes; a longer file is an error.
fn read_capped(path: &Path) -> Result<Vec<u8>, CertError> {
    let err = |e: io::Error| CertError(format!("{}: {e}", path.display()));
    let file = File::open(path).map_err(err)?;
    let mut buf = Vec::new();
    // Read one byte past the cap to tell "exactly at" from "over", even if
    // the file grew after a stat.
    file.take(MAX_TLS_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(err)?;
    if buf.len() as u64 > MAX_TLS_FILE {
        return Err(CertError(format!(
            "{}: larger than {MAX_TLS_FILE} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

/// Change detection only, not security: the operator controls the files.
fn content_hash(cert: &[u8], key: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    cert.hash(&mut h);
    key.hash(&mut h);
    h.finish()
}

/// Parse a PEM chain and key, require that they match, and build both
/// configs from the one certified key.
fn build(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsConfigs, CertError> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| CertError(format!("certificate: {e}")))?;
    if chain.is_empty() {
        return Err(CertError("certificate: no PEM certificate found".into()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| CertError(format!("private key: {e}")))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let signing = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| CertError(format!("private key: {e}")))?;
    let certified = Arc::new(CertifiedKey::new(chain, signing));
    // Strict: an unknown consistency counts as a mismatch.
    certified
        .keys_match()
        .map_err(|e| CertError(format!("certificate and key do not match: {e}")))?;
    Ok(TlsConfigs {
        dot: Arc::new(server_config(&provider, &certified, DOT_ALPN)?),
        doh: Arc::new(server_config(&provider, &certified, DOH_ALPN)?),
    })
}

fn server_config(
    provider: &Arc<CryptoProvider>,
    certified: &Arc<CertifiedKey>,
    alpn: &[&[u8]],
) -> Result<ServerConfig, CertError> {
    let mut config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| CertError(format!("tls config: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified.clone())));
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}
