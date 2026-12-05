//! `check` file verification: every referenced file exists, is readable and,
//! where it has a format, parses.

use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::ring::default_provider;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::{Config, ConfigError, ConfigErrors, EsAuth};

struct Errs(Vec<ConfigError>);

impl Errs {
    fn push(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.0.push(ConfigError {
            path: path.into(),
            message: message.into(),
        });
    }

    fn read(&mut self, path: &str, file: &Path) -> Option<Vec<u8>> {
        match std::fs::read(file) {
            Ok(b) => Some(b),
            Err(e) => {
                self.push(path, format!("cannot read {}: {e}", file.display()));
                None
            }
        }
    }

    fn secret(&mut self, path: &str, file: &Path) {
        if let Some(b) = self.read(path, file)
            && b.trim_ascii().is_empty()
        {
            self.push(path, format!("{} is empty", file.display()));
        }
    }

    fn ca(&mut self, path: &str, file: &Path) {
        let Some(b) = self.read(path, file) else {
            return;
        };
        match certs(&b) {
            Ok(c) if c.is_empty() => self.push(
                path,
                format!("{} contains no PEM certificate", file.display()),
            ),
            Ok(_) => {}
            Err(m) => self.push(path, format!("{}: invalid PEM: {m}", file.display())),
        }
    }
}

fn certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

impl Config {
    /// Verify that every referenced file exists and is readable, and that the
    /// TLS cert and key parse as a matching pair. Synchronous; every problem
    /// is collected.
    pub fn check_files(&self) -> Result<(), ConfigErrors> {
        let mut e = Errs(Vec::new());

        if let Some(tls) = &self.tls {
            let cert = e.read("tls.cert", &tls.cert);
            let key = e.read("tls.key", &tls.key);
            let chain = cert.and_then(|b| match certs(&b) {
                Ok(c) if c.is_empty() => {
                    e.push(
                        "tls.cert",
                        format!("{} contains no PEM certificate", tls.cert.display()),
                    );
                    None
                }
                Ok(c) => Some(c),
                Err(m) => {
                    e.push(
                        "tls.cert",
                        format!("{}: invalid PEM: {m}", tls.cert.display()),
                    );
                    None
                }
            });
            let key = key.and_then(|b| match PrivateKeyDer::from_pem_slice(&b) {
                Ok(k) => Some(k),
                Err(err) => {
                    e.push(
                        "tls.key",
                        format!("{}: no PEM private key: {err}", tls.key.display()),
                    );
                    None
                }
            });
            if let (Some(chain), Some(key)) = (chain, key) {
                let built = ServerConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_safe_default_protocol_versions()
                    .map_err(|err| err.to_string())
                    .and_then(|b| {
                        b.with_no_client_auth()
                            .with_single_cert(chain, key)
                            .map_err(|err| err.to_string())
                    });
                if let Err(m) = built {
                    e.push(
                        "tls",
                        format!("cert and key do not form a usable pair: {m}"),
                    );
                }
            }
        }

        if let Some(es) = &self.export.elasticsearch {
            match &es.auth {
                EsAuth::ApiKeyFile(f) => e.secret("export.elasticsearch.api_key_file", f),
                EsAuth::Basic { password_file, .. } => {
                    e.secret("export.elasticsearch.password_file", password_file)
                }
            }
            if let Some(ca) = &es.ca {
                e.ca("export.elasticsearch.ca", ca);
            }
        }
        if let Some(inf) = &self.export.influxdb {
            e.secret("export.influxdb.token_file", &inf.token_file);
            if let Some(ca) = &inf.ca {
                e.ca("export.influxdb.ca", ca);
            }
        }

        for (i, l) in self.blocking.lists.iter().enumerate() {
            if let Some(f) = l.as_file() {
                e.read(&format!("blocking.lists[{i}]"), f);
            }
        }

        if e.0.is_empty() {
            Ok(())
        } else {
            Err(ConfigErrors(e.0))
        }
    }
}
