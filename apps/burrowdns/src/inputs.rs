//! Exporter inputs that come from small local files: secrets and CA bundles.
//!
//! They are read inline with `std::fs` on the thread that calls
//! [`ExportInputs::read`]: the main thread at startup, and the control plane
//! on SIGHUP (PRD § Performance › Thread budget: small files are read inline
//! on the control plane, which never serves queries). Reading also builds the
//! exporters' HTTP clients, so a bad CA bundle fails here, before anything is
//! applied.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use burrow_config::{Config, EsAuth};
use burrow_server::burrow_telemetry::{EsCredentials, HttpClient};
use burrow_server::{Pipeline, PipelineResolver};
use tokio::runtime::Handle;

/// Largest secret file accepted.
const MAX_SECRET: u64 = 64 * 1024;
/// Largest CA bundle accepted.
const MAX_CA: u64 = 1024 * 1024;

/// Component names of the exporters' internal lookups
/// (`burrowdns:<component>`).
pub const INFLUX_COMPONENT: &str = "influxdb";
pub const ELASTIC_COMPONENT: &str = "elasticsearch";

/// What an exporter needs besides its config section.
pub struct InfluxInput {
    pub cfg: burrow_config::Influx,
    pub token: String,
    /// The CA bundle's bytes, compared on reload to detect a changed file.
    pub ca: Option<Vec<u8>>,
    pub http: HttpClient,
}

pub struct ElasticInput {
    pub cfg: burrow_config::Elasticsearch,
    pub auth: EsCredentials,
    pub ca: Option<Vec<u8>>,
    pub http: HttpClient,
}

/// What decides whether a reload can keep an exporter (and its queue) and
/// only swap its secret: everything but the secret, plus the CA contents.
pub type InfluxKey = (burrow_config::Influx, Option<Vec<u8>>);
pub type ElasticKey = (burrow_config::Elasticsearch, Option<Vec<u8>>);

impl InfluxInput {
    pub fn key(&self) -> InfluxKey {
        let mut cfg = self.cfg.clone();
        cfg.token_file = std::path::PathBuf::new();
        (cfg, self.ca.clone())
    }
}

impl ElasticInput {
    pub fn key(&self) -> ElasticKey {
        let mut cfg = self.cfg.clone();
        cfg.auth = EsAuth::ApiKeyFile(std::path::PathBuf::new());
        (cfg, self.ca.clone())
    }
}

#[derive(Default)]
pub struct ExportInputs {
    pub influx: Option<InfluxInput>,
    pub elastic: Option<ElasticInput>,
}

/// Why the inputs could not be read; one message per problem.
#[derive(Debug)]
pub struct InputErrors(pub Vec<String>);

impl fmt::Display for InputErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("; "))
    }
}

impl ExportInputs {
    /// Read every secret and CA file `config` names and build the HTTP
    /// clients. Each client resolves host names through `pipeline` on the
    /// data plane (`data`), never through the system resolver.
    pub fn read(
        config: &Config,
        pipeline: &Arc<Pipeline>,
        data: &Handle,
    ) -> Result<ExportInputs, InputErrors> {
        let mut errors = Vec::new();
        let mut out = ExportInputs::default();
        if let Some(cfg) = &config.export.influxdb {
            let token = read_secret(&cfg.token_file)
                .map_err(|e| errors.push(format!("export.influxdb.token_file: {e}")))
                .ok();
            let ca = read_ca(cfg.ca.as_deref(), "export.influxdb.ca", &mut errors);
            let http = client(pipeline, data, INFLUX_COMPONENT, ca.as_ref())
                .map_err(|e| errors.push(format!("export.influxdb: {e}")))
                .ok();
            if let (Some(token), Some(ca), Some(http)) = (token, ca, http) {
                out.influx = Some(InfluxInput {
                    cfg: cfg.clone(),
                    token,
                    ca,
                    http,
                });
            }
        }
        if let Some(cfg) = &config.export.elasticsearch {
            let auth = match &cfg.auth {
                EsAuth::ApiKeyFile(p) => read_secret(p)
                    .map(EsCredentials::ApiKey)
                    .map_err(|e| errors.push(format!("export.elasticsearch.api_key_file: {e}"))),
                EsAuth::Basic {
                    username,
                    password_file,
                } => read_secret(password_file)
                    .map(|password| EsCredentials::Basic {
                        user: username.clone(),
                        password,
                    })
                    .map_err(|e| errors.push(format!("export.elasticsearch.password_file: {e}"))),
            }
            .ok();
            let ca = read_ca(cfg.ca.as_deref(), "export.elasticsearch.ca", &mut errors);
            let http = client(pipeline, data, ELASTIC_COMPONENT, ca.as_ref())
                .map_err(|e| errors.push(format!("export.elasticsearch: {e}")))
                .ok();
            if let (Some(auth), Some(ca), Some(http)) = (auth, ca, http) {
                out.elastic = Some(ElasticInput {
                    cfg: cfg.clone(),
                    auth,
                    ca,
                    http,
                });
            }
        }
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(InputErrors(errors))
        }
    }
}

/// `Some(Some(bytes))` for a readable bundle, `Some(None)` when none is
/// configured, `None` (with the error recorded) when it cannot be read.
fn read_ca(path: Option<&Path>, key: &str, errors: &mut Vec<String>) -> Option<Option<Vec<u8>>> {
    match path {
        None => Some(None),
        Some(p) => match read_capped(p, MAX_CA) {
            Ok(b) => Some(Some(b)),
            Err(e) => {
                errors.push(format!("{key}: {}: {e}", p.display()));
                None
            }
        },
    }
}

fn client(
    pipeline: &Arc<Pipeline>,
    data: &Handle,
    component: &str,
    ca: Option<&Option<Vec<u8>>>,
) -> Result<HttpClient, String> {
    let ca = ca.and_then(|c| c.as_deref());
    let resolver = PipelineResolver::new(Arc::clone(pipeline), data.clone(), component);
    HttpClient::new(Arc::new(resolver), ca).map_err(|e| e.to_string())
}

/// A secret: the file's text with surrounding whitespace removed. It must
/// not be empty. The error never contains the secret.
pub fn read_secret(path: &Path) -> Result<String, String> {
    let bytes = read_capped(path, MAX_SECRET).map_err(|e| format!("{}: {e}", path.display()))?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{}: not valid UTF-8", path.display()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("{}: file is empty", path.display()));
    }
    Ok(trimmed.to_owned())
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut out = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap + 1).read_to_end(&mut out))
        .map_err(|e| e.to_string())?;
    if out.len() as u64 > cap {
        return Err(format!("larger than {cap} bytes"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_trimmed_and_must_not_be_empty() {
        let dir = std::env::temp_dir().join(format!("burrow-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("s");
        std::fs::write(&p, "  tok\n").unwrap();
        assert_eq!(read_secret(&p).unwrap(), "tok");
        std::fs::write(&p, "\n").unwrap();
        assert!(read_secret(&p).unwrap_err().contains("empty"));
        assert!(read_secret(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
