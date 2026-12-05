mod blocklists;
mod control;
mod exporters;
mod inputs;
mod notify;
mod planes;
mod reload;
mod telemetry;
mod wiring;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use burrow_config::{Config, Sources};
use burrow_server::burrow_telemetry::HttpClient;
use burrow_server::{
    BlocklistManager, CertStore, DEFAULT_MAX_INFLIGHT, Pipeline, PipelineResolver, Server,
    Snapshot, event_channel,
};
use clap::{Args, Parser, Subcommand};
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

use control::{Signals, Startup};
use inputs::ExportInputs;
use planes::Planes;
use reload::UPSTREAM_TIMEOUT;

/// Capacity of the data → control event channel. When it is full, events are
/// dropped and counted, and queries are never delayed.
const EVENT_QUEUE: usize = 8192;

/// DNS server for a home LAN.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the DNS server
    Run(ConfigArgs),
    /// Validate a config file without starting
    Check(CheckArgs),
}

#[derive(Args)]
struct ConfigArgs {
    /// Path to the TOML config file
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

#[derive(Args)]
struct CheckArgs {
    #[command(flatten)]
    config: ConfigArgs,
    /// Skip the checks of referenced files (cert, key, secrets, CA, local lists)
    #[arg(long)]
    no_files: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run(&args.config),
        Command::Check(args) => check(&args),
    }
}

/// Loads the config and its includes. On failure, every error as
/// `<file:line>: <path>: <message>`, with the files reached and any warnings.
pub(crate) fn load_config(path: &Path) -> Result<Loaded, Failed> {
    let (result, sources) = Config::load_with_sources(path);
    match result {
        Ok(config) => Ok(Loaded { config, sources }),
        Err(_) => Err(Failed {
            errors: located(sources.errors()),
            sources: Box::new(sources),
        }),
    }
}

/// `<file:line>: <path>: <message>` for each diagnostic.
fn located(list: Vec<(burrow_config::Location<'_>, &burrow_config::ConfigError)>) -> Vec<String> {
    list.into_iter()
        .map(|(at, e)| format!("{at}: {e}"))
        .collect()
}

pub(crate) struct Loaded {
    pub config: Config,
    /// The files read and where each path of the config was set.
    pub sources: Sources,
}

impl Loaded {
    /// Non-fatal findings of the config files, located (see `Sources::warnings`).
    pub fn warnings(&self) -> Vec<String> {
        located(self.sources.warnings())
    }

    /// The referenced-file checks, each error located at the key that names
    /// the file (`check`).
    fn check_files(&self) -> Result<(), Vec<String>> {
        self.config.check_files().map_err(|errors| {
            errors
                .iter()
                .map(|e| format!("{}: {e}", self.sources.locate(e)))
                .collect()
        })
    }
}

pub(crate) struct Failed {
    pub errors: Vec<String>,
    /// Boxed: the failure path is rare and `Sources` is large.
    pub sources: Box<Sources>,
}

fn check(args: &CheckArgs) -> ExitCode {
    let path = &args.config.config;
    let (errors, warnings, sources) = match load_config(path) {
        Ok(loaded) => {
            let errors = if args.no_files {
                Vec::new()
            } else {
                loaded.check_files().err().unwrap_or_default()
            };
            (errors, loaded.warnings(), loaded.sources)
        }
        Err(failed) => (
            failed.errors,
            located(failed.sources.warnings()),
            *failed.sources,
        ),
    };
    let ok = errors.is_empty();
    // On failure everything goes to stderr, in order: errors, warnings, files.
    let out = |line: &str| {
        if ok {
            println!("{line}");
        } else {
            eprintln!("{line}");
        }
    };
    for e in &errors {
        out(e);
    }
    for w in &warnings {
        out(&format!("warning: {w}"));
    }
    out("loaded:");
    for f in sources.files() {
        out(&format!("  {}", f.display()));
    }
    if ok {
        out("config OK");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Logs to stdout, with the level taken from `RUST_LOG` (default `info`).
/// Writes are synchronous, so logging starts no thread.
fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stdout)
        .with_ansi(std::io::stdout().is_terminal())
        .init();
}

/// PRD § Forwarding and Upstreams: a public `udp://` upstream allowed with
/// `allow_plaintext = true` logs a warning at every start and reload.
/// The config files' own warnings (see `Sources::warnings`) are logged the same way.
pub(crate) fn log_warnings(config: &Config, file_warnings: &[String]) {
    for w in config.plaintext_warnings().iter().chain(file_warnings) {
        tracing::warn!("{w}");
    }
}

/// Logs a startup failure and returns the failing exit code.
fn fatal(what: &str, error: impl std::fmt::Display) -> ExitCode {
    tracing::error!(error = %error, "{what}");
    ExitCode::FAILURE
}

fn run(path: &Path) -> ExitCode {
    init_logging();
    // Every panic is logged in the same format as the other log lines and counted (PRD
    // § Configuration and Operation, "Panics"), whether it happens on the control plane, the data
    // plane or inside a spawned task.
    burrow_server::burrow_telemetry::panic_hook::install();

    // Startup I/O (config, certificate, secrets, CA bundles) happens inline
    // on the main thread: these are small local files.
    let loaded = match load_config(path) {
        Ok(l) => l,
        Err(failed) => {
            for w in located(failed.sources.warnings()) {
                tracing::warn!("config: {w}");
            }
            for e in failed.errors {
                tracing::error!("config: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    log_warnings(&loaded.config, &loaded.warnings());
    let Loaded { config, .. } = loaded;
    let snapshot = match Snapshot::from_config(&config, UPSTREAM_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return fatal("config", e),
    };
    let certs = match config.tls.as_ref().map(CertStore::from_config).transpose() {
        Ok(c) => c.map(Arc::new),
        Err(e) => return fatal("tls: cannot load certificate and key", e),
    };

    let planes = match Planes::build() {
        Ok(p) => p,
        Err(e) => return fatal("cannot build runtimes", e),
    };

    // Signal handlers go in before any listener is bound, so a SIGTERM that
    // arrives during startup is still a graceful shutdown and an early SIGHUP
    // is handled once the control loop runs instead of killing the process.
    let signals = {
        let _control = planes.control.enter();
        let install = || -> std::io::Result<Signals> {
            Ok(Signals {
                term: signal(SignalKind::terminate())?,
                int: signal(SignalKind::interrupt())?,
                hup: signal(SignalKind::hangup())?,
            })
        };
        match install() {
            Ok(s) => s,
            Err(e) => return fatal("cannot install signal handlers", e),
        }
    };

    let (sink, events) = event_channel(EVENT_QUEUE);
    // One cache for the life of the process; reloads apply new settings to it.
    let cache = Arc::new(burrow_server::burrow_cache::Cache::new(
        &burrow_server::cache_config(&config.cache),
    ));
    let pipeline = Arc::new(
        Pipeline::new(snapshot, cache, sink.clone())
            .with_refusal_summary_capacity(config.server.refusal_summary_capacity),
    );
    let data = planes.data.handle().clone();

    let exports = match ExportInputs::read(&config, &pipeline, &data) {
        Ok(e) => e,
        Err(e) => return fatal("exporter secrets / CA", e),
    };
    let blocklists = {
        let resolver = PipelineResolver::new(Arc::clone(&pipeline), data.clone(), "blocklist");
        match HttpClient::new(Arc::new(resolver), None) {
            Ok(http) => BlocklistManager::new(
                config.blocking.lists.clone(),
                Arc::clone(&pipeline),
                data.clone(),
                http,
            )
            .with_max_redirects(config.blocking.max_redirects),
            Err(e) => return fatal("blocklist http client", e),
        }
    };

    let server = Server::new(Arc::clone(&pipeline), DEFAULT_MAX_INFLIGHT);
    {
        // Sockets register with the I/O driver of the runtime they are made
        // in, and that must be the data plane.
        let _data = planes.data.enter();
        if let Err(e) = wiring::bind_listeners(&server, &config, certs.as_ref()) {
            server.shutdown();
            return fatal("cannot bind listener", e);
        }
    }

    let startup = Startup {
        path: path.to_path_buf(),
        config,
        pipeline,
        server,
        sink,
        events,
        certs,
        data,
        exports,
        blocklists,
        signals,
    };
    let local = tokio::task::LocalSet::new();
    let code = planes
        .control
        .block_on(local.run_until(control::run(startup)));
    drop(local);

    planes.data.shutdown_timeout(Duration::from_secs(1));
    tracing::info!("stopped");
    code
}
