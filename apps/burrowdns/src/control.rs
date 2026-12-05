//! The control plane: everything that runs on the main thread's
//! current-thread runtime, inside one `LocalSet`.
//!
//! | Task | Does |
//! |---|---|
//! | control loop (this fn) | signals (SIGTERM/SIGINT/SIGHUP), reload, cert poll every 30 s, gauges and the refusal summary every 5 s, sd_notify, shutdown order |
//! | event drain | `QueryOutcome` → `QueryEvent` → counters + Elasticsearch inbox |
//! | Influx | tick every `interval`, flush, retry on backoff |
//! | Elasticsearch | push from the inbox, flush when due |
//! | blocklists | refresh at start, every `blocking.refresh`, and after a reload that changed the lists |
//! | stats endpoint | `/metrics`, `/stats` (only with `[stats]`) |
//!
//! See [`crate::planes::Planes`] for the rules every task here follows.

use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use burrow_config::Config;
use burrow_server::burrow_telemetry::endpoint::serve_listener;
use burrow_server::{BlocklistManager, CertStore, ChannelSink, Pipeline, QueryOutcome, Server};
use tokio::runtime::Handle;
use tokio::signal::unix::Signal;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, spawn_local};
use tokio::time::MissedTickBehavior;

use crate::blocklists::blocklist_task;
use crate::exporters::{elastic_task, influx_task};
use crate::inputs::ExportInputs;
use crate::notify::Notifier;
use crate::reload::Reloader;
use crate::telemetry::{EsInbox, Telemetry, drain_events, es_inbox_capacity};

/// How long shutdown waits for in-flight queries.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
/// TLS certificate poll interval (PRD § Listeners, shared TLS material).
const CERT_POLL: Duration = Duration::from_secs(30);
/// How often sampled gauges are refreshed for the stats endpoint.
const GAUGE_INTERVAL: Duration = Duration::from_secs(5);

/// What the control loop does every [`GAUGE_INTERVAL`]: refresh the sampled
/// gauges, and log the refusal summary once its counting interval has ended,
/// so it does not wait for another refusal (PRD § Listeners, Refusal
/// logging). Returns the number of summary lines logged.
fn gauge_tick(tele: &Telemetry, pipeline: &Pipeline) -> usize {
    tele.refresh_gauges();
    pipeline.flush_refusal_summary()
}

pub struct Signals {
    pub term: Signal,
    pub int: Signal,
    pub hup: Signal,
}

/// Everything built on the main thread before the control plane starts.
pub struct Startup {
    pub path: std::path::PathBuf,
    pub config: Config,
    pub pipeline: Arc<Pipeline>,
    pub server: Server,
    pub sink: Arc<ChannelSink>,
    pub events: mpsc::Receiver<QueryOutcome>,
    pub certs: Option<Arc<CertStore>>,
    pub data: Handle,
    pub exports: ExportInputs,
    pub blocklists: BlocklistManager,
    pub signals: Signals,
}

/// Run the control plane until SIGTERM/SIGINT; must be awaited inside a
/// `LocalSet`. Listeners are already serving when this starts.
pub async fn run(s: Startup) -> ExitCode {
    let Startup {
        path,
        config,
        pipeline,
        server,
        sink,
        events,
        certs,
        data,
        exports,
        blocklists,
        mut signals,
    } = s;
    let notifier = Notifier::from_env();
    let tele = Rc::new(Telemetry::new(
        &config.server.instance,
        Arc::clone(&pipeline),
        Arc::clone(&sink),
    ));
    let (stop_intake, intake_rx) = watch::channel(false);
    let (stop, stop_rx) = watch::channel(false);

    // The stats endpoint is a listener: binding it is part of startup and a
    // failure is fatal, like the DNS listeners.
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    if let Some(stats) = &config.stats {
        match tokio::net::TcpListener::bind(stats.listen).await {
            Ok(listener) => {
                tracing::info!(addr = %stats.listen, "stats endpoint listening");
                let mut rx = stop_rx.clone();
                let counters = tele.counters.clone();
                tasks.push(spawn_local(async move {
                    let stopped = async move {
                        let _ = rx.wait_for(|s| *s).await;
                    };
                    if let Err(e) = serve_listener(listener, counters, stopped).await {
                        tracing::error!(error = %e, "stats endpoint failed");
                    }
                }));
            }
            Err(e) => {
                tracing::error!(addr = %stats.listen, error = %e, "cannot bind stats endpoint");
                server.shutdown();
                return ExitCode::FAILURE;
            }
        }
    }

    let ExportInputs { influx, elastic } = exports;
    let (influx_tx, influx_rx) = mpsc::unbounded_channel();
    let (es_tx, es_rx) = mpsc::unbounded_channel();
    let (block_tx, block_rx) = mpsc::unbounded_channel();
    let (inbox, inbox_rx) = EsInbox::new(
        es_inbox_capacity(elastic.as_ref().map(|e| e.cfg.queue)),
        elastic.is_some(),
    );
    let mut reloader = Reloader {
        path,
        boot: config.clone(),
        pipeline: Arc::clone(&pipeline),
        data,
        influx_key: influx.as_ref().map(|i| i.key()),
        elastic_key: elastic.as_ref().map(|e| e.key()),
        influx: influx_tx,
        elastic: es_tx,
        es_inbox: inbox.clone(),
        blocklists: block_tx,
        current: config,
    };

    let drain = spawn_local(drain_events(tele.clone(), events, inbox.clone(), intake_rx));
    let exporters = [
        spawn_local(influx_task(
            tele.clone(),
            influx,
            influx_rx,
            stop_rx.clone(),
        )),
        spawn_local(elastic_task(
            tele.clone(),
            elastic,
            inbox_rx,
            inbox.enabled.clone(),
            inbox.overflow.clone(),
            es_rx,
            stop_rx.clone(),
        )),
    ];
    drop(inbox);
    tasks.push(spawn_local(blocklist_task(
        tele.clone(),
        blocklists,
        reloader.current.blocking.refresh,
        block_rx,
        stop_rx.clone(),
    )));

    let mut cert_poll = tokio::time::interval(CERT_POLL);
    cert_poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    cert_poll.reset();
    let mut gauges = tokio::time::interval(GAUGE_INTERVAL);
    gauges.set_missed_tick_behavior(MissedTickBehavior::Delay);

    notifier.notify("READY=1").await;
    tracing::info!(instance = %tele.instance, "burrowdns started");

    loop {
        tokio::select! {
            _ = signals.term.recv() => {
                tracing::info!("SIGTERM received; shutting down");
                break;
            }
            _ = signals.int.recv() => {
                tracing::info!("SIGINT received; shutting down");
                break;
            }
            _ = signals.hup.recv() => {
                notifier.notify("RELOADING=1").await;
                tracing::info!("SIGHUP received; reloading config");
                match reloader.reload() {
                    Ok(()) => tracing::info!("config reloaded"),
                    Err(e) => tracing::error!(error = %e, "config reload failed; the running config stays"),
                }
                if let Some(c) = &certs {
                    c.reload_if_changed();
                }
                tele.refresh_gauges();
                notifier.notify("READY=1").await;
            }
            _ = cert_poll.tick() => {
                if let Some(c) = &certs {
                    c.reload_if_changed();
                }
            }
            _ = gauges.tick() => {
                gauge_tick(&tele, &pipeline);
            }
        }
    }

    notifier.notify("STOPPING=1").await;
    server.shutdown();
    let drained = server.drain(DRAIN_TIMEOUT).await;
    // Every outcome emitted so far is in the channel now: count it and hand
    // it to Elasticsearch, then let the exporters make their final attempt.
    stop_intake.send_replace(true);
    let _ = drain.await;
    stop.send_replace(true);
    for t in exporters {
        let _ = t.await;
    }
    for t in tasks {
        let _ = t.await;
    }
    tracing::info!(
        drained,
        dropped_events = sink.dropped(),
        "listeners stopped"
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::time::Instant;

    use burrow_server::{QueryContext, Snapshot, Transport, cache_config, event_channel};

    use super::*;
    use crate::reload::UPSTREAM_TIMEOUT;

    /// A pipeline whose refusal-warning clock the test steps, as `main`
    /// builds it.
    fn pipeline(capacity: usize) -> (Arc<Pipeline>, Arc<ChannelSink>, Arc<Mutex<Instant>>) {
        let config = Config::from_toml_str(&format!(
            "[server]\nrefusal_summary_capacity = {capacity}\n\
             [upstreams.default]\nservers = [{{ url = \"udp://10.9.9.9\" }}]\n"
        ))
        .unwrap();
        let snapshot = Snapshot::from_config(&config, UPSTREAM_TIMEOUT).unwrap();
        let (sink, _events) = event_channel(8);
        let cache = Arc::new(burrow_server::burrow_cache::Cache::new(&cache_config(
            &config.cache,
        )));
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = now.clone();
        let pipeline = Pipeline::new(snapshot, cache, sink.clone())
            .with_warn_clock(move || *clock.lock().unwrap())
            .with_refusal_summary_capacity(config.server.refusal_summary_capacity);
        (Arc::new(pipeline), sink, now)
    }

    /// The summary lines logged while `f` runs.
    fn summary_lines<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let r = tracing::subscriber::with_default(subscriber, f);
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines = text
            .lines()
            .filter(|l| l.contains("were not logged"))
            .map(str::to_owned)
            .collect();
        (r, lines)
    }

    fn refuse(p: &Pipeline, client: &str) {
        let client: SocketAddr = client.parse().unwrap();
        p.refuse(&QueryContext::new(client, Transport::Udp), || None);
    }

    #[test]
    fn the_gauge_tick_logs_the_refusal_summary_after_refusals_stop() {
        let (p, sink, now) = pipeline(4096);
        let tele = Telemetry::new("t", Arc::clone(&p), sink);
        // The first refusal is logged; the other three are summarised.
        for client in [
            "203.0.113.1:53",
            "203.0.113.1:53",
            "203.0.113.2:53",
            "203.0.113.1:53",
        ] {
            refuse(&p, client);
        }
        // No refusal from here on: only the 5 s tick runs.
        let (counts, lines) = summary_lines(|| {
            (0..24)
                .map(|_| {
                    *now.lock().unwrap() += GAUGE_INTERVAL;
                    gauge_tick(&tele, &p)
                })
                .collect::<Vec<_>>()
        });
        let at = GAUGE_INTERVAL.as_secs() as usize;
        let ticks: Vec<_> = counts
            .iter()
            .enumerate()
            .filter(|(_, n)| **n > 0)
            .map(|(i, n)| ((i + 1) * at, *n))
            .collect();
        assert_eq!(ticks, vec![(60, 1)], "one summary, on the minute's tick");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("3 refusals from 2 addresses were not logged in the last 60 s"),
            "{lines:?}"
        );
    }

    #[test]
    fn the_configured_capacity_reaches_the_pipeline() {
        let (p, sink, now) = pipeline(1);
        let tele = Telemetry::new("t", Arc::clone(&p), sink);
        refuse(&p, "203.0.113.1:53");
        refuse(&p, "203.0.113.1:53");
        refuse(&p, "203.0.113.2:53");
        *now.lock().unwrap() += Duration::from_secs(60);
        let (n, lines) = summary_lines(|| gauge_tick(&tele, &p));
        assert_eq!(n, 1);
        assert!(
            lines[0].contains("2 refusals from more than 1 addresses"),
            "{lines:?}"
        );
    }
}
