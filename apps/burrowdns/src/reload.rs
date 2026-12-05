//! SIGHUP reload (PRD § Configuration and Operation, reload).
//!
//! Two phases, so a reload is all or nothing:
//!
//! 1. **Prepare** (fallible, applies nothing): re-read and validate the file,
//!    build the new snapshot (records, rules, allowlist, upstreams, client
//!    names, ACL), re-read the secret and CA files and build the exporters'
//!    HTTP clients. Any error → logged, the running config stays.
//! 2. **Commit** (infallible, synchronous): swap the snapshot carrying over
//!    the live blocklist set, apply `[cache]` to the live cache, hand the
//!    blocklist and exporter changes to their tasks.
//!
//! The cache keeps its contents unless the reload changes routing (PRD
//! § Cache, reload keeps contents): any `[[forward]]` rule added, removed or
//! changed, a different `local.private_zones`, or different servers for an
//! upstream group. Then the snapshot is swapped with
//! [`Pipeline::swap_routes`], which empties the cache and keeps answers from
//! queries still running on the old routes out of it.
//!
//! The commit has no `.await`, so no other control-plane task (blocklist
//! publish, exporters) interleaves with it. Queries are never dropped: the
//! snapshot is swapped atomically, in-flight queries finish on the snapshot
//! they loaded, and new ones see the new one.
//!
//! Not applied (logged as needing a restart): listener addresses, the DoH
//! path, `[tls]` file paths, `[stats]`, and `server.instance`. Certificate
//! *contents* are re-checked on every SIGHUP by the control loop.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use burrow_config::Config;
use burrow_server::{Pipeline, Snapshot, cache_config};
use burrow_upstream::Upstreams;
use tokio::runtime::Handle;
use tokio::sync::mpsc::UnboundedSender;

use crate::Loaded;
use crate::blocklists::BlockCmd;
use crate::exporters::{EsCmd, InfluxCmd};
use crate::inputs::{ElasticKey, ExportInputs, InfluxKey};
use crate::telemetry::{EsInbox, es_inbox_capacity};

/// Per-attempt upstream timeout (PRD § Forwarding and Upstreams).
///
/// The value is not set here: it is [`burrow_upstream::DEFAULT_TIMEOUT`], the
/// single attempt timeout the server and the DoT stall timeout both derive
/// from, so they cannot drift apart.
pub const UPSTREAM_TIMEOUT: Duration = burrow_upstream::DEFAULT_TIMEOUT;

/// What the reload needs to reach on the control plane.
pub struct Reloader {
    pub path: PathBuf,
    /// The config the process started with: the source of truth for the
    /// settings that need a restart.
    pub boot: Config,
    /// The config last applied.
    pub current: Config,
    pub pipeline: Arc<Pipeline>,
    pub data: Handle,
    pub influx_key: Option<InfluxKey>,
    pub elastic_key: Option<ElasticKey>,
    pub influx: UnboundedSender<InfluxCmd>,
    pub elastic: UnboundedSender<EsCmd>,
    /// The drain's hand-off to Elasticsearch; replaced with a fresh channel
    /// whenever the exporter is.
    pub es_inbox: EsInbox,
    pub blocklists: UnboundedSender<BlockCmd>,
}

impl Reloader {
    /// Re-read the config and apply it, or keep the running one. Returns the
    /// error that made it keep the running config.
    pub fn reload(&mut self) -> Result<(), String> {
        let (config, warnings, snapshot, exports) = self.prepare()?;
        self.commit(config, &warnings, snapshot, exports);
        Ok(())
    }

    /// Every file is re-read and the globs re-expanded: no file list is kept
    /// between reloads, so added and removed drop-ins take effect.
    fn prepare(&self) -> Result<(Config, Vec<String>, Snapshot, ExportInputs), String> {
        let loaded = crate::load_config(&self.path).map_err(|f| f.errors.join("; "))?;
        let warnings = loaded.warnings();
        let Loaded { config, .. } = loaded;
        // Unchanged groups keep their health, latency and live connections.
        let upstreams = Upstreams::from_config_reusing(
            &config,
            UPSTREAM_TIMEOUT,
            &self.pipeline.snapshot().upstreams,
        )
        .map_err(|e| e.to_string())?;
        let snapshot = Snapshot::build(&config, Arc::new(upstreams)).map_err(|e| e.to_string())?;
        let exports =
            ExportInputs::read(&config, &self.pipeline, &self.data).map_err(|e| e.to_string())?;
        Ok((config, warnings, snapshot, exports))
    }

    fn commit(
        &mut self,
        config: Config,
        warnings: &[String],
        snapshot: Snapshot,
        exports: ExportInputs,
    ) {
        warn_restart_only(&self.boot, &config);

        // Keep the lists already loaded: an empty set would unblock every
        // listed name until the next refresh finishes. Reading the set and
        // swapping the snapshot are two steps, so a refresh that publishes
        // between them would be overwritten by the set read here; the blocklist
        // task therefore re-installs the set its manager last built on every
        // reload (see below), and a refresh that changed the sources rebuilds
        // on top of this snapshot.
        let snapshot = snapshot.with_block_set(self.pipeline.block_set());
        if routes_changed(&self.current, &config) {
            tracing::info!("routing changed; cache cleared");
            self.pipeline.swap_routes(snapshot);
        } else {
            self.pipeline.swap(snapshot);
        }
        self.pipeline
            .cache()
            .apply_config(&cache_config(&config.cache));
        // From the next counting interval; the current one keeps its own.
        self.pipeline
            .set_refusal_summary_capacity(config.server.refusal_summary_capacity);

        // Sent on every reload, not only when `[blocking]` changed: it also tells the blocklist
        // task to put back the set it last built, repairing the window above.
        let (old, new) = (&self.current.blocking, &config.blocking);
        let _ = self.blocklists.send(BlockCmd {
            lists: new.lists.clone(),
            refresh: new.refresh,
            max_redirects: new.max_redirects,
            refresh_now: old.lists != new.lists,
        });

        let ExportInputs { influx, elastic } = exports;
        match (influx, &self.influx_key) {
            (Some(i), Some(key)) if i.key() == *key => {
                let _ = self.influx.send(InfluxCmd::Token(i.token));
            }
            (None, None) => {}
            (new, _) => {
                self.influx_key = new.as_ref().map(|i| i.key());
                let _ = self.influx.send(InfluxCmd::Replace(new.map(Box::new)));
            }
        }
        match (elastic, &self.elastic_key) {
            (Some(e), Some(key)) if e.key() == *key => {
                let _ = self.elastic.send(EsCmd::Credentials(e.auth));
            }
            (None, None) => {}
            (new, _) => {
                self.elastic_key = new.as_ref().map(|e| e.key());
                let fresh = self
                    .es_inbox
                    .replace(es_inbox_capacity(new.as_ref().map(|e| e.cfg.queue)));
                let _ = self.elastic.send(EsCmd::Replace(new.map(Box::new), fresh));
            }
        }

        crate::log_warnings(&config, warnings);
        self.current = config;
    }
}

/// Whether a reload from `old` to `new` changes where a name may be
/// answered from, so cached answers may have come from the old route: a
/// `[[forward]]` rule added, removed or changed (their order does not
/// matter: the most specific rule wins), a different set of
/// `local.private_zones`, or different servers for a group in both configs.
/// A group only one config has cannot route anything without a forward rule
/// that names it (or it is `default`, which both have), so adding or
/// removing one is covered by the rule comparison.
pub fn routes_changed(old: &Config, new: &Config) -> bool {
    let rules = |c: &Config| -> BTreeSet<(String, String)> {
        c.forward
            .iter()
            .map(|r| (r.name.clone(), r.group.clone()))
            .collect()
    };
    let zones =
        |c: &Config| -> BTreeSet<String> { c.local.private_zones.iter().cloned().collect() };
    rules(old) != rules(new)
        || zones(old) != zones(new)
        || old.upstreams.iter().any(|(name, group)| {
            new.upstreams
                .get(name)
                .is_some_and(|g| g.servers != group.servers)
        })
}

/// Log every setting that differs from the running process but only takes
/// effect on restart. Compared against the boot config, so the warning
/// repeats on each reload until the process is restarted.
fn warn_restart_only(boot: &Config, new: &Config) {
    let (b, n) = (&boot.server, &new.server);
    let checks: [(&str, bool); 8] = [
        ("server.listen_udp", b.listen_udp != n.listen_udp),
        ("server.listen_tcp", b.listen_tcp != n.listen_tcp),
        ("server.listen_dot", b.listen_dot != n.listen_dot),
        ("server.listen_doh", b.listen_doh != n.listen_doh),
        ("server.doh_path", b.doh_path != n.doh_path),
        ("server.instance", b.instance != n.instance),
        ("tls", boot.tls != new.tls),
        ("stats", boot.stats != new.stats),
    ];
    for (key, changed) in checks {
        if changed {
            tracing::warn!(key, "setting changed but needs a restart to apply; ignored");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::SystemTime;

    use burrow_server::burrow_telemetry::{
        Action as EvAction, QueryEvent, Transport as EvTransport,
    };
    use burrow_server::event_channel;
    use tokio::sync::mpsc::{self, UnboundedReceiver};

    use super::*;

    fn config_text(dir: &std::path::Path, es_queue: Option<usize>) -> String {
        let es = es_queue.map_or(String::new(), |q| {
            format!(
                "[export.elasticsearch]\nurl = \"http://127.0.0.1:9\"\nqueue = {q}\n\
                 batch_interval = \"1h\"\napi_key_file = \"{}/es.key\"\n",
                dir.display()
            )
        });
        format!(
            "[server]\ninstance = \"t\"\nlisten_udp = [\"127.0.0.1:0\"]\nlisten_tcp = []\n\
             allow_clients = [\"127.0.0.0/8\"]\n\
             [upstreams.default]\nservers = [{{ url = \"udp://127.0.0.1:9\" }}]\n{es}"
        )
    }

    fn event() -> QueryEvent {
        QueryEvent {
            timestamp: SystemTime::now(),
            instance: "t".to_owned(),
            client_ip: IpAddr::from([127, 0, 0, 1]),
            client_name: None,
            transport: EvTransport::Udp,
            qname: String::new(),
            qtype: String::new(),
            rcode: "NOERROR".to_owned(),
            action: EvAction::Error,
            upstream: None,
            latency_ms: 0.0,
            block_source: None,
            answers: Vec::new(),
        }
    }

    /// A reloader booted from `boot_queue`, its config file (rewrite it to
    /// reload), and the inbox and command channel it feeds.
    struct Rig {
        dir: std::path::PathBuf,
        reloader: Reloader,
        inbox: EsInbox,
        cmds: UnboundedReceiver<EsCmd>,
        _old_rx: mpsc::Receiver<QueryEvent>,
    }

    impl Rig {
        fn new(name: &str, boot_queue: Option<usize>) -> Rig {
            let dir = std::env::temp_dir().join(format!("burrow-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("es.key"), "key\n").unwrap();
            let path = dir.join("burrow.toml");
            std::fs::write(&path, config_text(&dir, boot_queue)).unwrap();
            let config = Config::load(&path).unwrap();
            let snapshot = Snapshot::from_config(&config, UPSTREAM_TIMEOUT).unwrap();
            let (sink, _events) = event_channel(8);
            let cache = Arc::new(burrow_server::burrow_cache::Cache::new(&cache_config(
                &config.cache,
            )));
            let pipeline = Arc::new(Pipeline::new(snapshot, cache, sink));
            let data = Handle::current();
            let exports = ExportInputs::read(&config, &pipeline, &data).unwrap();
            let (inbox, old_rx) = EsInbox::new(
                es_inbox_capacity(exports.elastic.as_ref().map(|e| e.cfg.queue)),
                exports.elastic.is_some(),
            );
            let (influx, _) = mpsc::unbounded_channel();
            let (elastic, cmds) = mpsc::unbounded_channel();
            let (blocklists, _) = mpsc::unbounded_channel();
            let reloader = Reloader {
                path,
                boot: config.clone(),
                current: config,
                pipeline,
                data,
                influx_key: exports.influx.as_ref().map(|i| i.key()),
                elastic_key: exports.elastic.as_ref().map(|e| e.key()),
                influx,
                elastic,
                es_inbox: inbox.clone(),
                blocklists,
            };
            Rig {
                dir,
                reloader,
                inbox,
                cmds,
                _old_rx: old_rx,
            }
        }

        fn rewrite(&self, queue: Option<usize>) {
            std::fs::write(self.dir.join("burrow.toml"), config_text(&self.dir, queue)).unwrap();
        }

        /// Events the inbox takes before it is full.
        fn fill(&self) -> usize {
            let mut n = 0;
            while self.inbox.tx.borrow().try_send(event()).is_ok() {
                n += 1;
            }
            n
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn es_inbox_reload_enlarging_the_queue_buffers_more() {
        let mut rig = Rig::new("enlarge", Some(2));
        rig.rewrite(Some(5));
        rig.reloader.reload().unwrap();
        let Some(EsCmd::Replace(Some(new), mut fresh)) = rig.cmds.try_recv().ok() else {
            panic!("queue change must replace the exporter");
        };
        assert_eq!(new.cfg.queue, 5);
        assert_eq!(
            rig.fill(),
            5,
            "inbox sized from the new queue, not the boot one"
        );
        let mut got = 0;
        while fresh.try_recv().is_ok() {
            got += 1;
        }
        assert_eq!(got, 5, "the task's new receiver holds every event");
    }

    #[tokio::test]
    async fn es_inbox_reload_enabling_es_after_boot_off_uses_the_new_queue() {
        let mut rig = Rig::new("enable", None);
        assert_eq!(
            rig.inbox.tx.borrow().max_capacity(),
            crate::telemetry::ES_INBOX
        );
        rig.rewrite(Some(3));
        rig.reloader.reload().unwrap();
        let Some(EsCmd::Replace(Some(new), mut fresh)) = rig.cmds.try_recv().ok() else {
            panic!("enabling ES must create an exporter");
        };
        assert_eq!(new.cfg.queue, 3);
        assert_eq!(rig.fill(), 3);
        assert!(fresh.try_recv().is_ok());
    }

    fn parse(extra: &str) -> Config {
        Config::from_toml_str(&format!(
            "[upstreams.default]\nservers = [{{ url = \"udp://192.168.1.1\" }}]\n\
             [upstreams.lan]\nservers = [{{ url = \"udp://192.168.1.2\" }}]\n{extra}"
        ))
        .unwrap()
    }

    const TWO_RULES: &str = "[[forward]]\nname = \"*.corp.example\"\ngroup = \"lan\"\n\
                             [[forward]]\nname = \"*.iot.lan\"\ngroup = \"lan\"\n";

    #[test]
    fn routes_changed_by_forward_rules_zones_and_servers_only() {
        let base = parse(TWO_RULES);
        let same = |extra: &str| !routes_changed(&base, &parse(&format!("{TWO_RULES}{extra}")));
        // Unrelated settings keep the cache.
        assert!(same(""));
        assert!(same("[cache]\nmin_ttl = 5\n"));
        assert!(same("[blocking]\ndeny = [\"ads.example\"]\n"));
        assert!(same(
            "[[local.records]]\nname = \"nas.lan\"\ntype = \"A\"\nvalue = \"192.168.1.10\"\n"
        ));
        // An unused new group cannot route anything.
        assert!(same(
            "[upstreams.spare]\nservers = [{ url = \"udp://192.168.1.9\" }]\n"
        ));
        // Rule order does not matter.
        let swapped = "[[forward]]\nname = \"*.iot.lan\"\ngroup = \"lan\"\n\
                       [[forward]]\nname = \"*.corp.example\"\ngroup = \"lan\"\n";
        assert!(!routes_changed(&base, &parse(swapped)));

        // Rules added, removed or retargeted.
        assert!(routes_changed(&base, &parse("")));
        assert!(routes_changed(
            &base,
            &parse(&format!(
                "{TWO_RULES}[[forward]]\nname = \"x.example\"\ngroup = \"default\"\n"
            ))
        ));
        let retarget = "[[forward]]\nname = \"*.corp.example\"\ngroup = \"default\"\n\
                        [[forward]]\nname = \"*.iot.lan\"\ngroup = \"lan\"\n";
        assert!(routes_changed(&base, &parse(retarget)));
        // Private zones.
        assert!(routes_changed(
            &base,
            &parse(&format!(
                "{TWO_RULES}[local]\nprivate_zones = [\"lan\", \"corp\"]\n"
            ))
        ));
        assert!(!routes_changed(
            &parse(&format!(
                "{TWO_RULES}[local]\nprivate_zones = [\"a\", \"b\"]\n"
            )),
            &parse(&format!(
                "{TWO_RULES}[local]\nprivate_zones = [\"b\", \"a\"]\n"
            ))
        ));
        // Servers of an existing group.
        let moved = Config::from_toml_str(&format!(
            "[upstreams.default]\nservers = [{{ url = \"udp://192.168.1.1\" }}]\n\
             [upstreams.lan]\nservers = [{{ url = \"udp://192.168.1.3\" }}]\n{TWO_RULES}"
        ))
        .unwrap();
        assert!(routes_changed(&base, &moved));
        let default_moved = Config::from_toml_str(&format!(
            "[upstreams.default]\nservers = [{{ url = \"udp://192.168.1.1\" }}, {{ url = \"udp://192.168.1.4\" }}]\n\
             [upstreams.lan]\nservers = [{{ url = \"udp://192.168.1.2\" }}]\n{TWO_RULES}"
        ))
        .unwrap();
        assert!(routes_changed(&base, &default_moved));
    }

    #[tokio::test]
    async fn a_reload_sets_the_refusal_summary_capacity_for_the_next_interval() {
        let mut rig = Rig::new("refusal-capacity", None);
        assert_eq!(rig.reloader.pipeline.next_refusal_summary_capacity(), 4096);
        let text = config_text(&rig.dir, None).replacen(
            "[server]\n",
            "[server]\nrefusal_summary_capacity = 7\n",
            1,
        );
        std::fs::write(rig.dir.join("burrow.toml"), text).unwrap();
        rig.reloader.reload().unwrap();
        assert_eq!(rig.reloader.pipeline.next_refusal_summary_capacity(), 7);
        // A rejected value keeps the running config, and its capacity.
        let text = config_text(&rig.dir, None).replacen(
            "[server]\n",
            "[server]\nrefusal_summary_capacity = 0\n",
            1,
        );
        std::fs::write(rig.dir.join("burrow.toml"), text).unwrap();
        assert!(rig.reloader.reload().is_err());
        assert_eq!(rig.reloader.pipeline.next_refusal_summary_capacity(), 7);
    }

    #[tokio::test]
    async fn es_inbox_reload_without_exporter_change_keeps_the_inbox() {
        let mut rig = Rig::new("same", Some(2));
        rig.reloader.reload().unwrap();
        assert!(matches!(rig.cmds.try_recv(), Ok(EsCmd::Credentials(_))));
        assert_eq!(rig.fill(), 2);
    }
}
