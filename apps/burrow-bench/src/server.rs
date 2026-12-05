//! The server under test: its temp dir, config, process and log.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Entries in the generated blocklist (PRD: 1M).
pub const BLOCKLIST_ENTRIES: usize = 1_000_000;
/// `cache.capacity` (PRD: a full 100k-entry cache).
pub const CACHE_CAPACITY: u64 = 100_000;
/// Local A records `l<i>.bench.lan`.
pub const LOCAL_RECORDS: usize = 64;

pub fn blocked_name(i: usize) -> String {
    format!("b{i}.blocked.bench.test")
}

pub fn local_name(i: usize) -> String {
    format!("l{i}.bench.lan")
}

pub struct Layout {
    pub dir: PathBuf,
    pub config: PathBuf,
    pub dns: SocketAddr,
    pub stats: SocketAddr,
    pub upstream: SocketAddr,
    pub http: SocketAddr,
}

/// What may differ between config versions written during the run.
#[derive(Clone, Copy)]
pub struct Variant {
    /// Adds a second (tiny) list file, which makes a reload refresh the lists.
    pub extra_list: bool,
    /// Value of the record `changed.bench.lan` (a reload-visible change).
    pub marker: u8,
}

impl Layout {
    pub fn create(upstream: SocketAddr, http: SocketAddr) -> std::io::Result<Layout> {
        let dir = std::env::temp_dir().join(format!("burrow-bench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let dns_port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
        let stats_port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        std::fs::write(dir.join("es.key"), "bench-key\n")?;
        std::fs::write(dir.join("influx.token"), "bench-token\n")?;
        std::fs::write(dir.join("extra.txt"), "extra.blocked.bench.test\n")?;
        // The 1M-entry list, domain-list format, written in one buffered pass.
        let f = std::fs::File::create(dir.join("big.txt"))?;
        let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
        writeln!(
            w,
            "# burrow-bench generated list, {BLOCKLIST_ENTRIES} entries"
        )?;
        for i in 0..BLOCKLIST_ENTRIES {
            writeln!(w, "{}", blocked_name(i))?;
        }
        w.flush()?;
        Ok(Layout {
            config: dir.join("config.toml"),
            dir,
            dns: ([127, 0, 0, 1], dns_port).into(),
            stats: ([127, 0, 0, 1], stats_port).into(),
            upstream,
            http,
        })
    }

    pub fn write_config(&self, v: Variant) -> std::io::Result<()> {
        let dir = self.dir.display();
        let lists = if v.extra_list {
            format!(r#"["{dir}/big.txt", "{dir}/extra.txt"]"#)
        } else {
            format!(r#"["{dir}/big.txt"]"#)
        };
        let mut records = String::new();
        for i in 0..LOCAL_RECORDS {
            let _ = write!(
                records,
                "\n[[local.records]]\nname = \"{}\"\ntype = \"A\"\nvalue = \"10.0.{}.{}\"\n",
                local_name(i),
                i / 250,
                i % 250 + 1
            );
        }
        let text = format!(
            r#"# Written by burrow-bench.
[server]
instance = "bench"
listen_udp = ["{dns}"]
listen_tcp = []
allow_clients = ["127.0.0.0/8"]

[cache]
capacity = {CACHE_CAPACITY}

[upstreams.default]
servers = [{{ url = "udp://{upstream}" }}]

[local]
default_ttl = 300
{records}
[[local.records]]
name = "changed.bench.lan"
type = "A"
value = "10.9.9.{marker}"

[blocking]
response = "null"
refresh = "24h"
lists = {lists}

[export.elasticsearch]
url = "http://{http}"
batch_size = 1000
batch_interval = "1s"
api_key_file = "{dir}/es.key"

[export.influxdb]
url = "http://{http}"
org = "home"
bucket = "dns"
interval = "1s"
token_file = "{dir}/influx.token"

[stats]
listen = "{stats}"
"#,
            dns = self.dns,
            upstream = self.upstream,
            http = self.http,
            stats = self.stats,
            marker = v.marker,
        );
        // Write-then-rename, so a SIGHUP never reads a half-written file.
        let tmp = self.dir.join("config.toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.config)
    }
}

pub struct ServerProc {
    pub child: Child,
    pub log: PathBuf,
}

impl ServerProc {
    pub fn spawn(
        binary: &Path,
        layout: &Layout,
        cpus: Option<&str>,
    ) -> std::io::Result<ServerProc> {
        let log = layout.dir.join("server.log");
        let f = std::fs::File::create(&log)?;
        let mut cmd = match cpus {
            Some(c) => {
                // taskset execs the server, so the pid is the server's.
                let mut cmd = Command::new("taskset");
                cmd.args(["-c", c]).arg(binary);
                cmd
            }
            None => Command::new(binary),
        };
        cmd.arg("run")
            .arg("--config")
            .arg(&layout.config)
            .env("RUST_LOG", "info")
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .stdout(Stdio::from(f.try_clone()?))
            .stderr(Stdio::from(f));
        Ok(ServerProc {
            child: cmd.spawn()?,
            log,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn signal(&self, sig: &str) -> bool {
        Command::new("kill")
            .args([&format!("-{sig}"), &self.pid().to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Lines of the log containing every one of `needles`.
    pub fn log_count(&self, needles: &[&str]) -> usize {
        self.log_text()
            .lines()
            .filter(|l| needles.iter().all(|n| l.contains(n)))
            .count()
    }

    /// SIGTERM and wait up to `within`; `true` on a clean exit.
    pub fn stop(&mut self, within: Duration) -> bool {
        self.signal("TERM");
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if let Ok(Some(s)) = self.child.try_wait() {
                return s.success();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        false
    }
}

impl Drop for ServerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
