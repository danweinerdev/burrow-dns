//! `burrow-bench`: runs the real `burrowdns` binary against in-process fakes
//! (UDP upstream, Elasticsearch/InfluxDB) with a 1M-entry blocklist and a full
//! 100k-entry cache, and measures the PRD § Performance targets:
//!
//! | Target | How it is measured |
//! |---|---|
//! | ≥ 20k cache-hit qps over UDP | closed loop, several sockets, names verified cached (fake upstream sees 0 queries) |
//! | p99 < 1 ms added (hits, local) | 2k qps open loop; server p99 minus the same client against the fake upstream directly |
//! | RSS < 512 MB | `VmHWM` of the server over the whole run, after 1M list entries + 100k cache entries |
//! | no stalls | 5k qps open loop while a blocklist refresh, a reload and exporter outages happen |
//! | ≤ 5 threads | `/proc/<pid>/task`, sampled every millisecond for the whole run |
//!
//! It builds nothing: build the shipping binaries first.

mod dns;
mod hist;
mod http;
mod load;
mod server;
mod sys;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use serde_json::{Value, json};

use hist::Hist;
use http::{FakeHttp, Mode, get_stats};
use load::{ClosedResult, Stream, StreamResult, Work, closed_loop};
use server::{CACHE_CAPACITY, Layout, ServerProc, Variant};

/// PRD § Performance limits.
const TARGET_QPS: f64 = 20_000.0;
const TARGET_ADDED_P99: Duration = Duration::from_millis(1);
/// 512 MB, read as decimal megabytes (the stricter reading): 500,000 KiB.
const TARGET_RSS_KIB: u64 = 512_000_000 / 1024;
const TARGET_THREADS: u64 = 5;
/// Stall threshold: no query slower than this, and none lost, during a
/// refresh, reload or exporter outage. See [`stall_rationale`].
const STALL_MAX: Duration = Duration::from_millis(100);

const WARM_NAMES: usize = 110_000;
const HOT_NAMES: usize = 40_000;
const LATENCY_QPS: u64 = 2_000;
const LATENCY_SECS: u64 = 5;
const STALL_QPS: u64 = 5_000;

fn stall_rationale() -> &'static str {
    "A stall is any query slower than 100 ms or any query lost. 100 ms is 100x the 1 ms \
     p99 budget, so scheduler jitter on a shared host does not trip it. It is still well \
     below a stub resolver's first retransmit (about 1 s or more for glibc, Windows and \
     systemd-resolved), and well below the time a blocking 1M-entry rebuild or a 10 s \
     exporter request timeout would take if either ran on the query path. A lost UDP \
     query costs the client a full retransmit timeout, so the loss budget is 0."
}

/// Load generator that checks the Burrow PRD performance targets.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Exit non-zero if any target fails (or a measurement could not be trusted)
    #[arg(long)]
    assert: bool,
    /// Cache-hit throughput measurement time, e.g. 10s, 5000ms, 1m
    #[arg(long, default_value = "10s", value_parser = parse_duration)]
    duration: Duration,
    /// Server binary (default: `burrowdns` in this binary's own directory
    /// when that is the `shipping` profile directory, else
    /// $CARGO_TARGET_DIR/shipping or target/shipping; another profile's copy
    /// next to this binary is only a last resort, and is reported as such)
    #[arg(long)]
    binary: Option<PathBuf>,
    /// Where to write the JSON summary
    #[arg(long, default_value = "target/burrow-bench/summary.json")]
    json: PathBuf,
    /// Pin the server to these CPUs instead of the automatic choice, e.g. 2,3
    #[arg(long)]
    server_cpus: Option<String>,
    /// Do not pin anything
    #[arg(long)]
    no_pin: bool,
    /// Keep the temp dir (config, lists, server log) after the run
    #[arg(long)]
    keep: bool,
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (n, unit) = s.split_at(split);
    let n: u64 = n.parse().map_err(|_| format!("bad duration {s:?}"))?;
    match unit {
        "ms" => Ok(Duration::from_millis(n)),
        "s" | "" => Ok(Duration::from_secs(n)),
        "m" => Ok(Duration::from_secs(n * 60)),
        _ => Err(format!("bad duration unit in {s:?} (use ms, s or m)")),
    }
}

struct Check {
    name: String,
    measured: String,
    limit: String,
    pass: bool,
}

#[derive(Default)]
struct Report {
    checks: Vec<Check>,
    warnings: Vec<String>,
}

impl Report {
    fn check(&mut self, name: &str, measured: String, limit: &str, pass: bool) {
        self.checks.push(Check {
            name: name.into(),
            measured,
            limit: limit.into(),
            pass,
        });
    }

    fn warn(&mut self, w: String) {
        eprintln!("WARNING: {w}");
        self.warnings.push(w);
    }
}

fn us(ns: u64) -> f64 {
    ns as f64 / 1000.0
}

fn hist_json(h: &Hist) -> Value {
    json!({
        "count": h.count(),
        "p50_us": us(h.quantile(0.50)),
        "p99_us": us(h.quantile(0.99)),
        "p999_us": us(h.quantile(0.999)),
        "max_us": us(h.max()),
    })
}

fn log(msg: &str) {
    println!("[bench] {msg}");
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("burrow-bench: {e}");
            ExitCode::from(2)
        }
    }
}

/// The cargo profile directory a binary was built into: `shipping` (the
/// deployed build), `release`, `debug` (dev and tests), or a custom profile's
/// name. `None` when the path has no directory.
fn profile_dir(binary: &Path) -> Option<&str> {
    binary.parent()?.file_name()?.to_str()
}

/// Whether the binary is the `shipping` build the PRD's targets are stated for.
fn is_shipping(binary: &Path) -> bool {
    profile_dir(binary) == Some("shipping")
}

/// Server binary candidates, in preference order: the shipping build first,
/// then this executable's own profile directory as a last resort.
fn candidate_binaries(exe: Option<&Path>, target_dir: Option<&Path>) -> Vec<PathBuf> {
    let exe_dir = exe.and_then(Path::parent);
    let mut v = Vec::new();
    // `target/shipping/burrow-bench` finds its sibling server straight away.
    if let Some(dir) = exe_dir
        && dir.file_name().is_some_and(|n| n == "shipping")
    {
        v.push(dir.join("burrowdns"));
    }
    if let Some(t) = target_dir {
        v.push(t.join("shipping/burrowdns"));
    }
    v.push(PathBuf::from("target/shipping/burrowdns"));
    // Whatever profile this executable was built into (e.g. a plain
    // `cargo run --release`). Only reached when no shipping build exists; the
    // caller warns that it does not measure the shipped binary.
    if let Some(dir) = exe_dir {
        let p = dir.join("burrowdns");
        if !v.contains(&p) {
            v.push(p);
        }
    }
    v
}

fn resolve_binary(cli: &Cli) -> Result<PathBuf, String> {
    let candidates: Vec<PathBuf> = match &cli.binary {
        Some(b) => vec![b.clone()],
        None => {
            let exe = std::env::current_exe().ok();
            let target = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from);
            candidate_binaries(exe.as_deref(), target.as_deref())
        }
    };
    candidates
        .iter()
        .find(|p| p.is_file())
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
        .ok_or_else(|| {
            format!(
                "server binary not found (tried {}); build it first: cargo build --profile shipping -p burrowdns -p burrow-bench",
                candidates
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

fn stat_u64(v: &Value, path: &[&str]) -> u64 {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    cur.as_u64().unwrap_or(0)
}

fn blocklist_total(v: &Value) -> u64 {
    v["blocklist"]
        .as_object()
        .map(|m| m.values().filter_map(Value::as_u64).sum())
        .unwrap_or(0)
}

fn wait_for<T>(within: Duration, every: Duration, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(every);
    }
}

#[allow(clippy::too_many_lines)]
fn run(cli: &Cli) -> Result<ExitCode, String> {
    let t_start = Instant::now();
    let mut rep = Report::default();

    // ---- Environment -----------------------------------------------------
    let nproc = std::thread::available_parallelism().map_or(1, |n| n.get());
    let cpu = sys::cpu_model();
    let binary = resolve_binary(cli)?;
    let server_profile = profile_dir(&binary).map(str::to_owned);
    let server_shipping = is_shipping(&binary);
    let server_debug = binary.components().any(|c| c.as_os_str() == "debug");
    let bench_debug = cfg!(debug_assertions);
    log(&format!("nproc {nproc}, CPU {cpu}"));
    log(&format!(
        "server binary {} ({} profile), bench {} build",
        binary.display(),
        server_profile.as_deref().unwrap_or("unknown"),
        if bench_debug { "DEBUG" } else { "optimised" }
    ));
    if server_debug {
        rep.warn("the server binary is a debug build; numbers are not representative".into());
    } else if !server_shipping {
        rep.warn(format!(
            "{} is not the `shipping` build that ships (profile dir {}), so these numbers do \
             not measure the shipped binary; run target/shipping/burrow-bench after `cargo build \
             --profile shipping -p burrowdns -p burrow-bench`",
            binary.display(),
            server_profile.as_deref().unwrap_or("unknown"),
        ));
    }
    if bench_debug {
        rep.warn(
            "burrow-bench is a debug build; it may be the bottleneck (use --profile shipping)"
                .into(),
        );
    }

    let allowed = sys::allowed_cpus();
    let override_cpus = cli.server_cpus.as_deref().map(sys::parse_cpu_list);
    let pinning = if cli.no_pin {
        None
    } else if allowed.len() > 2 && sys::has_taskset() {
        sys::plan_pinning(&allowed, override_cpus.as_deref())
    } else {
        None
    };
    let server_cpus = match &pinning {
        Some(p) => {
            sys::pin_self(&p.bench).map_err(|e| format!("taskset (bench): {e}"))?;
            log(&format!(
                "pinned: server -> CPUs {} ({}), bench -> CPUs {}",
                sys::format_cpu_list(&p.server),
                p.note,
                sys::format_cpu_list(&p.bench)
            ));
            Some(sys::format_cpu_list(&p.server))
        }
        None => {
            rep.warn(format!(
                "server not pinned to 2 CPUs ({}); throughput is not representative of 2 vCPUs",
                if cli.no_pin {
                    "--no-pin"
                } else if allowed.len() <= 2 {
                    "machine has <= 2 CPUs"
                } else {
                    "taskset not found or too few CPUs"
                }
            ));
            None
        }
    };
    if pinning.is_some() {
        rep.warnings.push(format!(
            "server pinned to 2 hardware threads of a {cpu}; per-thread speed is likely higher than a typical 2 vCPU VM"
        ));
    }

    // ---- Setup -----------------------------------------------------------
    let upstream = dns::FakeUpstream::start().map_err(|e| format!("fake upstream: {e}"))?;
    let fake_http = FakeHttp::start().map_err(|e| format!("fake http: {e}"))?;
    let t = Instant::now();
    let layout =
        Layout::create(upstream.addr, fake_http.addr).map_err(|e| format!("setup: {e}"))?;
    layout
        .write_config(Variant {
            extra_list: false,
            marker: 1,
        })
        .map_err(|e| format!("config: {e}"))?;
    log(&format!(
        "temp dir {} (1M-entry list written in {} ms)",
        layout.dir.display(),
        t.elapsed().as_millis()
    ));

    let mut srv = ServerProc::spawn(&binary, &layout, server_cpus.as_deref())
        .map_err(|e| format!("spawn server: {e}"))?;
    let pid = srv.pid();
    let spawned = Instant::now();
    let mut sampler = sys::Sampler::start(pid);
    let result = measure(
        cli, &mut rep, &layout, &mut srv, &upstream, &fake_http, spawned,
    );
    let samples = sampler.stop();
    let clean_exit = srv.stop(Duration::from_secs(10));
    let mut out = match result {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "--- server log (last 40 lines) ---\n{}",
                tail(&srv.log_text(), 40)
            );
            eprintln!("temp dir kept: {}", layout.dir.display());
            return Err(e);
        }
    };

    // ---- Threads ---------------------------------------------------------
    let max_threads = sampler
        .max_threads
        .load(std::sync::atomic::Ordering::Relaxed);
    rep.check(
        "threads (max over run)",
        format!("{max_threads} ({samples} samples @1ms)"),
        "<= 5",
        max_threads > 0 && max_threads <= TARGET_THREADS,
    );
    let max_fds = sampler.max_fds.load(std::sync::atomic::Ordering::Relaxed);
    let max_rss = sampler
        .max_rss_kib
        .load(std::sync::atomic::Ordering::Relaxed);
    out["threads"] = json!({ "max": max_threads, "samples": samples });
    out["rss_kib"]["sampled_max_rss"] = json!(max_rss);
    out["exporter_requests_answered"] = json!(
        fake_http
            .answered
            .load(std::sync::atomic::Ordering::Relaxed)
    );
    out["fds_max"] = json!(max_fds);
    rep.check(
        "clean exit on SIGTERM",
        clean_exit.to_string(),
        "true",
        clean_exit,
    );

    // ---- Report ----------------------------------------------------------
    let pass = rep.checks.iter().all(|c| c.pass);
    print_table(&rep);
    println!("\nStall threshold: {}", stall_rationale());
    out["environment"] = json!({
        "nproc": nproc,
        "cpu_model": cpu,
        "server_binary": binary.display().to_string(),
        "server_profile": server_profile,
        "server_shipping_build": server_shipping,
        "server_debug_build": server_debug,
        "bench_debug_build": bench_debug,
        "pinning": pinning.as_ref().map(|p| json!({
            "server_cpus": p.server, "bench_cpus": p.bench, "note": p.note
        })),
    });
    out["checks"] = rep
        .checks
        .iter()
        .map(|c| json!({"name": c.name, "measured": c.measured, "limit": c.limit, "pass": c.pass}))
        .collect();
    out["warnings"] = json!(rep.warnings);
    out["stall_threshold_ms"] = json!(STALL_MAX.as_millis() as u64);
    out["stall_rationale"] = json!(stall_rationale());
    out["pass"] = json!(pass);
    out["run_seconds"] = json!(t_start.elapsed().as_secs_f64());
    if let Some(parent) = cli.json.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(
        &cli.json,
        serde_json::to_string_pretty(&out).unwrap_or_default(),
    )
    .map_err(|e| format!("write {}: {e}", cli.json.display()))?;
    println!(
        "\nJSON summary: {} (run took {:.0}s)",
        cli.json.display(),
        t_start.elapsed().as_secs_f64()
    );

    if cli.keep || !pass {
        println!("temp dir kept: {}", layout.dir.display());
    } else {
        let _ = std::fs::remove_dir_all(&layout.dir);
    }
    if !pass {
        let failed: Vec<&str> = rep
            .checks
            .iter()
            .filter(|c| !c.pass)
            .map(|c| c.name.as_str())
            .collect();
        println!("\nFAILED: {}", failed.join("; "));
        if cli.assert {
            return Ok(ExitCode::FAILURE);
        }
    } else {
        println!("\nAll targets met.");
    }
    Ok(ExitCode::SUCCESS)
}

fn tail(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn print_table(rep: &Report) {
    println!();
    println!(
        "{:<44} {:>34} {:>16}  RESULT",
        "CHECK", "MEASURED", "TARGET"
    );
    println!("{}", "-".repeat(104));
    for c in &rep.checks {
        println!(
            "{:<44} {:>34} {:>16}  {}",
            c.name,
            c.measured,
            c.limit,
            if c.pass { "pass" } else { "FAIL" }
        );
    }
    if !rep.warnings.is_empty() {
        println!("\nNotes:");
        for w in &rep.warnings {
            println!("  - {w}");
        }
    }
}

fn queries(names: impl Iterator<Item = String>) -> Arc<Vec<Vec<u8>>> {
    Arc::new(names.map(|n| dns::query(&n)).collect())
}

fn warm_name(i: usize) -> String {
    format!("w{i}.warm.bench.test")
}

#[allow(clippy::too_many_lines)]
fn measure(
    cli: &Cli,
    rep: &mut Report,
    layout: &Layout,
    srv: &mut ServerProc,
    upstream: &dns::FakeUpstream,
    fake_http: &FakeHttp,
    spawned: Instant,
) -> Result<Value, String> {
    let pid = srv.pid();
    let dns_addr = layout.dns;
    let mut out = json!({});

    // ---- Startup ---------------------------------------------------------
    wait_for(Duration::from_secs(20), Duration::from_millis(50), || {
        dns::ask(dns_addr, &server::local_name(0), Duration::from_millis(200))
            .filter(|r| dns::good_reply(r))
    })
    .ok_or("server did not answer within 20 s")?;
    log(&format!(
        "server pid {pid} answering after {:.2}s",
        spawned.elapsed().as_secs_f64()
    ));
    let entries = wait_for(Duration::from_secs(120), Duration::from_millis(100), || {
        get_stats(layout.stats)
            .ok()
            .map(|s| blocklist_total(&s))
            .filter(|n| *n >= server::BLOCKLIST_ENTRIES as u64)
    })
    .ok_or("the 1M-entry blocklist was not loaded within 120 s")?;
    let list_loaded = spawned.elapsed();
    log(&format!(
        "blocklist loaded: {entries} entries after {:.2}s",
        list_loaded.as_secs_f64()
    ));
    let blocked = dns::ask(
        dns_addr,
        &server::blocked_name(654_321),
        Duration::from_secs(1),
    )
    .and_then(|r| dns::first_a(&r));
    let local = dns::ask(dns_addr, &server::local_name(1), Duration::from_secs(1))
        .and_then(|r| dns::first_a(&r));
    let sane = blocked == Some([0, 0, 0, 0]) && local == Some([10, 0, 0, 2]);
    rep.check(
        "sanity: blocked -> 0.0.0.0, local -> record",
        format!("{blocked:?} / {local:?}"),
        "as configured",
        sane,
    );
    let mem_list = sys::mem_kib(pid).unwrap_or((0, 0));

    // ---- 1. Warm-up --------------------------------------------------------
    let warm = queries((0..WARM_NAMES).map(warm_name));
    let up0 = upstream.count();
    let t = Instant::now();
    let w = closed_loop(dns_addr, warm, 4, 64, Work::Once).map_err(|e| e.to_string())?;
    let forwarded = upstream.count() - up0;
    log(&format!(
        "warm-up: {WARM_NAMES} names in {:.1}s ({} forwarded, {} retransmitted)",
        t.elapsed().as_secs_f64(),
        forwarded,
        w.lost
    ));
    // The cache gauge is refreshed every 5 s on the control plane.
    let cache_entries = wait_for(Duration::from_secs(12), Duration::from_millis(250), || {
        get_stats(layout.stats)
            .ok()
            .map(|s| stat_u64(&s, &["cache", "entries"]))
            .filter(|n| *n >= CACHE_CAPACITY)
    })
    .unwrap_or_else(|| {
        get_stats(layout.stats)
            .map(|s| stat_u64(&s, &["cache", "entries"]))
            .unwrap_or(0)
    });
    rep.check(
        "cache full after warm-up (/stats)",
        format!("{cache_entries} entries"),
        "= 100000",
        cache_entries == CACHE_CAPACITY,
    );
    let mem_full = sys::mem_kib(pid).unwrap_or((0, 0));
    log(&format!(
        "RSS after list: {} KiB, after full cache: {} KiB",
        mem_list.0, mem_full.0
    ));
    out["setup"] = json!({
        "blocklist_entries": entries,
        "blocklist_loaded_after_s": list_loaded.as_secs_f64(),
        "warm_names": WARM_NAMES,
        "warm_forwarded": forwarded,
        "warm_retransmits": w.lost,
        "cache_entries": cache_entries,
    });

    // The newest HOT_NAMES warm names: each of the 8 cache shards holds its
    // newest 12.5k inserts, and these are ~5k per shard, so all are cached.
    let hot = queries((WARM_NAMES - HOT_NAMES..WARM_NAMES).map(warm_name));

    // ---- 2. Cache-hit throughput -------------------------------------------
    let s0 = get_stats(layout.stats).map_err(|e| format!("stats: {e}"))?;
    let up0 = upstream.count();
    let rcv0 = sys::udp_rcvbuf_errors().unwrap_or(0);
    let sdrop0 = sys::udp_socket_drops(dns_addr.port()).unwrap_or(0);
    let ticks0 = sys::process_ticks(pid).unwrap_or(0);
    let th0 = sys::thread_ticks(pid);
    let t = Instant::now();
    let tp: ClosedResult = closed_loop(
        dns_addr,
        hot.clone(),
        4,
        64,
        Work::Cycle {
            ramp: Duration::from_secs(1),
            measure: cli.duration,
        },
    )
    .map_err(|e| e.to_string())?;
    let wall = t.elapsed().as_secs_f64();
    let ticks1 = sys::process_ticks(pid).unwrap_or(0);
    let th1 = sys::thread_ticks(pid);
    let rcv1 = sys::udp_rcvbuf_errors().unwrap_or(0);
    let sdrop1 = sys::udp_socket_drops(dns_addr.port()).unwrap_or(0);
    let up_during = upstream.count() - up0;
    std::thread::sleep(Duration::from_millis(300)); // let the event drain catch up
    let s1 = get_stats(layout.stats).map_err(|e| format!("stats: {e}"))?;
    let tck = sys::clk_tck() as f64;
    let qps = tp.good as f64 / tp.measured.as_secs_f64();
    let cpu_pct = (ticks1 - ticks0) as f64 / tck / wall * 100.0;
    let per_thread: Vec<Value> = th1
        .iter()
        .map(|(tid, comm, t1)| {
            let t0 = th0
                .iter()
                .find(|(x, _, _)| x == tid)
                .map_or(0, |(_, _, t)| *t);
            json!({"tid": tid, "comm": comm, "cpu_pct": (t1 - t0) as f64 / tck / wall * 100.0})
        })
        .collect();
    let hits = stat_u64(&s1, &["cache", "hits"]) - stat_u64(&s0, &["cache", "hits"]);
    let misses = stat_u64(&s1, &["cache", "misses"]) - stat_u64(&s0, &["cache", "misses"]);
    let ev_dropped = stat_u64(&s1, &["queries", "events_dropped"])
        - stat_u64(&s0, &["queries", "events_dropped"]);
    log(&format!(
        "throughput: {qps:.0} qps ({} good, {} bad, {} lost; {} dropped at the server socket), server CPU {cpu_pct:.0}%, upstream saw {up_during}",
        tp.good,
        tp.bad,
        tp.lost,
        sdrop1.saturating_sub(sdrop0)
    ));
    for t in &per_thread {
        log(&format!(
            "  thread {} {}: {:.0}% CPU",
            t["tid"],
            t["comm"],
            t["cpu_pct"].as_f64().unwrap_or(0.0)
        ));
    }
    rep.check(
        "hit phase valid: all hits (upstream queries)",
        format!("{up_during} upstream, {} bad", tp.bad),
        "0, 0",
        up_during == 0 && tp.bad == 0,
    );
    rep.check(
        "cache-hit throughput, UDP",
        format!("{qps:.0} qps"),
        ">= 20000 qps",
        qps >= TARGET_QPS,
    );
    out["throughput"] = json!({
        "qps": qps,
        "good": tp.good,
        "bad": tp.bad,
        "lost": tp.lost,
        "measure_s": tp.measured.as_secs_f64(),
        "client_threads": 4,
        "outstanding_per_thread": 64,
        "upstream_queries_during": up_during,
        "server_cpu_pct": cpu_pct,
        "server_threads_cpu": per_thread,
        "stats_hits": hits,
        "stats_misses": misses,
        "events_dropped": ev_dropped,
        "udp_rcvbuf_errors_system": rcv1.saturating_sub(rcv0),
        "server_socket_drops": sdrop1.saturating_sub(sdrop0),
        "latency_under_saturation": hist_json(&tp.latency),
    });

    // ---- 3. Latency at a modest rate ---------------------------------------
    let locals = queries((0..server::LOCAL_RECORDS).map(server::local_name));
    let up0 = upstream.count();
    let base = run_stream(
        upstream.addr,
        hot.clone(),
        LATENCY_QPS,
        Duration::from_secs(LATENCY_SECS),
    )?;
    let base_up = upstream.count() - up0;
    let up0 = upstream.count();
    let hit = run_stream(
        dns_addr,
        hot.clone(),
        LATENCY_QPS,
        Duration::from_secs(LATENCY_SECS),
    )?;
    let hit_up = upstream.count() - up0;
    let loc = run_stream(
        dns_addr,
        locals,
        LATENCY_QPS,
        Duration::from_secs(LATENCY_SECS),
    )?;
    log(&format!(
        "latency baseline p50/p99/max {:.0}/{:.0}/{:.0} us ({} answered by upstream)",
        us(base.latency.quantile(0.5)),
        us(base.latency.quantile(0.99)),
        us(base.latency.max()),
        base_up
    ));
    let mut lat = json!({ "rate_qps": LATENCY_QPS, "seconds": LATENCY_SECS });
    lat["baseline"] = stream_json(&base);
    for (label, key, r) in [
        ("cache hit", "cache_hit", &hit),
        ("local answer", "local", &loc),
    ] {
        let p50 = r
            .latency
            .quantile(0.5)
            .saturating_sub(base.latency.quantile(0.5));
        let p99 = r
            .latency
            .quantile(0.99)
            .saturating_sub(base.latency.quantile(0.99));
        log(&format!(
            "latency {label} p50/p99/max {:.0}/{:.0}/{:.0} us; added p50 {:.0} us, p99 {:.0} us; lost {}",
            us(r.latency.quantile(0.5)),
            us(r.latency.quantile(0.99)),
            us(r.latency.max()),
            us(p50),
            us(p99),
            r.lost
        ));
        let mut j = stream_json(r);
        j["added_p50_us"] = json!(us(p50));
        j["added_p99_us"] = json!(us(p99));
        lat[key] = j;
        rep.check(
            &format!("p99 added latency, {label}"),
            format!(
                "{:.0} us (p99 {:.0} - base {:.0})",
                us(p99),
                us(r.latency.quantile(0.99)),
                us(base.latency.quantile(0.99))
            ),
            "< 1000 us",
            (p99 as u128) < TARGET_ADDED_P99.as_nanos() && r.lost == 0 && r.bad == 0,
        );
    }
    lat["cache_hit"]["upstream_queries_during"] = json!(hit_up);
    if hit_up != 0 {
        rep.warn(format!(
            "{hit_up} upstream queries during the cache-hit latency run"
        ));
    }
    let lag = base
        .max_send_lag
        .max(hit.max_send_lag)
        .max(loc.max_send_lag);
    if lag > Duration::from_millis(2) {
        rep.warn(format!(
            "bench sender fell up to {:.1} ms behind schedule in the latency runs",
            lag.as_secs_f64() * 1000.0
        ));
    }
    out["latency"] = lat;

    // ---- 6. No stalls ------------------------------------------------------
    let mut stalls = json!({ "rate_qps": STALL_QPS, "threshold_ms": STALL_MAX.as_millis() as u64 });
    let windows: [(&str, &str); 5] = [
        (
            "blocklist_refresh",
            "no stall: blocklist refresh (1M rebuild)",
        ),
        ("reload", "no stall: SIGHUP reload"),
        ("exporter_hang", "no stall: exporters hang (no reply)"),
        ("exporter_refused", "no stall: exporters refused"),
        // Proves the detector can fail: a deliberate 250 ms pause must show.
        (
            "self_test_sigstop",
            "stall detector self-test (250 ms SIGSTOP)",
        ),
    ];
    for (key, label) in windows {
        let stream =
            Stream::start(dns_addr, hot.clone(), STALL_QPS, 4).map_err(|e| e.to_string())?;
        std::thread::sleep(Duration::from_secs(1));
        let trig = Instant::now();
        let (confirmed, detail) = trigger(key, layout, srv, fake_http)?;
        let took = trig.elapsed();
        std::thread::sleep(Duration::from_secs(1));
        let r = stream.finish();
        let max = Duration::from_nanos(r.latency.max());
        let self_test = key == "self_test_sigstop";
        let ok = if self_test {
            // The pause must be seen; it is not a server failure.
            confirmed && max >= Duration::from_millis(200)
        } else {
            confirmed && r.lost == 0 && r.bad == 0 && max < STALL_MAX
        };
        log(&format!(
            "{key}: {detail}; event took {:.2}s; {} sent, {} lost, max {:.2} ms, p99 {:.0} us",
            took.as_secs_f64(),
            r.sent,
            r.lost,
            max.as_secs_f64() * 1000.0,
            us(r.latency.quantile(0.99))
        ));
        rep.check(
            label,
            format!(
                "max {:.1} ms, {} lost{}",
                max.as_secs_f64() * 1000.0,
                r.lost,
                if confirmed { "" } else { ", UNCONFIRMED" }
            ),
            if self_test {
                ">= 200 ms seen"
            } else {
                "< 100 ms, 0 lost"
            },
            ok,
        );
        let mut j = stream_json(&r);
        j["trigger_confirmed"] = json!(confirmed);
        j["trigger_detail"] = json!(detail);
        j["event_seconds"] = json!(took.as_secs_f64());
        j["over_10ms"] = json!(r.latency.count_above(10_000_000));
        stalls[key] = j;
    }
    out["stalls"] = stalls;

    // ---- 4. RSS -------------------------------------------------------------
    let mem_end = sys::mem_kib(pid).unwrap_or((0, 0));
    let peak = mem_end.1.max(mem_full.1);
    log(&format!(
        "RSS steady {} KiB, peak (VmHWM) {} KiB",
        mem_end.0, peak
    ));
    rep.check(
        "RSS peak (VmHWM), 1M list + full cache",
        format!("{:.1} MiB", peak as f64 / 1024.0),
        "< 512 MB",
        peak > 0 && peak < TARGET_RSS_KIB && cache_entries == CACHE_CAPACITY,
    );
    rep.check(
        "RSS steady (VmRSS at end)",
        format!("{:.1} MiB", mem_end.0 as f64 / 1024.0),
        "< 512 MB",
        mem_end.0 > 0 && mem_end.0 < TARGET_RSS_KIB,
    );
    out["rss_kib"] = json!({
        "after_blocklist": { "rss": mem_list.0, "hwm": mem_list.1 },
        "after_full_cache": { "rss": mem_full.0, "hwm": mem_full.1 },
        "end": { "rss": mem_end.0, "hwm": mem_end.1 },
        "peak_hwm": peak,
    });
    out["nofile_soft_limit"] = json!(sys::soft_nofile(pid));
    if !srv.alive() {
        return Err("server exited during the run".into());
    }
    Ok(out)
}

fn stream_json(r: &StreamResult) -> Value {
    let mut j = hist_json(&r.latency);
    j["sent"] = json!(r.sent);
    j["answered"] = json!(r.answered);
    j["bad"] = json!(r.bad);
    j["lost"] = json!(r.lost);
    j["max_send_lag_us"] = json!(r.max_send_lag.as_micros() as u64);
    j
}

fn run_stream(
    addr: std::net::SocketAddr,
    q: Arc<Vec<Vec<u8>>>,
    rate: u64,
    d: Duration,
) -> Result<StreamResult, String> {
    let s = Stream::start(addr, q, rate, 4).map_err(|e| e.to_string())?;
    std::thread::sleep(d);
    Ok(s.finish())
}

/// Fire one stall-window event and wait until it has demonstrably happened.
/// Returns whether it was confirmed, and what was seen.
fn trigger(
    key: &str,
    layout: &Layout,
    srv: &mut ServerProc,
    fake_http: &FakeHttp,
) -> Result<(bool, String), String> {
    let cfg = |v| layout.write_config(v).map_err(|e| format!("config: {e}"));
    match key {
        "blocklist_refresh" => {
            // Adding a list makes the reload refresh every list now; each
            // refresh re-reads and re-parses the 1M-entry file and rebuilds
            // the whole set.
            let before = srv.log_count(&["blocklist loaded", "big.txt"]);
            cfg(Variant {
                extra_list: true,
                marker: 1,
            })?;
            srv.signal("HUP");
            let done = wait_for(Duration::from_secs(60), Duration::from_millis(20), || {
                (srv.log_count(&["blocklist loaded", "big.txt"]) > before).then_some(())
            });
            Ok((
                done.is_some(),
                format!(
                    "lists changed + SIGHUP; big.txt reloaded: {}",
                    done.is_some()
                ),
            ))
        }
        "reload" => {
            let before = srv.log_count(&["config reloaded"]);
            cfg(Variant {
                extra_list: true,
                marker: 2,
            })?;
            srv.signal("HUP");
            let applied = wait_for(Duration::from_secs(10), Duration::from_millis(10), || {
                dns::ask(layout.dns, "changed.bench.lan", Duration::from_millis(200))
                    .and_then(|r| dns::first_a(&r))
                    .filter(|a| *a == [10, 9, 9, 2])
            });
            let logged = srv.log_count(&["config reloaded"]) > before;
            Ok((
                applied.is_some() && logged,
                format!(
                    "record change + SIGHUP; logged {logged}, new record served {}",
                    applied.is_some()
                ),
            ))
        }
        "exporter_hang" => {
            let h0 = fake_http.hung.load(std::sync::atomic::Ordering::Relaxed);
            fake_http.set_mode(Mode::Hang);
            std::thread::sleep(Duration::from_secs(4));
            let hung = fake_http.hung.load(std::sync::atomic::Ordering::Relaxed) - h0;
            fake_http.set_mode(Mode::Up);
            Ok((
                hung > 0,
                format!("{hung} exporter connections held for 4 s"),
            ))
        }
        "exporter_refused" => {
            let before = srv.log_count(&["will retry"]);
            fake_http.set_mode(Mode::Refuse);
            std::thread::sleep(Duration::from_secs(4));
            let failures = srv.log_count(&["will retry"]) - before;
            fake_http.set_mode(Mode::Up);
            Ok((
                failures > 0,
                format!("listener closed 4 s; {failures} exporter failures logged"),
            ))
        }
        "self_test_sigstop" => {
            let stopped = srv.signal("STOP");
            std::thread::sleep(Duration::from_millis(250));
            let resumed = srv.signal("CONT");
            Ok((
                stopped && resumed,
                "server SIGSTOPped for 250 ms (must be detected)".into(),
            ))
        }
        _ => unreachable!("unknown window {key}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_dir_names() {
        let p = |s: &str| profile_dir(Path::new(s)).map(str::to_owned);
        assert_eq!(p("target/shipping/burrowdns").as_deref(), Some("shipping"));
        assert_eq!(
            p("/build/target/release/burrowdns").as_deref(),
            Some("release")
        );
        assert_eq!(p("target/debug/burrowdns").as_deref(), Some("debug"));
        assert_eq!(p("burrowdns"), None);
        assert!(is_shipping(Path::new("target/shipping/burrowdns")));
        assert!(!is_shipping(Path::new("target/release/burrowdns")));
    }

    #[test]
    fn candidates_prefer_the_shipping_build() {
        // `cargo run --release -p burrow-bench`: the sibling `release` server is a
        // last resort, never the first candidate.
        let c = candidate_binaries(Some(Path::new("/w/target/release/burrow-bench")), None);
        assert!(
            is_shipping(&c[0]),
            "first candidate must be the shipping build: {c:?}"
        );
        assert_eq!(
            c.last(),
            Some(&PathBuf::from("/w/target/release/burrowdns"))
        );

        // A bench already in the shipping dir finds its sibling server first.
        let c = candidate_binaries(Some(Path::new("/w/target/shipping/burrow-bench")), None);
        assert_eq!(c[0], PathBuf::from("/w/target/shipping/burrowdns"));

        // $CARGO_TARGET_DIR/shipping comes before ./target/shipping.
        let c = candidate_binaries(None, Some(Path::new("/elsewhere")));
        assert_eq!(c[0], PathBuf::from("/elsewhere/shipping/burrowdns"));
        assert_eq!(c[1], PathBuf::from("target/shipping/burrowdns"));
    }
}
