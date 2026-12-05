//! Environment facts, CPU pinning and `/proc` sampling.

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

pub fn cpu_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("model name"))
                .map(|v| v.trim_start_matches([' ', '\t', ':']).trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".into())
}

/// Parse a kernel CPU list such as `0-3,8,10-11`.
pub fn parse_cpu_list(s: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                    out.extend(a..=b);
                }
            }
            None => {
                if let Ok(a) = part.trim().parse() {
                    out.push(a);
                }
            }
        }
    }
    out
}

pub fn format_cpu_list(cpus: &[usize]) -> String {
    cpus.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// CPUs this process may run on.
pub fn allowed_cpus() -> Vec<usize> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Cpus_allowed_list:"))
                .map(parse_cpu_list)
        })
        .unwrap_or_default()
}

fn siblings(cpu: usize) -> Vec<usize> {
    std::fs::read_to_string(format!(
        "/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
    ))
    .map(|s| parse_cpu_list(&s))
    .unwrap_or_else(|_| vec![cpu])
}

pub fn has_taskset() -> bool {
    Command::new("taskset")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[derive(Clone, Debug)]
pub struct Pinning {
    pub server: Vec<usize>,
    pub bench: Vec<usize>,
    /// How the two server CPUs relate (SMT siblings of one core, or separate cores).
    pub note: String,
}

/// Pick 2 CPUs for the server and up to 16 others for the bench, keeping the
/// bench off every hardware thread of the server's core(s). The server gets
/// the two SMT siblings of one physical core when the machine has SMT: that
/// is what a cloud "2 vCPU" instance usually is, and the stricter case.
/// CPU 0's core is avoided (it tends to take more interrupts).
pub fn plan_pinning(allowed: &[usize], server_override: Option<&[usize]>) -> Option<Pinning> {
    let allowed_set: BTreeSet<usize> = allowed.iter().copied().collect();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut seen = BTreeSet::new();
    for &c in allowed {
        if seen.contains(&c) {
            continue;
        }
        let g: Vec<usize> = siblings(c)
            .into_iter()
            .filter(|x| allowed_set.contains(x))
            .collect();
        seen.extend(g.iter().copied());
        groups.push(g);
    }
    let (server, note) = if let Some(s) = server_override {
        (s.to_vec(), "chosen with --server-cpus".to_owned())
    } else {
        if groups.len() < 3 {
            return None;
        }
        let start = usize::from(groups[0].contains(&0));
        let g = &groups[start];
        if g.len() >= 2 {
            (
                g[..2].to_vec(),
                "2 SMT siblings of one physical core".to_owned(),
            )
        } else {
            (
                vec![g[0], groups[start + 1][0]],
                "2 separate physical cores (no SMT)".to_owned(),
            )
        }
    };
    let mut excluded: BTreeSet<usize> = BTreeSet::new();
    for &c in &server {
        excluded.extend(siblings(c));
    }
    let bench: Vec<usize> = allowed
        .iter()
        .copied()
        .filter(|c| !excluded.contains(c))
        .take(16)
        .collect();
    (bench.len() >= 4).then_some(Pinning {
        server,
        bench,
        note,
    })
}

/// Pin every thread of this process (call before starting any thread).
pub fn pin_self(cpus: &[usize]) -> Result<(), String> {
    let out = Command::new("taskset")
        .args([
            "-a",
            "-p",
            "-c",
            &format_cpu_list(cpus),
            &std::process::id().to_string(),
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// `VmRSS` and `VmHWM` in KiB.
pub fn mem_kib(pid: u32) -> Option<(u64, u64)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok())
    };
    Some((field("VmRSS:")?, field("VmHWM:")?))
}

pub fn thread_count(pid: u32) -> Option<u64> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()
        .map(|d| d.count() as u64)
}

pub fn fd_count(pid: u32) -> Option<u64> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .ok()
        .map(|d| d.count() as u64)
}

pub fn clk_tck() -> u64 {
    Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(100)
}

/// utime + stime of `/proc/<path>/stat`, in clock ticks.
fn stat_ticks(path: &str) -> Option<u64> {
    let s = std::fs::read_to_string(path).ok()?;
    // Fields after the parenthesised comm; utime/stime are fields 14/15.
    let rest = &s[s.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

pub fn process_ticks(pid: u32) -> Option<u64> {
    stat_ticks(&format!("/proc/{pid}/stat"))
}

/// Per-thread `(tid, comm, ticks)`.
pub fn thread_ticks(pid: u32) -> Vec<(u32, String, u64)> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    let mut out: Vec<(u32, String, u64)> = dir
        .filter_map(|e| {
            let tid: u32 = e.ok()?.file_name().to_str()?.parse().ok()?;
            let comm = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm")).ok()?;
            let t = stat_ticks(&format!("/proc/{pid}/task/{tid}/stat"))?;
            Some((tid, comm.trim().to_owned(), t))
        })
        .collect();
    out.sort();
    out
}

/// System-wide UDP receive-buffer drops (`/proc/net/snmp` `RcvbufErrors`).
pub fn udp_rcvbuf_errors() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut lines = s.lines().filter(|l| l.starts_with("Udp:"));
    let names: Vec<&str> = lines.next()?.split_whitespace().collect();
    let vals: Vec<&str> = lines.next()?.split_whitespace().collect();
    let i = names.iter().position(|n| *n == "RcvbufErrors")?;
    vals.get(i)?.parse().ok()
}

/// Datagrams dropped on the IPv4 UDP socket bound to `port` (the `drops`
/// column of `/proc/net/udp`).
pub fn udp_socket_drops(port: u16) -> Option<u64> {
    let s = std::fs::read_to_string("/proc/net/udp").ok()?;
    let want = format!(":{port:04X}");
    s.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(1)?.ends_with(&want)).then(|| f.last()?.parse().ok())?
    })
}

pub fn soft_nofile(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/limits")).ok()?;
    s.lines()
        .find(|l| l.starts_with("Max open files"))
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(|v| v.parse().ok())
}

/// Samples threads (every 1 ms), RSS and open fds (every 20 ms) of `pid`
/// until stopped; keeps the maxima.
pub struct Sampler {
    stop: Arc<AtomicBool>,
    pub max_threads: Arc<AtomicU64>,
    pub max_rss_kib: Arc<AtomicU64>,
    pub max_fds: Arc<AtomicU64>,
    handle: Option<JoinHandle<u64>>,
}

impl Sampler {
    pub fn start(pid: u32) -> Sampler {
        let stop = Arc::new(AtomicBool::new(false));
        let (mt, mr, mf) = (
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        );
        let (s, t, r, f) = (stop.clone(), mt.clone(), mr.clone(), mf.clone());
        let handle = std::thread::spawn(move || {
            let mut n = 0u64;
            while !s.load(Ordering::Relaxed) {
                if let Some(c) = thread_count(pid) {
                    t.fetch_max(c, Ordering::Relaxed);
                }
                if n.is_multiple_of(20) {
                    if let Some((rss, _)) = mem_kib(pid) {
                        r.fetch_max(rss, Ordering::Relaxed);
                    }
                    if let Some(c) = fd_count(pid) {
                        f.fetch_max(c, Ordering::Relaxed);
                    }
                }
                n += 1;
                std::thread::sleep(Duration::from_millis(1));
            }
            n
        });
        Sampler {
            stop,
            max_threads: mt,
            max_rss_kib: mr,
            max_fds: mf,
            handle: Some(handle),
        }
    }

    /// Stop and return the number of thread-count samples taken.
    pub fn stop(&mut self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        self.handle
            .take()
            .map(|h| h.join().unwrap_or(0))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_lists() {
        assert_eq!(parse_cpu_list("0-3,8,10-11\n"), vec![0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(format_cpu_list(&[1, 33]), "1,33");
    }
}
