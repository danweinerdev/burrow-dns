//! The two runtimes and the thread budget (PRD § Performance › Thread budget).

use std::io;

use tokio::runtime::{Builder, Runtime};

/// Data-plane worker threads (PRD: exactly 2).
pub const DATA_WORKERS: usize = 2;
/// Data-plane blocking-pool cap (PRD: 2).
pub const DATA_BLOCKING: usize = 2;

/// The process's only runtimes. Together they use at most 5 threads.
///
/// | Thread | Count | Role |
/// |---|---|---|
/// | main | 1 | the **control plane**: a `current_thread` runtime |
/// | `burrow-data` workers | 2 | the **data plane**: listeners, pipeline, upstream I/O |
/// | `burrow-data` blocking | ≤ 2 | the data plane's blocking pool, started on demand |
///
/// # Rules (binding; see the PRD)
///
/// - **All blocking work goes to the data plane's blocking pool**, whichever
///   plane it comes from. That means file reads, blocklist parsing and
///   rule-set rebuilds. Use `planes.data.handle().spawn_blocking(..)` and
///   await the `JoinHandle` from the control plane.
/// - **The control plane never uses its own blocking pool.** On the control
///   runtime, do not call `tokio::fs`, `tokio::task::spawn_blocking`,
///   `block_in_place`, `tokio::net::lookup_host`, or `ToSocketAddrs` with a
///   host name (tokio resolves those with `spawn_blocking`). Do not call
///   anything that does these internally either. Its blocking pool is capped
///   at 1 only so that a mistake shows up as a 6th thread, which the
///   `threads` test catches, rather than as up to 512 threads.
/// - **No other runtimes or thread pools.** That includes libraries that start
///   their own, such as a non-blocking log writer or a resolver.
/// - **Crossing planes** uses only bounded channels (`try_send` from the data
///   plane) and atomically swapped snapshots. The data plane never awaits the
///   control plane.
#[derive(Debug)]
pub struct Planes {
    pub data: Runtime,
    pub control: Runtime,
}

impl Planes {
    pub fn build() -> io::Result<Planes> {
        let data = Builder::new_multi_thread()
            .worker_threads(DATA_WORKERS)
            .max_blocking_threads(DATA_BLOCKING)
            .thread_name("burrow-data")
            .enable_all()
            .build()?;
        let control = Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        Ok(Planes { data, control })
    }
}
