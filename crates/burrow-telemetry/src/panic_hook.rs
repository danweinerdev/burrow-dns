//! Process-wide panic hook: logs every panic at error level and counts it.
//!
//! The hook is installed once by the binary, right after the tracing subscriber, so the count
//! covers panics in any thread, including the data plane's spawned tasks (where a panic ends only
//! that task). The control plane mirrors [`count`] into
//! [`Counters::set_panics`](crate::counters::Counters::set_panics), which `/metrics` exposes as
//! `burrow_panics_total`, `/stats` as `process.panics` and InfluxDB as `dns_process,instance=...
//! panics=Ni`.
//!
//! # Where the line goes
//!
//! Exactly one line is written per panic. It goes through `tracing` at ERROR level when this
//! callsite is enabled. When it is not — `RUST_LOG` set above `error` or to `off`, a filter that
//! excludes this crate, or no subscriber at all (the no-op dispatcher enables nothing) — the hook
//! writes the same fields to stderr instead, so a panic is never silent.
//!
//! Both forms carry the panic's message, `file:line:col`, thread name and a backtrace. The
//! backtrace is captured with [`Backtrace::force_capture`], so it is there whatever `RUST_BACKTRACE`
//! says; the cost is paid only when a panic happens.
//!
//! # Why replace instead of chaining the default hook
//!
//! The default hook writes the panic message to stderr, while tracing writes to stdout (and so to
//! journald). Chaining would put every panic in the journal twice, once per stream and format.
//! This hook therefore takes the default hook's place: it is the only thing that reports a panic,
//! and it reports it on the same channel as every other log line, or on stderr when tracing has
//! nowhere to put it.
//!
//! # Panics inside the hook
//!
//! A panic raised while a panic hook runs aborts the process: `std` arms its `PanicInHook` guard
//! around the hook, so a nested panic does not unwind and there is nothing for `catch_unwind` to
//! catch. The hook must therefore not panic, and this one unwraps nothing and keeps all formatting
//! in owned strings. Two residual cases:
//!
//! - [`std::thread::current`] panics when the panicking thread is tearing down its TLS (a panic
//!   from one of that thread's destructors). The hook then aborts the process with that panic
//!   unlogged; the panic has already been counted.
//! - A panic inside a `tracing` call (for example a `Display` implementation used for a field
//!   panicking while the event is formatted) is counted but not logged: `tracing-core`'s
//!   re-entrancy guard routes the nested event to the no-op dispatcher instead of back into the
//!   subscriber. If that panic escapes the hook, the process aborts as above.

use std::any::Any;
use std::backtrace::Backtrace;
use std::io::Write as _;
use std::panic::PanicHookInfo;
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};

/// Panics seen since start.
static PANICS: AtomicU64 = AtomicU64::new(0);

/// Guards the one-time installation.
static INSTALL: Once = Once::new();

/// Hook every panic process-wide. Idempotent: later calls do nothing.
///
/// Call it after the tracing subscriber is initialised and before any runtime starts, so a panic
/// during start-up is logged in the usual format too.
pub fn install() {
    INSTALL.call_once(|| std::panic::set_hook(Box::new(hook)));
}

/// Panics logged since start (the counter [`install`]s hook maintains).
pub fn count() -> u64 {
    PANICS.load(Ordering::Relaxed)
}

fn hook(info: &PanicHookInfo<'_>) {
    PANICS.fetch_add(1, Ordering::Relaxed);
    let message = payload_message(info.payload());
    let location = info.location().map_or_else(
        || "unknown".to_owned(),
        |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
    );
    let thread = thread_name();
    // Always captured: a panic is rare, and a backtrace that `RUST_BACKTRACE` withheld is the one
    // thing needed to diagnose it.
    let backtrace = Backtrace::force_capture();
    if !tracing::enabled!(tracing::Level::ERROR) {
        // No subscriber, or one that filters ERROR out: stderr is the only place left.
        let _ = writeln!(
            std::io::stderr(),
            "ERROR panic at {location} (thread {thread}): {message} panic.backtrace={backtrace}"
        );
        return;
    }
    tracing::error!(
        panic.message = %message,
        panic.location = %location,
        panic.thread = thread,
        panic.backtrace = %backtrace,
        "panic"
    );
}

/// The panic payload as text: `&str` and `String` verbatim, anything else a placeholder.
fn payload_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic payload>".to_owned()
    }
}

/// The panicking thread's name, or `"unnamed"`.
fn thread_name() -> String {
    std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_owned()
}
