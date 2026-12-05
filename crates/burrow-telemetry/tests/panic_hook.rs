//! The panic hook is process-global, so it has its own test binary: installing it inside a unit
//! test binary would change how the other tests' failures are printed.
//!
//! The subscriber here is installed once for the binary and copies every line both into a buffer
//! (for the assertions) and to stderr (so a failing assertion in this binary stays visible).

use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use burrow_telemetry::panic_hook;
use tracing_subscriber::fmt::MakeWriter;

/// What `tracing` writes, to the assertion buffer and to the real stderr.
#[derive(Clone)]
struct Tee(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Tee {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut out) = self.0.lock() {
            out.extend_from_slice(buf);
        }
        // A failing stderr write must not turn into a panic inside the hook.
        let _ = std::io::stderr().write_all(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

impl<'a> MakeWriter<'a> for Tee {
    type Writer = Tee;

    fn make_writer(&'a self) -> Tee {
        self.clone()
    }
}

/// Install the capturing subscriber (once) and return the buffer it appends to.
fn install_capture() -> Arc<Mutex<Vec<u8>>> {
    static LOG: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOG.get_or_init(|| {
        let log = Arc::new(Mutex::new(Vec::new()));
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(Tee(log.clone()))
            .try_init()
            .expect("this binary installs no other subscriber");
        log
    })
    .clone()
}

/// Every test here panics on purpose and measures a delta on one process-wide counter, so they do
/// not interleave.
fn serialize() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Empty the capture before a test panics.
fn start(log: &Mutex<Vec<u8>>) {
    if let Ok(mut out) = log.lock() {
        out.clear();
    }
}

/// The captured log as text.
fn captured(log: &Mutex<Vec<u8>>) -> String {
    match log.lock() {
        Ok(out) => String::from_utf8_lossy(&out).into_owned(),
        Err(e) => String::from_utf8_lossy(&e.into_inner()).into_owned(),
    }
}

#[test]
fn panic_in_a_spawned_task_is_counted_and_the_runtime_keeps_working() {
    let _guard = serialize();
    let log = install_capture();
    start(&log);
    panic_hook::install();
    let before = panic_hook::count();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let boomed = tokio::spawn(async { panic!("panicking on purpose from a spawned task") });
        let sibling = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            40 + 2
        });
        let join_err = boomed.await.unwrap_err();
        assert!(join_err.is_panic(), "a task panic is a JoinError::is_panic");
        assert_eq!(sibling.await.unwrap(), 42, "the sibling task still runs");
        // The runtime still accepts new tasks after a task panicked.
        assert_eq!(tokio::spawn(async { 7u8 }).await.unwrap(), 7);
    });

    assert_eq!(
        panic_hook::count(),
        before + 1,
        "exactly the one panic is counted"
    );
    let out = captured(&log);
    assert!(out.contains("ERROR"), "{out}");
    assert!(
        out.contains("panicking on purpose from a spawned task"),
        "{out}"
    );
}

#[test]
fn named_thread_panic_is_logged_with_message_location_and_thread_name() {
    let _guard = serialize();
    let log = install_capture();
    start(&log);
    panic_hook::install();

    let panicked = std::thread::Builder::new()
        .name("panic-log-named".to_owned())
        .spawn(|| panic!("named thread panic message"))
        .unwrap()
        .join();
    assert!(panicked.is_err(), "the spawned thread panicked");

    let out = captured(&log);
    assert!(out.contains("ERROR"), "{out}");
    assert!(out.contains("named thread panic message"), "{out}");
    assert!(
        out.contains("tests/panic_hook.rs:"),
        "the location is this test file: {out}"
    );
    assert!(out.contains("panic.thread=\"panic-log-named\""), "{out}");
    assert!(
        out.contains("panic.backtrace="),
        "a backtrace is always captured: {out}"
    );
    assert!(
        !out.contains("disabled backtrace"),
        "captured whatever RUST_BACKTRACE says: {out}"
    );
}

#[test]
fn non_string_panic_payload_is_counted_and_logged_without_breaking_the_hook() {
    let _guard = serialize();
    let log = install_capture();
    start(&log);
    panic_hook::install();
    let before = panic_hook::count();

    let payload =
        std::panic::catch_unwind(|| std::panic::panic_any(42u8)).expect_err("panic_any unwinds");
    assert_eq!(payload.downcast_ref::<u8>(), Some(&42));
    assert_eq!(panic_hook::count(), before + 1);

    let out = captured(&log);
    assert!(out.contains("<non-string panic payload>"), "{out}");

    // A second panic through the same hook still works.
    let _ = std::panic::catch_unwind(|| panic!("plain &str payload"));
    assert_eq!(panic_hook::count(), before + 2);
}
