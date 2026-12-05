//! The hook's stderr fallback: with no tracing subscriber installed, a panic must still produce a
//! line.
//!
//! The hook is process-global and writes to the real stderr, which a test cannot read from itself,
//! so the test re-executes this binary as a child (marked by an environment variable) and asserts
//! on the child's captured stderr.

use std::process::Command;

/// Set in the child process, which runs the panicking half instead of spawning it.
const CHILD: &str = "BURROW_PANIC_FALLBACK_CHILD";

const MESSAGE: &str = "fallback panic message";
const THREAD: &str = "fallback-child-thread";

#[test]
fn panic_without_a_subscriber_writes_a_fallback_line_to_stderr() {
    if std::env::var_os(CHILD).is_some() {
        // No subscriber in this process: the hook has nowhere to log, so it must use stderr.
        burrow_telemetry::panic_hook::install();
        let panicked = std::thread::Builder::new()
            .name(THREAD.to_owned())
            .spawn(|| panic!("{MESSAGE}"))
            .expect("spawn the panicking thread")
            .join();
        assert!(panicked.is_err(), "the child's thread panicked");
        return;
    }

    let child = Command::new(std::env::current_exe().expect("test binary path"))
        .args([
            "--exact",
            "panic_without_a_subscriber_writes_a_fallback_line_to_stderr",
        ])
        .env(CHILD, "1")
        .output()
        .expect("re-execute the test binary");
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(child.status.success(), "child failed:\n{stderr}");
    assert_eq!(
        stderr.matches("ERROR panic at ").count(),
        1,
        "one fallback line and no tracing line: {stderr}"
    );
    assert!(stderr.contains(MESSAGE), "{stderr}");
    assert!(
        stderr.contains("tests/panic_hook_fallback.rs:"),
        "the location is this test file: {stderr}"
    );
    assert!(stderr.contains(THREAD), "{stderr}");
    assert!(
        stderr.contains("panic.backtrace="),
        "the fallback line carries a backtrace too: {stderr}"
    );
    assert!(
        !stderr.contains("disabled backtrace"),
        "captured whatever RUST_BACKTRACE says: {stderr}"
    );
}
