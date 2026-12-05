//! `burrowdns check` against configs split with includes: what it prints,
//! where, and its exit code (PRD § Configuration and Operation, Format and
//! Check).

#![cfg(target_os = "linux")]

mod common;

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::temp_dir;

const UPSTREAM: &str = "[upstreams.default]\nservers = [{ url = \"udp://192.168.1.1\" }]\n";

/// Run `check` on `main`, failing the test if it does not finish in 10 s.
fn check(main: &Path, no_files: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_burrowdns"));
    cmd.arg("check");
    if no_files {
        cmd.arg("--no-files");
    }
    let mut child = cmd
        .arg("--config")
        .arg(main)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("check did not finish within 10 s");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn review_fix_check_lists_loaded_files_when_it_fails() {
    let dir = temp_dir("check-fail-list");
    let main = dir.join("main.toml");
    std::fs::write(
        &main,
        format!("include = [\"conf.d/*.toml\", \"none/*.toml\"]\n{UPSTREAM}"),
    )
    .unwrap();
    std::fs::create_dir(dir.join("conf.d")).unwrap();
    let good = dir.join("conf.d/10-ok.toml");
    std::fs::write(&good, "[cache]\ncapacity = 10\n").unwrap();
    let bad = dir.join("conf.d/20-bad.toml");
    std::fs::write(&bad, "include = [\"x.toml\"]\n").unwrap();

    let out = check(&main, true);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    let d = format!("{}/", dir.display());
    let expect = format!(
        "{d}conf.d/20-bad.toml:1: include: only the main file may `include`\n\
         warning: {d}main.toml:1: include[1]: glob `none/*.toml` matches no files\n\
         loaded:\n  {d}main.toml\n  {d}conf.d/10-ok.toml\n  {d}conf.d/20-bad.toml\n"
    );
    assert_eq!(stderr, expect);
    assert_eq!(text(&out.stdout), "");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn review_fix_check_file_errors_are_located_and_use_resolved_paths() {
    let dir = temp_dir("check-files-located");
    let main = dir.join("main.toml");
    std::fs::write(&main, format!("include = [\"conf.d/*.toml\"]\n{UPSTREAM}")).unwrap();
    std::fs::create_dir(dir.join("conf.d")).unwrap();
    std::fs::create_dir(dir.join("lists")).unwrap();
    std::fs::write(dir.join("lists/ok.txt"), "0.0.0.0 ads.example\n").unwrap();
    std::fs::write(
        dir.join("conf.d/10-lists.toml"),
        "[blocking]\nlists = [\n  \"lists/ok.txt\",\n  \"lists/missing.txt\",\n]\n",
    )
    .unwrap();

    let out = check(&main, false);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    let d = format!("{}/", dir.display());
    // `lists/ok.txt` is found relative to the main file, not the working
    // directory; the missing one is reported at its line in the drop-in.
    let first = stderr.lines().next().unwrap_or_default();
    assert_eq!(
        first,
        format!(
            "{d}conf.d/10-lists.toml:4: blocking.lists[1]: cannot read {d}lists/missing.txt: \
             No such file or directory (os error 2)"
        )
    );
    assert!(
        stderr.ends_with(&format!(
            "loaded:\n  {d}main.toml\n  {d}conf.d/10-lists.toml\n"
        )),
        "{stderr}"
    );

    // With the file present it passes, and lists the files on stdout.
    std::fs::write(dir.join("lists/missing.txt"), "").unwrap();
    let out = check(&main, false);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).ends_with("config OK\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn review_fix_check_never_reads_a_fifo() {
    let dir = temp_dir("check-fifo");
    let main = dir.join("main.toml");
    std::fs::write(&main, format!("include = [\"pipe.toml\"]\n{UPSTREAM}")).unwrap();
    let ok = Command::new("mkfifo")
        .arg(dir.join("pipe.toml"))
        .status()
        .unwrap();
    assert!(ok.success());
    let out = check(&main, true);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with(&format!(
            "{0}/main.toml:1: include[0]: `{0}/pipe.toml` is not a regular file\n",
            dir.display()
        )),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
