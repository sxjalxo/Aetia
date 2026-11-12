//! The only test that runs the real `aetia` executable.
//!
//! Everything else in this crate calls library functions directly, so clap's
//! wiring, the order of `run_closure_query`'s two adjacent `bool` parameters,
//! and exit-code propagation out of `main` were all unexercised: swapping
//! `fail_on_truncated` and `stats` at one call site left the whole suite
//! green while `--stats` started exiting 3. This is a smoke test for that
//! wiring, deliberately small.

mod common;
use common::snapshot;
use std::process::Command;

fn aetia() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aetia"))
}

/// `--max-depth 1` truncates on this fixture, so the two flags differ in
/// effect and a swap between them is visible.
fn truncating_why() -> Command {
    let mut c = aetia();
    c.arg("why")
        .arg(snapshot("wget-drop"))
        .arg("/tmp/vUgefal")
        .arg("--max-depth")
        .arg("1");
    c
}

#[test]
fn fail_on_truncated_propagates_exit_three_through_main() {
    let out = truncating_why()
        .arg("--fail-on-truncated")
        .output()
        .expect("the binary runs");
    assert_eq!(out.status.code(), Some(3), "{out:?}");
}

#[test]
fn stats_writes_timings_to_stderr_only_and_still_exits_zero() {
    let out = truncating_why().arg("--stats").output().expect("runs");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "--stats is not --fail-on-truncated: {stderr}"
    );
    assert!(
        stderr.contains("elapsed="),
        "timings go to stderr: {stderr}"
    );
    assert!(
        !stdout.contains("elapsed"),
        "and never into the output itself: {stdout}"
    );
}
