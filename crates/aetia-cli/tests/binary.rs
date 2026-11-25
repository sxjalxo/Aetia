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

/// §7's table publishes 1 for an error and 2 for "selector matched nothing",
/// and the paragraph under it says the point is to tell those apart. Under
/// `Cli::parse()` clap exited 2 on a bad flag value, so a script could not.
/// Nothing pinned a clap exit code except one `Some(2)` assertion in
/// `build.rs`, which was pinning the defect.
#[test]
fn a_bad_flag_value_exits_one_not_two() {
    let out = aetia()
        .arg("inspect")
        .arg(snapshot("wget-drop"))
        .args(["--format", "bogus"])
        .output()
        .expect("runs");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "2 is reserved for an empty result: {stderr}"
    );
    assert!(stderr.contains("invalid value"), "{stderr}");
}

/// A missing required argument is the other usage-error shape, and it reaches
/// a different `clap::ErrorKind`.
#[test]
fn a_missing_required_argument_exits_one() {
    let out = aetia().arg("inspect").output().expect("runs");
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--help` is a request, not an error: it exits 0 and prints to stdout, which
/// is what clap does and what a user piping it to a pager expects.
#[test]
fn help_exits_zero_and_prints_usage_to_stdout() {
    let out = aetia().arg("--help").output().expect("runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("Usage:"), "{stdout}");
    assert!(
        String::from_utf8_lossy(&out.stderr).is_empty(),
        "help is not a diagnostic"
    );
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
