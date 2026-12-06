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

/// `path`'s own `--fail-on-truncated`, through clap and through `main`.
///
/// `path` has one bool and no `--stats`, so the swap this file was written for
/// is impossible here — but this is the one file whose stated purpose is that
/// class of bug, and until now it covered `why` only, while every other test
/// of the flag calls `run_path_query` as a library function with the bool
/// passed directly.
///
/// `path_severed_frontier` is not in `aetia_fixtures::all()`, so `snapshot`
/// cannot reach it: it is written here, under its own name, because tests run
/// concurrently and rewriting a snapshot truncates a file another test may be
/// mmapping.
fn severed_path() -> Command {
    static FIXTURE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let snap = FIXTURE.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("aetia-cli-binary-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let p = dir.join("path-severed-frontier.aetia");
        aetia_fixtures::path_severed_frontier()
            .write_snapshot(&p)
            .expect("fixture");
        p
    });
    let mut c = aetia();
    c.arg("path")
        .arg(snap)
        .arg("pid:100")
        .arg("path:/tmp/island")
        .args(["--after", "0"]);
    c
}

#[test]
fn an_incomplete_path_exits_three_through_main_only_with_the_flag() {
    let out = severed_path().output().expect("the binary runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "a negative is not an error: {stdout}"
    );
    assert!(stdout.contains("complete: false"), "{stdout}");

    let out = severed_path()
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

/// `--baseline` with `--input` and `--target` without it are refused by clap,
/// so neither reaches `run_bench`. The library tests call that function
/// directly and therefore cannot see either rule; this is the only place the
/// wiring is exercised.
#[test]
fn bench_refuses_a_baseline_against_a_real_input() {
    let out = aetia()
        .args(["bench", "build", "--out", "x.json"])
        .args(["--input", "some.bin", "--baseline", "b.json"])
        .output()
        .expect("the binary runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--baseline"), "{err}");
    assert!(err.contains("--input"), "{err}");
}

#[test]
fn bench_refuses_a_target_without_a_real_input() {
    let out = aetia()
        .args(["bench", "all", "--out", "x.json"])
        .args(["--target", "path:/tmp/x"])
        .output()
        .expect("the binary runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--target"), "{err}");
    assert!(err.contains("--input"), "{err}");
}
