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

/// A pipe whose reader has already gone, as `head` leaves one.
fn closed_pipe() -> std::io::PipeWriter {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    writer
}

/// `aetia why ... | head` used to end in a panic and exit 101. The reader has
/// what it wanted, so that is no error, and the answer keeps its own code.
#[test]
fn a_reader_that_stops_early_is_not_an_error() {
    let mut whole = aetia();
    whole
        .arg("why")
        .arg(snapshot("wget-drop"))
        .arg("/tmp/vUgefal");
    let mut cut = truncating_why();
    cut.arg("--fail-on-truncated");
    let mut help = aetia();
    help.arg("--help");
    for (mut command, code) in [(whole, 0), (cut, 3), (help, 0)] {
        let out = command.stdout(closed_pipe()).output().expect("runs");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{command:?}: {stderr}");
        assert_eq!(stderr, "", "{command:?}");
    }
}

/// Nor does it matter that nobody reads the messages: the answer and the exit
/// code are what a script goes by.
#[test]
fn a_closed_stderr_changes_neither_the_answer_nor_the_code() {
    let plain = truncating_why().output().expect("runs");
    let mut stats = truncating_why();
    let out = stats.arg("--stats").stderr(closed_pipe()).output();
    let out = out.expect("runs");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, plain.stdout);

    let mut missing = aetia();
    missing.arg("inspect").arg("no-such.aetia");
    let out = missing.stderr(closed_pipe()).output().expect("runs");
    assert_eq!(out.status.code(), Some(1));
}

/// Somewhere every write fails for a reason that is not a reader leaving: a
/// full disk where there is a device for one, a file not open for writing here.
#[cfg(target_os = "linux")]
fn unwritable() -> std::fs::File {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).open("/dev/full").expect("/dev/full")
}

#[cfg(windows)]
fn unwritable() -> std::fs::File {
    std::fs::File::open(snapshot("wget-drop")).expect("the fixture")
}

/// Output that could not be written is a failure, and says so. Exiting 0 would
/// leave a script holding a cut-off answer it believes is whole.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn output_that_cannot_be_written_exits_one_and_says_why() {
    let out = truncating_why()
        .arg("--fail-on-truncated")
        .stdout(unwritable())
        .output()
        .expect("runs");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.starts_with("aetia: the output could not be written: "),
        "{stderr}"
    );
}

/// A changed host column must not read as the query finding nothing.
#[test]
fn a_node_on_an_unlisted_host_is_a_corrupt_snapshot_and_not_no_match() {
    let mut bytes = std::fs::read(snapshot("two-hosts")).expect("the fixture");
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    // The header is 40 bytes and holds the section count at 32. A table entry
    // is 40: the id, then the offset at 8 and the length at 16.
    let section = |b: &[u8], id: u16| {
        let e = (0..word(b, 32) as usize)
            .map(|i| 40 + 40 * i)
            .find(|&e| u16::from_le_bytes(b[e..e + 2].try_into().unwrap()) == id)
            .expect("the section");
        let at = word(b, e + 8) as usize;
        at..at + word(b, e + 16) as usize
    };
    // Every node of alpha, the first host listed, is given string 0 instead.
    let alpha = word(&bytes, section(&bytes, 91).start);
    let mut changed = 0;
    for at in section(&bytes, 17).step_by(4) {
        if word(&bytes, at) == alpha {
            bytes[at..at + 4].fill(0);
            changed += 1;
        }
    }
    assert!(changed > 0, "the premise");
    let path = std::env::temp_dir().join(format!("aetia-unlisted-host-{}", std::process::id()));
    std::fs::write(&path, &bytes).unwrap();

    let route = ["path", "/etc/passwd", "pid:100", "--after", "0"];
    for args in [&["why", "/etc/passwd"][..], &route] {
        let mut c = aetia();
        c.arg(args[0]).arg(&path).args(&args[1..]);
        let out = c.args(["--host", "alpha"]).output().expect("runs");
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {said}");
        assert!(
            said.contains("corrupt: a value read from section 17"),
            "{args:?}: {said}"
        );
    }
    std::fs::remove_file(&path).ok();
}

/// The two-hosts snapshot with its host list, alpha then beta, cut to the rows
/// `kept` and every checksum made right again.
fn with_host_rows(name: &str, kept: std::ops::Range<usize>) -> std::path::PathBuf {
    let mut bytes = std::fs::read(snapshot("two-hosts")).expect("the fixture");
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    // As above, with the element count at 24 and the body's checksum at 32. The
    // header holds the table's checksum at 36.
    let entries = word(&bytes, 32) as usize;
    let e = (0..entries)
        .map(|i| 40 + 40 * i)
        .find(|&e| u16::from_le_bytes(bytes[e..e + 2].try_into().unwrap()) == 91)
        .expect("the section");
    let at = word(&bytes, e + 8) as usize;
    assert_eq!(word(&bytes, e + 16), 32, "the premise: two rows");
    let len = 16 * kept.len();
    bytes.copy_within(at + 16 * kept.start..at + 16 * kept.end, at);
    bytes[e + 16..e + 24].copy_from_slice(&(len as u64).to_le_bytes());
    bytes[e + 24..e + 32].copy_from_slice(&(kept.len() as u64).to_le_bytes());
    let crc = crc32fast::hash(&bytes[at..at + len]);
    bytes[e + 32..e + 36].copy_from_slice(&crc.to_le_bytes());
    let table = crc32fast::hash(&bytes[40..40 + 40 * entries]);
    bytes[36..40].copy_from_slice(&table.to_le_bytes());
    let path = std::env::temp_dir().join(format!("aetia-{name}-{}", std::process::id()));
    std::fs::write(&path, &bytes).unwrap();
    path
}

/// Runs a query that has to be refused for reading a host the list lacks.
fn assert_refused_for_its_hosts(path: &std::path::Path, args: &[&str]) {
    let mut c = aetia();
    c.arg(args[0]).arg(path).args(&args[1..]);
    let out = c.output().expect("runs");
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {said}");
    assert!(
        said.contains("corrupt: a value read from section 17"),
        "{args:?}: {said}"
    );
}

/// When the list is what is damaged, `--host` must not answer from it that there
/// is no such host, or that the snapshot names none.
#[test]
fn a_damaged_host_list_is_a_corrupt_snapshot_and_not_no_such_host() {
    for (name, kept) in [("cut-hosts", 0..1), ("emptied-hosts", 0..0)] {
        let path = with_host_rows(name, kept);
        assert_refused_for_its_hosts(&path, &["why", "/etc/passwd", "--host", "beta"]);
        let route = [
            "path",
            "/etc/passwd",
            "pid:100",
            "--after",
            "0",
            "--host",
            "beta",
        ];
        assert_refused_for_its_hosts(&path, &route);
        std::fs::remove_file(&path).ok();
    }
}

/// With one host listed the text names none, and must still have read them.
#[test]
fn a_text_route_over_a_host_the_list_lacks_is_refused() {
    // beta is the row kept, and the route found is alpha's.
    let path = with_host_rows("beta-only-hosts", 1..2);
    assert_refused_for_its_hosts(&path, &["path", "/etc/passwd", "pid:100", "--after", "0"]);

    // Naming a node's host reads it, however few hosts are listed.
    let g = aetia_graph::Graph::open(&path).expect("open");
    let alpha = aetia_model::NodeId(0);
    assert_eq!(aetia_cli::render::on_host(&g, alpha), "");
    assert!(g.check_reads().is_err());
    drop(g);
    std::fs::remove_file(&path).ok();
}

#[test]
fn every_query_takes_a_host_and_exits_two_when_it_leaves_nothing() {
    let run = |args: &[&str], host: &str| {
        let mut c = aetia();
        c.arg(args[0]).arg(snapshot("two-hosts")).args(&args[1..]);
        let out = c.args(["--host", host]).output().expect("runs");
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };
    let route = ["path", "/etc/passwd", "pid:100", "--after", "0"];
    for args in [
        &["why", "/etc/passwd"][..],
        &["ancestors", "/etc/passwd"],
        &["descendants", "/etc/passwd"],
        &["impact", "/etc/passwd"],
        &route,
    ] {
        assert_eq!(run(args, "beta"), (Some(0), String::new()), "{args:?}");
        let (code, said) = run(args, "gamma");
        assert_eq!(code, Some(2), "{args:?}: {said}");
        assert!(said.contains("it has: alpha, beta"), "{said}");
    }
    // Each end of `path` on its own, the other end being one `beta` has.
    let from_alpha = ["path", "/tmp/alpha-only", "pid:100", "--after", "0"];
    let to_alpha = ["path", "/etc/passwd", "/tmp/alpha-only", "--after", "0"];
    for args in [&["why", "/tmp/alpha-only"][..], &from_alpha, &to_alpha] {
        let (code, said) = run(args, "beta");
        assert_eq!(code, Some(2), "{args:?}: {said}");
        assert!(said.contains("it matches on: alpha"), "{said}");
    }
}
