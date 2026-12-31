use aetia_cli::{build, BuildOptions, SourceKind};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-cli-auditd").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// The one line of a summary starting with `prefix`, whole. A `contains`
/// probe can match a word that occurs in the explanatory prose rather than in
/// the counter line it is about, which is how the conflated number went
/// unpinned; this names the line.
fn line<'a>(summary: &'a str, prefix: &str) -> &'a str {
    summary
        .lines()
        .find(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("no line starting {prefix:?} in:\n{summary}"))
}

#[test]
fn an_auditd_trace_builds_a_snapshot_and_reports_conservation() {
    let d = dir("build");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Auditd,
        BuildOptions::default(),
    )
    .expect("build");

    assert!(out.exists(), "a snapshot was written");
    assert!(
        summary.contains("groups:"),
        "the auditd counts are reported: {summary}"
    );
    // The range is pinned as a RENDERED DATE, not as an integer. The fixture's
    // headers read 100.000 and 106.000, so under the nanosecond unit the model
    // documents this is 00:01:40 .. 00:01:46 on the epoch day. Pinned as a
    // bare integer the same line read as plausible for four tasks while the
    // adapter built milliseconds: a date is self-checking, an integer with no
    // unit is not.
    assert_eq!(
        line(&summary, "timestamp range:"),
        concat!(
            "timestamp range: 1970-01-01T00:01:40.000000000Z .. ",
            "1970-01-01T00:01:46.000000000Z (file order, not min and max; a reversed range ",
            "means rotated files were concatenated newest-first)"
        ),
        "the range is a date, so a wrong scale is visible: {summary}"
    );
    let g = aetia_graph::Graph::open(&out).expect("open");
    assert!(g.counts().nodes > 0 && g.counts().edges > 0);
    // The provenance of the provenance: an auditd snapshot that recorded the
    // CADETS adapter version would be reported as such by `aetia inspect`
    // under "provenance of construction", with nothing to catch it.
    assert_eq!(g.report().source_name, "auditd");
    assert_eq!(g.report().adapter_version, aetia_auditd::ADAPTER_VERSION);
    assert_eq!(g.report().adapter_version, "auditd-0.3");
    assert!(!g.report().truncated, "auditd has no truncation concept");
}

/// Everything the clean trace's summary prints after the `wrote` line, byte
/// for byte: the block order, every label, and the inner spacing.
///
/// §12.5 reports this exact defect class as found and fixed, and it was fixed
/// for the CADETS arm only (`CADETS_SUMMARY_TAIL` in `build.rs`). The probes
/// around it here are prefix-based and order-blind, so two mutations passed
/// the whole suite: one that printed the graph report *above* the adapter's
/// own counts, which puts the `note:` explaining `events seen: … unsupported:`
/// below the line it points at, and one that relabelled and respaced the
/// `auditd:` line, which carries one of this adapter's two documented
/// conservation identities. C.6 publishes both as what an operator reads
/// first, so they are a contract.
const AUDITD_SUMMARY_TAIL: &str = concat!(
    "nodes: 8   edges: 8\n",
    "node kinds: Process 2   File 3   NetworkEndpoint 1   User 1   Group 1\n",
    "edge kinds: Exec 1   Spawn 1   Write 1   Read 1   Create 1   Connect 1   RunsAs 1   RunsAsGroup 1\n",
    "auditd: lines: 12   unparseable: 0   grouped: 12\n",
    "groups: 7   mapped: 7   gaps: 0   damaged: 0   reopened serials: 0\n",
    "path-only files: 0   pid generations: 0\n",
    // Seven groups, six displaced by a later one and the seventh closed by
    // the end of input, so the set holds six. No reason map entries: this
    // trace maps every group.
    "retained: machines: 1   closed serials: 6 in 1 range   drop reasons: 0\n",
    "timestamp range: 1970-01-01T00:01:40.000000000Z .. 1970-01-01T00:01:46.000000000Z ",
    "(file order, not min and max; a reversed range means rotated files were concatenated ",
    "newest-first)\n",
    "events seen: 8   mapped: 8   dropped: 0   malformed: 0   unsupported: 0\n",
    "attribute conflicts: 0   kind collisions: 0   duplicate edges: 0\n",
    "severed nodes: 0 (inbound 0, outbound 0; a node both ways is counted once here and in ",
    "each direction)\n",
    "unattributable drops: 0 (attributions naming an entity no mapped edge ever named, so ",
    "the severance could not be placed on a node)\n",
    "note: `events unsupported` counts gaps and damaged groups together, because the model ",
    "has one unsupported-record variant. A gap lost no causal edge; damage did. The split ",
    "is the `gaps` and `damaged` counts on the groups line above.\n",
);

#[test]
fn the_whole_auditd_summary_is_pinned_byte_for_byte() {
    let d = dir("whole_summary");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Auditd,
        BuildOptions::default(),
    )
    .expect("build");

    assert_eq!(
        summary,
        format!("wrote {}\n{}", out.display(), AUDITD_SUMMARY_TAIL),
        "the auditd summary's block order, labels and spacing are a contract"
    );
}

/// A bare `aetia build` on the same trace. Nothing collapses here (eight edges
/// of eight distinct kinds), so the summary differs from the plain one by
/// exactly the `EDGES DEDUPLICATED` line, which sits after the graph report's
/// `unattributable drops` line and before the closing `note:`.
const AUDITD_DEFAULT_SUMMARY_TAIL: &str = concat!(
    "nodes: 8   edges: 8\n",
    "node kinds: Process 2   File 3   NetworkEndpoint 1   User 1   Group 1\n",
    "edge kinds: Exec 1   Spawn 1   Write 1   Read 1   Create 1   Connect 1   RunsAs 1   RunsAsGroup 1\n",
    "auditd: lines: 12   unparseable: 0   grouped: 12\n",
    "groups: 7   mapped: 7   gaps: 0   damaged: 0   reopened serials: 0\n",
    "path-only files: 0   pid generations: 0\n",
    // Seven groups, six displaced by a later one and the seventh closed by
    // the end of input, so the set holds six. No reason map entries: this
    // trace maps every group.
    "retained: machines: 1   closed serials: 6 in 1 range   drop reasons: 0\n",
    "timestamp range: 1970-01-01T00:01:40.000000000Z .. 1970-01-01T00:01:46.000000000Z ",
    "(file order, not min and max; a reversed range means rotated files were concatenated ",
    "newest-first)\n",
    "events seen: 8   mapped: 8   dropped: 0   malformed: 0   unsupported: 0\n",
    "attribute conflicts: 0   kind collisions: 0   duplicate edges: 0\n",
    "severed nodes: 0 (inbound 0, outbound 0; a node both ways is counted once here and in ",
    "each direction)\n",
    "unattributable drops: 0 (attributions naming an entity no mapped edge ever named, so ",
    "the severance could not be placed on a node)\n",
    "EDGES DEDUPLICATED: edges identical in src, dst, kind and ts were collapsed into one ",
    "keeping every source offset, so `duplicate edges` above was counted before the collapse ",
    "and may exceed the edge count. No record was discarded.\n",
    "note: `events unsupported` counts gaps and damaged groups together, because the model ",
    "has one unsupported-record variant. A gap lost no causal edge; damage did. The split ",
    "is the `gaps` and `damaged` counts on the groups line above.\n",
);

#[test]
fn the_whole_default_auditd_summary_is_pinned_byte_for_byte() {
    let d = dir("whole_default_summary");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Auditd,
        BuildOptions {
            dedupe: true,
            ..Default::default()
        },
    )
    .expect("build");

    assert_eq!(
        summary,
        format!("wrote {}\n{}", out.display(), AUDITD_DEFAULT_SUMMARY_TAIL),
        "on the auditd trace the new line is the only difference from the plain summary"
    );
}

/// The ENRICHED form of the same trace must build the same graph. This is the
/// guard for the regression that let the adapter run four tasks unable to read
/// the format auditd emits by default.
#[test]
fn the_enriched_form_builds_an_identical_graph() {
    let d = dir("enriched");
    let raw = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let enr = aetia_fixtures::auditd_clean_enriched_trace(&d).expect("trace");
    let a = d.join("raw.aetia");
    let b = d.join("enr.aetia");

    build(
        std::slice::from_ref(&raw),
        &a,
        SourceKind::Auditd,
        BuildOptions::default(),
    )
    .expect("build");
    build(
        std::slice::from_ref(&enr),
        &b,
        SourceKind::Auditd,
        BuildOptions::default(),
    )
    .expect("build");

    let ga = aetia_graph::Graph::open(&a).expect("open");
    let gb = aetia_graph::Graph::open(&b).expect("open");
    assert_eq!(ga.counts().nodes, gb.counts().nodes);
    assert_eq!(ga.counts().edges, gb.counts().edges);
}

/// A gap lost no causal edge and damage lost one, but both reach the graph as
/// one unsupported-record variant. The summary must not let a reader take the
/// combined number for damage.
#[test]
fn the_summary_separates_gaps_from_damage() {
    let d = dir("damaged");
    let input = aetia_fixtures::auditd_damaged_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Auditd,
        BuildOptions::default(),
    )
    .expect("build");

    assert!(summary.contains("gaps: 1"), "{summary}");
    assert!(summary.contains("damaged: 2"), "{summary}");
    // The conflated number is `unsupported: N` on the `events seen` line, and
    // 3 is the 1 gap plus the 2 damaged groups above. The literal `events
    // unsupported` occurs only in the explanatory note, so asserting THAT
    // pinned the prose and let the whole graph report vanish from the auditd
    // summary unnoticed.
    assert_eq!(
        line(&summary, "events seen:"),
        "events seen: 3   mapped: 0   dropped: 0   malformed: 0   unsupported: 3",
        "the conflated number is still reported: {summary}"
    );
    assert!(
        summary.contains("`events unsupported` counts gaps and damaged groups together"),
        "and the note that says what it conflates: {summary}"
    );
}

/// The wiring this task exists for, exercised the way a user meets it. Every
/// other test here calls the library `build()` directly with
/// `SourceKind::Auditd`, so `main.rs` could read `--source` and throw it away,
/// or clap could stop accepting the word `auditd`, and all of them would still
/// pass.
#[test]
fn the_binary_builds_an_auditd_trace_through_the_source_flag() {
    let d = dir("binary");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let o = std::process::Command::new(env!("CARGO_BIN_EXE_aetia"))
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .arg("--source")
        .arg("auditd")
        .output()
        .expect("run aetia");
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        o.status.success(),
        "`--source auditd` is a word clap accepts: exit {:?}, stderr {stderr}",
        o.status.code()
    );
    assert!(
        stdout.contains("groups:"),
        "and it reached the auditd arm, not the CADETS one: {stdout}"
    );
    assert!(out.exists(), "a snapshot was written: {stdout}");
}

#[test]
fn the_binary_follows_an_auditd_log_and_marks_the_snapshot_truncated() {
    let d = dir("binary_follow");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let o = std::process::Command::new(env!("CARGO_BIN_EXE_aetia"))
        .args([
            "build",
            "--source",
            "auditd",
            "--follow",
            "--follow-idle",
            "50",
        ])
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .output()
        .expect("run aetia");
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "stderr {stderr}");
    assert!(
        stdout.contains("follow: stopped (idle)"),
        "the follow block is printed: {stdout}"
    );
    let g = aetia_graph::Graph::open(&out).expect("open");
    assert!(g.report().truncated, "a follow is partial by construction");
}

#[test]
fn follow_idle_without_follow_is_a_usage_error_and_a_plain_build_is_not() {
    let d = dir("idle_requires_follow");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let run = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_aetia"))
            .args(["build", "--source", "auditd"])
            .args(extra)
            .arg(&input)
            .arg("-o")
            .arg(d.join("g.aetia"))
            .output()
            .expect("run aetia")
    };
    assert!(!run(&["--follow-idle", "50"]).status.success());
    assert!(
        run(&[]).status.success(),
        "the default must not trip requires"
    );
}

#[test]
fn the_default_source_is_cadets_so_existing_invocations_are_unchanged() {
    assert_eq!(SourceKind::default(), SourceKind::Cadets);
}

/// A schema describes an Avro datum stream, which this reader never sees, so
/// it is refused rather than silently given another meaning. `--limit` is no
/// longer refused beside it: it means a cap on framed lines on both of this
/// adapter's paths.
#[test]
fn schema_is_refused_for_auditd_and_limit_is_not() {
    let d = dir("refused");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let report = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Auditd,
        BuildOptions {
            limit: Some(10),
            ..Default::default()
        },
    )
    .expect("a bounded read of a finished log");
    assert!(
        report.contains("CUT SHORT BY LIMIT: stopped after 10 lines"),
        "the clean trace is longer than ten lines, so the cap cut it:\n{report}"
    );

    let schema = d.join("whatever.avsc");
    let err = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Auditd,
        BuildOptions {
            schema: Some(&schema),
            ..Default::default()
        },
    )
    .expect_err("--schema must be refused");
    assert!(err.to_string().contains("schema"), "{err}");
}

fn aetia(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aetia"))
        .args(args)
        .output()
        .expect("run aetia")
}

/// `aetia build - --source auditd` with `input` written down a real pipe.
fn build_from_pipe(input: &[u8], out: &Path, extra: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_aetia"))
        .args(["build", "-", "--source", "auditd"])
        .args(extra)
        .arg("-o")
        .arg(out)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input)
        .expect("write");
    child.wait_with_output().expect("wait")
}

fn stdout_of_success(o: &Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const TWO_LINES: &[u8] = b"type=SYSCALL msg=audit(1.000:2): arch=c000003e syscall=59\n\
      type=SYSCALL msg=audit(1.000:3): arch=c000003e syscall=59\n";

#[test]
fn a_piped_input_is_refused_for_cadets_and_names_the_alternative() {
    for source in ["cadets", "sysmon"] {
        let out = aetia(&["build", "-", "--source", source, "-o", "x.aetia"]);
        assert!(
            !out.status.success(),
            "a pipe cannot feed a two-pass reader"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--source auditd"),
            "names the adapter that can: {err}"
        );
    }
}

#[test]
fn a_piped_input_beside_another_input_is_refused_for_cadets_and_sysmon() {
    for source in ["cadets", "sysmon"] {
        for inputs in [["-", "other.json"], ["other.json", "-"]] {
            let out = aetia(&[
                "build", inputs[0], inputs[1], "--source", source, "-o", "x.aetia",
            ]);
            assert!(!out.status.success());
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("--source auditd"),
                "the refusal, not a missing file ({source} {inputs:?}): {err}"
            );
        }
    }
}

#[test]
fn a_piped_input_is_refused_together_with_follow() {
    // Under this test's own directory: if the guard regressed, the build
    // would succeed on an empty stdin and write its snapshot.
    let snap = dir("pipe-follow-refused").join("x.aetia");
    let out = aetia(&[
        "build",
        "-",
        "--source",
        "auditd",
        "--follow",
        "-o",
        snap.to_str().expect("utf-8"),
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("pipe"),
        "says why a pipe cannot be followed: {err}"
    );
}

/// The claim the sub-project exists to make, through a real pipe.
#[test]
fn a_build_from_a_pipe_reports_a_complete_read() {
    let d = dir("pipe-complete");
    let trace = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let mut bytes = std::fs::read(trace).expect("read");
    // No trailing newline: the final record must still be framed.
    assert_eq!(bytes.pop(), Some(b'\n'));
    let out = d.join("t.aetia");
    let report = stdout_of_success(&build_from_pipe(&bytes, &out, &[]));
    assert!(
        report.contains("auditd: lines: 12   unparseable: 0   grouped: 12"),
        "every record arrived, the unterminated one included: {report}"
    );
    assert!(
        report.contains("read: complete"),
        "a clean pipe end is complete: {report}"
    );
    assert!(
        report.contains("stream: stopped (eof)"),
        "names the stop: {report}"
    );
    let g = aetia_graph::Graph::open(&out).expect("open");
    assert!(!g.report().truncated, "and the snapshot says so too");
}

/// The report must not contradict itself about a limit a stream stopped on.
#[test]
fn a_piped_build_stopped_by_the_limit_does_not_call_it_unreached() {
    let out = dir("pipe-limit-report").join("t.aetia");
    let done = build_from_pipe(TWO_LINES, &out, &["--limit", "1"]);
    let report = stdout_of_success(&done);
    assert!(
        !report.contains("not reached"),
        "the limit is what stopped it: {report}"
    );
    assert!(
        report.contains("stream: stopped (limit)"),
        "names the stop: {report}"
    );
}

/// The limit was passed and the stream ended first: said rather than left to
/// be inferred from a missing cut-short line.
#[test]
fn a_piped_build_ending_under_the_limit_says_it_was_not_reached() {
    let out = dir("pipe-under-limit").join("t.aetia");
    let report = stdout_of_success(&build_from_pipe(TWO_LINES, &out, &["--limit", "3"]));
    assert!(report.contains("stream: stopped (eof)"), "{report}");
    assert!(report.contains("limit: 3 lines (not reached)"), "{report}");
}

/// A stream's stop is known only after the pass, so only the late hook can
/// put it in the snapshot.
#[test]
fn a_piped_build_stopped_before_eof_is_a_partial_snapshot() {
    let d = dir("pipe-partial");
    // After a record: an input of nothing else is refused.
    let mut unframed = RECORD.as_bytes().to_vec();
    unframed.resize(RECORD.len() + aetia_auditd::MAX_UNFRAMED + 1, b'a');
    let cases: [(&str, &[u8], &[&str]); 2] = [
        ("limit", TWO_LINES, &["--limit", "1"]),
        ("unframed", &unframed, &[]),
    ];
    for (end, input, extra) in cases {
        let out = d.join(format!("{end}.aetia"));
        stdout_of_success(&build_from_pipe(input, &out, extra));
        let g = aetia_graph::Graph::open(&out).expect("open");
        assert!(g.report().truncated, "stopped ({end}) is a partial read");
    }
}

/// Deliberate, and unlike the resident path: a FILE of exactly N lines under
/// `--limit N` is complete, because `open_limited` can count the lines. A
/// stream cannot tell a cap that cut it from one it ended on without reading
/// again, which blocks for as long as a live producer stays quiet.
#[test]
fn a_piped_build_of_exactly_the_limit_is_still_a_partial_snapshot() {
    let out = dir("pipe-exact-limit").join("t.aetia");
    let report = stdout_of_success(&build_from_pipe(TWO_LINES, &out, &["--limit", "2"]));
    let g = aetia_graph::Graph::open(&out).expect("open");
    assert!(g.report().truncated, "the cap was reached: {report}");
    assert!(
        report.contains("stream: stopped (limit) after 2 lines"),
        "{report}"
    );
}

/// The new late hook must change nothing for the paths that compute their
/// flag before the pass. Asserts the snapshot's own flag: the report's
/// cut-short line comes from the reader and would survive losing the flag.
#[test]
fn a_read_build_cut_short_by_the_limit_still_reports_partial() {
    let d = dir("limit-still-partial");
    let log = d.join("audit.log");
    std::fs::write(&log, TWO_LINES).expect("write");
    let out = d.join("t.aetia");
    let got = aetia(&[
        "build",
        log.to_str().expect("utf-8"),
        "--source",
        "auditd",
        "--limit",
        "1",
        "-o",
        out.to_str().expect("utf-8"),
    ]);
    let report = stdout_of_success(&got);
    assert!(report.contains("CUT SHORT BY LIMIT"), "{report}");
    let g = aetia_graph::Graph::open(&out).expect("open");
    assert!(g.report().truncated, "the pre-pass flag still fires");
}

/// A cap that lands inside a group inflates the `damaged` count, and the
/// report now says which case it is.
///
/// The clean trace's third group is a `SYSCALL` at line 3 with its `PATH` at
/// line 4, so `--limit 3` cuts it and `--limit 4` does not. One line apart,
/// the damage appears and disappears -- which is exactly the comparison the
/// flag exists to make possible, and why "a group was open at the stop" could
/// not serve: the last group of a bounded read is ALWAYS still open, cut or
/// not, because the grouper closes a group only when a different serial
/// arrives.
#[test]
fn the_report_says_whether_the_cap_cut_a_group_or_fell_on_a_boundary() {
    let d = dir("cap_group_boundary");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");

    let cut = build(
        std::slice::from_ref(&input),
        &d.join("cut.aetia"),
        SourceKind::Auditd,
        BuildOptions {
            limit: Some(3),
            ..BuildOptions::default()
        },
    )
    .expect("a bounded build still succeeds");
    assert!(
        cut.contains("The cap landed INSIDE a group."),
        "a cap cutting group 3 must say so:\n{cut}"
    );
    assert_eq!(
        line(&cut, "groups:"),
        "groups: 3   mapped: 2   gaps: 0   damaged: 1   reopened serials: 0",
        "the cut group is counted damaged"
    );

    let boundary = build(
        std::slice::from_ref(&input),
        &d.join("boundary.aetia"),
        SourceKind::Auditd,
        BuildOptions {
            limit: Some(4),
            ..BuildOptions::default()
        },
    )
    .expect("a bounded build still succeeds");
    assert!(
        boundary.contains("The cap landed on a group boundary,"),
        "one more line and nothing is cut:\n{boundary}"
    );
    assert_eq!(
        line(&boundary, "groups:"),
        "groups: 3   mapped: 3   gaps: 0   damaged: 0   reopened serials: 0",
        "the same three groups, now none damaged"
    );

    // The damage at limit 3 was the cap's doing and nothing else: read whole,
    // this trace damages no group at all.
    let whole = build(
        std::slice::from_ref(&input),
        &d.join("whole.aetia"),
        SourceKind::Auditd,
        BuildOptions::default(),
    )
    .expect("the unbounded build succeeds");
    assert_eq!(
        line(&whole, "groups:"),
        "groups: 7   mapped: 7   gaps: 0   damaged: 0   reopened serials: 0",
    );
}

/// The same log as a file, down a pipe and followed.
#[test]
fn a_log_two_machines_share_builds_two_graphs_in_one_however_it_is_read() {
    let d = dir("machines");
    let plain = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let both = aetia_fixtures::auditd_on_machines(&plain, &["web1", "web2"]).expect("trace");
    let path = |name: &str| d.join(name).to_str().expect("utf-8").to_string();
    let (alone, read) = (path("alone.aetia"), path("read.aetia"));
    let (piped, followed) = (path("piped.aetia"), path("followed.aetia"));
    let args = ["build", "--source", "auditd", "-o"];
    let run = |out: &str, input: &Path, more: &[&str]| {
        let input = [input.to_str().expect("utf-8")];
        stdout_of_success(&aetia(&[&args[..], &[out], &input, more].concat()))
    };
    run(&alone, &plain, &[]);
    let summary = run(&read, &both, &[]);
    run(&followed, &both, &["--follow", "--follow-idle", "50"]);
    let bytes = std::fs::read(&both).expect("read");
    stdout_of_success(&build_from_pipe(&bytes, Path::new(&piped), &[]));

    assert_eq!(
        line(&summary, "groups:"),
        "groups: 14   mapped: 14   gaps: 0   damaged: 0   reopened serials: 0"
    );
    let open = |p: &str| aetia_graph::Graph::open(Path::new(p)).expect("open");
    let one = open(&alone).counts();
    assert!(open(&alone).report().hosts.is_empty());
    for p in [&read, &piped, &followed] {
        let g = open(p);
        assert_eq!(g.counts().nodes, 2 * one.nodes, "{p}");
        assert_eq!(g.counts().edges, 2 * one.edges, "{p}");
        let hosts = g.report().hosts.iter().map(|h| (h.name.as_str(), h.nodes));
        let each = one.nodes;
        assert!(hosts.eq([("web1", each), ("web2", each)]), "{p}");
    }
}

/// Builds `bytes` from a file, down a pipe and by following a file, each time
/// over a sound snapshot. Gives what was printed on refusal, or `None` for a
/// build that succeeded, once all three agree and a refusal is seen to have
/// left the old snapshot alone.
fn build_every_way(name: &str, bytes: &[u8], strict: bool) -> Option<String> {
    let d = dir(name);
    let (log, out) = (d.join("audit.log"), d.join("g.aetia"));
    let sound = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    std::fs::write(&log, bytes).expect("write");
    let args = |input: &Path, more: &[&str]| {
        let paths = [input, &out].map(|p| p.to_str().expect("utf-8"));
        let strict = if strict { &["--strict"][..] } else { &[] };
        aetia(
            &[
                &["build", "--source", "auditd", paths[0], "-o", paths[1]],
                more,
                strict,
            ]
            .concat(),
        )
    };
    let mut answers = [0, 1, 2].map(|way| {
        stdout_of_success(&args(&sound, &[]));
        let before = std::fs::read(&out).expect("a sound snapshot");
        let o = match way {
            0 => args(&log, &[]),
            1 => build_from_pipe(bytes, &out, if strict { &["--strict"] } else { &[] }),
            _ => args(&log, &["--follow", "--follow-idle", "50"]),
        };
        let after = std::fs::read(&out).expect("a snapshot");
        if o.status.success() {
            assert_ne!(after, before, "way {way} wrote nothing");
            return None;
        }
        assert_eq!(o.status.code(), Some(1), "way {way}");
        assert!(after == before, "way {way} was refused and wrote");
        Some(String::from_utf8(o.stderr).expect("utf-8"))
    });
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    answers[0].take()
}

const RECORD: &str = "type=SYSCALL msg=audit(1.000:2): arch=c000003e syscall=59\n";

/// Such a build wrote an empty graph and exited 0.
#[test]
fn a_file_that_is_no_audit_log_is_refused_and_the_old_snapshot_kept() {
    let relayed = format!("Dec 28 10:00:00 web1 audispd: {RECORD}").repeat(3);
    for strict in [false, true] {
        let why = build_every_way("no_log", relayed.as_bytes(), strict).expect("refused");
        assert!(why.contains("none of the 3 lines read"), "{why}");
        assert!(why.contains("`type=`") && why.contains("`node="), "{why}");
        assert!(why.contains("syslog"), "{why}");
    }
}

#[test]
fn a_log_with_one_bad_line_is_refused_under_strict_alone() {
    let log = format!("{RECORD}not a record\n");
    assert_eq!(build_every_way("one_bad", log.as_bytes(), false), None);
    let why = build_every_way("one_bad", log.as_bytes(), true).expect("refused");
    assert!(why.contains("strict: unparseable = 1 while"), "{why}");
    assert_eq!(build_every_way("no_bad", RECORD.as_bytes(), true), None);
}

/// Nothing in it is wrong: a log that has just been rotated is empty.
#[test]
fn an_empty_log_is_an_empty_graph() {
    for strict in [false, true] {
        assert_eq!(build_every_way("empty", b"", strict), None);
    }
}

/// It is read as one line that never ends, which is no line read.
#[test]
fn a_binary_file_down_a_pipe_or_followed_is_refused() {
    let d = dir("binary_input");
    let (input, out) = (d.join("input"), d.join("g.aetia"));
    let bytes = vec![0u8; aetia_auditd::MAX_UNFRAMED + 2];
    std::fs::write(&input, &bytes).expect("write");
    let [i, o] = [&input, &out].map(|p| p.to_str().expect("utf-8"));
    let follow = ["build", "--source", "auditd", i, "-o", o, "--follow"];
    for answer in [build_from_pipe(&bytes, &out, &[]), aetia(&follow)] {
        let why = String::from_utf8_lossy(&answer.stderr);
        assert_eq!(answer.status.code(), Some(1), "{why}");
        assert!(why.contains("no line end"), "{why}");
        assert!(!out.exists());
    }
}
