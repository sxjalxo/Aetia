use aetia_cli::{build, BuildOptions, SourceKind};
use aetia_graph::Graph;
use apache_avro::types::Value;

use aetia_fixtures::{cdm_schema as schema, cdm_uuid as uuid, datum};

/// The test's directory, created if missing. Fixture helpers call `fresh`
/// first, so no test ever sees a file left by an earlier run.
fn dir(test: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-cli-build").join(test);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn fresh(test: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-cli-build").join(test);
    let _ = std::fs::remove_dir_all(&d);
    dir(test)
}

/// The one line of a summary starting with `prefix`, whole.
fn line<'a>(summary: &'a str, prefix: &str) -> &'a str {
    summary
        .lines()
        .find(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("no line starting {prefix:?} in:\n{summary}"))
}

const PASS_ONE: &str = "pass one:";
const EVENTS: &str = "events seen:";

/// The spec's worked example, as CDM records.
fn wget_records() -> Vec<Value> {
    vec![
        datum(
            "NetFlowObject",
            vec![
                ("uuid", uuid(1)),
                ("localAddress", Value::String("10.0.0.5".into())),
                ("localPort", Value::Long(44321)),
                ("remoteAddress", Value::String("81.49.200.166".into())),
                ("remotePort", Value::Long(80)),
            ],
        ),
        datum(
            "Subject",
            vec![
                ("uuid", uuid(2)),
                ("type", Value::String("SUBJECT_PROCESS".into())),
                ("cid", Value::Long(4721)),
                ("startTimestampNanos", Value::Long(100)),
            ],
        ),
        datum(
            "Subject",
            vec![
                ("uuid", uuid(3)),
                ("type", Value::String("SUBJECT_PROCESS".into())),
                ("cid", Value::Long(4991)),
                ("startTimestampNanos", Value::Long(200)),
            ],
        ),
        datum("FileObject", vec![("uuid", uuid(4))]),
        datum(
            "Event",
            vec![
                ("uuid", uuid(90)),
                ("type", Value::String("EVENT_RECVFROM".into())),
                ("subject", uuid(2)),
                ("predicateObject", uuid(1)),
                ("timestampNanos", Value::Long(1000)),
            ],
        ),
        datum(
            "Event",
            vec![
                ("uuid", uuid(91)),
                ("type", Value::String("EVENT_FORK".into())),
                ("subject", uuid(2)),
                ("predicateObject", uuid(3)),
                ("timestampNanos", Value::Long(2000)),
            ],
        ),
        datum(
            "Event",
            vec![
                ("uuid", uuid(92)),
                ("type", Value::String("EVENT_WRITE".into())),
                ("subject", uuid(3)),
                ("predicateObject", uuid(4)),
                ("predicateObjectPath", Value::String("/tmp/vUgefal".into())),
                ("timestampNanos", Value::Long(3000)),
            ],
        ),
    ]
}

fn wget_drop_trace(test: &str) -> std::path::PathBuf {
    let records = wget_records();
    let path = fresh(test).join("wget-drop.bin");
    aetia_cadets::write_ocf(&path, &records, &schema()).expect("write");
    path
}

#[test]
fn a_trace_builds_into_a_queryable_snapshot() {
    let input = wget_drop_trace("a_trace_builds_into_a_queryable_snapshot");
    let out = dir("a_trace_builds_into_a_queryable_snapshot").join("wget-drop.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");

    assert!(summary.contains("nodes: 4"), "{summary}");
    assert!(summary.contains("edges: 3"), "{summary}");

    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().nodes, 4);
    assert_eq!(g.counts().edges, 3);
    assert_eq!(g.report().source_name, "cadets");
    assert_eq!(
        g.nodes_by_path("/tmp/vUgefal").len(),
        1,
        "path came from the event"
    );
    assert_eq!(g.nodes_by_pid(4991).len(), 1);
}

#[test]
fn the_summary_reports_every_drop_counter() {
    let input = wget_drop_trace("the_summary_reports_every_drop_counter");
    let out = input.with_file_name("counters.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    assert_eq!(
        line(&s, PASS_ONE),
        "pass one: records: 7   entities: 4   unsupported: 0   malformed: 0   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&s, EVENTS),
        "events seen: 3   mapped: 3   dropped: 0   malformed: 0   unsupported: 0"
    );
}

/// Every byte of a CADETS build summary, in the manner of the golden files.
///
/// The sixteen `line()` probes above locate a line by its prefix and are
/// therefore order-blind, and not one of the ten files under `tests/golden/`
/// holds a single byte of a build summary. So a pure reordering of the summary
/// — moving the graph report above the `pass one` line, the exact change the
/// two-function split was written to make impossible — passed the whole suite,
/// and so did a change to the inner spacing of `nodes: {}   edges: {}`. This
/// holds all three: which lines appear, in what order, and the spacing inside
/// them.
///
/// The input exercises the interesting lines: unsupported entity records of
/// two kinds, an unsupported event, and a complete read. The prefix probes are
/// left in place beside it — they are weaker, not wrong, and their per-line
/// failure messages are what makes a counter regression readable.
const CADETS_SUMMARY_TAIL: &str = concat!(
    "nodes: 4   edges: 3\n",
    "node kinds: Process 2   File 1   NetworkEndpoint 1\n",
    "edge kinds: Spawn 1   Write 1   Recv 1\n",
    "pass one: records: 10   entities: 4   unsupported: 2   malformed: 0   duplicates: 0   ",
    "kind conflicts: 0\n",
    "attributes: every present value was usable (0 dropped)\n",
    "events seen: 4   mapped: 3   dropped: 0   malformed: 0   unsupported: 1\n",
    "attribute conflicts: 0   kind collisions: 0   duplicate edges: 0\n",
    "severed nodes: 0 (inbound 0, outbound 0; a node both ways is counted once here and in ",
    "each direction)\n",
    "unattributable drops: 0 (attributions naming an entity no mapped edge ever named, so ",
    "the severance could not be placed on a node)\n",
    // One of this trace's two unsupported events named nothing, so the zero
    // two lines up speaks for the other drops and not for that one.
    "drops naming nothing: 1 (of the 0 dropped and 1 unsupported above, not of the line ",
    "before this one). The adapter reported no attribution for these, so the severance ",
    "figures describe the remaining drops only and cannot speak for these however much the ",
    "input lost. Where every drop is of this kind the severance figures are a fact about ",
    "the adapter and not about the input. Distinct from `unattributable drops`, where an ",
    "attribution WAS given and could not be placed.\n",
    "note: `pass one` and `events seen` are two passes over the same input, not independent ",
    "totals: a record whose envelope is damaged is counted malformed by both, so one damaged ",
    "record can appear as `malformed: 1` on each line. `events seen` counts CDM `Event` ",
    "records plus the records pass two could not identify, not every record in the trace.\n",
    "  unsupported entity records: 1 x MemoryObject\n",
    "  unsupported entity records: 1 x SrcSinkObject\n",
    "  unsupported events: 1 x EVENT_OPEN on File\n",
    "read: complete\n",
);

/// The trace both whole-summary pins build: the wget trace plus two entity
/// kinds the adapter does not map and one `EVENT_OPEN` it does not map.
fn whole_summary_input(test: &str) -> std::path::PathBuf {
    let mut records = wget_records();
    records.push(datum("SrcSinkObject", vec![("uuid", uuid(5))]));
    records.push(datum("MemoryObject", vec![("uuid", uuid(6))]));
    records.push(datum(
        "Event",
        vec![
            ("uuid", uuid(93)),
            ("type", Value::String("EVENT_OPEN".into())),
            ("subject", uuid(2)),
            ("predicateObject", uuid(4)),
            ("timestampNanos", Value::Long(4000)),
        ],
    ));
    let input = fresh(test).join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    input
}

#[test]
fn the_whole_cadets_summary_is_pinned_byte_for_byte() {
    let input = whole_summary_input("the_whole_cadets_summary_is_pinned_byte_for_byte");
    let out = input.with_file_name("o.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");

    assert_eq!(
        s,
        format!("wrote {}\n{}", out.display(), CADETS_SUMMARY_TAIL),
        "the CADETS summary is byte-for-byte what it was"
    );
}

/// What a bare `aetia build` prints for the same trace: the plain summary with
/// the `EDGES DEDUPLICATED` line inserted after the graph report's
/// `unattributable drops` line and before the `note:` that explains `pass one`.
/// Pinned whole for the reason the plain one is: placement is part of the
/// contract, and the `contains` probes cannot see it.
const CADETS_DEFAULT_SUMMARY_TAIL: &str = concat!(
    "nodes: 4   edges: 3\n",
    "node kinds: Process 2   File 1   NetworkEndpoint 1\n",
    "edge kinds: Spawn 1   Write 1   Recv 1\n",
    "pass one: records: 10   entities: 4   unsupported: 2   malformed: 0   duplicates: 0   ",
    "kind conflicts: 0\n",
    "attributes: every present value was usable (0 dropped)\n",
    "events seen: 4   mapped: 3   dropped: 0   malformed: 0   unsupported: 1\n",
    "attribute conflicts: 0   kind collisions: 0   duplicate edges: 0\n",
    "severed nodes: 0 (inbound 0, outbound 0; a node both ways is counted once here and in ",
    "each direction)\n",
    "unattributable drops: 0 (attributions naming an entity no mapped edge ever named, so ",
    "the severance could not be placed on a node)\n",
    // One of this trace's two unsupported events named nothing, so the zero
    // two lines up speaks for the other drops and not for that one.
    "drops naming nothing: 1 (of the 0 dropped and 1 unsupported above, not of the line ",
    "before this one). The adapter reported no attribution for these, so the severance ",
    "figures describe the remaining drops only and cannot speak for these however much the ",
    "input lost. Where every drop is of this kind the severance figures are a fact about ",
    "the adapter and not about the input. Distinct from `unattributable drops`, where an ",
    "attribution WAS given and could not be placed.\n",
    "EDGES DEDUPLICATED: edges identical in src, dst, kind and ts were collapsed into one ",
    "keeping every source offset, so `duplicate edges` above was counted before the collapse ",
    "and may exceed the edge count. No record was discarded.\n",
    "note: `pass one` and `events seen` are two passes over the same input, not independent ",
    "totals: a record whose envelope is damaged is counted malformed by both, so one damaged ",
    "record can appear as `malformed: 1` on each line. `events seen` counts CDM `Event` ",
    "records plus the records pass two could not identify, not every record in the trace.\n",
    "  unsupported entity records: 1 x MemoryObject\n",
    "  unsupported entity records: 1 x SrcSinkObject\n",
    "  unsupported events: 1 x EVENT_OPEN on File\n",
    "read: complete\n",
);

#[test]
fn the_whole_default_cadets_summary_is_pinned_byte_for_byte() {
    let input = whole_summary_input("the_whole_default_cadets_summary_is_pinned_byte_for_byte");
    let out = input.with_file_name("o.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            dedupe: true,
            ..Default::default()
        },
    )
    .expect("build");

    assert_eq!(
        s,
        format!("wrote {}\n{}", out.display(), CADETS_DEFAULT_SUMMARY_TAIL),
        "the default build's summary is byte-for-byte what a person sees"
    );
}

/// Two entities and an `EVENT_OPEN`, which this adapter does not map.
fn unsupported_trace(test: &str) -> std::path::PathBuf {
    let records = vec![
        datum(
            "Subject",
            vec![
                ("uuid", uuid(1)),
                ("type", Value::String("SUBJECT_PROCESS".into())),
                ("cid", Value::Long(1)),
                ("startTimestampNanos", Value::Long(1)),
            ],
        ),
        datum("FileObject", vec![("uuid", uuid(2))]),
        datum(
            "Event",
            vec![
                ("uuid", uuid(90)),
                ("type", Value::String("EVENT_OPEN".into())),
                ("subject", uuid(1)),
                ("predicateObject", uuid(2)),
                ("timestampNanos", Value::Long(10)),
            ],
        ),
    ];
    let input = fresh(test).join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    input
}

#[test]
fn unsupported_records_are_counted_rather_than_failing_the_build() {
    let input = unsupported_trace("unsupported_records_are_counted_rather_than_failing_the_build");
    let out = input.with_file_name("o.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build succeeds");
    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().edges, 0);
    assert_eq!(g.report().events_unsupported, 1, "{summary}");
    assert_eq!(g.report().events_mapped, 0, "{summary}");
}

#[test]
fn the_summary_names_why_events_were_unsupported() {
    let input = unsupported_trace("the_summary_names_why_events_were_unsupported");
    let out = input.with_file_name("o.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    assert_eq!(
        line(&s, PASS_ONE),
        "pass one: records: 3   entities: 2   unsupported: 0   malformed: 0   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&s, EVENTS),
        "events seen: 1   mapped: 0   dropped: 0   malformed: 0   unsupported: 1"
    );
    assert!(s.contains("unsupported events: 1 x EVENT_OPEN"), "{s}");
}

#[test]
fn pass_one_unsupported_records_are_counted_and_named_by_type() {
    let test = "pass_one_unsupported_records_are_counted_and_named_by_type";
    let records = vec![
        datum("FileObject", vec![("uuid", uuid(1))]),
        datum("SrcSinkObject", vec![("uuid", uuid(2))]),
        datum("SrcSinkObject", vec![("uuid", uuid(3))]),
        datum("MemoryObject", vec![("uuid", uuid(4))]),
    ];
    let input = fresh(test).join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    let out = input.with_file_name("o.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .expect("unsupported is never fatal");
    assert_eq!(
        line(&s, PASS_ONE),
        "pass one: records: 4   entities: 1   unsupported: 3   malformed: 0   \
         duplicates: 0   kind conflicts: 0"
    );
    assert!(
        s.contains("unsupported entity records: 2 x SrcSinkObject"),
        "{s}"
    );
    assert!(
        s.contains("unsupported entity records: 1 x MemoryObject"),
        "{s}"
    );
}

#[test]
fn the_summary_separates_gaps_from_damage_in_the_pass_one_breakdown() {
    let test = "the_summary_separates_gaps_from_damage_in_the_pass_one_breakdown";
    let records = vec![
        datum("FileObject", vec![("uuid", uuid(1))]),
        datum("TimeMarker", vec![]),
        datum(
            "Subject",
            vec![
                ("uuid", uuid(2)),
                ("type", Value::String("SUBJECT_THREAD".into())),
            ],
        ),
        datum("FileObject", vec![]),
    ];
    let input = fresh(test).join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    let s = build(
        std::slice::from_ref(&input),
        &input.with_file_name("o.aetia"),
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    assert_eq!(
        line(&s, PASS_ONE),
        "pass one: records: 4   entities: 1   unsupported: 3   malformed: 0   duplicates: 0   kind conflicts: 0"
    );
    for want in [
        "unsupported entity records: 1 x TimeMarker",
        "unsupported entity records: 1 x Subject of type SUBJECT_THREAD",
        "unsupported entity records: 1 x FileObject with an undecodable uuid",
    ] {
        assert!(
            s.contains(want),
            "{want} missing from:
{s}"
        );
    }
    assert!(!s.contains("TimeMarker with"), "{s}");
}

#[test]
fn strict_mode_does_not_fail_on_unsupported_records() {
    let input = unsupported_trace("strict_mode_does_not_fail_on_unsupported_records");
    let out = input.with_file_name("o.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .expect("unsupported is counted, not fatal");
    assert!(line(&s, EVENTS).ends_with("unsupported: 1"), "{s}");
    assert!(out.exists());
}

/// An empty map is not a single datum branch, so pass one counts it malformed
/// without ending the read.
fn with_malformed_tail(test: &str) -> std::path::PathBuf {
    let mut records = wget_records();
    records.push(Value::Map(Default::default()));
    let input = fresh(test).join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    input
}

#[test]
fn strict_mode_fails_on_a_malformed_record_and_names_it() {
    let test = "strict_mode_fails_on_a_malformed_record_and_names_it";
    let input = with_malformed_tail(test);
    let out = input.with_file_name("o.aetia");
    let err = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
    assert!(err.to_string().contains("malformed = 1"), "{err}");
    assert!(
        !out.exists(),
        "a strict failure must not leave a snapshot behind"
    );

    let lenient = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("lenient still builds");
    assert_eq!(
        line(&lenient, PASS_ONE),
        "pass one: records: 8   entities: 4   unsupported: 0   malformed: 1   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&lenient, EVENTS),
        "events seen: 4   mapped: 3   dropped: 0   malformed: 1   unsupported: 0"
    );
}

fn file(u: u8) -> Value {
    datum("FileObject", vec![("uuid", uuid(u))])
}

/// The wget trace, then a process claiming the uuid of its file (uuid 4), so
/// a limit of 1 cuts the run before the defect matters to the bounded graph.
fn kind_conflict_trace(test: &str) -> std::path::PathBuf {
    let proc = datum(
        "Subject",
        vec![
            ("uuid", uuid(4)),
            ("type", Value::String("SUBJECT_PROCESS".into())),
            ("cid", Value::Long(1)),
            ("startTimestampNanos", Value::Long(1)),
        ],
    );
    let mut records = wget_records();
    records.push(proc);
    let path = fresh(test).join("conflict.bin");
    aetia_cadets::write_ocf(&path, &records, &schema()).expect("write");
    path
}

#[test]
fn strict_mode_does_not_fail_on_a_duplicate() {
    let test = "strict_mode_does_not_fail_on_a_duplicate";
    let dup = fresh(test).join("dup.bin");
    aetia_cadets::write_ocf(&dup, &[file(1), file(1)], &schema()).expect("write");
    let s = build(
        std::slice::from_ref(&dup),
        &dup.with_file_name("o.aetia"),
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .expect("fine");
    assert_eq!(
        line(&s, PASS_ONE),
        "pass one: records: 2   entities: 1   unsupported: 0   malformed: 0   \
         duplicates: 1   kind conflicts: 0"
    );
}

#[test]
fn strict_mode_fails_on_a_kind_conflict() {
    let input = kind_conflict_trace("strict_mode_fails_on_a_kind_conflict");
    let err = build(
        std::slice::from_ref(&input),
        &input.with_file_name("o.aetia"),
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("kind_conflicts = 1"), "{err}");
}

#[test]
fn a_limit_bounds_what_strict_judges_for_a_kind_conflict() {
    let input = kind_conflict_trace("a_limit_bounds_what_strict_judges_for_a_kind_conflict");
    let out = input.with_file_name("o.aetia");
    // The conflicting record is the 8th; both passes stop before it at 1...
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            limit: Some(1),
            ..Default::default()
        },
    )
    .expect("conflict is beyond the limit");
    assert!(s.contains("CUT SHORT BY LIMIT"), "{s}");
    // ...and at 8 it is read, so strict sees it.
    let err = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            limit: Some(8),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("kind_conflicts = 1"), "{err}");
}

#[test]
fn a_limit_bounds_what_strict_judges_for_a_malformed_record() {
    let test = "a_limit_bounds_what_strict_judges_for_a_malformed_record";
    let input = with_malformed_tail(test);
    let out = input.with_file_name("o.aetia");
    // The malformed record is the 8th and last.
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            limit: Some(1),
            ..Default::default()
        },
    )
    .expect("malformed is beyond the limit");
    assert!(s.contains("CUT SHORT BY LIMIT"), "{s}");

    std::fs::remove_file(&out).expect("the bounded run wrote a snapshot");
    let err = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            limit: Some(8),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("malformed = 1"), "{err}");
    assert!(!out.exists());
}

#[test]
fn a_limit_stops_both_passes_and_is_recorded() {
    let test = "a_limit_stops_both_passes_and_is_recorded";
    let input = wget_drop_trace(test);
    let out = input.with_file_name("limited.aetia");
    // Four entities and the first event.
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(5),
            ..Default::default()
        },
    )
    .expect("build");

    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().edges, 1);
    assert_eq!(g.report().limit_applied, Some(5));
    assert!(
        s.contains(
            "CUT SHORT BY LIMIT: stopped after 5 source records; both passes read only \
             those, so counts describe the bounded run, not the whole trace. The entity \
             set is bounded too: an event whose subject or object is defined after record \
             5 counts as \"never defined\", which is expected here and is not evidence \
             of a damaged input."
        ),
        "{s}"
    );
    // Pass one stopped at the limit too, rather than reading the whole trace.
    assert_eq!(
        line(&s, PASS_ONE),
        "pass one: records: 5   entities: 4   unsupported: 0   malformed: 0   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&s, EVENTS),
        "events seen: 1   mapped: 1   dropped: 0   malformed: 0   unsupported: 0"
    );
}

#[test]
fn a_limit_makes_a_later_definition_unresolved_and_says_so() {
    let test = "a_limit_makes_a_later_definition_unresolved_and_says_so";
    let proc = |n: u8, pid: i64| {
        datum(
            "Subject",
            vec![
                ("uuid", uuid(n)),
                ("type", Value::String("SUBJECT_PROCESS".into())),
                ("cid", Value::Long(pid)),
                ("startTimestampNanos", Value::Long(1)),
            ],
        )
    };
    let fork = datum(
        "Event",
        vec![
            ("uuid", uuid(90)),
            ("type", Value::String("EVENT_FORK".into())),
            ("subject", uuid(2)),
            ("predicateObject", uuid(3)),
            ("timestampNanos", Value::Long(1000)),
        ],
    );
    // The child is defined after the fork that names it.
    let input = fresh(test).join("late.bin");
    aetia_cadets::write_ocf(&input, &[proc(2, 1), fork, proc(3, 2)], &schema()).expect("write");
    let out = input.with_file_name("o.aetia");

    let whole = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    assert!(whole.contains("mapped: 1"), "{whole}");

    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(2),
            ..Default::default()
        },
    )
    .expect("bounded");
    assert!(
        s.contains("unsupported events: 1 x EVENT_FORK whose object was never defined"),
        "{s}"
    );
    assert!(s.contains("CUT SHORT BY LIMIT"), "{s}");
    assert!(s.contains("not evidence of a damaged input"), "{s}");
}

#[test]
fn a_limit_that_is_not_reached_says_so() {
    let input = wget_drop_trace("a_limit_that_is_not_reached_says_so");
    let out = input.with_file_name("o.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(50),
            ..Default::default()
        },
    )
    .expect("build");
    assert!(s.contains("limit: 50 source records (not reached)"), "{s}");
    assert!(!s.contains("CUT SHORT"), "{s}");

    // A limit equal to the file's length leaves nothing unread.
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(7),
            ..Default::default()
        },
    )
    .expect("build");
    assert!(s.contains("limit: 7 source records (not reached)"), "{s}");
}

#[test]
fn a_missing_input_file_is_an_error_not_a_panic() {
    let out = fresh("a_missing_input_file_is_an_error_not_a_panic").join("never.aetia");
    let err = build(
        &[std::path::PathBuf::from("no-such.bin")],
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
    assert!(!out.exists());
}

/// A raw datum stream (no container), cut one byte short: the last record,
/// an event, fails to decode, but the four entities and two events before it
/// are salvaged.
fn truncated_trace(test: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let d = fresh(test);
    let schema = schema();
    let mut bytes = Vec::new();
    for r in wget_records() {
        bytes.extend(
            apache_avro::writer::datum::GenericDatumWriter::builder(&schema)
                .build()
                .and_then(|w| w.write_value_to_vec(r))
                .expect("encode"),
        );
    }
    bytes.pop();
    let (input, schema_path) = (d.join("raw.bin"), d.join("schema.avsc"));
    std::fs::write(&input, bytes).expect("write");
    std::fs::write(&schema_path, schema.canonical_form()).expect("schema");
    (input, schema_path)
}

#[test]
fn a_truncated_read_is_stated_plainly_and_still_builds_the_salvaged_graph() {
    let test = "a_truncated_read_is_stated_plainly_and_still_builds_the_salvaged_graph";
    let (input, schema_path) = truncated_trace(test);
    let out = input.with_file_name("o.aetia");
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            schema: Some(&schema_path),
            ..Default::default()
        },
    )
    .expect("lenient build writes");
    assert!(s.contains("READ TRUNCATED"), "{s}");
    assert!(
        s.contains("nothing after it, in that input or any later one, was read"),
        "{s}"
    );
    assert!(!s.contains("read: complete"), "{s}");
    assert_eq!(
        line(&s, PASS_ONE),
        "pass one: records: 7   entities: 4   unsupported: 0   malformed: 1   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&s, EVENTS),
        "events seen: 3   mapped: 2   dropped: 0   malformed: 1   unsupported: 0"
    );

    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().edges, 2, "the two intact events");
    assert_eq!(g.counts().nodes, 3);
    assert_eq!(g.nodes_by_pid(4721).len(), 1);
    assert_eq!(
        g.nodes_by_path("/tmp/vUgefal").len(),
        0,
        "the cut event is absent"
    );

    let strict_out = input.with_file_name("strict.aetia");
    let err = build(
        std::slice::from_ref(&input),
        &strict_out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            schema: Some(&schema_path),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
    assert!(err.to_string().contains("truncated = 1"), "{err}");
    assert!(!strict_out.exists());
}

#[test]
fn a_limit_that_reaches_a_truncation_does_not_hide_it() {
    let (input, schema_path) =
        truncated_trace("a_limit_that_reaches_a_truncation_does_not_hide_it");
    let out = input.with_file_name("o.aetia");
    let err = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            limit: Some(10),
            schema: Some(&schema_path),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("truncated = 1"), "{err}");
    assert!(!out.exists());
}

fn aetia() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_aetia"))
}

#[test]
fn the_binary_builds_and_prints_the_summary() {
    let test = "the_binary_builds_and_prints_the_summary";
    let input = wget_drop_trace(test);
    let out = input.with_file_name("o.aetia");
    let run = aetia()
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .output()
        .expect("runs");
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("nodes: 4") && stdout.contains("edges: 3"),
        "{stdout}"
    );
    assert!(stdout.contains("read: complete"), "{stdout}");
    assert!(out.exists());
}

#[test]
fn the_binary_exits_one_on_strict_failure_and_clap_rejects_an_unknown_source() {
    let test = "the_binary_exits_one_on_strict_failure_and_clap_rejects_an_unknown_source";
    let input = with_malformed_tail(test);
    let out = input.with_file_name("o.aetia");
    let strict = aetia()
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .arg("--strict")
        .output()
        .expect("runs");
    assert_eq!(strict.status.code(), Some(1), "{strict:?}");
    assert!(!out.exists());
    let bad = aetia()
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .args(["--source", "nope"])
        .output()
        .expect("runs");
    // §7: 2 means "selector matched nothing". A usage error is an error, so a
    // bad flag value is 1 — see `clap_exit` in `main.rs` and the three cases
    // in `tests/binary.rs`.
    assert_eq!(bad.status.code(), Some(1), "clap usage error: {bad:?}");
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid value"));
}

#[test]
fn a_truncated_build_marks_the_snapshot_partial() {
    let test = "a_truncated_build_marks_the_snapshot_partial";
    let (input, schema_path) = truncated_trace(test);
    let out = input.with_file_name("o.aetia");
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            schema: Some(&schema_path),
            ..Default::default()
        },
    )
    .expect("lenient build writes");

    let g = Graph::open(&out).expect("open");
    assert!(
        g.report().truncated,
        "the snapshot must outlive the summary that said READ TRUNCATED"
    );
}

/// The same raw stream as `truncated_trace`, with the `EVENT_RECVFROM` record
/// repeated *before* the cut, so the salvaged prefix holds one exact duplicate
/// pair.
///
/// The duplicate has to be inside the prefix. A truncated read stops the whole
/// ingest — "nothing after it, in that input or any later one, was read" — so
/// the doubled-input device the other deduplication tests use would never
/// reach the second copy.
fn truncated_trace_with_a_repeated_event(test: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let d = fresh(test);
    let schema = schema();
    let mut records = wget_records();
    // Index 4 is EVENT_RECVFROM at ts 1000. The clone is identical in all four
    // of src, dst, kind and ts, and takes its own ordinal.
    let duplicate = records[4].clone();
    records.insert(5, duplicate);
    let mut bytes = Vec::new();
    for r in records {
        bytes.extend(
            apache_avro::writer::datum::GenericDatumWriter::builder(&schema)
                .build()
                .and_then(|w| w.write_value_to_vec(r))
                .expect("encode"),
        );
    }
    bytes.pop();
    let (input, schema_path) = (d.join("raw.bin"), d.join("schema.avsc"));
    std::fs::write(&input, bytes).expect("write");
    std::fs::write(&schema_path, schema.canonical_form()).expect("schema");
    (input, schema_path)
}

/// Two facts about one build, set in the same place in `ingest_and_write`, and
/// neither may erase the other: a partial read and a collapse are recorded
/// together, and the collapse still discards nothing from what was salvaged.
#[test]
fn a_truncated_read_and_a_collapse_are_both_recorded() {
    let test = "a_truncated_read_and_a_collapse_are_both_recorded";
    let (input, schema_path) = truncated_trace_with_a_repeated_event(test);
    let dir = input.parent().expect("dir").to_path_buf();
    let run = |out: &str, dedupe: bool| {
        let summary = build(
            std::slice::from_ref(&input),
            &dir.join(out),
            SourceKind::Cadets,
            BuildOptions {
                schema: Some(&schema_path),
                dedupe,
                ..Default::default()
            },
        )
        .expect("lenient build writes");
        (summary, Graph::open(&dir.join(out)).expect("open"))
    };

    let (plain_summary, plain) = run("plain.aetia", false);
    let (dd_summary, dd) = run("dedup.aetia", true);

    // Every offset in the graph, sorted. Neither fact may discard one.
    let offsets = |g: &Graph| {
        let mut v: Vec<u64> = (0..g.counts().edges as u32)
            .flat_map(|i| g.edge(aetia_model::EdgeId(i)).source_offsets().to_vec())
            .collect();
        v.sort_unstable();
        v
    };

    // Both facts reach the summary, and both outlive it inside the snapshot.
    assert!(plain_summary.contains("READ TRUNCATED"), "{plain_summary}");
    assert!(dd_summary.contains("READ TRUNCATED"), "{dd_summary}");
    assert!(dd_summary.contains("EDGES DEDUPLICATED"), "{dd_summary}");
    assert!(
        plain.report().truncated && !plain.report().deduped,
        "the plain build is partial and not collapsed"
    );
    assert!(
        dd.report().truncated && dd.report().deduped,
        "a collapse must not overwrite the record of a partial read"
    );

    // The collapse is real on the salvaged prefix rather than a no-op: the
    // repeated RECVFROM becomes one edge of two offsets, beside the intact FORK.
    assert_eq!(
        plain.counts().edges,
        3,
        "two RECVFROM and one FORK survive the cut"
    );
    assert_eq!(dd.counts().edges, 2, "the identical pair collapses");
    assert_eq!(plain.counts().nodes, dd.counts().nodes, "node count");
    assert_eq!(
        offsets(&plain),
        offsets(&dd),
        "every salvaged record stays reachable"
    );
    let mut sizes: Vec<usize> = (0..dd.counts().edges as u32)
        .map(|i| dd.edge(aetia_model::EdgeId(i)).source_offsets().len())
        .collect();
    sizes.sort_unstable();
    assert_eq!(sizes, vec![1, 2], "one collapsed pair beside one single");
}

#[test]
fn a_bounded_build_is_not_marked_truncated() {
    let input = wget_drop_trace("a_bounded_build_is_not_marked_truncated");
    let out = input.with_file_name("bounded.aetia");
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(5),
            ..Default::default()
        },
    )
    .expect("build");

    let g = Graph::open(&out).expect("open");
    assert!(
        !g.report().truncated,
        "--limit is a bound the operator asked for, not a decode error"
    );
    assert_eq!(g.report().limit_applied, Some(5));
}

#[test]
fn inspect_does_not_call_a_bounded_snapshot_complete() {
    let input = wget_drop_trace("inspect_does_not_call_a_bounded_snapshot_complete");
    let out = input.with_file_name("bounded-inspect.aetia");
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(5),
            ..Default::default()
        },
    )
    .expect("build");

    let text = aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Text).unwrap();
    assert!(
        text.contains("read: no decode error"),
        "a bounded snapshot must not claim the whole file was read:\n{text}"
    );
    assert!(!text.contains("read: complete"), "{text}");
}

#[test]
fn a_complete_build_is_not_marked_truncated() {
    let input = wget_drop_trace("a_complete_build_is_not_marked_truncated");
    let out = input.with_file_name("complete.aetia");
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");

    assert!(!Graph::open(&out).expect("open").report().truncated);
}

#[test]
fn inspect_reports_a_partial_graph_in_both_formats() {
    let test = "inspect_reports_a_partial_graph_in_both_formats";
    let (input, schema_path) = truncated_trace(test);
    let out = input.with_file_name("o.aetia");
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            schema: Some(&schema_path),
            ..Default::default()
        },
    )
    .expect("lenient build writes");

    let text = aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Text).unwrap();
    assert!(
        text.contains("read: TRUNCATED (this graph is PARTIAL)"),
        "{text}"
    );

    let json = aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(v["read"]["truncated"], serde_json::json!(true));
}

#[test]
fn two_files_build_one_graph_with_the_cross_file_edge() {
    let d = fresh("two_files_build_one_graph_with_the_cross_file_edge");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let out = d.join("split.aetia");
    build(&paths, &out, SourceKind::Cadets, BuildOptions::default()).expect("build");

    let g = Graph::open(&out).expect("open");
    assert_eq!(
        g.nodes_by_path("/tmp/vUgefal").len(),
        1,
        "the file named by an event in the second input is in the graph"
    );
    assert_eq!(
        g.report().inputs.len(),
        2,
        "both inputs are in the manifest"
    );
    assert_eq!(
        g.report().inputs[0].records,
        8,
        "split-a holds all but the last record"
    );
    assert_eq!(g.report().inputs[1].records, 1, "split-b holds the last");
}

#[test]
fn an_edge_ordinal_from_a_two_file_build_resolves_to_its_input() {
    let d = fresh("an_edge_ordinal_from_a_two_file_build_resolves_to_its_input");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let out = d.join("resolve.aetia");
    build(&paths, &out, SourceKind::Cadets, BuildOptions::default()).expect("build");

    let g = Graph::open(&out).expect("open");
    let r = g.report();

    // The Write event that names /tmp/vUgefal is the last record of the trace
    // and lives in the SECOND file, so its ordinal must resolve there.
    let target = g.nodes_by_path("/tmp/vUgefal");
    assert_eq!(target.len(), 1, "the cross-file file node exists");

    // The key is an `Option<u64>` since the offset CSR landed, and ordering an
    // `Option` is deliberate here rather than incidental. Rust's derived
    // ordering puts `None` below every `Some`, so an edge whose offset list
    // read back empty -- which only a rotted index produces -- can never win
    // this maximum over an edge that has an ordinal. The `expect` below is
    // therefore reachable only if EVERY edge is rotted, which is the case this
    // test is entitled to fail loudly on. Comparing `e.source_offset()`
    // unwrapped would instead have to invent an ordinal for the empty case,
    // and this crate may not invent a record ordinal.
    let last = (0..g.counts().edges)
        .map(|i| g.edge(aetia_model::EdgeId(i as u32)))
        .max_by_key(|e| e.source_offset())
        .expect("an edge");

    assert_eq!(
        r.resolve_offset(last.source_offset().expect("a sound snapshot")),
        Some(("split-b.bin", 0)),
        "the highest ordinal came from the second input's first record"
    );
}

#[test]
fn auditd_refuses_several_inputs() {
    let d = fresh("auditd_refuses_several_inputs");
    let a = aetia_fixtures::auditd_clean_trace(&d).expect("fixture");
    let b = aetia_fixtures::auditd_clean_trace(&d).expect("fixture");
    let out = d.join("o.aetia");

    let err = build(&[a, b], &out, SourceKind::Auditd, BuildOptions::default()).unwrap_err();
    assert!(err.to_string().contains("one input"), "{err}");
}

#[test]
fn inspect_names_the_inputs_a_snapshot_was_built_from() {
    let d = fresh("inspect_names_the_inputs_a_snapshot_was_built_from");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let out = d.join("two.aetia");
    build(&paths, &out, SourceKind::Cadets, BuildOptions::default()).expect("build");

    let text = aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Text).unwrap();
    assert!(text.contains("split-a.bin"), "{text}");
    assert!(text.contains("split-b.bin"), "{text}");

    let json = aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(v["inputs"][0]["name"], serde_json::json!("split-a.bin"));
    assert_eq!(v["inputs"].as_array().unwrap().len(), 2);
}

#[test]
fn a_strict_build_refuses_out_of_order_inputs() {
    let d = fresh("a_strict_build_refuses_out_of_order_inputs");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let reversed = vec![paths[1].clone(), paths[0].clone()];
    let out = d.join("o.aetia");

    let err = build(
        &reversed,
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("out_of_order"), "{err}");
    assert!(!out.exists(), "strict writes no snapshot");

    let lenient = d.join("lenient.aetia");
    let s = build(
        &reversed,
        &lenient,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("lenient");
    assert!(s.contains("INPUTS OUT OF ORDER"), "{s}");
}

#[test]
fn an_in_order_build_does_not_warn_and_the_warning_reads_cleanly() {
    let d = fresh("an_in_order_build_does_not_warn_and_the_warning_reads_cleanly");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");

    let ok = build(
        &paths,
        &d.join("ok.aetia"),
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    assert!(!ok.contains("OUT OF ORDER"), "{ok}");

    let reversed = vec![paths[1].clone(), paths[0].clone()];
    let s = build(
        &reversed,
        &d.join("rev.aetia"),
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("lenient");
    let l = line(&s, "INPUTS OUT OF ORDER");
    assert!(!l.contains("  "), "no runs of spaces: {l}");
    assert!(
        l.contains("input 2 (split-a.bin) begins before input 1 (split-b.bin) ends"),
        "{l}"
    );
    assert!(!l.contains(&d.display().to_string()), "no directory in {l}");
    assert!(l.ends_with("pass the parts in stream order."), "{l}");
}

#[test]
fn an_empty_input_list_is_an_error_not_a_panic() {
    let d = fresh("an_empty_input_list_is_an_error_not_a_panic");
    for kind in [SourceKind::Cadets, SourceKind::Auditd] {
        let err = build(&[], &d.join("o.aetia"), kind, BuildOptions::default()).unwrap_err();
        assert!(err.to_string().contains("no input"), "{err}");
    }
}

/// The query document is what Appendix A section 5 tells an operator to publish
/// figures from, and section 5 requires a recorded result to name every input.
/// These three pin that it can.
fn why_doc_of(snapshot: &std::path::Path, selector: &str) -> serde_json::Value {
    let (out, _) = aetia_cli::run_closure_query(
        snapshot,
        aetia_cli::QueryKind::Why,
        selector,
        None,
        None,
        None,
        aetia_cli::cli::BudgetArgs {
            max_nodes: None,
            max_edges: None,
            max_depth: None,
        },
        aetia_cli::Format::Json,
        false,
        false,
        false,
    )
    .expect("query");
    serde_json::from_str(&out).expect("valid json")
}

#[test]
fn a_query_document_names_every_input_in_order() {
    let d = fresh("a_query_document_names_every_input_in_order");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let out = d.join("two.aetia");
    build(&paths, &out, SourceKind::Cadets, BuildOptions::default()).expect("build");

    let doc = why_doc_of(&out, "/tmp/vUgefal");
    let inputs = doc["provenance"]["inputs"]
        .as_array()
        .expect("inputs array");
    assert_eq!(inputs.len(), 2, "{doc}");
    assert_eq!(inputs[0]["name"], "split-a.bin");
    assert_eq!(inputs[1]["name"], "split-b.bin");
    assert_eq!(inputs[0]["records"], 8);
    assert_eq!(inputs[1]["records"], 1);
}

/// The decisive one. A snapshot built from a truncated read is PARTIAL, and an
/// answer published from it must say so even when the answer itself traversed
/// nothing severed — `complete` describes the walk, this describes the graph.
#[test]
fn a_query_document_reports_a_truncated_build() {
    let d = fresh("a_query_document_reports_a_truncated_build");
    let (input, schema_path) = truncated_trace("a_query_document_reports_a_truncated_build");
    let _ = &d;
    let out = input.with_file_name("trunc.aetia");
    build(
        &[input],
        &out,
        SourceKind::Cadets,
        BuildOptions {
            schema: Some(&schema_path),
            ..Default::default()
        },
    )
    .expect("lenient build writes");

    let doc = why_doc_of(&out, "pid:4721");
    assert_eq!(
        doc["provenance"]["read"]["truncated"], true,
        "a published answer must disclose a partial graph:\n{doc}"
    );
}

#[test]
fn a_query_document_reports_a_bounded_build() {
    let input = wget_drop_trace("a_query_document_reports_a_bounded_build");
    let out = input.with_file_name("bounded.aetia");
    build(
        &[input],
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(8),
            ..Default::default()
        },
    )
    .expect("build");

    let doc = why_doc_of(&out, "pid:4721");
    assert_eq!(doc["provenance"]["limit_applied"], 8, "{doc}");
}

/// A zero-node snapshot is reachable in ordinary use: `--limit` small enough to
/// be consumed by entity records alone yields a graph with nothing in it. Every
/// surface has to survive that — the counts, the manifest, both renderers, and
/// a query — and until now nothing pinned any of it. These are regression pins
/// on behaviour that is already correct, not the discovery of a defect.
#[test]
fn a_zero_node_snapshot_survives_every_surface() {
    let input = wget_drop_trace("a_zero_node_snapshot_survives_every_surface");
    let out = input.with_file_name("zero.aetia");
    let summary = build(
        &[input],
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(4),
            ..Default::default()
        },
    )
    .expect("build");
    assert!(summary.contains("nodes: 0   edges: 0"), "{summary}");

    let g = Graph::open(&out).expect("a zero-node snapshot opens");
    assert_eq!(g.counts().nodes, 0);
    assert_eq!(g.counts().edges, 0);

    // The manifest still describes the inputs: an empty graph is not an
    // unprovenanced one, and the read genuinely happened.
    assert_eq!(g.report().inputs.len(), 1);
    assert_eq!(g.report().inputs[0].records, 4);

    let text = aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Text).unwrap();
    assert!(text.contains("nodes: 0"), "{text}");
    assert!(
        text.contains("read: no decode error"),
        "bounded, not complete:\n{text}"
    );

    let json = aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(v["graph"]["node_count"], 0);
    assert_eq!(v["inputs"].as_array().map(Vec::len), Some(1));
}

/// A selector against an empty graph matches nothing, and that is exit 2 —
/// "the query worked and found nothing" — not a panic and not exit 1. Section 7
/// makes those three distinct, and an empty graph is the easiest way to get the
/// middle one wrong.
#[test]
fn a_query_against_an_empty_graph_is_no_match_not_a_crash() {
    let input = wget_drop_trace("a_query_against_an_empty_graph_is_no_match_not_a_crash");
    let out = input.with_file_name("zero-q.aetia");
    build(
        &[input],
        &out,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(4),
            ..Default::default()
        },
    )
    .expect("build");

    for selector in ["pid:4991", "path:/tmp/vUgefal"] {
        let err = aetia_cli::run_closure_query(
            &out,
            aetia_cli::QueryKind::Why,
            selector,
            None,
            None,
            None,
            aetia_cli::cli::BudgetArgs {
                max_nodes: None,
                max_edges: None,
                max_depth: None,
            },
            aetia_cli::Format::Json,
            false,
            false,
            false,
        )
        .expect_err("nothing can match an empty graph");
        assert_eq!(err.exit_code().code(), 2, "selector {selector}: {err}");
    }
}

#[test]
fn dedupe_collapses_a_doubled_trace_and_keeps_every_offset() {
    let input = wget_drop_trace("dedupe_collapses_a_doubled_trace_and_keeps_every_offset");
    let dir = input.parent().expect("dir").to_path_buf();

    // The same trace twice: every record appears exactly twice, so every edge
    // has an exact duplicate in (src, dst, kind, ts) while the two records keep
    // distinct ordinals. This is the only route to a real collapse through the
    // public API, and it is the shape the E3 trace actually has: duplicate edge,
    // distinct provenance.
    let single = dir.join("single.aetia");
    let plain = dir.join("doubled-plain.aetia");
    let dd = dir.join("doubled-dedup.aetia");

    build(
        std::slice::from_ref(&input),
        &single,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("single");
    let doubled = vec![input.clone(), input.clone()];
    build(
        &doubled,
        &plain,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("plain");
    build(
        &doubled,
        &dd,
        SourceKind::Cadets,
        BuildOptions {
            dedupe: true,
            ..Default::default()
        },
    )
    .expect("dedup");

    let gs = Graph::open(&single).expect("single");
    let gp = Graph::open(&plain).expect("plain");
    let gd = Graph::open(&dd).expect("dedup");

    // Every offset, from every edge, sorted. Nothing may be discarded.
    let offsets = |g: &Graph| {
        let mut v: Vec<u64> = (0..g.counts().edges as u32)
            .flat_map(|i| g.edge(aetia_model::EdgeId(i)).source_offsets().to_vec())
            .collect();
        v.sort_unstable();
        v
    };

    let n = gs.counts().edges;
    assert!(
        gp.report().duplicate_edges > 0,
        "the plain doubled build must report duplicates"
    );
    assert!(n > 0, "the fixture must produce edges at all");
    assert_eq!(
        gp.counts().edges,
        n * 2,
        "the doubled trace must double the edges"
    );
    assert_eq!(
        gd.counts().edges,
        n,
        "dedupe must collapse the doubled trace two-to-one"
    );
    assert!(
        gd.counts().edges < gp.counts().edges,
        "a real collapse, not a no-op"
    );
    assert_eq!(
        offsets(&gp),
        offsets(&gd),
        "every record must stay reachable"
    );
    assert_eq!(
        offsets(&gd).len() as u64,
        n * 2,
        "two offsets per collapsed edge"
    );
}

#[test]
fn the_summary_says_when_edges_were_deduplicated_and_only_then() {
    let input = wget_drop_trace("the_summary_says_when_edges_were_deduplicated_and_only_then");
    let dir = input.parent().expect("dir").to_path_buf();
    let run = |out: &str, dedupe: bool| {
        build(
            std::slice::from_ref(&input),
            &dir.join(out),
            SourceKind::Cadets,
            BuildOptions {
                dedupe,
                ..Default::default()
            },
        )
        .expect("build")
    };

    let plain = run("plain.aetia", false);
    let dd = run("dedup.aetia", true);

    assert!(
        dd.contains("EDGES DEDUPLICATED"),
        "a deduplicating build must say so:\n{dd}"
    );
    assert!(
        !plain.contains("EDGES DEDUPLICATED"),
        "a plain build must not mention a collapse it did not do:\n{plain}"
    );
}

#[test]
fn a_build_with_no_flag_deduplicates_and_says_so() {
    let input = wget_drop_trace("a_build_with_no_flag_deduplicates_and_says_so");
    let out = input.with_file_name("default.aetia");
    let s = aetia()
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .output()
        .expect("run");
    assert!(s.status.success(), "{s:?}");
    let summary = String::from_utf8_lossy(&s.stdout);
    assert!(
        summary.contains("EDGES DEDUPLICATED"),
        "the default must collapse and say so:\n{summary}"
    );
    let g = Graph::open(&out).expect("open");
    assert!(g.report().deduped, "the snapshot must record the default");
}

#[test]
fn no_dedupe_keeps_every_edge_and_records_that_it_did_not_collapse() {
    let input = wget_drop_trace("no_dedupe_keeps_every_edge_and_records_that_it_did_not_collapse");
    let out = input.with_file_name("plain.aetia");
    let s = aetia()
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .arg("--no-dedupe")
        .output()
        .expect("run");
    assert!(s.status.success(), "{s:?}");
    let summary = String::from_utf8_lossy(&s.stdout);
    assert!(
        !summary.contains("EDGES DEDUPLICATED"),
        "--no-dedupe must not claim a collapse:\n{summary}"
    );
    let g = Graph::open(&out).expect("open");
    assert!(!g.report().deduped, "the snapshot must record the opt-out");
}

#[test]
fn the_legacy_dedupe_flag_still_parses_and_still_collapses() {
    let input = wget_drop_trace("the_legacy_dedupe_flag_still_parses_and_still_collapses");
    let out = input.with_file_name("legacy.aetia");
    let s = aetia()
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .arg("--dedupe")
        .output()
        .expect("run");
    assert!(
        s.status.success(),
        "an old command line must keep working: {s:?}"
    );
    let g = Graph::open(&out).expect("open");
    assert!(g.report().deduped);
}

#[test]
fn asking_for_both_dedupe_and_no_dedupe_is_a_usage_error() {
    let input = wget_drop_trace("asking_for_both_dedupe_and_no_dedupe_is_a_usage_error");
    let out = input.with_file_name("never.aetia");
    let s = aetia()
        .arg("build")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .arg("--dedupe")
        .arg("--no-dedupe")
        .output()
        .expect("run");
    assert_eq!(s.status.code(), Some(1), "clap usage error: {s:?}");
    let stderr = String::from_utf8_lossy(&s.stderr);
    assert!(
        stderr.contains("cannot be used with"),
        "a contradiction must be reported, not silently resolved:\n{stderr}"
    );
    assert!(!out.exists(), "a refused build writes nothing");
}

/// One Principal whose `userId` is `user_id`, written as an OCF trace.
fn write_ocf_with_principal_user_id(test: &str, user_id: &str) -> std::path::PathBuf {
    let records = vec![datum(
        "Principal",
        vec![("uuid", uuid(1)), ("userId", Value::String(user_id.into()))],
    )];
    let path = fresh(test).join("in.bin");
    aetia_cadets::write_ocf(&path, &records, &schema()).expect("write");
    path
}

fn inspect_text(snapshot: &std::path::Path) -> String {
    aetia_cli::inspect(snapshot, false, aetia_cli::InspectFormat::Text).expect("inspect")
}

fn inspect_json(snapshot: &std::path::Path) -> serde_json::Value {
    let s = aetia_cli::inspect(snapshot, false, aetia_cli::InspectFormat::Json).expect("inspect");
    serde_json::from_str(&s).expect("json")
}

/// Persistence and presentation verified together, over the PRODUCTION build
/// path. A round trip proves the number survives; it does not prove the number
/// was ever taken. This fails if anyone wires `Fidelity::unqualified()` into
/// the adapter path, or an adapter's `fidelity()` stops consulting its
/// accounting, where a round-trip test would still pass.
#[test]
fn a_dropped_attribute_reaches_the_snapshot_and_both_inspect_outputs() {
    // A Principal whose userId is a name: present, not numeric, and not the
    // "-1" sentinel, so it is a genuine lost value.
    let input = write_ocf_with_principal_user_id(
        "a_dropped_attribute_reaches_the_snapshot_and_both_inspect_outputs",
        "operator",
    );
    let out = input.with_file_name("o.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    assert!(summary.contains("ATTRIBUTES DROPPED: 1"), "{summary}");

    let g = Graph::open(&out).expect("open");
    assert_eq!(g.report().values_dropped, 1, "it reached the snapshot");

    // The other two are pinned at 0 on the same build, because an established
    // zero is a claim this adapter makes and not an absent answer: CADETS
    // reports no fallback assumption and issues no weak key. Asserting only
    // the counter this input moves would let the adapter write anything into
    // the other two slots and still pass.
    assert_eq!(g.report().assumed_records, 0, "CADETS declares this zero");
    assert_eq!(
        g.report().weakly_keyed_entities,
        0,
        "CADETS declares this zero"
    );

    let text = inspect_text(&out);
    assert!(text.contains("1 values dropped"), "{text}");
    let json = inspect_json(&out);
    assert_eq!(json["fidelity"]["values_dropped"], 1);
    assert_eq!(json["fidelity"]["assumed_records"], 0);
    assert_eq!(json["fidelity"]["weakly_keyed_entities"], 0);
}

/// `malformed` is three causes in one number: a decode error, a CDM20 record
/// whose `RecordType` contradicts its own union index, and an envelope that
/// resolves to no datum branch. Pass two returns each as a
/// `SourceError::Malformed` carrying its reason; pass one counted them and
/// printed none, so a report said a record was damaged and never how. Two of
/// the three are pinned here, by cause and by wording.
#[test]
fn a_malformed_record_is_named_by_its_cause_and_not_merely_counted() {
    // Cause one: a CDM20 record contradicting its own union index. Neither of
    // its two names is believed, so the reason has to carry both.
    const WHY: &str =
        "RecordType \"RECORD_EVENT\" contradicts union index 9, which is \"NetFlowObject\"";
    let d = fresh("malformed_reasons");
    let input = aetia_fixtures::cdm20_contradicting_trace(&d).expect("fixture");
    let out = d.join("contradiction.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("a lenient build reads past a contradiction");
    assert_eq!(
        line(&summary, PASS_ONE),
        "pass one: records: 2   entities: 1   unsupported: 0   malformed: 1   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&summary, "  malformed records:"),
        format!("  malformed records: 1 x {WHY}")
    );

    // The refusal carries it too. `strict: malformed = 1 while indexing the
    // input` told an operator the trace was damaged and nothing about how,
    // while the index held the reason all along.
    let err = build(
        std::slice::from_ref(&input),
        &d.join("strict.aetia"),
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .expect_err("strict refuses damage");
    assert!(err.to_string().contains(WHY), "{err}");

    // Cause two: a decode error, the one that also ends the read. Its reason is
    // distinct from the contradiction's, which is why the count was worth
    // breaking out at all.
    let (raw, schema_path) = truncated_trace("malformed_reasons_decode");
    let cut = build(
        std::slice::from_ref(&raw),
        &raw.with_file_name("o.aetia"),
        SourceKind::Cadets,
        BuildOptions {
            schema: Some(&schema_path),
            ..Default::default()
        },
    )
    .expect("a lenient build salvages what it read");
    assert!(
        line(&cut, "  malformed records:")
            .starts_with("  malformed records: 1 x a record could not be decoded"),
        "a decode error must name itself as one:\n{cut}"
    );
}

/// `EVENT_SPLICE`, `EVENT_VMSPLICE` and `EVENT_TEE` move data between two
/// descriptors and this model has no edge for any of them. They used to
/// attribute nothing, so the loss reached the drop breakdown and stopped there:
/// on this fixture the build reported `severed nodes: 0` and `why pid:100`
/// reported `complete: true`, with a transfer between the process and the pipe
/// missing from the answer.
///
/// The direction is unknowable here -- CDM puts the second descriptor in
/// `predicateObject2`, which this adapter does not read -- so both ends are
/// marked both ways. Over-attribution can only make an answer look less
/// complete than it is.
#[test]
fn a_splice_marks_both_ends_so_an_answer_stops_claiming_to_be_whole() {
    let d = fresh("splice");
    let input = aetia_fixtures::cdm20_splice_trace(&d).expect("fixture");
    let out = d.join("splice.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    // The write is the modelled flow that gives both entities a node. Without
    // it the splice would have nowhere to put a mark, and this would be
    // testing `unattributable drops` instead.
    assert_eq!(line(&summary, "nodes:"), "nodes: 2   edges: 1");
    assert_eq!(
        line(&summary, "  unsupported events:"),
        "  unsupported events: 1 x EVENT_SPLICE on Pipe"
    );
    assert_eq!(
        line(&summary, "severed nodes:"),
        "severed nodes: 2 (inbound 2, outbound 2; a node both ways is counted \
         once here and in each direction)"
    );
    // The drop names an attribution now, so the counter for drops that name
    // nothing stays silent.
    assert!(
        !summary.contains("drops naming nothing"),
        "a splice names both of its ends:\n{summary}"
    );

    // What the marks are for. This is the assertion the limitation was about:
    // the answer no longer claims to be whole.
    let q = aetia()
        .arg("why")
        .arg(&out)
        .arg("pid:100")
        .output()
        .expect("run");
    let text = String::from_utf8_lossy(&q.stdout);
    assert!(
        text.contains("severance: EVENT_SPLICE on Pipe"),
        "the frontier must say what cut it:\n{text}"
    );
    assert!(
        text.contains("complete: false"),
        "a spliced-away transfer must not read as a whole answer:\n{text}"
    );
}

/// `<unknown>` is what the CADETS producer writes where an object has no path.
/// It was stored as one, so on the committed E3 snapshot `path:<unknown>`
/// resolved to 21,355 File nodes: a selector that should name one file named
/// 21,355 unrelated ones. Over the first 3,000,000 E3 records, 52,460 events
/// carry it and 42,996 of those reached a File node and became its path.
///
/// Measured on that slice before and after: `path:<unknown>` went from 3,797
/// matches to none, with nodes, edges, node kinds and severance identical and
/// `path:/var/log/messages` still resolving to the same single node.
#[test]
fn the_producers_no_path_sentinel_does_not_become_a_path() {
    let d = fresh("unknown_path");
    let records = vec![
        datum(
            "Subject",
            vec![
                ("uuid", uuid(1)),
                ("type", Value::String("SUBJECT_PROCESS".into())),
                ("cid", Value::Long(7)),
            ],
        ),
        datum("FileObject", vec![("uuid", uuid(2))]),
        datum("FileObject", vec![("uuid", uuid(3))]),
        // A real path, which must still attach.
        datum(
            "Event",
            vec![
                ("uuid", uuid(10)),
                ("type", Value::String("EVENT_WRITE".into())),
                ("subject", uuid(1)),
                ("predicateObject", uuid(2)),
                ("predicateObjectPath", Value::String("/tmp/real".into())),
                ("timestampNanos", Value::Long(1000)),
            ],
        ),
        // The sentinel, which must not.
        datum(
            "Event",
            vec![
                ("uuid", uuid(11)),
                ("type", Value::String("EVENT_WRITE".into())),
                ("subject", uuid(1)),
                ("predicateObject", uuid(3)),
                ("predicateObjectPath", Value::String("<unknown>".into())),
                ("timestampNanos", Value::Long(2000)),
            ],
        ),
    ];
    let input = d.join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    let out = d.join("o.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    // Both files are nodes either way: a node comes from its edge, not from
    // its path. Only the attribute differs.
    assert_eq!(line(&summary, "nodes:"), "nodes: 3   edges: 2");
    // Absence is not a lost value, so nothing is counted for the sentinel --
    // the same reading `is_negative_sentinel` already applies to -1 and "-1".
    assert_eq!(
        line(&summary, "attributes:"),
        "attributes: every present value was usable (0 dropped)"
    );

    let resolves = |sel: &str| {
        let q = aetia().arg("why").arg(&out).arg(sel).output().expect("run");
        (
            q.status.code(),
            String::from_utf8_lossy(&q.stdout).to_string(),
            String::from_utf8_lossy(&q.stderr).to_string(),
        )
    };
    let (code, text, _) = resolves("path:/tmp/real");
    assert_eq!(code, Some(0), "a real path still names its file: {text}");
    assert!(text.contains("1 match"), "{text}");
    let (code, _, err) = resolves("path:<unknown>");
    assert_eq!(
        code,
        Some(2),
        "the sentinel must name nothing, not every pathless file"
    );
    assert!(err.contains("no entity matches"), "{err}");
}
