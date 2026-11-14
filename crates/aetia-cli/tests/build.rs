use aetia_cli::build;
use aetia_graph::Graph;
use apache_avro::types::Value;

/// The datum union as a single-entry map keyed by the fully qualified branch
/// name. A map rather than a record because the fixture schema below is a
/// map-of-map, and apache-avro validates values against the schema on write.
fn wrap(v: Value) -> Value {
    match v {
        Value::Null => Value::Union(0, Box::new(Value::Null)),
        Value::String(_) => Value::Union(1, Box::new(v)),
        Value::Long(_) => Value::Union(2, Box::new(v)),
        Value::Fixed(..) => Value::Union(3, Box::new(v)),
        other => other,
    }
}

fn datum(type_name: &str, fields: Vec<(&str, Value)>) -> Value {
    let inner: std::collections::HashMap<String, Value> = fields
        .into_iter()
        .map(|(k, v)| (k.to_string(), wrap(v)))
        .collect();
    Value::Map(std::collections::HashMap::from([(
        format!("{}.{}", aetia_cadets::CDM18_NAMESPACE, type_name),
        Value::Map(inner),
    )]))
}

fn uuid(n: u8) -> Value {
    let mut b = vec![0u8; 16];
    b[15] = n;
    Value::Fixed(16, b)
}

fn schema() -> apache_avro::Schema {
    apache_avro::Schema::parse_str(
        r#"{"type":"map","values":{"type":"map","values":["null","string","long",
           {"type":"fixed","name":"UUID","size":16}]}}"#,
    )
    .expect("schema")
}

fn dir(test: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-cli-build").join(test);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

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
    let path = dir(test).join("wget-drop.bin");
    aetia_cadets::write_ocf(&path, &records, &schema()).expect("write");
    path
}

#[test]
fn a_trace_builds_into_a_queryable_snapshot() {
    let input = wget_drop_trace("a_trace_builds_into_a_queryable_snapshot");
    let out = dir("a_trace_builds_into_a_queryable_snapshot").join("wget-drop.aetia");
    let summary = build(&input, &out, false, None, None).expect("build");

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
    let out = dir("the_summary_reports_every_drop_counter").join("counters.aetia");
    let summary = build(&input, &out, false, None, None).expect("build");
    for counter in ["seen", "mapped", "dropped", "malformed", "unsupported"] {
        assert!(
            summary.contains(counter),
            "{counter} missing from:\n{summary}"
        );
    }
}

#[test]
fn unsupported_records_are_counted_rather_than_failing_the_build() {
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
    let input = dir("unsupported_records_are_counted_rather_than_failing_the_build")
        .join("unsupported.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    let out = dir("unsupported_records_are_counted_rather_than_failing_the_build")
        .join("unsupported.aetia");

    let summary = build(&input, &out, false, None, None).expect("build succeeds");
    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().edges, 0);
    assert_eq!(g.report().events_unsupported, 1, "{summary}");
    assert_eq!(g.report().events_mapped, 0, "{summary}");
}

#[test]
fn strict_mode_does_not_fail_on_unsupported_records() {
    let input = unsupported_trace("strict_mode_does_not_fail_on_unsupported_records");
    let out = input.with_file_name("o.aetia");
    let summary = build(&input, &out, true, None, None).expect("unsupported is counted, not fatal");
    assert!(summary.contains("unsupported: 1"), "{summary}");
    assert!(out.exists());
}

/// An empty map is not a single datum branch, so pass one counts it malformed
/// without ending the read.
fn with_malformed_tail(test: &str) -> std::path::PathBuf {
    let mut records = wget_records();
    records.push(Value::Map(Default::default()));
    let input = dir(test).join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    input
}

#[test]
fn strict_mode_fails_on_a_malformed_record_and_names_it() {
    let test = "strict_mode_fails_on_a_malformed_record_and_names_it";
    let input = with_malformed_tail(test);
    let out = input.with_file_name("o.aetia");
    let _ = std::fs::remove_file(&out); // a previous run's lenient build
    let err = build(&input, &out, true, None, None).unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
    assert!(err.to_string().contains("malformed = 1"), "{err}");
    assert!(
        !out.exists(),
        "a strict failure must not leave a snapshot behind"
    );

    let lenient = build(&input, &out, false, None, None).expect("lenient still builds");
    assert!(lenient.contains("malformed: 1"), "{lenient}");
}

#[test]
fn strict_mode_fails_on_a_kind_conflict_but_not_on_a_duplicate() {
    let test = "strict_mode_fails_on_a_kind_conflict_but_not_on_a_duplicate";
    let file = |u| datum("FileObject", vec![("uuid", uuid(u))]);
    let dup = dir(test).join("dup.bin");
    aetia_cadets::write_ocf(&dup, &[file(1), file(1)], &schema()).expect("write");
    let s = build(&dup, &dir(test).join("dup.aetia"), true, None, None).expect("duplicate is fine");
    assert!(s.contains("duplicates: 1"), "{s}");

    let proc = datum(
        "Subject",
        vec![
            ("uuid", uuid(1)),
            ("type", Value::String("SUBJECT_PROCESS".into())),
            ("cid", Value::Long(1)),
            ("startTimestampNanos", Value::Long(1)),
        ],
    );
    let conflict = dir(test).join("conflict.bin");
    aetia_cadets::write_ocf(&conflict, &[file(1), proc], &schema()).expect("write");
    let err = build(&conflict, &dir(test).join("c.aetia"), true, None, None).unwrap_err();
    assert!(err.to_string().contains("kind_conflicts = 1"), "{err}");
}

#[test]
fn a_limit_bounds_the_run_so_a_malformed_record_beyond_it_does_not_fail_strict() {
    let test = "a_limit_bounds_the_run_so_a_malformed_record_beyond_it_does_not_fail_strict";
    let input = with_malformed_tail(test);
    let out = input.with_file_name("o.aetia");
    let s = build(&input, &out, true, Some(1), None).expect("bounded strict run passes");
    assert!(s.contains("CUT SHORT BY LIMIT"), "{s}");
    assert!(
        s.contains("malformed: 1"),
        "pass one still reports it:\n{s}"
    );
    assert!(
        build(&input, &out, true, None, None).is_err(),
        "the same file unbounded must fail strict"
    );
}

#[test]
fn a_limit_truncates_ingestion_and_is_recorded() {
    let input = wget_drop_trace("a_limit_truncates_ingestion_and_is_recorded");
    let out = dir("a_limit_truncates_ingestion_and_is_recorded").join("limited.aetia");
    build(&input, &out, false, Some(1), None).expect("build");

    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().edges, 1);
    assert_eq!(g.report().limit_applied, Some(1));
}

#[test]
fn a_missing_input_file_is_an_error_not_a_panic() {
    let out = dir("a_missing_input_file_is_an_error_not_a_panic").join("never.aetia");
    let err = build(std::path::Path::new("no-such.bin"), &out, false, None, None).unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
    assert!(!out.exists());
}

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
    let input = dir(test).join("in.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    input
}

#[test]
fn the_summary_carries_pass_one_counts_and_names_unsupported_reasons() {
    let input =
        unsupported_trace("the_summary_carries_pass_one_counts_and_names_unsupported_reasons");
    let out = input.with_file_name("o.aetia");
    let s = build(&input, &out, false, None, None).expect("build");
    for want in [
        "records: 3",
        "entities: 2",
        "duplicates: 0",
        "kind conflicts: 0",
        "read: complete",
        "1 x EVENT_OPEN",
    ] {
        assert!(
            s.contains(want),
            "{want} missing from:
{s}"
        );
    }
}

/// A raw datum stream (no container), cut one byte short: the last record,
/// an event, fails to decode, but the four entities and two events before it
/// are salvaged.
fn truncated_trace(test: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let d = dir(test);
    let schema = schema();
    let mut bytes = Vec::new();
    for r in wget_records() {
        bytes.extend(apache_avro::to_avro_datum(&schema, r).expect("encode"));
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
    let s = build(&input, &out, false, None, Some(&schema_path)).expect("lenient build writes");
    assert!(s.contains("READ TRUNCATED"), "{s}");
    assert!(!s.contains("read: complete"), "{s}");
    assert!(
        s.contains("entities: 4"),
        "pass one salvaged the entities:\n{s}"
    );
    assert!(s.contains("malformed: 1"), "{s}");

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
    let _ = std::fs::remove_file(&strict_out);
    let err = build(&input, &strict_out, true, None, Some(&schema_path)).unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
    assert!(err.to_string().contains("truncated = 1"), "{err}");
    assert!(!strict_out.exists());
}

fn aetia() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_aetia"))
}

#[test]
fn the_binary_builds_and_prints_the_summary() {
    let test = "the_binary_builds_and_prints_the_summary";
    let input = wget_drop_trace(test);
    let out = dir(test).join("o.aetia");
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
fn the_binary_exits_one_on_strict_failure_and_on_an_unknown_source() {
    let test = "the_binary_exits_one_on_strict_failure_and_on_an_unknown_source";
    let input = with_malformed_tail(test);
    let out = dir(test).join("o.aetia");
    let _ = std::fs::remove_file(&out);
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
    assert_eq!(bad.status.code(), Some(1), "{bad:?}");
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown source"));
}
