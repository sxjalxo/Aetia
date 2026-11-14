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
fn wget_drop_trace(test: &str) -> std::path::PathBuf {
    let records = vec![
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
    ];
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
    assert!(g.report().events_unsupported >= 1, "{summary}");
}

#[test]
fn strict_mode_turns_the_first_unsupported_record_into_a_failure() {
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
    let input =
        dir("strict_mode_turns_the_first_unsupported_record_into_a_failure").join("strict.bin");
    aetia_cadets::write_ocf(&input, &records, &schema()).expect("write");
    let out =
        dir("strict_mode_turns_the_first_unsupported_record_into_a_failure").join("strict.aetia");

    let err = build(&input, &out, true, None, None).unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
    assert!(
        !out.exists(),
        "a strict failure must not leave a snapshot behind"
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

fn truncated_trace(test: &str) -> std::path::PathBuf {
    let input = wget_drop_trace(test);
    let mut bytes = std::fs::read(&input).expect("read back");
    bytes.pop();
    std::fs::write(&input, bytes).expect("truncate");
    input
}

#[test]
fn a_truncated_read_is_stated_plainly_and_strict_refuses_it() {
    let test = "a_truncated_read_is_stated_plainly_and_strict_refuses_it";
    let input = truncated_trace(test);
    let out = input.with_file_name("o.aetia");
    let s = build(&input, &out, false, None, None).expect("lenient build still writes");
    assert!(s.contains("READ TRUNCATED"), "{s}");
    assert!(!s.contains("read: complete"), "{s}");

    let strict_out = input.with_file_name("strict.aetia");
    let err = build(&input, &strict_out, true, None, None).unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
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
    let input = unsupported_trace(test);
    let out = dir(test).join("o.aetia");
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
