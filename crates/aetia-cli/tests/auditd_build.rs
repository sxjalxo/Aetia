use aetia_cli::{build, SourceKind};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-cli-auditd").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

#[test]
fn an_auditd_trace_builds_a_snapshot_and_reports_conservation() {
    let d = dir("build");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let summary = build(&input, &out, SourceKind::Auditd, false, None, None).expect("build");

    assert!(out.exists(), "a snapshot was written");
    assert!(
        summary.contains("groups:"),
        "the auditd counts are reported: {summary}"
    );
    assert!(
        summary.contains("timestamp range:"),
        "the range is reported so reversed concatenation is visible: {summary}"
    );
    let g = aetia_graph::Graph::open(&out).expect("open");
    assert!(g.counts().nodes > 0 && g.counts().edges > 0);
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

    build(&raw, &a, SourceKind::Auditd, false, None, None).expect("build");
    build(&enr, &b, SourceKind::Auditd, false, None, None).expect("build");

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

    let summary = build(&input, &out, SourceKind::Auditd, false, None, None).expect("build");

    assert!(summary.contains("gaps: 1"), "{summary}");
    assert!(summary.contains("damaged: 2"), "{summary}");
    assert!(
        summary.contains("events unsupported"),
        "the conflated number is still reported: {summary}"
    );
}

#[test]
fn the_default_source_is_cadets_so_existing_invocations_are_unchanged() {
    assert_eq!(SourceKind::default(), SourceKind::Cadets);
}

/// Both are CADETS pre-flight concepts and the auditd reader cannot honour
/// either, so they are refused rather than silently given another meaning.
#[test]
fn limit_and_schema_are_refused_for_auditd() {
    let d = dir("refused");
    let input = aetia_fixtures::auditd_clean_trace(&d).expect("trace");
    let out = d.join("g.aetia");

    let err = build(&input, &out, SourceKind::Auditd, false, Some(10), None)
        .expect_err("--limit must be refused");
    assert!(err.to_string().contains("limit"), "{err}");

    let schema = d.join("whatever.avsc");
    let err = build(&input, &out, SourceKind::Auditd, false, None, Some(&schema))
        .expect_err("--schema must be refused");
    assert!(err.to_string().contains("schema"), "{err}");
}
