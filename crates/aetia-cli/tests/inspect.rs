use aetia_cli::{inspect, Cli, InspectFormat};
use clap::Parser;

/// The snapshot files are shared by every test in this binary, and the tests
/// run concurrently. Rewriting them per test truncates a file another test is
/// part-way through mmapping, which surfaces as a spurious `Snapshot(Truncated)`.
/// Write them exactly once per process instead.
fn snapshot(name: &str) -> std::path::PathBuf {
    static FIXTURES: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join("aetia-cli-inspect");
        aetia_fixtures::write_all(&dir).expect("fixtures");
        dir
    });
    dir.join(format!("{name}.aetia"))
}

#[test]
fn text_output_reports_shape_and_provenance_of_the_graph() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    assert!(out.contains("format version: 3"), "{out}");
    assert!(out.contains("nodes: 5"), "{out}");
    assert!(out.contains("edges: 4"), "{out}");
    assert!(out.contains("source: fixture"), "{out}");
    assert!(out.contains("events seen: 4"), "{out}");
}

#[test]
fn text_output_reports_every_drop_counter() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    for counter in [
        "mapped",
        "dropped",
        "malformed",
        "unsupported",
        "kind collisions",
    ] {
        assert!(out.contains(counter), "{counter} missing from:\n{out}");
    }
}

#[test]
fn duplicate_edges_are_reported_not_hidden() {
    let out = inspect(&snapshot("read-storm"), false, InspectFormat::Text).unwrap();
    assert!(out.contains("edges: 40000"), "{out}");
    assert!(out.contains("duplicate edges: 39999"), "{out}");
}

/// A snapshot outlives the build summary that announced its drops, so
/// `inspect` has to be able to say what the graph lost. Both halves of
/// "counted AND reported" live here: the severance marks the traversal reads,
/// and the attributions that landed on no node at all.
#[test]
fn severance_and_unattributable_drops_are_visible_in_a_snapshot() {
    let out = inspect(&snapshot("severed-frontier"), false, InspectFormat::Text).unwrap();
    assert!(
        out.contains("severed nodes: 1 (inbound 1, outbound 0;"),
        "{out}"
    );
    assert!(out.contains("unattributable drops: 0"), "{out}");

    let json = inspect(&snapshot("severed-frontier"), false, InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["severance"]["nodes"], 1);
    assert_eq!(v["severance"]["inbound"], 1);
    assert_eq!(v["severance"]["outbound"], 0);
    assert_eq!(v["report"]["unattributable_drops"], 0);
}

#[test]
fn json_output_is_stable_and_parses() {
    let a = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    let b = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    assert_eq!(a, b, "machine output must be byte-stable across runs");

    let v: serde_json::Value = serde_json::from_str(&a).unwrap();
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["graph"]["node_count"], 5);
    assert_eq!(v["graph"]["edge_count"], 4);
    assert_eq!(v["report"]["source_name"], "fixture");
    assert!(
        v.get("elapsed").is_none(),
        "timings never enter machine output"
    );
}

#[test]
fn verify_succeeds_on_an_intact_snapshot() {
    let out = inspect(&snapshot("wget-drop"), true, InspectFormat::Text).unwrap();
    assert!(out.contains("verified"), "{out}");
}

#[test]
fn opening_a_file_that_is_not_a_snapshot_is_an_error() {
    let dir = std::env::temp_dir().join("aetia-cli-inspect");
    std::fs::create_dir_all(&dir).unwrap();
    let junk = dir.join("junk.aetia");
    std::fs::write(&junk, b"not a snapshot").unwrap();

    let err = inspect(&junk, false, InspectFormat::Text).unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
}

#[test]
fn dot_format_is_refused_at_parse_time_not_silently_rendered_as_text() {
    let result = Cli::try_parse_from(["aetia", "inspect", "snap.aetia", "--format", "dot"]);
    assert!(
        result.is_err(),
        "inspect cannot produce dot, so --format dot must be rejected by the parser"
    );
}

#[test]
fn a_complete_snapshot_says_its_read_was_complete() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    assert!(out.contains("read: complete"), "{out}");
    assert!(!out.contains("PARTIAL"), "{out}");
}

#[test]
fn a_complete_snapshot_says_so_in_json() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["read"]["truncated"], serde_json::json!(false));
    assert_eq!(v["schema_version"], serde_json::json!(2));
}

#[test]
fn the_checksum_line_keeps_the_last_word_under_verify() {
    let out = inspect(&snapshot("wget-drop"), true, InspectFormat::Text).unwrap();
    let read_at = out.find("read:").expect("read line");
    let verified_at = out.find("verified:").expect("verified line");
    assert!(
        read_at < verified_at,
        "design.md binds read: before verified::\n{out}"
    );
    assert!(
        out.trim_end()
            .lines()
            .last()
            .unwrap()
            .starts_with("verified:"),
        "{out}"
    );
}
