mod common;
use common::snapshot;

fn aetia() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_aetia"))
}

fn fixture_labels() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/fixture-wget-drop.json")
}

/// A scratch directory per test, so concurrent tests never share a file.
fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("aetia-eval-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The fixture label file with its anchor replaced by one that matches nothing.
fn labels_with_bad_anchor(dir: &std::path::Path) -> std::path::PathBuf {
    let text = std::fs::read_to_string(fixture_labels()).unwrap();
    let bad = text.replace(
        r#""anchors": [{ "kind": "why", "selector": "path:/tmp/vUgefal" }]"#,
        r#""anchors": [{ "kind": "why", "selector": "path:/tmp/no-such-anchor" }]"#,
    );
    assert_ne!(
        text, bad,
        "the fixture's anchor line changed; update this test"
    );
    let p = dir.join("bad-anchor.json");
    std::fs::write(&p, bad).unwrap();
    p
}

fn run(labels: &std::path::Path, extra: &[&str]) -> std::process::Output {
    aetia()
        .arg("eval")
        .arg("--snapshot")
        .arg(snapshot("wget-drop"))
        .arg("--labels")
        .arg(labels)
        .args(extra)
        .output()
        .expect("run")
}

#[test]
fn eval_requires_both_a_snapshot_and_a_label_file() {
    for args in [
        vec!["eval"],
        vec!["eval", "--snapshot", "x.aetia"],
        vec!["eval", "--labels", "l.json"],
    ] {
        let out = aetia().args(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(1), "clap usage error for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("required"), "{stderr}");
    }
}

#[test]
fn a_missing_label_file_fails_rather_than_reporting_zero_recall() {
    let out = run(std::path::Path::new("does-not-exist.json"), &[]);
    assert_eq!(out.status.code(), Some(1), "must fail, with the error code");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does-not-exist.json"), "{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("0 of"),
        "a failure must not print a recall figure: {stdout}"
    );
    assert!(stdout.is_empty(), "nothing on stdout: {stdout}");
}

#[test]
fn the_text_output_shows_both_terms_of_the_fraction_and_the_result_size() {
    let out = run(&fixture_labels(), &[]);
    assert!(out.status.success(), "{out:?}");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("labelled-entity recall: 2 of 2"), "{s}");
    assert!(s.contains("result size"), "{s}");
    assert!(
        !s.to_lowercase().contains("precision"),
        "no precision anywhere: {s}"
    );
}

#[test]
fn an_attempted_selector_matching_nothing_is_a_success_not_a_defect() {
    let out = run(&fixture_labels(), &[]);
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("attempted entities correctly absent: 1 of 1"),
        "{s}"
    );
    assert!(
        s.contains("attempted selectors that could not be read: 0"),
        "a well-formed selector matching nothing is not unreadable: {s}"
    );
    assert!(!s.contains("false presences:\n"), "{s}");
}

#[test]
fn an_anchor_that_resolves_to_nothing_fails_the_run_and_shows_no_figure() {
    let dir = scratch("anchor");
    let labels = labels_with_bad_anchor(&dir);
    let doc = dir.join("doc.json");
    let out = run(&labels, &["--out", doc.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let s = String::from_utf8_lossy(&out.stdout);

    let scenario = s
        .lines()
        .find(|l| l.starts_with("scenario fixture"))
        .expect("scenario line");
    assert!(
        scenario.contains("NOT EVALUATED") && scenario.contains("no-such-anchor"),
        "the error leads the scenario: {scenario}"
    );
    // Between the scenario line and the aggregate there must be no figure.
    let block: String = s
        .lines()
        .skip_while(|l| !l.starts_with("scenario fixture"))
        .take_while(|l| !l.starts_with("aggregate"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!block.contains(" of "), "no figure for it: {block}");
    assert!(!block.contains('%'), "{block}");
    assert!(!block.contains("result size"), "{block}");

    // The document is still written, and says the same.
    let written = std::fs::read_to_string(&doc).expect("the document is written");
    let v: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(v["scenarios"][0]["outcome"]["status"], "anchor_failed");
    assert_eq!(v["aggregate"]["scenarios_anchor_failed"], 1);
}

#[test]
fn the_json_format_and_the_out_file_are_the_same_document() {
    let dir = scratch("json");
    let doc = dir.join("doc.json");
    let out = run(
        &fixture_labels(),
        &["--format", "json", "--out", doc.to_str().unwrap()],
    );
    assert!(out.status.success(), "{out:?}");
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json on stdout");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&doc).unwrap()).unwrap();
    assert_eq!(printed, written);
    assert_eq!(printed["schema_version"], 1);
    assert_eq!(printed["aggregate"]["created_found"], 2);
    assert!(
        printed["inputs"]["snapshot_fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("fnv1a64:"),
        "{printed}"
    );
}

#[test]
fn dot_is_refused_at_parse_time() {
    let out = run(&fixture_labels(), &["--format", "dot"]);
    assert_eq!(out.status.code(), Some(1));
}
