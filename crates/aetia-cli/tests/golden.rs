mod common;
use aetia_cli::cli::BudgetArgs;
use aetia_cli::{run_closure_query, Format, QueryKind};
use common::snapshot;

/// Byte-exact comparison against a committed expectation. This is what keeps
/// output stable: any change to a rendered line is either deliberate, and the
/// expectation is updated with it, or a regression this test names.
fn check(name: &str, actual: String) {
    let expected = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var("UPDATE_GOLDEN").is_ok() {
        std::fs::create_dir_all(expected.parent().unwrap()).unwrap();
        std::fs::write(&expected, &actual).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&expected)
        .unwrap_or_else(|_| panic!("missing golden file {name}; run with UPDATE_GOLDEN=1"));
    assert_eq!(actual, want, "golden mismatch for {name}");
}

fn run(fixture: &str, kind: QueryKind, selector: &str, format: Format) -> String {
    let (out, _) = run_closure_query(
        &snapshot(fixture),
        kind,
        selector,
        None,
        None,
        BudgetArgs {
            max_nodes: None,
            max_edges: None,
            max_depth: None,
        },
        format,
        false,
        false,
    )
    .unwrap();
    out
}

#[test]
fn why_wget_drop_text() {
    check(
        "why-wget-drop.txt",
        run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Text),
    );
}

#[test]
fn why_wget_drop_json() {
    check(
        "why-wget-drop.json",
        run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Json),
    );
}

#[test]
fn why_wget_drop_dot() {
    check(
        "why-wget-drop.dot",
        run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Dot),
    );
}

#[test]
fn why_false_dependency_text() {
    check(
        "why-false-dependency.txt",
        run(
            "false-dependency",
            QueryKind::Why,
            "/tmp/vUgefal",
            Format::Text,
        ),
    );
}

#[test]
fn why_multi_root_text() {
    check(
        "why-multi-root.txt",
        run("multi-root", QueryKind::Why, "/tmp/staged", Format::Text),
    );
}

#[test]
fn why_recreated_path_text() {
    check(
        "why-recreated-path.txt",
        run(
            "recreated-path",
            QueryKind::Why,
            "/tmp/vUgefal",
            Format::Text,
        ),
    );
}

#[test]
fn why_recreated_path_json() {
    check(
        "why-recreated-path.json",
        run(
            "recreated-path",
            QueryKind::Why,
            "/tmp/vUgefal",
            Format::Json,
        ),
    );
}
