use aetia_cli::cli::BudgetArgs;
use aetia_cli::{run_closure_query, run_path_query, Format, QueryKind};

/// The snapshot files are shared by every test in this binary, and the tests
/// run concurrently. Rewriting them per test truncates a file another test is
/// part-way through mmapping, which surfaces as a spurious `Snapshot(Truncated)`.
/// Write them exactly once per process instead.
fn snapshot(name: &str) -> std::path::PathBuf {
    static FIXTURES: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join("aetia-cli-text");
        aetia_fixtures::write_all(&dir).expect("fixtures");
        dir
    });
    dir.join(format!("{name}.aetia"))
}

fn no_budgets() -> BudgetArgs {
    BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    }
}

#[test]
fn why_renders_the_chain_with_evidence_on_every_edge() {
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        no_budgets(),
        Format::Text,
    )
    .unwrap();

    assert!(out.contains("81.49.200.166"), "{out}");
    assert!(out.contains("nginx"), "{out}");
    assert!(out.contains("wget"), "{out}");
    assert!(out.contains("/tmp/vUgefal"), "{out}");
    assert!(out.contains("[root]"), "{out}");
    assert!(out.contains("[target]"), "{out}");
    assert!(
        out.contains("rec#18402119") || out.contains("rec#18_402_119"),
        "{out}"
    );
    assert!(out.contains("complete: true"), "{out}");
}

#[test]
fn the_observation_time_is_echoed_in_the_header() {
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        no_budgets(),
        Format::Text,
    )
    .unwrap();
    // t=4000ns after the epoch, formatted at nanosecond precision.
    assert!(out.contains("at 1970-01-01T00:00:00.000004000Z"), "{out}");
    assert!(out.contains("1 match"), "{out}");
}

#[test]
fn a_recreated_path_reports_both_matches_separately() {
    let (out, _) = run_closure_query(
        &snapshot("recreated-path"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        no_budgets(),
        Format::Text,
    )
    .unwrap();
    assert!(out.contains("2 matches"), "{out}");
}

#[test]
fn parallel_edges_collapse_in_display_while_the_count_stays_honest() {
    let (out, _) = run_closure_query(
        &snapshot("read-storm"),
        QueryKind::Why,
        "pid:700",
        None,
        None,
        no_budgets(),
        Format::Text,
    )
    .unwrap();

    assert!(
        out.contains("Read x40000") || out.contains("Read ×40000"),
        "{out}"
    );
    assert!(
        out.contains("edges: 40000"),
        "the underlying count is never hidden:\n{out}"
    );
}

#[test]
fn a_truncated_frontier_is_labelled_as_such_not_as_a_root() {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: Some(2),
    };
    let (out, code) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        budgets,
        Format::Text,
    )
    .unwrap();

    assert!(out.contains("[truncated frontier]"), "{out}");
    assert!(out.contains("complete: false"), "{out}");
    assert!(out.contains("truncation: max-depth"), "{out}");
    assert_eq!(
        code.code(),
        0,
        "truncation alone is a real answer, not a failure"
    );
}

#[test]
fn an_explicit_observation_time_excludes_the_false_dependency() {
    let (out, _) = run_closure_query(
        &snapshot("false-dependency"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        Some("4000"),
        no_budgets(),
        Format::Text,
    )
    .unwrap();
    assert!(
        !out.contains("/etc/shadow"),
        "the later read must not appear:\n{out}"
    );
}

#[test]
fn impact_renders_forward_from_the_entry_point() {
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Impact,
        "pid:4721",
        None,
        Some("0"),
        no_budgets(),
        Format::Text,
    )
    .unwrap();
    assert!(out.contains("/tmp/vUgefal"), "{out}");
}

#[test]
fn path_renders_the_route_between_two_selectors() {
    let (out, code) = run_path_query(
        &snapshot("wget-drop"),
        "pid:4721",
        "/tmp/vUgefal",
        "0",
        Format::Text,
    )
    .unwrap();
    assert!(out.contains("hops: 3"), "{out}");
    assert!(out.contains("nginx"), "{out}");
    assert_eq!(code.code(), 0);
}

#[test]
fn an_unreachable_path_says_so_and_is_not_an_error() {
    let (out, code) = run_path_query(
        &snapshot("wget-drop"),
        "/tmp/vUgefal",
        "pid:4721",
        "0",
        Format::Text,
    )
    .unwrap();
    assert!(out.contains("no path"), "{out}");
    assert_eq!(code.code(), 0);
}

#[test]
fn a_selector_matching_nothing_exits_with_code_two() {
    let err = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/nonexistent",
        None,
        None,
        no_budgets(),
        Format::Text,
    )
    .unwrap_err();
    assert_eq!(err.exit_code().code(), 2);
}

/// `ancestors` and `descendants` return an UNCLASSIFIED closure: both `roots`
/// and `truncated_at` are empty by construction. Starting the tree at the
/// target instead collapses the whole explanation to one line, because the
/// target is a sink of the rendered edge set and has no outgoing edges in it.
/// The renderer must fall back to the structural roots of what it is drawing.
#[test]
fn ancestors_renders_the_whole_chain_not_just_the_target() {
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Ancestors,
        "/tmp/vUgefal",
        None,
        None,
        no_budgets(),
        Format::Text,
    )
    .unwrap();

    assert!(out.contains("81.49.200.166:80"), "{out}");
    assert!(out.contains("Process 4721"), "{out}");
    assert!(out.contains("Process 4988"), "{out}");
    assert!(out.contains("Process 4991"), "{out}");
    assert!(out.contains("File /tmp/vUgefal"), "{out}");
    assert!(out.contains("nodes: 5"), "{out}");
}

/// `impact` is a FORWARD closure, so its `roots` are the sinks where influence
/// stopped. Walking src -> dst from a sink renders nothing, collapsing the
/// tree to a single node. The brief's impact test above passes on the one line
/// that happens to render; this one pins the whole downstream chain.
#[test]
fn impact_renders_every_node_it_influenced_not_only_the_sink() {
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Impact,
        "pid:4721",
        None,
        Some("0"),
        no_budgets(),
        Format::Text,
    )
    .unwrap();

    assert!(out.contains("Process 4721"), "{out}");
    assert!(
        out.contains("Process 4988"),
        "the shell is downstream:\n{out}"
    );
    assert!(out.contains("Process 4991"), "wget is downstream:\n{out}");
    assert!(out.contains("File /tmp/vUgefal"), "{out}");
    assert!(out.contains("nodes: 4"), "{out}");
}
