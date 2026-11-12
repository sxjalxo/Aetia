use aetia_cli::cli::BudgetArgs;
use aetia_cli::{run_closure_query, run_path_query, Format, QueryKind};

/// Written once per process: tests run concurrently and rewriting a snapshot
/// truncates a file another test is mmapping.
fn snapshot(name: &str) -> std::path::PathBuf {
    static FIXTURES: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join("aetia-cli-machine");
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

fn why_json(name: &str, selector: &str, budgets: BudgetArgs) -> serde_json::Value {
    let (out, _) = run_closure_query(
        &snapshot(name),
        QueryKind::Why,
        selector,
        None,
        None,
        budgets,
        Format::Json,
        false,
        false,
    )
    .unwrap();
    serde_json::from_str(&out).expect("valid json")
}

#[test]
fn json_carries_its_own_schema_version_and_the_query_that_produced_it() {
    let v = why_json("wget-drop", "/tmp/vUgefal", no_budgets());
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["query"]["kind"], "why");
    assert_eq!(v["query"]["selector"], "/tmp/vUgefal");
    assert!(v["query"]["at"].is_string());
    assert_eq!(v["result"]["complete"], true);
    assert_eq!(v["result"]["truncation_reason"], serde_json::Value::Null);
}

#[test]
fn json_edges_carry_their_source_offsets() {
    let v = why_json("wget-drop", "/tmp/vUgefal", no_budgets());
    let edges = v["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 4);
    for e in edges {
        assert!(e["source_offset"].is_u64(), "every edge is traceable: {e}");
        assert!(e["ts"].is_string());
        assert!(e["kind"].is_string());
    }
}

#[test]
fn json_never_carries_timings() {
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        no_budgets(),
        Format::Json,
        false,
        true,
    )
    .unwrap();
    assert!(!out.contains("elapsed"), "{out}");
    assert!(!out.contains("nanos"), "{out}");
}

#[test]
fn json_output_is_byte_stable_across_runs() {
    let a = why_json("multi-root", "/tmp/staged", no_budgets());
    let b = why_json("multi-root", "/tmp/staged", no_budgets());
    assert_eq!(a, b);
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
}

#[test]
fn json_reports_roots_and_truncated_frontiers_separately() {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: Some(2),
    };
    let v = why_json("wget-drop", "/tmp/vUgefal", budgets);
    assert_eq!(v["result"]["complete"], false);
    assert_eq!(v["result"]["truncation_reason"], "max-depth");
    assert!(!v["truncated_at"].as_array().unwrap().is_empty());
    assert_eq!(v["roots"].as_array().unwrap().len(), 0);
}

#[test]
fn json_keeps_every_parallel_edge() {
    let v = why_json("read-storm", "pid:700", no_budgets());
    assert_eq!(
        v["edges"].as_array().unwrap().len(),
        40_000,
        "collapse is a display concern and must not reach machine output"
    );
}

#[test]
fn dot_output_is_parseable_shaped_and_labels_the_target() {
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        no_budgets(),
        Format::Dot,
        false,
        false,
    )
    .unwrap();
    assert!(out.starts_with("digraph aetia {"), "{out}");
    assert!(out.trim_end().ends_with('}'), "{out}");
    assert!(out.contains("->"), "{out}");
    assert!(out.contains("target"), "{out}");
}

#[test]
fn fail_on_truncated_turns_an_incomplete_answer_into_exit_three() {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: Some(1),
    };
    let (_, code) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        budgets,
        Format::Text,
        true,
        false,
    )
    .unwrap();
    assert_eq!(code.code(), 3);
}

#[test]
fn without_the_flag_a_truncated_answer_still_exits_zero() {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: Some(1),
    };
    let (_, code) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        budgets,
        Format::Text,
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        code.code(),
        0,
        "truncation is a real answer, honestly labelled"
    );
}

#[test]
fn path_json_reports_hops_and_both_endpoints() {
    let (out, _) = run_path_query(
        &snapshot("wget-drop"),
        "pid:4721",
        "/tmp/vUgefal",
        "0",
        Format::Json,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["query"]["kind"], "path");
    assert_eq!(v["result"]["hops"], 3);
    assert_eq!(v["nodes"].as_array().unwrap().len(), 4);
}
