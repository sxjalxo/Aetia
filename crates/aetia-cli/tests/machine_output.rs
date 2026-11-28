mod common;
use aetia_cli::cli::BudgetArgs;
use aetia_cli::{run_closure_query, run_path_query, Format, QueryKind};
use common::snapshot;

fn no_budgets() -> BudgetArgs {
    BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    }
}

fn why_doc(name: &str, selector: &str, budgets: BudgetArgs) -> serde_json::Value {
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

/// The first (for these tests, only) result, with the document's
/// `schema_version` carried alongside so per-result assertions read flat.
fn why_json(name: &str, selector: &str, budgets: BudgetArgs) -> serde_json::Value {
    let doc = why_doc(name, selector, budgets);
    let mut first = doc["results"][0].clone();
    first["schema_version"] = doc["schema_version"].clone();
    first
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

/// `path`'s single result, with the document's `schema_version` carried
/// alongside, exactly as `why_json` does for the closure queries.
fn path_json(fixture: &str, from: &str, to: &str, after: &str) -> serde_json::Value {
    let doc = path_doc(fixture, from, to, after);
    let mut first = doc["results"][0].clone();
    first["schema_version"] = doc["schema_version"].clone();
    first
}

fn path_doc(fixture: &str, from: &str, to: &str, after: &str) -> serde_json::Value {
    let (out, _) =
        run_path_query(&snapshot(fixture), from, to, after, Format::Json, false).unwrap();
    serde_json::from_str(&out).expect("valid json")
}

#[test]
fn path_json_reports_hops_and_both_endpoints() {
    let v = path_json("wget-drop", "pid:4721", "/tmp/vUgefal", "0");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["query"]["kind"], "path");
    assert_eq!(v["result"]["hops"], 3);
    assert_eq!(v["nodes"].as_array().unwrap().len(), 4);
}

#[test]
fn an_ambiguous_selector_yields_one_document_with_one_result_per_match() {
    let v = why_doc("recreated-path", "/tmp/vUgefal", no_budgets());
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["results"].as_array().unwrap().len(), 2);
}

#[test]
fn a_single_match_is_still_a_one_element_results_array() {
    let v = why_doc("wget-drop", "/tmp/vUgefal", no_budgets());
    assert_eq!(v["results"].as_array().unwrap().len(), 1);
}

#[test]
fn dot_labels_an_incomplete_result_at_graph_level() {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: Some(2),
    };
    let (out, _) = run_closure_query(
        &snapshot("wget-drop"),
        QueryKind::Why,
        "/tmp/vUgefal",
        None,
        None,
        budgets,
        Format::Dot,
        false,
        false,
    )
    .unwrap();
    assert!(out.contains("INCOMPLETE: truncated (max-depth)"), "{out}");
    assert!(out.contains("truncated frontier"), "{out}");
}

/// Fix 2: `path` must be the same document as every other query. A consumer
/// running `jq '.results[]'` across a pipeline of queries gets nothing back
/// from `path` if it ships a second, incompatible schema.
#[test]
fn path_json_is_one_results_array_like_every_other_query() {
    let doc = path_doc("wget-drop", "pid:4721", "/tmp/vUgefal", "0");
    assert_eq!(doc["schema_version"], 1);
    let results = doc["results"].as_array().expect("a results array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["query"]["kind"], "path");
    assert_eq!(results[0]["result"]["complete"], true);
}

/// Fixes 1 and 2: no route is an answer, and it is an answer in the format
/// that was asked for. It used to emit an English sentence at exit 0, which a
/// consumer could not tell apart from the tool breaking.
#[test]
fn a_route_that_does_not_exist_is_still_a_json_document() {
    let (out, code) = run_path_query(
        &snapshot("wget-drop"),
        "/tmp/vUgefal",
        "pid:4721",
        "0",
        Format::Json,
        false,
    )
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&out).expect("valid json");
    assert_eq!(doc["schema_version"], 1);
    assert_eq!(doc["results"].as_array().unwrap().len(), 0);
    assert_eq!(code.code(), 0);
}

/// Fix 1: and in DOT, an empty digraph rather than prose graphviz cannot read.
#[test]
fn a_route_that_does_not_exist_is_still_a_digraph() {
    let (out, code) = run_path_query(
        &snapshot("wget-drop"),
        "/tmp/vUgefal",
        "pid:4721",
        "0",
        Format::Dot,
        false,
    )
    .unwrap();
    assert!(out.starts_with("digraph aetia {"), "{out}");
    assert!(out.trim_end().ends_with('}'), "{out}");
    assert!(!out.contains("->"), "no route means no edges: {out}");
    assert!(out.contains("no path"), "and it says so: {out}");
    assert_eq!(code.code(), 0);
}

/// Fixes 2 and 3: the observation anchor the spec requires always be echoed,
/// and the match counts that say the selector was ambiguous.
#[test]
fn path_json_echoes_the_anchor_and_both_match_counts() {
    let v = path_json("recreated-path", "pid:4991", "/tmp/vUgefal", "0");
    assert_eq!(v["query"]["from"], "pid:4991");
    assert_eq!(v["query"]["to"], "/tmp/vUgefal");
    assert_eq!(v["query"]["after"], "1970-01-01T00:00:00.000000000Z");
    assert_eq!(v["query"]["from_matches"], 1);
    assert_eq!(
        v["query"]["to_matches"], 2,
        "the re-created file is two entities"
    );
}

/// The anchor is echoed on the no-route branch too: "nothing after this
/// instant" is only meaningful if the instant is stated.
#[test]
fn a_missing_route_still_echoes_the_anchor_in_dot() {
    let (out, _) = run_path_query(
        &snapshot("recreated-path"),
        "/tmp/vUgefal",
        "pid:4991",
        "0",
        Format::Dot,
        false,
    )
    .unwrap();
    assert!(out.contains("1970-01-01T00:00:00.000000000Z"), "{out}");
    assert!(out.contains("2 matches"), "{out}");
}

/// Fix 5: a node id is an index into one document and renumbers on the next
/// build. A consumer that stores the target and compares it across rebuilds
/// needs an identity that survives one.
#[test]
fn json_carries_the_targets_stable_entity_beside_its_document_local_id() {
    let v = why_json("wget-drop", "/tmp/vUgefal", no_budgets());
    let entity = v["query"]["entity"].as_str().expect("a target entity");
    assert_eq!(entity.len(), 32, "a 32-hex-digit entity id: {entity}");

    // It is the entity of the node the id names, not of some other node.
    let target = v["query"]["target"].as_u64().unwrap();
    let node = v["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"].as_u64() == Some(target))
        .expect("the target is in nodes");
    assert_eq!(node["entity"], entity);
}

/// And the document says which of the two is safe to keep.
#[test]
fn json_says_which_identity_survives_a_rebuild() {
    let doc = why_doc("wget-drop", "/tmp/vUgefal", no_budgets());
    let note = doc["identity"].as_str().expect("an identity note");
    assert!(note.contains("nodes[].entity"), "{note}");
}
