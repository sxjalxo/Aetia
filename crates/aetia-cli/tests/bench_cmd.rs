use aetia_cli::{run_bench, BenchWhat};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-bench-cmd").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

#[test]
fn bench_all_writes_a_two_tier_results_document() {
    let d = dir("bench_all_writes_a_two_tier_results_document");
    let out = d.join("results.json");
    let summary = run_bench(BenchWhat::All, &out, 2_000, 17, 3, false).expect("bench");

    assert!(summary.contains("events/sec"), "{summary}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");

    assert_eq!(v["schema_version"], serde_json::json!(1));
    assert_eq!(v["config"]["scale"], serde_json::json!(2000));
    assert_eq!(v["config"]["seed"], serde_json::json!(17));
    assert!(v["deterministic"]["nodes"].as_u64().unwrap() > 0);
    assert!(!v["deterministic"]["section_bytes"]
        .as_object()
        .unwrap()
        .is_empty());
    assert!(v["measured"]["events_per_sec"].as_f64().unwrap() > 0.0);
    assert!(
        v["deterministic"]["events_per_sec"].is_null(),
        "machine-dependent figures never enter the gated tier"
    );
}

#[test]
fn quick_overrides_scale_and_iterations() {
    let d = dir("quick_overrides_scale_and_iterations");
    let out = d.join("results.json");
    run_bench(BenchWhat::All, &out, 999_999, 1, 999, true).expect("bench");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");
    assert_eq!(v["config"]["quick"], serde_json::json!(true));
    assert_eq!(v["config"]["scale"], serde_json::json!(5000));
    assert_eq!(v["config"]["iterations"], serde_json::json!(5));
}

#[test]
fn build_measures_the_graph_and_leaves_the_query_maps_empty() {
    let d = dir("build_measures_the_graph_and_leaves_the_query_maps_empty");
    let out = d.join("results.json");
    let summary = run_bench(BenchWhat::Build, &out, 2_000, 17, 3, false).expect("bench");
    assert!(summary.contains("bench-work"), "{summary}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");
    assert!(v["deterministic"]["nodes"].as_u64().unwrap() > 0);
    assert!(v["deterministic"]["edges"].as_u64().unwrap() > 0);
    for k in [
        "query_frontier_pops",
        "query_edges_examined",
        "query_nodes_in_result",
    ] {
        assert!(v["deterministic"][k].as_object().unwrap().is_empty(), "{k}");
    }
    assert!(v["measured"]["query_p50_us"]
        .as_object()
        .unwrap()
        .is_empty());
}
