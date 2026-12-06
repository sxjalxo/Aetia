use aetia_cli::{run_bench, BenchWhat};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-bench-cmd").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// Stand in for blessing: run once without a gate and keep its deterministic
/// tier as the baseline.
fn write_baseline_from(out: &std::path::Path, base: &std::path::Path) {
    run_bench(BenchWhat::All, out, &[], &[], 2_000, 17, 3, false, None).expect("bench");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out).expect("read")).expect("json");
    std::fs::create_dir_all(base.parent().unwrap()).unwrap();
    std::fs::write(base, v["deterministic"].to_string()).expect("write baseline");
}

#[test]
fn bench_all_writes_a_two_tier_results_document() {
    let d = dir("bench_all_writes_a_two_tier_results_document");
    let out = d.join("results.json");
    let summary =
        run_bench(BenchWhat::All, &out, &[], &[], 2_000, 17, 3, false, None).expect("bench");

    assert!(summary.contains("events/sec"), "{summary}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");

    assert_eq!(v["schema_version"], serde_json::json!(3));
    assert_eq!(v["config"]["deduped"], serde_json::json!(false));
    // The workload is tagged, so a reader cannot mistake a generated trace's
    // parameters for a real input's identity.
    assert_eq!(
        v["config"]["workload"]["kind"],
        serde_json::json!("synthetic")
    );
    assert_eq!(v["config"]["workload"]["scale"], serde_json::json!(2000));
    assert_eq!(v["config"]["workload"]["seed"], serde_json::json!(17));
    assert!(
        v["config"]["workload"]["inputs"].is_null(),
        "a generated run carries no input manifest: {v}"
    );
    assert!(v["deterministic"]["nodes"].as_u64().unwrap() > 0);
    assert!(!v["deterministic"]["section_bytes"]
        .as_object()
        .unwrap()
        .is_empty());
    assert!(v["measured"]["events_per_sec"].as_f64().unwrap() > 0.0);
    // The gated tier, walked as the binary actually wrote it. The previous
    // version of this assertion read `v["deterministic"]["events_per_sec"]
    // .is_null()`, and `events_per_sec` is a field of `Measured` — so it was
    // `Null` by construction and could not fail. It would have passed with
    // `deterministic` serialized as `{}`, with every field renamed, or with a
    // float present under any other name, which is the one thing it claimed
    // to forbid.
    let det = &v["deterministic"];
    let obj = det.as_object().expect("the gated tier is an object");
    assert!(!obj.is_empty(), "the gated tier is populated");
    assert!(
        obj.contains_key("nodes") && obj.contains_key("report"),
        "a rename must fail this test, not pass it silently: {det}"
    );
    assert!(
        !aetia_bench::contains_float(det),
        "a float in the gated tier would make CI flake against an exact baseline: {det}"
    );
    for k in [
        "events_per_sec",
        "mb_per_sec",
        "peak_rss_bytes",
        "stage_us",
        "query_p50_us",
    ] {
        assert!(
            !obj.contains_key(k),
            "machine-dependent {k} entered the gated tier"
        );
    }
}

#[test]
fn quick_overrides_scale_and_iterations() {
    let d = dir("quick_overrides_scale_and_iterations");
    let out = d.join("results.json");
    run_bench(BenchWhat::All, &out, &[], &[], 999_999, 1, 999, true, None).expect("bench");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");
    assert_eq!(v["config"]["quick"], serde_json::json!(true));
    assert_eq!(v["config"]["workload"]["scale"], serde_json::json!(5000));
    assert_eq!(v["config"]["iterations"], serde_json::json!(5));
}

#[test]
fn build_measures_the_graph_and_leaves_the_query_maps_empty() {
    let d = dir("build_measures_the_graph_and_leaves_the_query_maps_empty");
    let out = d.join("results.json");
    let summary =
        run_bench(BenchWhat::Build, &out, &[], &[], 2_000, 17, 3, false, None).expect("bench");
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

#[test]
fn a_baseline_is_blessed_then_matched_then_a_drift_fails_the_run() {
    let d = dir("a_baseline_is_blessed_then_matched_then_a_drift_fails_the_run");
    let out = d.join("results.json");
    let base = d.join("baselines").join("b.json");

    // Absent: the gate fails rather than blessing itself.
    let err = run_bench(
        BenchWhat::All,
        &out,
        &[],
        &[],
        2_000,
        17,
        3,
        false,
        Some(&base),
    )
    .expect_err("absent baseline");
    assert!(err.to_string().contains("UPDATE_BASELINE=1"), "{err}");
    assert!(!base.exists(), "nothing was written");
    write_baseline_from(&out, &base);

    // Same inputs: matches.
    let second = run_bench(
        BenchWhat::All,
        &out,
        &[],
        &[],
        2_000,
        17,
        3,
        false,
        Some(&base),
    )
    .expect("match");
    assert!(second.contains("matches"), "{second}");

    // A different seed is a different graph: the run fails and says where.
    let err = run_bench(
        BenchWhat::All,
        &out,
        &[],
        &[],
        2_000,
        18,
        3,
        false,
        Some(&base),
    )
    .expect_err("drift must fail");
    let msg = err.to_string();
    assert!(msg.contains("deterministic metrics moved"), "{msg}");
    assert!(msg.contains("baseline"), "{msg}");
    assert!(out.exists(), "results are still written for inspection");
}

#[test]
fn a_baseline_blessed_by_a_different_mode_is_a_mismatch() {
    let d = dir("a_baseline_blessed_by_a_different_mode_is_a_mismatch");
    let out = d.join("results.json");
    let base = d.join("b.json");
    write_baseline_from(&out, &base);
    let err = run_bench(
        BenchWhat::Build,
        &out,
        &[],
        &[],
        2_000,
        17,
        3,
        false,
        Some(&base),
    )
    .expect_err("build against an all baseline");
    assert!(err.to_string().contains("query_frontier_pops"), "{err}");
}

/// A CADETS Avro container on disk, which is what `--input` takes. It is
/// generated here, but nothing downstream knows that: `ingest` opens it
/// through `CadetsSource` exactly as it opens a DARPA file. Section 9 requires
/// the gate stay fixture-scale, so the real E3 trace is deliberately not used.
fn a_trace_on_disk(d: &std::path::Path) -> std::path::PathBuf {
    let (input, _) = aetia_bench::synthetic_trace(d, 2_000, 17).expect("trace");
    input
}

#[test]
fn a_file_workload_names_the_inputs_it_read_and_no_scale() {
    // `scale` and `seed` describe a generated trace. On a real input they are
    // not zero, not null-but-present: the variant does not have them at all,
    // and the input manifest stands where they would.
    let d = dir("file_workload");
    let input = a_trace_on_disk(&d);
    let out = d.join("results.json");
    let summary = run_bench(
        BenchWhat::Build,
        &out,
        std::slice::from_ref(&input),
        &[],
        0,
        0,
        3,
        false,
        None,
    )
    .expect("bench");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");

    assert_eq!(v["config"]["workload"]["kind"], serde_json::json!("file"));
    assert!(v["config"]["workload"]["scale"].is_null(), "{v}");
    assert!(v["config"]["workload"]["seed"].is_null(), "{v}");
    let inputs = v["config"]["workload"]["inputs"]
        .as_array()
        .unwrap_or_else(|| panic!("an input manifest: {v}"));
    assert_eq!(inputs.len(), 1, "{v}");
    // The file name, not the full path: a manifest is evidence about the
    // trace, not about one machine's directory layout.
    assert_eq!(
        inputs[0]["name"],
        serde_json::json!(input.file_name().unwrap().to_string_lossy().into_owned())
    );
    assert!(inputs[0]["records"].as_u64().unwrap() > 0, "{v}");

    // A pre-collapse figure on a real input too, and it says so both places.
    assert_eq!(v["config"]["deduped"], serde_json::json!(false));
    assert!(summary.contains("pre-collapse"), "{summary}");
    assert!(
        !summary.contains("scale:"),
        "a real run must not print a generated trace's parameters: {summary}"
    );

    // The gated tier is walked against the real file, not only the literal:
    // a float reaching it would make the baseline comparison machine-dependent.
    assert!(
        !aetia_bench::contains_float(&v["deterministic"]),
        "a float in the gated tier: {v}"
    );
}

#[test]
fn a_file_workload_measures_one_query_per_named_target() {
    // Case names come from the selectors, so a reader can tell which target a
    // latency belongs to. The synthetic case names cannot appear here.
    let d = dir("file_workload_targets");
    let input = a_trace_on_disk(&d);
    let out = d.join("results.json");
    let targets = vec!["path:/synth/0".to_string()];
    run_bench(
        BenchWhat::All,
        &out,
        std::slice::from_ref(&input),
        &targets,
        0,
        0,
        3,
        false,
        None,
    )
    .expect("bench");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");

    let pops = v["deterministic"]["query_frontier_pops"]
        .as_object()
        .expect("work counters");
    assert_eq!(pops.len(), 1, "{v}");
    assert!(pops.contains_key("why_path:/synth/0"), "{v}");
    assert!(
        !pops.contains_key("why_busiest_file"),
        "a real run must not report the generated case set: {v}"
    );
    // Latency stays in the ungated tier, keyed the same way.
    assert!(
        v["measured"]["query_p50_us"]["why_path:/synth/0"].is_u64(),
        "{v}"
    );
}

#[test]
fn a_file_workload_with_no_target_measures_no_query_rather_than_zero() {
    // An absent measurement is not a measurement of zero. `all` with no
    // target leaves the query maps empty instead of inventing a case.
    let d = dir("file_workload_no_target");
    let input = a_trace_on_disk(&d);
    let out = d.join("results.json");
    run_bench(
        BenchWhat::All,
        &out,
        std::slice::from_ref(&input),
        &[],
        0,
        0,
        3,
        false,
        None,
    )
    .expect("bench");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");
    assert_eq!(
        v["deterministic"]["query_frontier_pops"],
        serde_json::json!({}),
        "{v}"
    );
    assert_eq!(v["measured"]["query_p50_us"], serde_json::json!({}), "{v}");
}

#[test]
fn a_target_that_matches_nothing_is_an_error_not_an_empty_case_set() {
    let d = dir("file_workload_bad_target");
    let input = a_trace_on_disk(&d);
    let out = d.join("results.json");
    let targets = vec!["path:/no/such/file".to_string()];
    let err = run_bench(
        BenchWhat::All,
        &out,
        std::slice::from_ref(&input),
        &targets,
        0,
        0,
        3,
        false,
        None,
    )
    .expect_err("a target that matches nothing must fail");
    assert!(err.to_string().contains("/no/such/file"), "{err}");
}
