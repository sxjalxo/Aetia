//! The benchmark measures its own ingest loop, because per-stage timing needs
//! hooks `build()` does not have. This test is what keeps the two in step: if
//! they ever diverge, the benchmark is measuring something the product does
//! not do, and that must fail loudly rather than quietly.

use aetia_graph::Graph;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-bench-parity").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

#[test]
fn the_bench_loop_and_build_agree_on_the_graph_and_the_report() {
    let d = dir("the_bench_loop_and_build_agree_on_the_graph_and_the_report");
    let (input, _) = aetia_fixtures::synthetic_trace(&d, 5_000, 99).expect("trace");

    let via_build = d.join("build.aetia");
    aetia_cli::build(
        std::slice::from_ref(&input),
        &via_build,
        aetia_cli::SourceKind::Cadets,
        false,
        None,
        None,
        false,
    )
    .expect("build");
    let built = Graph::open(&via_build).expect("open build output");

    let via_bench = d.join("bench.aetia");
    let ingested = aetia_bench::ingest::ingest(&input, &via_bench).expect("bench ingest");
    let benched = Graph::open(&via_bench).expect("open bench output");

    assert_eq!(built.counts(), benched.counts(), "same nodes and edges");
    assert_eq!(
        built.report(),
        benched.report(),
        "same ingest report: every drop counter must agree"
    );
    assert_eq!(
        built.section_bytes(),
        benched.section_bytes(),
        "same snapshot layout, byte for byte per section"
    );
    // The graph the bench returns in memory must match what it wrote.
    assert_eq!(ingested.graph.counts(), benched.counts());
    assert_eq!(ingested.graph.report(), benched.report());
}

/// The synthetic trace has no unsupported or malformed records, so the error
/// arms of the loop are only exercised by inputs that do.
#[test]
fn the_bench_loop_and_build_agree_on_inputs_with_drops() {
    let d = dir("the_bench_loop_and_build_agree_on_inputs_with_drops");
    let inputs = [
        aetia_fixtures::malformed_trace(&d).expect("malformed"),
        aetia_fixtures::severed_frontier_trace(&d).expect("severed"),
    ];
    for (i, input) in inputs.iter().enumerate() {
        let via_build = d.join(format!("build{i}.aetia"));
        aetia_cli::build(
            std::slice::from_ref(input),
            &via_build,
            aetia_cli::SourceKind::Cadets,
            false,
            None,
            None,
            false,
        )
        .expect("build");
        let built = Graph::open(&via_build).expect("open");

        let via_bench = d.join(format!("bench{i}.aetia"));
        aetia_bench::ingest::ingest(input, &via_bench).expect("bench ingest");
        let benched = Graph::open(&via_bench).expect("open");

        assert_eq!(built.counts(), benched.counts(), "input {i}");
        assert_eq!(built.report(), benched.report(), "input {i}");
        assert_eq!(built.section_bytes(), benched.section_bytes(), "input {i}");
    }
}
