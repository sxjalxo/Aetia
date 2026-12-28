//! The benchmark measures its own ingest loop, because per-stage timing needs
//! hooks `build()` does not have. This test is what keeps the two in step: if
//! they ever diverge, the benchmark is measuring something the product does
//! not do, and that must fail loudly rather than quietly.

use aetia_cli::BuildOptions;
use aetia_graph::Graph;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-bench-parity").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// Pins the PRE-COLLAPSE path. The bench loop does not deduplicate, so
/// `build(.., false)` here is `--no-dedupe`, not a default build: a person
/// running `aetia build` today gets the deduplicated graph. That configuration
/// is pinned by `the_default_build_differs_from_the_bench_loop_only_by_the_collapse`
/// below.
#[test]
fn the_bench_loop_and_build_agree_on_the_graph_and_the_report() {
    let d = dir("the_bench_loop_and_build_agree_on_the_graph_and_the_report");
    let (input, _) = aetia_fixtures::synthetic_trace(&d, 5_000, 99).expect("trace");

    let via_build = d.join("build.aetia");
    aetia_cli::build(
        std::slice::from_ref(&input),
        &via_build,
        aetia_cli::SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    let built = Graph::open(&via_build).expect("open build output");

    let via_bench = d.join("bench.aetia");
    let ingested = aetia_bench::ingest::ingest(std::slice::from_ref(&input), &via_bench)
        .expect("bench ingest");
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

/// The bench opens a real `CadetsSource` and reads through it, so its snapshot
/// must carry that adapter's own declaration. `Fidelity::unqualified()` there
/// would be a false claim in the file -- three established zeros over a trace
/// that dropped a value -- and the whole-report parity above would not catch
/// it, because it passes whenever both sides happen to be zero.
#[test]
fn the_bench_snapshot_carries_the_adapters_declaration() {
    let d = dir("the_bench_snapshot_carries_the_adapters_declaration");
    // A Principal whose userId is a name: present, not numeric, and not the
    // "-1" absence sentinel, so the adapter reads the value and discards it.
    let input = d.join("in.bin");
    aetia_cadets::write_ocf(
        &input,
        &[aetia_fixtures::datum(
            "Principal",
            vec![
                ("uuid", aetia_fixtures::cdm_uuid(1)),
                (
                    "userId",
                    apache_avro::types::Value::String("operator".into()),
                ),
            ],
        )],
        &aetia_fixtures::cdm_schema(),
    )
    .expect("write");

    let out = d.join("bench.aetia");
    aetia_bench::ingest::ingest(std::slice::from_ref(&input), &out).expect("bench ingest");
    let g = Graph::open(&out).expect("open bench output");
    assert_eq!(
        g.report().values_dropped,
        1,
        "the bench must declare what its adapter accounted, not three zeros"
    );
}

/// The default path, pinned against the benchmark's. The bench loop does not
/// deduplicate and deliberately never will (spec section 4), so this is not a
/// parity assertion -- a deduplicated graph cannot equal a plain one. What it
/// pins is that the two differ ONLY where they are meant to: the edge count
/// drops, every source offset survives, and the ingest report is identical in
/// every field but the one that records the collapse -- compared as a whole
/// struct, so a field added later is covered without anyone remembering to add
/// it here. A change to either path moves one of these.
#[test]
fn the_default_build_differs_from_the_bench_loop_only_by_the_collapse() {
    let d = dir("the_default_build_differs_from_the_bench_loop_only_by_the_collapse");
    let (input, _) = aetia_fixtures::synthetic_trace(&d, 5_000, 99).expect("trace");

    let plain_path = d.join("plain.aetia");
    aetia_cli::build(
        std::slice::from_ref(&input),
        &plain_path,
        aetia_cli::SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("plain build");
    let plain = Graph::open(&plain_path).expect("open plain");

    let dedup_path = d.join("dedup.aetia");
    aetia_cli::build(
        std::slice::from_ref(&input),
        &dedup_path,
        aetia_cli::SourceKind::Cadets,
        BuildOptions {
            dedupe: true,
            ..Default::default()
        },
    )
    .expect("dedup build");
    let dedup = Graph::open(&dedup_path).expect("open dedup");

    let bench_path = d.join("bench.aetia");
    aetia_bench::ingest::ingest(std::slice::from_ref(&input), &bench_path).expect("bench ingest");
    let benched = Graph::open(&bench_path).expect("open bench");

    // The benchmark measures the pre-collapse path: it equals the plain build.
    assert_eq!(
        benched.counts(),
        plain.counts(),
        "the bench loop must still match --no-dedupe"
    );

    // And the default path differs from it in exactly the intended way.
    assert_eq!(plain.counts().nodes, dedup.counts().nodes, "node count");
    assert!(
        dedup.counts().edges < plain.counts().edges,
        "the deduplicated build must have fewer edges: either the collapse stopped working or the generator stopped producing exact duplicates"
    );
    assert!(
        plain.counts().edges - dedup.counts().edges <= plain.report().duplicate_edges,
        "the collapse cannot remove more edges than share (src, dst, kind)"
    );
    // The plain count is seed-independent (scale + processes - 1) and tests the
    // adapter's mapping; the deduplicated count is the pin that does the work.
    assert_eq!(plain.counts().edges, 5_049, "plain edge count, seed 99");
    assert_eq!(
        dedup.counts().edges,
        4_520,
        "deduplicated edge count, seed 99"
    );

    let offsets = |g: &Graph| {
        let mut v: Vec<u64> = (0..g.counts().edges as u32)
            .flat_map(|i| g.edge(aetia_model::EdgeId(i)).source_offsets().to_vec())
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(
        offsets(&plain),
        offsets(&dedup),
        "the collapse discards no record"
    );

    // The two reports must be identical except for the single flag that records
    // how the build was run. Normalising that flag and comparing the whole struct
    // covers every field -- including any field added later. An enumerated list of
    // fields is a list that goes stale, and `edges_by_kind` is exactly the kind of
    // entry such a list forgets.
    assert!(
        dedup.report().deduped,
        "the default build must record the collapse"
    );
    assert!(
        !plain.report().deduped,
        "the opt-out build must record that it did not"
    );
    let mut normalised = dedup.report().clone();
    normalised.deduped = false;
    assert_eq!(
        &normalised,
        plain.report(),
        "a collapse must change nothing in the report except the flag recording it"
    );
}

/// The synthetic trace has no unsupported or malformed records, so the error
/// arms of the loop are only exercised by inputs that do.
#[test]
fn the_bench_loop_and_build_agree_on_inputs_with_drops() {
    let d = dir("the_bench_loop_and_build_agree_on_inputs_with_drops");
    let inputs = [
        aetia_fixtures::malformed_trace(&d).expect("malformed"),
        aetia_fixtures::severed_frontier_trace(&d).expect("severed"),
        aetia_fixtures::unix_socket_trace(&d).expect("sockets"),
    ];
    for (i, input) in inputs.iter().enumerate() {
        let via_build = d.join(format!("build{i}.aetia"));
        aetia_cli::build(
            std::slice::from_ref(input),
            &via_build,
            aetia_cli::SourceKind::Cadets,
            BuildOptions::default(),
        )
        .expect("build");
        let built = Graph::open(&via_build).expect("open");

        let via_bench = d.join(format!("bench{i}.aetia"));
        aetia_bench::ingest::ingest(std::slice::from_ref(input), &via_bench).expect("bench ingest");
        let benched = Graph::open(&via_bench).expect("open");

        assert_eq!(built.counts(), benched.counts(), "input {i}");
        assert_eq!(built.report(), benched.report(), "input {i}");
        assert_eq!(built.section_bytes(), benched.section_bytes(), "input {i}");
    }
}

/// Parity across SEVERAL inputs, which the bench loop could not hold before.
///
/// It named every manifest row after its one input path, so for two inputs it
/// produced two rows with the same name while `build` produced each file's own
/// — a divergence its own comment acknowledged and this test was shaped to
/// avoid. A real dataset is the reason it matters: DARPA E3 CADETS ships as
/// three Avro files of one topic, read as one logical trace.
#[test]
fn the_bench_loop_and_build_agree_across_several_inputs() {
    let d = dir("the_bench_loop_and_build_agree_across_several_inputs");
    // Two different traces, so the manifest rows differ in BOTH name and
    // record count. Two copies of one file would let a wrong name pass.
    let (first, _) = aetia_fixtures::synthetic_trace(&d, 5_000, 99).expect("trace");
    let (second, _) = aetia_fixtures::synthetic_trace(&d, 3_000, 7).expect("trace");
    assert_ne!(first, second, "two distinct inputs");
    let inputs = vec![first, second];

    let via_build = d.join("build.aetia");
    aetia_cli::build(
        &inputs,
        &via_build,
        aetia_cli::SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    let built = Graph::open(&via_build).expect("open build output");

    let via_bench = d.join("bench.aetia");
    aetia_bench::ingest::ingest(&inputs, &via_bench).expect("bench ingest");
    let benched = Graph::open(&via_bench).expect("open bench output");

    assert_eq!(built.counts(), benched.counts(), "same nodes and edges");
    assert_eq!(
        built.report(),
        benched.report(),
        "same ingest report, input manifest included: each input must carry \
         its own name and its own record count"
    );
    assert_eq!(
        built.section_bytes(),
        benched.section_bytes(),
        "same snapshot layout, byte for byte per section"
    );

    // Stated explicitly, because an equal-but-wrong manifest is the failure
    // this test exists for: two rows, two distinct names, both non-zero.
    let manifest = &built.report().inputs;
    assert_eq!(manifest.len(), 2, "{manifest:?}");
    assert_ne!(manifest[0].name, manifest[1].name, "{manifest:?}");
    assert!(manifest.iter().all(|i| i.records > 0), "{manifest:?}");
}
