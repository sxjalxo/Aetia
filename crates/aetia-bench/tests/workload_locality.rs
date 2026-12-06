use aetia_model::{NodeId, NodeKind, Timestamp};
use aetia_query::{why, Budgets};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-locality").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

struct Medians {
    fraction: f64,
    closure: u64,
    nodes: u64,
    sampled: usize,
}

/// The median closure over a deterministic sample of File nodes, and how big
/// the graph is. A single node is not a usable statistic here: the hub's
/// closure fraction ratio between 2k and 20k swings from 0.059 to 8.940 across
/// ten seeds. About twelve sampled nodes is the floor: at six, the medians were
/// still unstable (seed 7's small-scale median reached 0.7033).
fn median_closure(name: &str, scale: u64, seed: u64) -> Medians {
    let d = dir(name);
    let (input, _) = aetia_bench::synthetic_trace(&d, scale, seed).expect("trace");
    let snap = d.join("g.aetia");
    aetia_bench::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
    let g = aetia_graph::Graph::open(&snap).expect("open");
    let nodes = g.counts().nodes;
    let files: Vec<NodeId> = (0..nodes as u32)
        .map(NodeId)
        .filter(|&id| g.node(id).kind() == NodeKind::File)
        .collect();
    let step = (files.len() / 12).max(1);
    let mut closures: Vec<u64> = files
        .iter()
        .step_by(step)
        .map(|&id| {
            why(&g, id, Timestamp(i64::MAX), Budgets::default())
                .stats
                .nodes_in_result
        })
        .collect();
    closures.sort_unstable();
    let sampled = closures.len();
    // The element at index len/2: the median for an odd count, the upper of the
    // two middle elements for an even one.
    let closure = closures[sampled / 2];
    let fraction = closure as f64 / nodes as f64;
    Medians {
        fraction,
        closure,
        nodes,
        sampled,
    }
}

/// The headline property of this plan: as the system grows, a typical closure
/// covers a smaller fraction of it. Measured as the median over about twelve
/// sampled File nodes, at three seeds, between 2,000 and 20,000 events.
///
/// This is a claim about SYSTEM SIZE, not trace length. The generator grows the
/// entity population with scale (one file per twenty events). Holding the file
/// count constant instead makes the fraction RISE, to 0.9465, so a longer trace
/// over a fixed population still saturates. That is a stated limitation.
///
/// Measured (small median fraction, large median fraction, ratio, large median
/// closure): seed 5: 0.3295, 0.1738, 0.527, 146; seed 7: 0.6374, 0.1779, 0.279,
/// 145; seed 42: 0.3659, 0.0857, 0.234, 70. The generator is deterministic, so
/// these are exact and are pinned. Seed 5 is kept deliberately: it is where the
/// old single-node statistic rose 8.94x, the direct evidence that the median
/// fixes the real failure. The bounds are the property; the pins catch drift.
#[test]
fn the_closure_fraction_falls_as_scale_grows() {
    // Worst measured ratio 0.527: rounded up to the next 0.05 (0.55) plus 0.10.
    const FALL: f64 = 0.65;
    // Saturation ceiling for the small scale; worst measured 0.6374. A ratio
    // alone rewards saturation, so the small point must not be saturated.
    const SMALL_CEILING: f64 = 0.70;
    // A collapsed large closure must not read as success. Without this floor,
    // losing connectivity registers as improved locality: at seed 7, scales
    // 10,000 / 100,000, the large closure collapsed to 32 of 4,031 nodes
    // (0.79%) and every ratio assertion still passed. Worst measured here is
    // 70, so 40 sits below it and above that collapse. Do not lower it.
    const MIN_LARGE_CLOSURE: u64 = 40;
    // (seed, small fraction, large fraction, large closure), fractions at 4dp.
    const PINS: [(u64, i64, i64, u64); 3] = [
        (5, 3295, 1738, 146),
        (7, 6374, 1779, 145),
        (42, 3659, 857, 70),
    ];

    for (seed, p_small, p_large, p_closure) in PINS {
        let small = median_closure(&format!("frac_small_{seed}"), 2_000, seed);
        let large = median_closure(&format!("frac_large_{seed}"), 20_000, seed);
        let (sf, lf) = (small.fraction, large.fraction);
        eprintln!(
            "seed {seed}: 2k median={sf:.4} ({} sampled of {} nodes)  20k median={lf:.4}              closure={} ({} sampled of {} nodes)  ratio={:.4}",
            small.sampled,
            small.nodes,
            large.closure,
            large.sampled,
            large.nodes,
            lf / sf
        );
        assert!(
            sf <= SMALL_CEILING,
            "seed {seed}: the small scale is saturated ({sf:.4} > {SMALL_CEILING})"
        );
        assert!(
            lf <= sf * FALL,
            "seed {seed}: the median closure fraction must fall to at most {FALL} of its              small-scale value: 2k={sf:.4} 20k={lf:.4}"
        );
        assert!(
            large.closure >= MIN_LARGE_CLOSURE,
            "seed {seed}: the large closure collapsed to {} of {} nodes",
            large.closure,
            large.nodes
        );
        assert_eq!((sf * 10_000.0).round() as i64, p_small, "seed {seed} small");
        assert_eq!((lf * 10_000.0).round() as i64, p_large, "seed {seed} large");
        assert_eq!(large.closure, p_closure, "seed {seed} closure");
    }
}

/// Drop accounting is one of the two headline claims and no benchmark has
/// ever exercised it: every drop and severance counter has been zero.
#[test]
fn the_workload_exercises_drop_accounting_and_severance() {
    let d = dir("drops");
    let (input, _) = aetia_bench::synthetic_trace(&d, 4_000, 5).expect("trace");
    let snap = d.join("g.aetia");
    aetia_bench::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
    let g = aetia_graph::Graph::open(&snap).expect("open");
    let r = g.report();
    eprintln!(
        "drops: events_unsupported={} severed_nodes={} unattributable_drops={}",
        r.events_unsupported, r.severed_nodes, r.unattributable_drops
    );
    assert!(
        r.events_unsupported > 0,
        "the workload contains unmappable records"
    );
    // Deterministic, so asserted exactly. At 4,000 / seed 5 there are 80 ghost
    // records: 40 outbound-shape (real process to an undeclared file), 32
    // inbound-shape (undeclared writer onto a real file) and 8 with both ends
    // undeclared. All 80 are unsupported. Unattributable attributions: 40 + 32
    // (the undeclared end of each single-ghost record) + 16 (both ends of the 8
    // double-ghosts) = 88, because one record can attribute both endpoints.
    // Pinning the inbound/outbound split is what requires BOTH shapes; a ghost at
    // ts=0 would be malformed rather than unsupported and move the first number.
    assert_eq!(r.events_unsupported, 80);
    assert_eq!(r.severed_nodes, 51);
    assert_eq!(r.severed_inbound, 32, "the inbound-shape ghosts");
    assert_eq!(r.severed_outbound, 19, "the outbound-shape ghosts");
    assert_eq!(r.unattributable_drops, 88);
}

/// The severed-frontier path must actually run, not merely be reachable.
///
/// Run at 20k / seed 7, the closure-fraction test's own large point, not at the
/// 4k / seed 5 the drop-counter test uses. Measured: at 4k / seed 5 the busiest
/// file's closure is 3 nodes and reaches no severed node, so the assertion would
/// test the seed rather than the mechanism. At 20k / seed 7 the closure is 249
/// nodes with 12 severed terminals (seed 5: 256 and 12; 4k / seed 1: 77 and 6).
/// The count is exact because it catches drift. It does NOT reject deleting the
/// `is_terminal` filter from `severed_at`: every inbound-severed node in this
/// closure is already terminal, so that filter is a no-op here and the count
/// does not move. Terminality is guarded by `aetia-query`'s own
/// `a_drop_on_an_interior_node_leaves_the_answer_complete`, which fails under
/// that mutation.
#[test]
fn a_query_reports_a_severed_frontier() {
    let d = dir("severed");
    let (input, targets) = aetia_bench::synthetic_trace(&d, 20_000, 7).expect("trace");
    let snap = d.join("g.aetia");
    aetia_bench::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
    let g = aetia_graph::Graph::open(&snap).expect("open");
    let n = g.node_by_entity(targets.busiest_file).expect("target");
    let sg = why(&g, n, Timestamp(i64::MAX), Budgets::default());
    assert_eq!(
        sg.severed_at.len(),
        12,
        "severed drops in the workload must surface as a severed frontier"
    );
}

/// The time bound must prune. Keeping the unbounded case alongside is
/// deliberate: the comparison within one run is the evidence, and a bounded
/// case on its own would prove nothing about selectivity.
#[test]
fn the_time_bound_prunes_the_closure() {
    let d = dir("bounded");
    let (input, targets) = aetia_bench::synthetic_trace(&d, 8_000, 42).expect("trace");
    let snap = d.join("g.aetia");
    aetia_bench::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
    let g = aetia_graph::Graph::open(&snap).expect("open");
    let n = g.node_by_entity(targets.busiest_file).expect("target");

    let open = why(&g, n, Timestamp(i64::MAX), Budgets::default());
    let at_mid = why(&g, n, Timestamp(targets.mid_time), Budgets::default());
    eprintln!(
        "unbounded={} at_mid={}",
        open.stats.nodes_in_result, at_mid.stats.nodes_in_result
    );
    // Measured at 8,000 events, seed 42 (the benchmark's seed): 38 unbounded,
    // 33 at mid_time. The generator is deterministic, so these are exact.
    assert_eq!(open.stats.nodes_in_result, 38);
    assert_eq!(at_mid.stats.nodes_in_result, 33);
}

/// The budget path must execute, which a small result does not prove. A
/// truncation reason does. Checked at the test's scale and at the benchmark's
/// own `--quick` scale, because the published case is what CI gates on.
#[test]
fn the_budget_truncates_the_walk() {
    for (name, scale) in [("budgeted_8k", 8_000u64), ("budgeted_5k", 5_000)] {
        let d = dir(name);
        let (input, targets) = aetia_bench::synthetic_trace(&d, scale, 42).expect("trace");
        let snap = d.join("g.aetia");
        aetia_bench::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
        let g = aetia_graph::Graph::open(&snap).expect("open");
        let n = g.node_by_entity(targets.busiest_file).expect("target");

        let budgets = Budgets {
            max_nodes: Some(8),
            ..Default::default()
        };
        let sg = why(&g, n, Timestamp(i64::MAX), budgets);
        eprintln!("scale={scale} nodes_in_result={}", sg.stats.nodes_in_result);
        // The unbudgeted closure is 82 at 5,000 and 38 at 8,000 (seed 42); a
        // budget of 8 is well under both, so the walk must stop on it.
        assert_eq!(
            sg.truncation_reason,
            Some(aetia_query::TruncationReason::MaxNodes),
            "the node budget must be what stopped the walk at {scale}"
        );
        assert!(
            !sg.truncated_at.is_empty(),
            "a truncated walk reports its frontier"
        );
    }
}

/// The median-touched file is a different node from the hub. Its closure is
/// NOT assumed smaller: touch count and closure size are different things, and
/// measured at seed 42 the median file's closure is 83 against the hub's 82 at
/// 5,000 events, and 142 against 38 at 8,000. So this pins both exactly rather
/// than asserting an ordering the workload does not have.
#[test]
fn the_median_touched_file_is_a_distinct_target() {
    let d = dir("median");
    let (input, targets) = aetia_bench::synthetic_trace(&d, 8_000, 42).expect("trace");
    let snap = d.join("g.aetia");
    aetia_bench::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
    let g = aetia_graph::Graph::open(&snap).expect("open");
    assert_ne!(targets.median_touched_file, targets.busiest_file);
    let hub = g.node_by_entity(targets.busiest_file).expect("hub");
    let median = g
        .node_by_entity(targets.median_touched_file)
        .expect("median");
    let hub_closure = why(&g, hub, Timestamp(i64::MAX), Budgets::default());
    let median_closure = why(&g, median, Timestamp(i64::MAX), Budgets::default());
    assert_eq!(hub_closure.stats.nodes_in_result, 38);
    assert_eq!(median_closure.stats.nodes_in_result, 142);
}
