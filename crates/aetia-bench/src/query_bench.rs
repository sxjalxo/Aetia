use std::time::Instant;

use aetia_fixtures::SyntheticTargets;
use aetia_graph::Graph;
use aetia_model::{NodeId, Timestamp};
use aetia_query::{default_observation_time, impact, why, Budgets, Subgraph};

use crate::stats::percentile;
use crate::{Deterministic, Measured};

/// Run the fixed query set, recording the deterministic work counters and the
/// machine-dependent latency percentiles into their separate tiers.
///
/// `QueryStats` distinguishes `nodes_in_result` (the size of the answer) from
/// `frontier_pops` (the expansions actually performed). Both are recorded
/// under their own names, because the two can differ.
///
/// Without a depth budget each node is expanded exactly once, so for those
/// cases the two come out equal. `why_busiest_file_depth_capped` is the one
/// place they can differ: a depth-budgeted query walks level by level, and a
/// node that appears at more than one level is expanded once per level. On
/// this workload it does: 82 nodes in the result, 90 expansions.
///
/// Of the cases at `--quick`, every unbounded `why` reaches 30-42% of the
/// graph (`why_busiest_file` 41.0%, `why_median_touched_file` 41.5%,
/// `why_deepest_tail` 30.0%; `impact_mid_depth_process` 70.0%), while
/// `why_busiest_file_at_mid` reaches 8 nodes, 4%. The time bound, not the
/// choice of target, is what produces a closure resembling a real scoped
/// provenance query. `why_median_touched_file` is a second structurally
/// different target; it is not a typical or small-closure case.
///
/// A percentile that could not be computed is left out of the latency maps
/// rather than recorded as zero.
pub fn query_bench(
    g: &Graph,
    targets: &SyntheticTargets,
    iterations: u32,
    det: &mut Deterministic,
    meas: &mut Measured,
) {
    let at = Timestamp(i64::MAX);
    let cases: Vec<Case<'_>> = vec![
        (
            "why_busiest_file".into(),
            Box::new(move || {
                let n = g.node_by_entity(targets.busiest_file).unwrap_or_else(|| {
                    panic!(
                        "why_busiest_file: entity {:?} not in the graph",
                        targets.busiest_file
                    )
                });
                why(g, n, at, Budgets::default())
            }),
        ),
        (
            "why_median_touched_file".into(),
            Box::new(move || {
                let n = g
                    .node_by_entity(targets.median_touched_file)
                    .unwrap_or_else(|| {
                        panic!(
                            "why_median_touched_file: entity {:?} not in the graph",
                            targets.median_touched_file
                        )
                    });
                why(g, n, at, Budgets::default())
            }),
        ),
        (
            "why_busiest_file_at_mid".into(),
            Box::new(move || {
                let n = g.node_by_entity(targets.busiest_file).unwrap_or_else(|| {
                    panic!(
                        "why_busiest_file_at_mid: entity {:?} not in the graph",
                        targets.busiest_file
                    )
                });
                why(g, n, Timestamp(targets.mid_time), Budgets::default())
            }),
        ),
        (
            "why_busiest_file_budgeted".into(),
            Box::new(move || {
                let n = g.node_by_entity(targets.busiest_file).unwrap_or_else(|| {
                    panic!(
                        "why_busiest_file_budgeted: entity {:?} not in the graph",
                        targets.busiest_file
                    )
                });
                let budgets = Budgets {
                    max_nodes: Some(8),
                    ..Default::default()
                };
                why(g, n, at, budgets)
            }),
        ),
        (
            "why_busiest_file_depth_capped".into(),
            Box::new(move || {
                let n = g.node_by_entity(targets.busiest_file).unwrap_or_else(|| {
                    panic!(
                        "why_busiest_file_depth_capped: entity {:?} not in the graph",
                        targets.busiest_file
                    )
                });
                // A cap that cannot bind, so the answer is the unbudgeted
                // answer and nothing here depends on the within-level order.
                // What it gates is the level-synchronous frontier over every
                // level of a real closure, which is where the saving is: a
                // shallow binding cap would gate a case the change barely
                // touches.
                let budgets = Budgets {
                    max_depth: Some(1_000_000),
                    ..Default::default()
                };
                why(g, n, at, budgets)
            }),
        ),
        (
            "why_deepest_tail".into(),
            Box::new(move || {
                let n = g.node_by_entity(targets.deepest_tail).unwrap_or_else(|| {
                    panic!(
                        "why_deepest_tail: entity {:?} not in the graph",
                        targets.deepest_tail
                    )
                });
                why(g, n, at, Budgets::default())
            }),
        ),
        (
            "impact_mid_depth_process".into(),
            Box::new(move || {
                let n = g
                    .node_by_entity(targets.mid_depth_process)
                    .unwrap_or_else(|| {
                        panic!(
                            "impact_mid_depth_process: entity {:?} not in the graph",
                            targets.mid_depth_process
                        )
                    });
                impact(g, n, Timestamp(0), Budgets::default())
            }),
        ),
    ];
    measure(cases, iterations, det, meas);
}

/// Run one `why` per named target, for a trace this crate did not generate.
///
/// The targets arrive already resolved. The selector grammar lives in
/// `aetia-cli`, which this crate cannot depend on, so the CLI resolves and
/// this measures — which is the right split anyway: a benchmark should not own
/// a user-facing grammar.
///
/// Two differences from the synthetic set, both deliberate:
///
/// * The time bound is each node's **own default observation time**, not
///   `i64::MAX`. That is what `aetia why <snapshot> <selector>` does, so the
///   latency here describes the command a user actually runs. The synthetic
///   set asks for an unbounded walk because its generator owns the timeline
///   and reports a mid-point to scope against; a real trace has no such
///   reported mid-point.
/// * One case per target, `why` only. The synthetic set's budgeted and
///   `impact` cases exist to vary the shape against a known graph; against a
///   real trace the target itself is the variable, and the caller chooses it.
///
/// So these case names and the synthetic ones are **not** comparable rows, and
/// §9 says figures from the two workloads must not be read against each other
/// in any case.
pub fn query_bench_named(
    g: &Graph,
    targets: &[(String, NodeId)],
    iterations: u32,
    det: &mut Deterministic,
    meas: &mut Measured,
) {
    let cases: Vec<Case<'_>> = targets
        .iter()
        .map(|(selector, n)| {
            let n = *n;
            let case: Case<'_> = (
                format!("why_{selector}"),
                Box::new(move || why(g, n, default_observation_time(g, n), Budgets::default())),
            );
            case
        })
        .collect();
    measure(cases, iterations, det, meas);
}

/// One case's name and the closure that runs it. The name is owned because a
/// selector-derived case names itself from the selector, which is not a
/// `'static` string.
type Case<'a> = (String, Box<dyn Fn() -> Subgraph + 'a>);

/// Time every case and split its numbers across the two tiers.
///
/// Shared by both case builders rather than written twice: the rule that a
/// work counter is taken once and a latency is sampled over `iterations` is
/// the measurement methodology, and two copies of it could drift.
fn measure(cases: Vec<Case<'_>>, iterations: u32, det: &mut Deterministic, meas: &mut Measured) {
    for (name, run) in cases {
        // One run supplies the deterministic counters; the timed runs supply
        // latency. The counters cannot vary between runs, so taking them once
        // is not a sample of one, it is the value.
        let first = run();
        det.query_frontier_pops
            .insert(name.to_string(), first.stats.frontier_pops);
        det.query_edges_examined
            .insert(name.to_string(), first.stats.edges_examined);
        det.query_nodes_in_result
            .insert(name.to_string(), first.stats.nodes_in_result);

        let mut micros: Vec<u64> = Vec::with_capacity(iterations as usize);
        for _ in 0..iterations {
            let t = Instant::now();
            let sg = run();
            micros.push(t.elapsed().as_micros() as u64);
            // Keep the result alive so the optimiser cannot delete the work.
            std::hint::black_box(sg.nodes.len());
        }
        micros.sort_unstable();
        for (map, p) in [
            (&mut meas.query_p50_us, 0.50),
            (&mut meas.query_p95_us, 0.95),
            (&mut meas.query_p99_us, 0.99),
        ] {
            // `None` (no timed iterations) is skipped, never inserted as 0.
            if let Some(v) = percentile(&micros, p) {
                map.insert(name.to_string(), v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_query_benchmark_records_work_counters_and_latency_separately() {
        let dir = std::env::temp_dir().join("aetia-bench-query");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (input, targets) = aetia_fixtures::synthetic_trace(&dir, 2_000, 3).expect("trace");
        let snap = dir.join("q.aetia");
        crate::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
        let g = aetia_graph::Graph::open(&snap).expect("open");

        let mut det = crate::Deterministic::default();
        let mut meas = crate::Measured::default();
        query_bench(&g, &targets, 5, &mut det, &mut meas);

        // Work counters are deterministic and gated.
        assert!(!det.query_frontier_pops.is_empty());
        assert_eq!(
            det.query_frontier_pops.len(),
            det.query_edges_examined.len(),
            "every query reports both work counters"
        );
        assert_eq!(
            det.query_frontier_pops.len(),
            det.query_nodes_in_result.len()
        );

        for name in [
            "why_busiest_file",
            "why_median_touched_file",
            "why_busiest_file_at_mid",
            "why_busiest_file_budgeted",
            "why_busiest_file_depth_capped",
            "why_deepest_tail",
            "impact_mid_depth_process",
        ] {
            assert!(
                det.query_frontier_pops.contains_key(name),
                "{name} missing from the gated work counters"
            );
        }

        // Latency is machine-dependent and lives in the other tier only.
        assert_eq!(meas.query_p50_us.len(), det.query_frontier_pops.len());
        assert_eq!(meas.query_p95_us.len(), det.query_frontier_pops.len());
        assert_eq!(meas.query_p99_us.len(), det.query_frontier_pops.len());
        for name in det.query_frontier_pops.keys() {
            let p50 = *meas
                .query_p50_us
                .get(name)
                .unwrap_or_else(|| panic!("p50 missing for {name}"));
            let p99 = *meas
                .query_p99_us
                .get(name)
                .unwrap_or_else(|| panic!("p99 missing for {name}"));
            assert!(p99 >= p50, "p99 cannot be below p50 for {name}");
        }
    }

    /// The published cases must measure what their names say. Key presence
    /// cannot tell a budget that truncates from one that does not, or a time
    /// bound that prunes from one that does not, so each result size is pinned
    /// exactly at the benchmark's own `--quick` scale and seed.
    ///
    /// Measured at 5,000 events, seed 42: busiest 82, median-touched 83,
    /// at_mid 8, budgeted 8, depth_capped 82, deepest_tail 60, impact 140.
    /// The budgeted value must equal the budget (a larger budget gives 82);
    /// at_mid must differ from the unbounded 82 and from the ~1 a
    /// `Timestamp(0)` bound would give. An inequality alone would not reject
    /// that last mutation. depth_capped must equal the unbudgeted 82, not
    /// merely be close to it: a cap of 1,000,000 cannot bind, so any other
    /// value would mean the depth branch changed the answer.
    #[test]
    fn the_published_cases_are_pinned_exactly() {
        let dir = std::env::temp_dir().join("aetia-bench-query-pinned");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (input, targets) = aetia_fixtures::synthetic_trace(&dir, 5_000, 42).expect("trace");
        let snap = dir.join("q.aetia");
        crate::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
        let g = aetia_graph::Graph::open(&snap).expect("open");

        let mut det = crate::Deterministic::default();
        let mut meas = crate::Measured::default();
        query_bench(&g, &targets, 1, &mut det, &mut meas);

        let expected = [
            ("why_busiest_file", 82),
            ("why_median_touched_file", 83),
            ("why_busiest_file_at_mid", 8),
            ("why_busiest_file_budgeted", 8),
            ("why_busiest_file_depth_capped", 82),
            ("why_deepest_tail", 60),
            ("impact_mid_depth_process", 140),
        ];
        assert_eq!(det.query_nodes_in_result.len(), expected.len());
        for (name, n) in expected {
            assert_eq!(
                det.query_nodes_in_result.get(name),
                Some(&n),
                "{name} nodes_in_result"
            );
        }
    }

    /// The count alone cannot see a change of discovery order: eight nodes
    /// under `max_nodes: Some(8)` is eight under any order. The IDENTITY of
    /// the eight can, so it is pinned too.
    ///
    /// These are the eight bound order discovers. Insertion order gave
    /// `[0, 4, 21, 29, 50, 52, 65, 150]`; the difference is a consequence of
    /// the order, not a defect — only an UNBUDGETED answer is guaranteed
    /// identical, because a budget stops the walk partway and what it has
    /// reached by then depends on where it went first.
    #[test]
    fn the_budgeted_case_pins_which_eight_nodes_it_reaches() {
        let dir = std::env::temp_dir().join("aetia-bench-query-budgeted-ids");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (input, targets) = aetia_fixtures::synthetic_trace(&dir, 5_000, 42).expect("trace");
        let snap = dir.join("q.aetia");
        crate::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
        let g = aetia_graph::Graph::open(&snap).expect("open");

        let n = g
            .node_by_entity(targets.busiest_file)
            .expect("the busiest file is in the graph");
        let budgets = Budgets {
            max_nodes: Some(8),
            ..Default::default()
        };
        let sg = why(&g, n, Timestamp(i64::MAX), budgets);

        assert_eq!(
            sg.nodes.iter().map(|n| n.0).collect::<Vec<u32>>(),
            vec![0, 21, 27, 29, 44, 50, 52, 65],
        );
    }

    /// The published pin compares counts, and a count cannot see a change of
    /// membership: 82 nodes is 82 nodes whichever 82 they are. Identity is
    /// asserted at unit scale by `a_non_binding_depth_cap_gives_the_same_answer`
    /// on `widening_bound`, a six-node fixture. This asserts it on a real
    /// closure.
    ///
    /// The claim is that the two answers are the same one, so this compares
    /// the two runs instead of pinning 82 ids. A literal list would be
    /// brittle and would not state the claim.
    ///
    /// The expansion counts are pinned APART on purpose. A cap of 1,000,000
    /// cannot bind, so a regression that routed a non-binding cap back to
    /// bound order would return the same 82 nodes and satisfy a
    /// membership-only test. 82 against 90 rejects that, and pins the
    /// residual at eight expansions beyond one per node, which is what a
    /// level-synchronous walk costs when some nodes appear at more than one
    /// level.
    #[test]
    fn the_depth_capped_case_reaches_the_same_nodes_as_the_uncapped_one() {
        let dir = std::env::temp_dir().join("aetia-bench-query-depth-capped-ids");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (input, targets) = aetia_fixtures::synthetic_trace(&dir, 5_000, 42).expect("trace");
        let snap = dir.join("q.aetia");
        crate::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
        let g = aetia_graph::Graph::open(&snap).expect("open");

        let n = g
            .node_by_entity(targets.busiest_file)
            .expect("the busiest file is in the graph");
        let at = Timestamp(i64::MAX);
        let uncapped = why(&g, n, at, Budgets::default());
        let capped = why(
            &g,
            n,
            at,
            Budgets {
                max_depth: Some(1_000_000),
                ..Default::default()
            },
        );

        // The answer: the same one, not merely the same size.
        assert_eq!(
            uncapped.nodes, capped.nodes,
            "a cap of 1,000,000 cannot bind"
        );
        assert_eq!(
            uncapped.edges, capped.edges,
            "a cap of 1,000,000 cannot bind"
        );
        assert_eq!(uncapped.nodes.len(), 82, "the published node count");

        // The work: measurably different, which is how we know the depth
        // path ran rather than falling back to bound order.
        assert_eq!(
            uncapped.stats.frontier_pops, 82,
            "bound order, one per node"
        );
        assert_eq!(capped.stats.frontier_pops, 90, "level order, one per level");
    }

    /// The same graph and the same query must give the same work counters
    /// every run, or they could not be gated.
    #[test]
    fn work_counters_are_stable_across_runs() {
        let dir = std::env::temp_dir().join("aetia-bench-query-stable");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (input, targets) = aetia_fixtures::synthetic_trace(&dir, 2_000, 3).expect("trace");
        let snap = dir.join("q.aetia");
        crate::ingest::ingest(std::slice::from_ref(&input), &snap).expect("ingest");
        let g = aetia_graph::Graph::open(&snap).expect("open");

        let mut a = (crate::Deterministic::default(), crate::Measured::default());
        let mut b = (crate::Deterministic::default(), crate::Measured::default());
        query_bench(&g, &targets, 3, &mut a.0, &mut a.1);
        query_bench(&g, &targets, 3, &mut b.0, &mut b.1);
        assert_eq!(a.0.query_frontier_pops, b.0.query_frontier_pops);
        assert_eq!(a.0.query_edges_examined, b.0.query_edges_examined);
        assert_eq!(a.0.query_nodes_in_result, b.0.query_nodes_in_result);
    }
}
