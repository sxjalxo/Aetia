use aetia_fixtures::{DROPPED, NET, NGINX, READER, SH, SHADOW, WGET};
use aetia_model::{EntityId, NodeId, Timestamp};
use aetia_query::{ancestors, default_observation_time, Budgets, TruncationReason};

fn node(g: &aetia_graph::Graph, entity: u128) -> NodeId {
    g.node_by_entity(EntityId(entity))
        .expect("entity is in the fixture")
}

#[test]
fn the_full_chain_is_an_ancestor_of_the_dropped_file() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    let sg = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    for entity in [NET, NGINX, SH, WGET] {
        assert!(
            sg.contains_node(node(&g, entity)),
            "entity {entity:#x} must be an ancestor"
        );
    }
    assert!(
        sg.contains_node(target),
        "the target is part of its own explanation"
    );
    assert_eq!(sg.nodes.len(), 5);
    assert_eq!(sg.edges.len(), 4);
    assert!(sg.complete);
    assert_eq!(sg.truncation_reason, None);
}

/// The property the whole time model exists for.
#[test]
fn a_read_after_the_write_is_not_an_ancestor_of_what_was_written() {
    let g = aetia_fixtures::false_dependency();
    let target = node(&g, DROPPED);
    let at = default_observation_time(&g, target);
    let sg = ancestors(&g, target, at, Budgets::unlimited());

    assert!(
        sg.contains_node(node(&g, WGET)),
        "the writer is an ancestor"
    );
    assert!(
        !sg.contains_node(node(&g, SHADOW)),
        "/etc/shadow was read AFTER the write and cannot have influenced it"
    );
}

/// The same graph, traversed without the time filter, does contain the secret.
/// This is what proves the previous test is testing something.
#[test]
fn the_secret_is_reachable_when_the_bound_is_moved_past_the_read() {
    let g = aetia_fixtures::false_dependency();
    let writer = node(&g, WGET);
    let sg = ancestors(&g, writer, Timestamp(i64::MAX), Budgets::unlimited());
    assert!(
        sg.contains_node(node(&g, SHADOW)),
        "with the bound after the read, the secret IS an ancestor of the process"
    );
}

#[test]
fn results_are_sorted_and_deterministic() {
    let g = aetia_fixtures::multi_root();
    let target = g.nodes_by_path("/tmp/staged")[0];
    let first = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());
    let second = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    assert_eq!(first.nodes, second.nodes);
    assert_eq!(first.edges, second.edges);
    let mut sorted = first.nodes.clone();
    sorted.sort_unstable();
    assert_eq!(first.nodes, sorted);
    let mut sorted_edges = first.edges.clone();
    sorted_edges.sort_unstable();
    assert_eq!(first.edges, sorted_edges);
}

#[test]
fn mutual_influence_terminates_without_repeating_nodes() {
    let g = aetia_fixtures::cycle();
    let target = g.nodes_by_path("/var/cache/state")[0];
    let sg = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    assert_eq!(sg.nodes.len(), 2);
    let mut deduped = sg.nodes.clone();
    deduped.dedup();
    assert_eq!(deduped.len(), sg.nodes.len(), "no node appears twice");
}

#[test]
fn every_duplicate_edge_is_retained_in_the_result() {
    let g = aetia_fixtures::read_storm();
    let target = g.nodes_by_pid(700)[0];
    let sg = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    assert_eq!(sg.nodes.len(), 2);
    assert_eq!(
        sg.edges.len(),
        40_000,
        "the query layer never collapses parallel edges; only the display layer may"
    );
}

#[test]
fn a_node_budget_truncates_and_says_so() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    let budgets = Budgets {
        max_nodes: Some(3),
        ..Budgets::default()
    };
    let sg = ancestors(&g, target, Timestamp(i64::MAX), budgets);

    assert!(!sg.complete);
    assert_eq!(sg.truncation_reason, Some(TruncationReason::MaxNodes));
    assert!(sg.nodes.len() <= 3);
    assert!(
        !sg.truncated_at.is_empty(),
        "a truncated frontier must be reported"
    );
}

#[test]
fn a_node_budget_never_leaves_a_dangling_edge() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    let budgets = Budgets {
        max_nodes: Some(3),
        ..Budgets::default()
    };
    let sg = ancestors(&g, target, Timestamp(i64::MAX), budgets);

    for &edge in &sg.edges {
        let e = g.edge(edge);
        assert!(
            sg.contains_node(e.src()),
            "edge {edge:?} has a source not present in the truncated result"
        );
        assert!(
            sg.contains_node(e.dst()),
            "edge {edge:?} has a destination not present in the truncated result"
        );
    }
}

#[test]
fn an_edge_budget_truncates_where_a_node_budget_would_not() {
    let g = aetia_fixtures::read_storm();
    let target = g.nodes_by_pid(700)[0];
    let budgets = Budgets {
        max_edges: Some(100),
        ..Budgets::default()
    };
    let sg = ancestors(&g, target, Timestamp(i64::MAX), budgets);

    assert!(!sg.complete);
    assert_eq!(sg.truncation_reason, Some(TruncationReason::MaxEdges));
    assert!(
        sg.edges.len() <= 100,
        "two nodes, forty thousand edges: the node budget cannot protect against this"
    );
}

#[test]
fn a_depth_budget_stops_at_the_named_hop_count() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    let budgets = Budgets {
        max_depth: Some(1),
        ..Budgets::default()
    };
    let sg = ancestors(&g, target, Timestamp(i64::MAX), budgets);

    assert!(!sg.complete);
    assert_eq!(sg.truncation_reason, Some(TruncationReason::MaxDepth));
    assert!(
        sg.contains_node(node(&g, WGET)),
        "one hop back is still explored"
    );
    assert!(
        !sg.contains_node(node(&g, SH)),
        "two hops back is beyond the budget"
    );
}

#[test]
fn a_depth_budget_matching_the_graphs_depth_is_still_complete() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    // The full chain (DROPPED <- WGET <- SH <- NGINX <- NET) is 4 hops deep,
    // per `stats_report_the_work_actually_done` below. A depth budget equal
    // to the graph's actual depth must not report truncation: NET has no
    // further incoming edge to explore, so the cap never actually binds.
    let budgets = Budgets {
        max_depth: Some(4),
        ..Budgets::default()
    };
    let sg = ancestors(&g, target, Timestamp(i64::MAX), budgets);

    assert!(
        sg.complete,
        "a depth budget that is never actually reached must not mark the result incomplete"
    );
    assert_eq!(sg.truncation_reason, None);
    assert!(sg.truncated_at.is_empty());
    assert!(
        sg.contains_node(node(&g, NET)),
        "the true structural root is still reached within the budget"
    );
}

#[test]
fn the_default_observation_time_is_the_targets_last_activity() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    assert_eq!(
        default_observation_time(&g, target),
        g.node(target).last_ts()
    );
}

#[test]
fn stats_report_the_work_actually_done() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    let sg = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    assert_eq!(sg.stats.nodes_in_result, 5);
    assert!(sg.stats.edges_examined >= 4);
    assert_eq!(sg.stats.depth_reached, 4);
}

/// The work metric must measure work. `read-storm` returns two nodes, and a
/// statistic that reported 2 here would tell the benchmark harness that
/// forty thousand edge examinations were free.
///
/// Under bound order the forty thousand parallel edges are scanned in ONE
/// expansion, so the work shows in `edges_examined`. The re-expansion count
/// this test used to assert lives in the depth-budgeted twin below, which
/// keeps insertion order and still performs them.
#[test]
fn the_work_metric_counts_work_not_the_size_of_the_answer() {
    let g = aetia_fixtures::read_storm();
    let target = node(&g, READER);
    let sg = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    assert_eq!(sg.stats.nodes_in_result, 2, "one file, one process");
    assert!(
        sg.stats.edges_examined >= 40_000,
        "forty thousand edges, scanned once: {}",
        sg.stats.edges_examined
    );
    assert_eq!(
        sg.stats.frontier_pops, 2,
        "one expansion per node: {}",
        sg.stats.frontier_pops
    );
}

/// A depth budget now costs what no budget costs on this shape.
///
/// Forty thousand reads of one file push `noisy` into level 1 forty thousand
/// times, once per improving bound, and they are all one level: they collapse
/// to a single expansion at the widest bound. Insertion order paid 40,001
/// pops for a two-node answer. The edges are still all scanned — the saving
/// is in expansions, not in edges — so `edges_examined` does not move.
///
/// Its unbudgeted sibling above asserts the same three counters. That they
/// now agree is the point of this test.
#[test]
fn a_depth_budget_expands_each_node_once_per_level() {
    let g = aetia_fixtures::read_storm();
    let target = node(&g, READER);
    let budgets = Budgets {
        max_depth: Some(2),
        ..Budgets::default()
    };
    let sg = ancestors(&g, target, Timestamp(i64::MAX), budgets);

    assert_eq!(sg.stats.nodes_in_result, 2);
    assert!(sg.complete, "a cap of 2 never binds on a one-hop graph");
    assert_eq!(
        sg.stats.frontier_pops, 2,
        "one expansion per node per level: {}",
        sg.stats.frontier_pops
    );
    assert!(
        sg.stats.edges_examined >= 40_000,
        "forty thousand edges, still scanned once: {}",
        sg.stats.edges_examined
    );
}
