//! The frontier order, and the depth budget that selects it.
//!
//! Every other budget fixture is a chain, where hop order and bound order
//! agree and neither can be distinguished from the other. `widening_bound`
//! separates them.

use aetia_fixtures::{
    WIDENING_FWD_SINK, WIDENING_FWD_SOURCE, WIDENING_RELAXED, WIDENING_SOURCE, WIDENING_TARGET,
    WIDENING_W1, WIDENING_W2, WIDENING_W3,
};
use aetia_graph::Graph;
use aetia_model::{EntityId, NodeId, Timestamp};
use aetia_query::{impact, why, Budgets, TruncationReason};

fn node(g: &Graph, e: u128) -> NodeId {
    g.node_by_entity(EntityId(e))
        .expect("entity is in the fixture")
}

fn depth(d: u32) -> Budgets {
    Budgets {
        max_depth: Some(d),
        ..Budgets::default()
    }
}

/// A depth cap above the graph's depth never binds, so the two frontier
/// orders must agree on the answer. The pop counts are what tell them apart:
/// the unbudgeted side runs bound order and expands each node exactly once,
/// while the capped side walks level by level and pays one expansion per
/// level a node appears at.
#[test]
fn a_non_binding_depth_cap_gives_the_same_answer() {
    let g = aetia_fixtures::widening_bound();
    let t = node(&g, WIDENING_TARGET);

    let open = why(&g, t, Timestamp(i64::MAX), Budgets::unlimited());
    let capped = why(&g, t, Timestamp(i64::MAX), depth(10));

    assert_eq!(open.nodes, capped.nodes, "the cap never binds");
    assert_eq!(open.edges, capped.edges, "the cap never binds");
    assert_eq!(open.nodes.len(), 6);
    assert_eq!(open.edges.len(), 8);
    assert!(open.complete);
    assert_eq!(
        open.roots,
        vec![node(&g, WIDENING_SOURCE)],
        "the endpoint is the only node with nothing before it"
    );

    // The whole point, as an assertion rather than as prose: with no depth
    // budget every node is expanded exactly once. The capped side walks
    // level by level, so a node that appears at more than one level is
    // expanded once at each.
    assert_eq!(open.stats.frontier_pops as usize, open.nodes.len());
    assert_eq!(open.stats.frontier_pops, 6);
    // Level 1 holds four distinct nodes. `w1`, `w2` and `w3` each push
    // `relaxed` again at depth 2, with bounds 15, 25 and 35; those three
    // entries are one level, so they collapse to a single expansion at 35.
    // Insertion order paid all three and came to 9.
    assert_eq!(capped.stats.frontier_pops, 7);
    assert_eq!(
        capped.stats.depth_reached, 3,
        "the collapse does not change which levels were reached"
    );
    assert!(
        capped.stats.frontier_pops > open.stats.frontier_pops,
        "the depth budget costs a node that appears at more than one level"
    );
    assert_eq!(
        open.stats.edges_examined, 8,
        "unchanged on this fixture: see spec section 5.2"
    );
    assert_eq!(open.stats.depth_reached, 3);
}

/// The forward half, and the only thing in the suite that can see a forward
/// key ordered the wrong way round.
///
/// The answer is order-independent, so `nodes` and `edges` cannot detect it.
/// `frontier_pops == nodes.len()` can: under a reversed key `relaxed` is
/// re-expanded once per improving bound and the count rises to 9.
#[test]
fn the_forward_order_also_expands_each_node_once() {
    let g = aetia_fixtures::widening_bound_forward();
    let s = node(&g, WIDENING_FWD_SOURCE);

    let open = impact(&g, s, Timestamp(i64::MIN), Budgets::unlimited());
    let capped = impact(&g, s, Timestamp(i64::MIN), depth(10));

    assert_eq!(open.nodes, capped.nodes, "the cap never binds");
    assert_eq!(open.edges, capped.edges, "the cap never binds");
    assert_eq!(open.nodes.len(), 6);
    assert_eq!(open.edges.len(), 8);
    assert!(open.complete);
    assert_eq!(
        open.roots,
        vec![node(&g, WIDENING_FWD_SINK)],
        "the file it finally wrote is the only node with nothing after it"
    );

    // The swap-catching assertion. Do not relax it.
    assert_eq!(open.stats.frontier_pops as usize, open.nodes.len());
    assert_eq!(open.stats.frontier_pops, 6);
    // Unchanged by the level collapse, and that is worth asserting rather
    // than assuming: this fixture has no within-level duplication, because
    // `relaxed` enters level 1 once from the source and level 2 once from
    // `w3`. `w2` and `w1` reach it at bounds 25 and 35, neither of which
    // improves on 15, so neither pushes.
    assert_eq!(capped.stats.frontier_pops, 7);
    assert_eq!(capped.stats.depth_reached, 3);
    assert!(capped.stats.frontier_pops > open.stats.frontier_pops);
    assert_eq!(open.stats.edges_examined, 8);
    assert_eq!(open.stats.depth_reached, 3);
}

/// The depth budget's own semantics, pinned so the branch that walks the
/// level order cannot drift. `source` is three hops back, so a one-hop
/// cap must not reach it, and the three workers are all real frontiers.
#[test]
fn a_depth_cap_of_one_stops_at_one_hop() {
    let g = aetia_fixtures::widening_bound();
    let t = node(&g, WIDENING_TARGET);
    let sg = why(&g, t, Timestamp(i64::MAX), depth(1));

    assert_eq!(sg.truncation_reason, Some(TruncationReason::MaxDepth));
    assert!(!sg.complete);
    assert_eq!(sg.nodes.len(), 5);
    assert!(
        !sg.contains_node(node(&g, WIDENING_SOURCE)),
        "three hops back, under a one-hop cap"
    );
    assert_eq!(
        sg.roots,
        vec![node(&g, WIDENING_RELAXED)],
        "at its narrow bound of 10 it has nothing before it, so it is a \
         genuine root and not a capped frontier"
    );

    let mut want = vec![
        node(&g, WIDENING_W1),
        node(&g, WIDENING_W2),
        node(&g, WIDENING_W3),
    ];
    want.sort_unstable();
    assert_eq!(sg.truncated_at, want);
    assert_eq!(sg.stats.frontier_pops, 5);
    assert_eq!(sg.stats.edges_examined, 4);
}
