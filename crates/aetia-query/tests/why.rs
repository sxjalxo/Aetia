use aetia_fixtures::{DROPPED, NET, SECOND_NET, SHADOW, WGET};
use aetia_model::{EntityId, NodeId, Timestamp};
use aetia_query::{why, Budgets, TruncationReason};

fn node(g: &aetia_graph::Graph, entity: u128) -> NodeId {
    g.node_by_entity(EntityId(entity))
        .expect("entity is in the fixture")
}

#[test]
fn the_entry_point_is_the_only_root_of_the_spec_scenario() {
    let g = aetia_fixtures::wget_drop();
    let sg = why(
        &g,
        node(&g, DROPPED),
        Timestamp(i64::MAX),
        Budgets::unlimited(),
    );

    assert_eq!(sg.roots, vec![node(&g, NET)]);
    assert!(sg.truncated_at.is_empty());
    assert!(sg.complete);
}

#[test]
fn both_entry_points_are_roots_when_two_paths_converge() {
    let g = aetia_fixtures::multi_root();
    let target = g.nodes_by_path("/tmp/staged")[0];
    let sg = why(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    let mut want = vec![node(&g, NET), node(&g, SECOND_NET)];
    want.sort_unstable();
    assert_eq!(sg.roots, want, "neither entry point may be dropped");
}

/// A truncated frontier is not a root. Reporting it as one would present an
/// incomplete answer as a complete one.
#[test]
fn a_truncated_frontier_is_never_reported_as_a_root() {
    let g = aetia_fixtures::wget_drop();
    let budgets = Budgets {
        max_depth: Some(2),
        ..Budgets::default()
    };
    let sg = why(&g, node(&g, DROPPED), Timestamp(i64::MAX), budgets);

    assert!(!sg.complete);
    assert_eq!(sg.truncation_reason, Some(TruncationReason::MaxDepth));
    assert!(!sg.truncated_at.is_empty());
    for n in &sg.truncated_at {
        assert!(
            !sg.roots.contains(n),
            "{n:?} is a budget frontier, not a root"
        );
    }
    assert!(
        sg.roots.is_empty(),
        "the real root lies beyond the budget, so this answer has no root at all"
    );
}

#[test]
fn the_false_dependency_is_absent_from_the_explanation() {
    let g = aetia_fixtures::false_dependency();
    let target = node(&g, DROPPED);
    let at = g.node(target).last_ts();
    let sg = why(&g, target, at, Budgets::unlimited());

    assert!(sg.contains_node(node(&g, WGET)));
    assert!(!sg.contains_node(node(&g, SHADOW)));
    assert_eq!(
        sg.roots,
        vec![node(&g, WGET)],
        "the writer has no earlier input here"
    );
}

#[test]
fn the_observation_time_is_echoed_in_the_result() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    let sg = why(&g, target, Timestamp(4_000), Budgets::unlimited());
    assert_eq!(sg.at, Timestamp(4_000));
    assert_eq!(sg.target, target);
}

#[test]
fn roots_and_truncated_frontiers_never_overlap() {
    let g = aetia_fixtures::multi_root();
    let target = g.nodes_by_path("/tmp/staged")[0];
    let budgets = Budgets {
        max_nodes: Some(3),
        ..Budgets::default()
    };
    let sg = why(&g, target, Timestamp(i64::MAX), budgets);

    for n in &sg.roots {
        assert!(!sg.truncated_at.contains(n));
    }
}

/// Root classification must use the tightened bound, not the query's original at.
/// If at and best[n] differ, a node reached with a tighter bound can still have
/// earlier influences that the raw at would hide. Using raw at would silently
/// disqualify genuine roots.
#[test]
fn the_tightened_bound_is_used_to_decide_root_status() {
    let g = aetia_fixtures::false_dependency();
    let target = node(&g, DROPPED);
    // Write(wget -> dropped) at t=4000, Read(shadow -> wget) at t=5000.
    // Query with at=6000, but the traversal reaches wget with tightened bound 4000.
    let sg = why(&g, target, Timestamp(6000), Budgets::unlimited());

    // At the tightened bound of 4000, shadow's read at 5000 is in the future
    // and cannot have influenced wget, so shadow is not in the closure.
    assert!(!sg.contains_node(node(&g, SHADOW)));

    // At its tightened bound (4000), wget has no incoming edge, so it is a root.
    // If the implementation wrongly used the raw at=6000, it would find the
    // read at 5000 and classify wget as non-root.
    assert_eq!(sg.roots, vec![node(&g, WGET)]);
}

/// Both roots and truncated frontier can be non-empty. They must be disjoint.
#[test]
fn roots_and_frontiers_are_both_present_when_budgets_truncate_one_branch() {
    let g = aetia_fixtures::multi_root();
    let target = g.nodes_by_path("/tmp/staged")[0];
    // Two independent paths converge on one artifact.
    // NET -> WGET -> SHARED_FILE
    // SECOND_NET -> SECOND_PROC -> SHARED_FILE
    // With max_nodes=4: include target + 3 others. One branch exhausts to root,
    // the other hits the budget.
    let budgets = Budgets {
        max_nodes: Some(4),
        ..Budgets::default()
    };
    let sg = why(&g, target, Timestamp(i64::MAX), budgets);

    // Both lists must be populated to demonstrate the disjointness invariant.
    assert!(
        !sg.roots.is_empty() && !sg.truncated_at.is_empty(),
        "roots: {:?}, truncated_at: {:?}",
        sg.roots,
        sg.truncated_at
    );

    // No node can appear in both.
    for n in &sg.roots {
        assert!(!sg.truncated_at.contains(n));
    }
}
