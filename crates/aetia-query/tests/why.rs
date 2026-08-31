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
