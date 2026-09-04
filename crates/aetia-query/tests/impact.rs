use aetia_fixtures::{DROPPED, NET, SHADOW, SHARED_FILE, WGET};
use aetia_model::{EntityId, NodeId, Timestamp};
use aetia_query::{impact, Budgets, TruncationReason};

fn node(g: &aetia_graph::Graph, entity: u128) -> NodeId {
    g.node_by_entity(EntityId(entity))
        .expect("entity is in the fixture")
}

#[test]
fn the_dropped_file_is_the_terminal_of_the_entry_points_impact() {
    let g = aetia_fixtures::wget_drop();
    let sg = impact(&g, node(&g, NET), Timestamp(i64::MIN), Budgets::unlimited());

    assert_eq!(sg.nodes.len(), 5);
    assert_eq!(
        sg.roots,
        vec![node(&g, DROPPED)],
        "influence stops at the file: nothing downstream of it was observed"
    );
    assert!(sg.complete);
}

#[test]
fn a_terminal_node_has_itself_as_its_only_result() {
    let g = aetia_fixtures::wget_drop();
    let sg = impact(
        &g,
        node(&g, DROPPED),
        Timestamp(i64::MIN),
        Budgets::unlimited(),
    );
    assert_eq!(sg.nodes, vec![node(&g, DROPPED)]);
    assert_eq!(sg.roots, vec![node(&g, DROPPED)]);
}

#[test]
fn two_writers_both_reach_the_shared_artifact() {
    let g = aetia_fixtures::multi_root();
    let shared = node(&g, SHARED_FILE);
    for entity in [aetia_fixtures::WGET, aetia_fixtures::SECOND_PROC] {
        let sg = impact(
            &g,
            node(&g, entity),
            Timestamp(i64::MIN),
            Budgets::unlimited(),
        );
        assert!(
            sg.contains_node(shared),
            "{entity:#x} influenced the shared file"
        );
    }
}

#[test]
fn a_budget_truncates_forward_traversal_and_says_which_one() {
    let g = aetia_fixtures::wget_drop();
    let budgets = Budgets {
        max_depth: Some(1),
        ..Budgets::default()
    };
    let sg = impact(&g, node(&g, NET), Timestamp(i64::MIN), budgets);

    assert!(!sg.complete);
    assert_eq!(sg.truncation_reason, Some(TruncationReason::MaxDepth));
    for n in &sg.truncated_at {
        assert!(!sg.roots.contains(n));
    }
}

/// Root classification must use the tightened bound (`best[n]`), not the
/// query's raw `at`. Every other test in this file passes `Timestamp(i64::MIN)`,
/// which is the most permissive bound possible and so cannot distinguish the
/// tightened bound from the raw one. This test uses a non-permissive `at` so
/// the two diverge.
#[test]
fn the_tightened_bound_is_used_to_decide_forward_root_status() {
    let g = aetia_fixtures::false_dependency();
    let shadow = node(&g, SHADOW);
    // Write(wget -> dropped) at t=4000, Read(shadow -> wget) at t=5000.
    // Query with at=0, but the traversal reaches wget with tightened bound 5000.
    let sg = impact(&g, shadow, Timestamp(0), Budgets::unlimited());

    // At the tightened bound of 5000, wget's write at 4000 is in the past
    // and inadmissible, so wget has no time-valid outgoing edge and the
    // dropped file is never reached.
    assert!(sg.contains_node(shadow));
    assert!(sg.contains_node(node(&g, WGET)));
    assert!(!sg.contains_node(node(&g, DROPPED)));
    assert_eq!(
        sg.roots,
        vec![node(&g, WGET)],
        "the writer's own write is behind its tightened bound"
    );
}

#[test]
fn forward_classification_is_deterministic() {
    let g = aetia_fixtures::multi_root();
    let source = node(&g, NET);
    let first = impact(&g, source, Timestamp(i64::MIN), Budgets::unlimited());
    let second = impact(&g, source, Timestamp(i64::MIN), Budgets::unlimited());
    assert_eq!(first.nodes, second.nodes);
    assert_eq!(first.roots, second.roots);
}
