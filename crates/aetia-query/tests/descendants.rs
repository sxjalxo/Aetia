use aetia_fixtures::{DROPPED, NET, NGINX, SH, SHADOW, WGET};
use aetia_model::{EntityId, NodeId, Timestamp};
use aetia_query::{
    ancestors, default_forward_observation_time, default_observation_time, descendants, Budgets,
};

fn node(g: &aetia_graph::Graph, entity: u128) -> NodeId {
    g.node_by_entity(EntityId(entity))
        .expect("entity is in the fixture")
}

#[test]
fn the_entry_point_reaches_everything_downstream_of_it() {
    let g = aetia_fixtures::wget_drop();
    let source = node(&g, NET);
    let sg = descendants(&g, source, Timestamp(i64::MIN), Budgets::unlimited());

    for entity in [NGINX, SH, WGET, DROPPED] {
        assert!(
            sg.contains_node(node(&g, entity)),
            "{entity:#x} is downstream"
        );
    }
    assert_eq!(sg.nodes.len(), 5);
    assert!(sg.complete);
}

#[test]
fn the_dropped_file_influences_nothing_afterwards() {
    let g = aetia_fixtures::wget_drop();
    let sg = descendants(
        &g,
        node(&g, DROPPED),
        Timestamp(i64::MIN),
        Budgets::unlimited(),
    );
    assert_eq!(sg.nodes, vec![node(&g, DROPPED)]);
    assert!(sg.edges.is_empty());
}

/// The forward bound excludes what came earlier, mirroring the backward case.
#[test]
fn a_write_before_the_bound_is_not_a_descendant() {
    let g = aetia_fixtures::false_dependency();
    let shadow = node(&g, SHADOW);
    let sg = descendants(&g, shadow, Timestamp(i64::MIN), Budgets::unlimited());
    assert!(
        sg.contains_node(node(&g, WGET)),
        "the reader is downstream of the secret"
    );
    assert!(
        !sg.contains_node(node(&g, DROPPED)),
        "the file was written BEFORE the secret was read, so it cannot be downstream of it"
    );
}

/// The relationship the two directions must satisfy, checked on a real graph.
#[test]
fn ancestors_and_descendants_are_mirrors() {
    let g = aetia_fixtures::wget_drop();
    let target = node(&g, DROPPED);
    let back = ancestors(&g, target, Timestamp(i64::MAX), Budgets::unlimited());

    for n in &back.nodes {
        let forward = descendants(&g, *n, Timestamp(i64::MIN), Budgets::unlimited());
        assert!(
            forward.contains_node(target),
            "if {n:?} is an ancestor of the target, the target is its descendant"
        );
    }
}

#[test]
fn mutual_influence_terminates_going_forward_too() {
    let g = aetia_fixtures::cycle();
    let start = g.nodes_by_pid(900)[0];
    let sg = descendants(&g, start, Timestamp(i64::MIN), Budgets::unlimited());
    assert_eq!(sg.nodes.len(), 2);
}

#[test]
fn forward_results_are_sorted_and_deterministic() {
    let g = aetia_fixtures::multi_root();
    let source = node(&g, NET);
    let first = descendants(&g, source, Timestamp(i64::MIN), Budgets::unlimited());
    let second = descendants(&g, source, Timestamp(i64::MIN), Budgets::unlimited());
    assert_eq!(first.nodes, second.nodes);
    assert_eq!(first.edges, second.edges);
    let mut sorted = first.nodes.clone();
    sorted.sort_unstable();
    assert_eq!(first.nodes, sorted);
}

/// The forward default is the mirror of the backward one and lives in the
/// same crate: the rule is stated once, so a second consumer cannot re-derive
/// half of it. On a node with distinct first and last activity the two
/// defaults must genuinely differ, or the test would pass against either.
#[test]
fn the_forward_default_observation_time_is_the_sources_first_activity() {
    let g = aetia_fixtures::wget_drop();
    let source = node(&g, WGET);
    assert_eq!(
        default_forward_observation_time(&g, source),
        g.node(source).first_ts()
    );
    assert_ne!(
        default_forward_observation_time(&g, source),
        default_observation_time(&g, source),
        "the two directions must not collapse onto one instant here"
    );
}
