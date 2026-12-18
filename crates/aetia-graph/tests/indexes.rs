use aetia_graph::GraphBuilder;
use aetia_model::Fidelity;
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, NodeId, NodeKind, Timestamp};

/// Two distinct File entities share one filesystem path, as happens when a
/// path is deleted and re-created.
fn graph() -> aetia_graph::Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");

    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.pid = Some(4991);
    let mut p2 = EntityRef::new(EntityId(4), NodeKind::Process);
    p2.attrs.pid = Some(4991); // pid reuse is normal

    let mut f1 = EntityRef::new(EntityId(2), NodeKind::File);
    f1.attrs.path = Some("/tmp/vUgefal".into());
    let mut f2 = EntityRef::new(EntityId(3), NodeKind::File);
    f2.attrs.path = Some("/tmp/vUgefal".into());
    let mut other = EntityRef::new(EntityId(5), NodeKind::File);
    other.attrs.path = Some("/etc/passwd".into());

    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: p.clone(),
        dst: f1,
        source_offset: 1,
    });
    b.push(Event {
        ts: Timestamp(20),
        kind: EdgeKind::Write,
        src: p.clone(),
        dst: f2,
        source_offset: 2,
    });
    b.push(Event {
        ts: Timestamp(30),
        kind: EdgeKind::Write,
        src: p2,
        dst: other,
        source_offset: 3,
    });
    b.freeze(Fidelity::unqualified())
}

#[test]
fn one_path_resolves_to_every_node_that_carried_it() {
    let g = graph();
    let hits = g.nodes_by_path("/tmp/vUgefal");
    assert_eq!(
        hits.len(),
        2,
        "a re-created path must not be collapsed into one node"
    );
    let entities: Vec<u128> = hits.iter().map(|n| g.node(*n).entity().0).collect();
    assert_eq!(entities, vec![2, 3]);
}

#[test]
fn distinct_paths_do_not_bleed_into_each_other() {
    let g = graph();
    assert_eq!(g.nodes_by_path("/etc/passwd").len(), 1);
    assert!(g.nodes_by_path("/nonexistent").is_empty());
    assert!(g.nodes_by_path("").is_empty());
}

#[test]
fn pid_lookup_returns_every_process_that_used_it() {
    let g = graph();
    let hits = g.nodes_by_pid(4991);
    assert_eq!(hits.len(), 2, "pid reuse must return both processes");
    assert!(g.nodes_by_pid(1).is_empty());
}

#[test]
fn entity_lookup_is_exact() {
    let g = graph();
    let n = g.node_by_entity(EntityId(3)).expect("entity 3 exists");
    assert_eq!(g.node(n).entity(), EntityId(3));
    assert_eq!(g.node_by_entity(EntityId(999)), None);
}

#[test]
fn index_results_are_sorted_by_node_id() {
    let g = graph();
    for hits in [g.nodes_by_path("/tmp/vUgefal"), g.nodes_by_pid(4991)] {
        let mut sorted: Vec<NodeId> = hits.to_vec();
        sorted.sort_unstable();
        assert_eq!(hits, sorted.as_slice());
    }
}
