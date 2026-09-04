use aetia_fixtures::{DROPPED, NET, NGINX, SH, WGET};
use aetia_model::{EntityId, NodeId, Timestamp};
use aetia_query::path;

fn node(g: &aetia_graph::Graph, entity: u128) -> NodeId {
    g.node_by_entity(EntityId(entity))
        .expect("entity is in the fixture")
}

#[test]
fn the_spec_chain_is_found_end_to_end() {
    let g = aetia_fixtures::wget_drop();
    let p = path(&g, node(&g, NET), node(&g, DROPPED), Timestamp(i64::MIN)).expect("a path exists");

    assert_eq!(
        p.nodes,
        vec![
            node(&g, NET),
            node(&g, NGINX),
            node(&g, SH),
            node(&g, WGET),
            node(&g, DROPPED)
        ]
    );
    assert_eq!(p.hops(), 4);
    assert_eq!(p.edges.len(), 4);
    assert_eq!(p.start_ts, Timestamp(1_000));
    assert_eq!(p.end_ts, Timestamp(4_000));
}

#[test]
fn timestamps_are_non_decreasing_along_the_path() {
    let g = aetia_fixtures::wget_drop();
    let p = path(&g, node(&g, NET), node(&g, DROPPED), Timestamp(i64::MIN)).unwrap();
    let ts: Vec<i64> = p.edges.iter().map(|e| g.edge(*e).ts().0).collect();
    assert!(ts.windows(2).all(|w| w[0] <= w[1]), "got {ts:?}");
}

#[test]
fn each_edge_connects_its_two_neighbouring_nodes() {
    let g = aetia_fixtures::wget_drop();
    let p = path(&g, node(&g, NET), node(&g, DROPPED), Timestamp(i64::MIN)).unwrap();
    for (i, e) in p.edges.iter().enumerate() {
        assert_eq!(g.edge(*e).src(), p.nodes[i]);
        assert_eq!(g.edge(*e).dst(), p.nodes[i + 1]);
    }
}

#[test]
fn a_start_bound_after_the_first_hop_makes_the_path_unreachable() {
    let g = aetia_fixtures::wget_drop();
    assert!(
        path(&g, node(&g, NET), node(&g, DROPPED), Timestamp(2_500)).is_none(),
        "the Recv edge at t=1000 is excluded, so the chain cannot start"
    );
}

#[test]
fn a_later_start_still_finds_a_path_that_begins_later() {
    let g = aetia_fixtures::wget_drop();
    let p = path(&g, node(&g, SH), node(&g, DROPPED), Timestamp(2_500))
        .expect("sh spawns wget at t=3000, which writes at t=4000");
    assert_eq!(p.hops(), 2);
    assert_eq!(p.start_ts, Timestamp(3_000));
}

#[test]
fn a_node_reaches_itself_in_zero_hops() {
    let g = aetia_fixtures::wget_drop();
    let n = node(&g, WGET);
    let p = path(&g, n, n, Timestamp(i64::MIN)).expect("trivial path");
    assert_eq!(p.nodes, vec![n]);
    assert!(p.edges.is_empty());
    assert_eq!(p.hops(), 0);
}

#[test]
fn no_path_exists_against_the_direction_of_influence() {
    let g = aetia_fixtures::wget_drop();
    assert!(
        path(&g, node(&g, DROPPED), node(&g, NET), Timestamp(i64::MIN)).is_none(),
        "influence flows one way; the file did not cause the connection"
    );
}

#[test]
fn the_result_is_deterministic_across_runs() {
    let g = aetia_fixtures::multi_root();
    let target = g.nodes_by_path("/tmp/staged")[0];
    let first = path(&g, node(&g, NET), target, Timestamp(i64::MIN)).unwrap();
    let second = path(&g, node(&g, NET), target, Timestamp(i64::MIN)).unwrap();
    assert_eq!(first.nodes, second.nodes);
    assert_eq!(first.edges, second.edges);
}

/// Arrival time, not just node identity, decides what remains reachable.
/// Reaching a node earlier admits a superset of onward edges, so a search that
/// records only "visited" can wrongly declare a target unreachable.
#[test]
fn an_earlier_arrival_is_preferred_because_it_admits_more_onward_edges() {
    let g = aetia_fixtures::cycle();
    let p = g.nodes_by_pid(900)[0];
    let f = g.nodes_by_path("/var/cache/state")[0];
    let found = path(&g, p, f, Timestamp(i64::MIN)).expect("write at t=1000");
    assert_eq!(found.hops(), 1);
    assert_eq!(
        found.start_ts,
        Timestamp(1_000),
        "the earliest admissible write"
    );
}

#[test]
fn stats_are_populated_but_carry_no_result_meaning() {
    let g = aetia_fixtures::wget_drop();
    let p = path(&g, node(&g, NET), node(&g, DROPPED), Timestamp(i64::MIN)).unwrap();
    assert!(p.stats.edges_examined >= 4);
    assert_eq!(p.stats.depth_reached, 4);
}
