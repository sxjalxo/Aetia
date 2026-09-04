use aetia_fixtures::{DROPPED, NET, NGINX, SH, WGET};
use aetia_graph::{Graph, GraphBuilder, PushOutcome};
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, NodeAttrs, NodeId, NodeKind, Timestamp};
use aetia_query::path;

fn node(g: &aetia_graph::Graph, entity: u128) -> NodeId {
    g.node_by_entity(EntityId(entity))
        .expect("entity is in the fixture")
}

fn process(id: u128, pid: u32, name: &str) -> EntityRef {
    let mut r = EntityRef::new(EntityId(id), NodeKind::Process);
    r.attrs = NodeAttrs {
        pid: Some(pid),
        cmdline: Some(name.to_string()),
        exe_path: Some(format!("/usr/bin/{name}")),
        ..NodeAttrs::default()
    };
    r
}

fn spawn(b: &mut GraphBuilder, ts: i64, src: EntityRef, dst: EntityRef, off: u64) {
    let outcome = b.push(Event {
        ts: Timestamp(ts),
        kind: EdgeKind::Spawn,
        src,
        dst,
        source_offset: off,
    });
    assert!(
        matches!(outcome, PushOutcome::Accepted(_)),
        "regression fixture event rejected: {outcome:?}"
    );
}

/// `S -> A @100`, `S -> B @1`, `B -> A @5`, `A -> T @200` (all `Spawn`,
/// `Process` endpoints).
///
/// This is the counterexample that shows a global, node-keyed `came_from` map
/// is unsound: at hop level 1, `S` reaches `A` at t=100. At hop level 2,
/// expanding `A` (arrival 100) discovers `T` at t=200, and separately
/// expanding `B` (arrival 1, reached at level 1 via `S`) *improves* the
/// global arrival for `A` to t=5 and overwrites its predecessor to `B`. If
/// reconstruction walks that global map after the fact, `T`'s predecessor
/// chain resolves to `A`'s rewritten entry and yields the three-hop
/// `S -> B -> A -> T`, even though the two-hop `S -> A -> T` is a valid,
/// strictly shorter, time-respecting path.
fn diverging_relaxation() -> Graph {
    let mut b = GraphBuilder::new("test", "path-regression");
    spawn(&mut b, 100, process(1, 100, "s"), process(2, 101, "a"), 1);
    spawn(&mut b, 1, process(1, 100, "s"), process(3, 102, "b"), 2);
    spawn(&mut b, 5, process(3, 102, "b"), process(2, 101, "a"), 3);
    spawn(&mut b, 200, process(2, 101, "a"), process(4, 103, "t"), 4);
    b.freeze()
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

/// NOTE: despite the name this once had, this alone does not exercise
/// arrival-based re-expansion or dominance across hop levels — `cycle` only
/// has one admissible edge out of the process at `start_at`, so a naive
/// node-visited-once BFS with no arrival tracking passes this unchanged; it
/// merely confirms that `outgoing`'s oldest-first ordering surfaces the
/// earliest admissible write. See
/// `a_later_cheaper_relaxation_does_not_hijack_an_earlier_hops_predecessor`
/// below for a case that actually requires re-expansion to get right.
#[test]
fn the_earliest_admissible_write_is_the_one_outgoing_yields_first() {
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

/// Regression for a global, node-keyed `came_from` map: it lets a later,
/// cheaper relaxation of an intermediate node overwrite the predecessor
/// pointer a shorter path already recorded through it, so reconstruction
/// stitches together predecessors from different hop levels. The fewest-hop
/// answer here is the two-hop `S -> A -> T`; a broken reconstruction returns
/// the three-hop `S -> B -> A -> T` instead.
#[test]
fn a_later_cheaper_relaxation_does_not_hijack_an_earlier_hops_predecessor() {
    let g = diverging_relaxation();
    let s = g.node_by_entity(EntityId(1)).expect("s");
    let a = g.node_by_entity(EntityId(2)).expect("a");
    let t = g.node_by_entity(EntityId(4)).expect("t");

    let p = path(&g, s, t, Timestamp(i64::MIN)).expect("S->A->T is a valid two-hop path");
    assert_eq!(p.hops(), 2, "S->A->T is fewest-hop; S->B->A->T is not");
    assert_eq!(p.nodes, vec![s, a, t]);
}
