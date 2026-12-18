use aetia_graph::{GraphBuilder, PushOutcome};
use aetia_model::Fidelity;
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, NodeId, NodeKind, Timestamp};

/// A process that writes a file at t=10, 20, 30 and reads a second file at t=40.
fn graph() -> aetia_graph::Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");
    let p = || EntityRef::new(EntityId(1), NodeKind::Process);
    let f = || EntityRef::new(EntityId(2), NodeKind::File);
    let secret = || EntityRef::new(EntityId(3), NodeKind::File);

    for (ts, offset) in [(10, 1), (20, 2), (30, 3)] {
        assert!(matches!(
            b.push(Event {
                ts: Timestamp(ts),
                kind: EdgeKind::Write,
                src: p(),
                dst: f(),
                source_offset: offset
            }),
            PushOutcome::Accepted(_)
        ));
    }
    assert!(matches!(
        b.push(Event {
            ts: Timestamp(40),
            kind: EdgeKind::Read,
            src: secret(),
            dst: p(),
            source_offset: 4
        }),
        PushOutcome::Accepted(_)
    ));
    b.freeze(Fidelity::unqualified())
}

fn incoming_ts(g: &aetia_graph::Graph, n: u32, at: i64) -> Vec<i64> {
    g.incoming(NodeId(n), Timestamp(at))
        .map(|e| e.ts().0)
        .collect()
}

fn outgoing_ts(g: &aetia_graph::Graph, n: u32, at: i64) -> Vec<i64> {
    g.outgoing(NodeId(n), Timestamp(at))
        .map(|e| e.ts().0)
        .collect()
}

#[test]
fn incoming_returns_only_edges_at_or_before_the_bound() {
    let g = graph();
    assert_eq!(incoming_ts(&g, 1, 100), vec![10, 20, 30]);
    assert_eq!(
        incoming_ts(&g, 1, 30),
        vec![10, 20, 30],
        "the bound is inclusive"
    );
    assert_eq!(incoming_ts(&g, 1, 25), vec![10, 20]);
    assert_eq!(incoming_ts(&g, 1, 9), Vec::<i64>::new());
}

#[test]
fn outgoing_returns_only_edges_at_or_after_the_bound() {
    let g = graph();
    assert_eq!(outgoing_ts(&g, 0, 0), vec![10, 20, 30]);
    assert_eq!(
        outgoing_ts(&g, 0, 10),
        vec![10, 20, 30],
        "the bound is inclusive"
    );
    assert_eq!(outgoing_ts(&g, 0, 25), vec![30]);
    assert_eq!(outgoing_ts(&g, 0, 31), Vec::<i64>::new());
}

/// The reason the whole time model is affordable: the file written at t<=30
/// must not drag in the secret read at t=40.
#[test]
fn a_later_read_is_not_visible_to_an_earlier_write() {
    let g = graph();
    let writes_into_file: Vec<u64> = g
        .incoming(NodeId(1), Timestamp(30))
        .map(|e| e.source_offset().expect("a sound snapshot names a record"))
        .collect();
    assert_eq!(writes_into_file, vec![1, 2, 3]);

    let process_inputs_before_the_write: Vec<i64> = g
        .incoming(NodeId(0), Timestamp(30))
        .map(|e| e.ts().0)
        .collect();
    assert!(
        process_inputs_before_the_write.is_empty(),
        "the t=40 read must be invisible at t=30"
    );
}

#[test]
fn views_report_the_endpoints_they_were_built_from() {
    let g = graph();
    let e = g
        .incoming(NodeId(1), Timestamp(100))
        .next()
        .expect("one edge");
    assert_eq!(e.src(), NodeId(0));
    assert_eq!(e.dst(), NodeId(1));
    assert_eq!(e.kind(), EdgeKind::Write);
}

#[test]
fn nodes_without_neighbours_yield_nothing() {
    let g = graph();
    assert_eq!(outgoing_ts(&g, 1, 0), Vec::<i64>::new());
    assert_eq!(incoming_ts(&g, 2, i64::MAX), Vec::<i64>::new());
}
