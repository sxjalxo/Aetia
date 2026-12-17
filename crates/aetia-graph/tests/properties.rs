use aetia_graph::{Graph, GraphBuilder, PushOutcome};
use aetia_model::Fidelity;
use aetia_model::{EdgeId, EdgeKind, EntityId, EntityRef, Event, NodeId, NodeKind, Timestamp};
use proptest::prelude::*;

/// A generated event: (edge kind index, src entity, dst entity, timestamp).
type RawEvent = (usize, u8, u8, i64);

fn events_strategy() -> impl Strategy<Value = Vec<RawEvent>> {
    proptest::collection::vec(
        (0usize..EdgeKind::COUNT, 0u8..8, 0u8..8, -1000i64..1000),
        0..60,
    )
}

/// Build a valid `Event` by deriving each endpoint's kind from the edge kind,
/// so generated events always satisfy the direction table.
fn to_event(raw: RawEvent, offset: u64) -> Event {
    let kind = EdgeKind::ALL[raw.0];
    let (src_kind, dst_kind) = kind.endpoints();
    // Namespace entity ids by kind so a single id never appears as two kinds.
    let eid = |kind: NodeKind, n: u8| EntityId(((kind as u128) << 64) | n as u128);
    Event {
        ts: Timestamp(raw.3),
        kind,
        src: EntityRef::new(eid(src_kind, raw.1), src_kind),
        dst: EntityRef::new(eid(dst_kind, raw.2), dst_kind),
        source_offset: offset,
    }
}

fn build(raws: &[RawEvent]) -> Graph {
    let mut b = GraphBuilder::new("proptest", "0.1.0");
    for (i, raw) in raws.iter().enumerate() {
        assert!(matches!(
            b.push(to_event(*raw, i as u64)),
            PushOutcome::Accepted(_)
        ));
    }
    b.freeze(Fidelity::unqualified())
}

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("aetia-properties");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

proptest! {
    /// Identical input bytes produce a byte-identical snapshot.
    #[test]
    fn snapshots_are_reproducible(raws in events_strategy()) {
        let a = tmp("prop-a.aetia");
        let b = tmp("prop-b.aetia");
        build(&raws).write_snapshot(&a).unwrap();
        build(&raws).write_snapshot(&b).unwrap();
        prop_assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
    }

    /// A round-tripped graph answers every accessor identically.
    #[test]
    fn round_trip_preserves_observable_state(raws in events_strategy()) {
        let path = tmp("prop-rt.aetia");
        let built = build(&raws);
        built.write_snapshot(&path).unwrap();
        let opened = Graph::open(&path).unwrap();

        prop_assert_eq!(opened.counts(), built.counts());
        for n in 0..built.counts().nodes as u32 {
            let (x, y) = (built.node(NodeId(n)), opened.node(NodeId(n)));
            prop_assert_eq!(x.kind(), y.kind());
            prop_assert_eq!(x.entity(), y.entity());
            prop_assert_eq!(x.first_ts(), y.first_ts());
            prop_assert_eq!(x.last_ts(), y.last_ts());
            prop_assert_eq!(x.severed_inbound(), y.severed_inbound());
            prop_assert_eq!(x.severed_outbound(), y.severed_outbound());
            prop_assert_eq!(x.severance_reason(), y.severance_reason());
        }
        for e in 0..built.counts().edges as u32 {
            let (x, y) = (built.edge(EdgeId(e)), opened.edge(EdgeId(e)));
            prop_assert_eq!(x.id(), y.id());
            prop_assert_eq!(x.kind(), y.kind());
            prop_assert_eq!(x.src(), y.src());
            prop_assert_eq!(x.dst(), y.dst());
            prop_assert_eq!(x.ts(), y.ts());
            prop_assert_eq!(x.source_offset(), y.source_offset());
        }
    }

    /// Every edge appears exactly once in each direction, with matching endpoints.
    #[test]
    fn adjacency_agrees_with_the_edge_table(raws in events_strategy()) {
        let g = build(&raws);
        let n_nodes = g.counts().nodes as u32;

        let mut from_out = Vec::new();
        let mut from_in = Vec::new();
        for n in 0..n_nodes {
            for e in g.outgoing(NodeId(n), Timestamp(i64::MIN)) {
                prop_assert_eq!(e.src(), NodeId(n));
                from_out.push(e.id().0);
            }
            for e in g.incoming(NodeId(n), Timestamp(i64::MAX)) {
                prop_assert_eq!(e.dst(), NodeId(n));
                from_in.push(e.id().0);
            }
        }
        from_out.sort_unstable();
        from_in.sort_unstable();
        let all: Vec<u32> = (0..g.counts().edges as u32).collect();
        prop_assert_eq!(from_out, all.clone());
        prop_assert_eq!(from_in, all);
    }

    /// Adjacency is timestamp-sorted, which is what makes the time bound a
    /// binary search rather than a scan.
    #[test]
    fn adjacency_is_timestamp_sorted(raws in events_strategy()) {
        let g = build(&raws);
        for n in 0..g.counts().nodes as u32 {
            let out: Vec<i64> = g.outgoing(NodeId(n), Timestamp(i64::MIN)).map(|e| e.ts().0).collect();
            let inc: Vec<i64> = g.incoming(NodeId(n), Timestamp(i64::MAX)).map(|e| e.ts().0).collect();
            prop_assert!(out.windows(2).all(|w| w[0] <= w[1]));
            prop_assert!(inc.windows(2).all(|w| w[0] <= w[1]));
        }
    }

    /// The time bound admits exactly the edges it should — no more, no fewer.
    #[test]
    fn time_bounds_select_the_right_edges(raws in events_strategy(), bound in -1000i64..1000) {
        let g = build(&raws);
        for n in 0..g.counts().nodes as u32 {
            for e in g.incoming(NodeId(n), Timestamp(bound)) {
                prop_assert!(e.ts().0 <= bound);
            }
            for e in g.outgoing(NodeId(n), Timestamp(bound)) {
                prop_assert!(e.ts().0 >= bound);
            }
            let admitted = g.incoming(NodeId(n), Timestamp(bound)).count();
            let total = g.incoming(NodeId(n), Timestamp(i64::MAX))
                .filter(|e| e.ts().0 <= bound)
                .count();
            prop_assert_eq!(admitted, total);
        }
    }

    /// Neighbour relations are mirrors of one another.
    #[test]
    fn out_and_in_neighbourhoods_are_symmetric(raws in events_strategy()) {
        let g = build(&raws);
        for n in 0..g.counts().nodes as u32 {
            for e in g.outgoing(NodeId(n), Timestamp(i64::MIN)) {
                let found = g
                    .incoming(e.dst(), Timestamp(i64::MAX))
                    .any(|back| back.id() == e.id() && back.src() == NodeId(n));
                prop_assert!(found, "edge {:?} missing from its destination's incoming list", e.id());
            }
        }
    }

    /// Every node an index points at genuinely carries the indexed value.
    #[test]
    fn index_lookups_are_sound(raws in events_strategy()) {
        let g = build(&raws);
        for n in 0..g.counts().nodes as u32 {
            let id = NodeId(n);
            prop_assert_eq!(g.node_by_entity(g.node(id).entity()), Some(id));
        }
    }
}
