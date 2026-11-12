pub mod dot;
pub mod json;
pub mod text;

use aetia_graph::Graph;
use aetia_model::{EdgeId, EdgeKind, NodeId, Timestamp};

/// One rendered line standing for every edge sharing `(src, dst, kind)`.
///
/// Display only. The graph, the query result, and every metric continue to see
/// every individual edge; collapsing inside the query would corrupt the
/// benchmark numbers this project exists to produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollapsedEdge {
    pub src: NodeId,
    pub dst: NodeId,
    pub kind: EdgeKind,
    pub count: u64,
    pub first_ts: Timestamp,
    pub last_ts: Timestamp,
    pub representative: EdgeId,
}

/// Group edges by `(src, dst, kind)`, ascending, with the earliest edge of
/// each group as its representative.
pub fn collapse(g: &Graph, edges: &[EdgeId]) -> Vec<CollapsedEdge> {
    let mut rows: Vec<(NodeId, NodeId, u8, Timestamp, EdgeId, EdgeKind)> = edges
        .iter()
        .map(|id| {
            let e = g.edge(*id);
            (e.src(), e.dst(), e.kind() as u8, e.ts(), *id, e.kind())
        })
        .collect();
    rows.sort_unstable_by_key(|r| (r.0, r.1, r.2, r.3, r.4));

    let mut out: Vec<CollapsedEdge> = Vec::new();
    for (src, dst, kind_u8, ts, id, kind) in rows {
        match out.last_mut() {
            Some(last) if last.src == src && last.dst == dst && last.kind as u8 == kind_u8 => {
                last.count += 1;
                last.last_ts = ts;
            }
            _ => out.push(CollapsedEdge {
                src,
                dst,
                kind,
                count: 1,
                first_ts: ts,
                last_ts: ts,
                representative: id,
            }),
        }
    }
    // Groups read in time order: kind must never outrank time in a causal tool.
    out.sort_by_key(|c| (c.first_ts, c.src, c.dst, c.kind as u8));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_graph::GraphBuilder;
    use aetia_model::{EntityId, EntityRef, Event, NodeAttrs, NodeKind};

    fn proc() -> EntityRef {
        EntityRef::new(EntityId(1), NodeKind::Process)
    }

    fn file() -> EntityRef {
        let mut r = EntityRef::new(EntityId(2), NodeKind::File);
        r.attrs = NodeAttrs {
            path: Some("/f".into()),
            ..NodeAttrs::default()
        };
        r
    }

    #[test]
    fn collapse_groups_by_triple_and_keeps_the_time_bounds() {
        let mut b = GraphBuilder::new("t", "t");
        for (ts, kind) in [
            (300, EdgeKind::Write),
            (100, EdgeKind::Write),
            (200, EdgeKind::Write),
            (150, EdgeKind::Create),
        ] {
            b.push(Event {
                ts: Timestamp(ts),
                kind,
                src: proc(),
                dst: file(),
                source_offset: ts as u64,
            });
        }
        let g = b.freeze();
        let ids: Vec<EdgeId> = (0..g.counts().edges as u32).map(EdgeId).collect();

        let out = collapse(&g, &ids);
        assert_eq!(out.len(), 2, "{out:?}");

        let writes = out.iter().find(|c| c.kind == EdgeKind::Write).unwrap();
        assert_eq!(writes.count, 3);
        assert_eq!(writes.first_ts, Timestamp(100));
        assert_eq!(writes.last_ts, Timestamp(300));
        let write_ids: Vec<EdgeId> = ids
            .iter()
            .copied()
            .filter(|id| g.edge(*id).kind() == EdgeKind::Write)
            .collect();
        assert!(write_ids.contains(&writes.representative));

        let create = out.iter().find(|c| c.kind == EdgeKind::Create).unwrap();
        assert_eq!(create.count, 1);
        assert_eq!(
            (create.first_ts, create.last_ts),
            (Timestamp(150), Timestamp(150))
        );
    }
}
