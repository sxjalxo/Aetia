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
    out
}
