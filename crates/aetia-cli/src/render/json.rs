use aetia_graph::Graph;
use aetia_query::{Path, Subgraph, TruncationReason};

use crate::query_cmd::QueryKind;
use crate::time::format_rfc3339;

pub(crate) fn reason_name(r: TruncationReason) -> &'static str {
    match r {
        TruncationReason::MaxNodes => "max-nodes",
        TruncationReason::MaxEdges => "max-edges",
        TruncationReason::MaxDepth => "max-depth",
    }
}

fn node_json(g: &Graph, id: aetia_model::NodeId) -> serde_json::Value {
    let n = g.node(id);
    serde_json::json!({
        "id": id.0,
        "entity": format!("{:032x}", n.entity().0),
        "kind": n.kind().name(),
        "first_ts": format_rfc3339(n.first_ts()),
        "last_ts": format_rfc3339(n.last_ts()),
        "pid": n.pid(),
        "ppid": n.ppid(),
        "uid": n.uid(),
        "path": n.path(),
        "cmdline": n.cmdline(),
        "exe_path": n.exe_path(),
        "username": n.username(),
        "local_addr": n.local_addr(),
        "local_port": n.local_port(),
        "remote_addr": n.remote_addr(),
        "remote_port": n.remote_port(),
    })
}

fn edge_json(g: &Graph, id: aetia_model::EdgeId) -> serde_json::Value {
    let e = g.edge(id);
    serde_json::json!({
        "id": id.0,
        "src": e.src().0,
        "dst": e.dst().0,
        "kind": e.kind().name(),
        "ts": format_rfc3339(e.ts()),
        "source_offset": e.source_offset(),
    })
}

/// The integration surface. Its `schema_version` is independent of the
/// internal Rust types, so those can change without breaking scripts.
/// Deliberately carries no timings: output must be byte-stable across runs.
pub fn subgraph_json(
    g: &Graph,
    sg: &Subgraph,
    kind: QueryKind,
    selector: &str,
) -> serde_json::Value {
    let c = g.counts();
    serde_json::json!({
        "query": {
            "kind": kind.name(),
            "selector": selector,
            "target": sg.target.0,
            "at": format_rfc3339(sg.at),
        },
        "graph": {
            "source": g.report().source_name,
            "format_version": aetia_graph::FORMAT_VERSION,
            "node_count": c.nodes,
            "edge_count": c.edges,
        },
        "result": {
            "complete": sg.complete,
            "truncation_reason": sg.truncation_reason.map(reason_name),
        },
        "nodes": sg.nodes.iter().map(|n| node_json(g, *n)).collect::<Vec<_>>(),
        "edges": sg.edges.iter().map(|e| edge_json(g, *e)).collect::<Vec<_>>(),
        "roots": sg.roots.iter().map(|n| n.0).collect::<Vec<_>>(),
        "truncated_at": sg.truncated_at.iter().map(|n| n.0).collect::<Vec<_>>(),
    })
}

/// One document per invocation: a selector can name several entities, and a
/// consumer must never have to branch on whether it got one document or many.
pub fn wrap_json_results(results: Vec<serde_json::Value>) -> String {
    let v = serde_json::json!({ "schema_version": 1, "results": results });
    format!("{}\n", serde_json::to_string_pretty(&v).expect("json"))
}

pub fn render_json_subgraph(g: &Graph, sg: &Subgraph, kind: QueryKind, selector: &str) -> String {
    wrap_json_results(vec![subgraph_json(g, sg, kind, selector)])
}

pub fn render_json_path(g: &Graph, p: &Path) -> String {
    let v = serde_json::json!({
        "schema_version": 1,
        "query": { "kind": "path" },
        "result": {
            "hops": p.hops(),
            "start_ts": format_rfc3339(p.start_ts),
            "end_ts": format_rfc3339(p.end_ts),
        },
        "nodes": p.nodes.iter().map(|n| node_json(g, *n)).collect::<Vec<_>>(),
        "edges": p.edges.iter().map(|e| edge_json(g, *e)).collect::<Vec<_>>(),
    });
    format!("{}\n", serde_json::to_string_pretty(&v).expect("json"))
}
