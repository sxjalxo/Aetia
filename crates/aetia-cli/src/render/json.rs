use aetia_graph::Graph;
use aetia_model::Timestamp;
use aetia_query::{PathAnswer, Subgraph, TruncationReason};

use crate::query_cmd::QueryKind;
use crate::render::{file_names, program_starts, PathQuery};
use crate::time::format_rfc3339;

pub(crate) fn reason_name(r: TruncationReason) -> &'static str {
    match r {
        TruncationReason::MaxNodes => "max-nodes",
        TruncationReason::MaxEdges => "max-edges",
        TruncationReason::MaxDepth => "max-depth",
    }
}

/// `severed[].direction`: what the node LOST, derived from its severance
/// flags.
///
/// One derivation, shared by the closure queries and by `path`, because the key
/// must mean the same thing in both. `path`'s search only ever walks forward,
/// so it was tempting to emit the constant `"outbound"` there — but that would
/// describe the DIRECTION THE SEARCH WAS WALKING, while `why` describes what the
/// node lost, and a node severed both ways would then read `"both"` from `why`
/// and `"outbound"` from `path`. A consumer reading `.severed[].direction` must
/// get the same kind of thing from every query, the same rule that put path's
/// `severed_at` into the closures' shape one field above.
///
/// A node enters path's `severed_at` because it is severed outbound, so from
/// `path` this returns `"outbound"` or `"both"` and never `"inbound"`.
pub(crate) fn severance_direction(v: &aetia_graph::NodeView<'_>) -> &'static str {
    match (v.severed_inbound(), v.severed_outbound()) {
        (true, true) => "both",
        (true, false) => "inbound",
        (false, true) => "outbound",
        // Unreachable: a node only enters a `severed_at` list when it is
        // severed in the direction of travel. Kept so a renderer can never
        // panic.
        (false, false) => "none",
    }
}

/// Every program a process started. Empty for any other kind.
pub(crate) fn programs_json(
    g: &Graph,
    id: aetia_model::NodeId,
    until: Option<Timestamp>,
) -> Vec<serde_json::Value> {
    program_starts(g, id, until)
        .iter()
        .map(|p| serde_json::json!({ "path": p.path, "ts": format_rfc3339(p.ts) }))
        .collect()
}

/// Every name of a file that had several.
pub(crate) fn names_json(
    g: &Graph,
    id: aetia_model::NodeId,
    until: Option<Timestamp>,
) -> Vec<serde_json::Value> {
    file_names(g, id, until)
        .iter()
        .map(|n| serde_json::json!({ "path": n.path, "ts": format_rfc3339(n.ts) }))
        .collect()
}

/// `until` bounds `programs` and `names` alone, as `QueryKind::until` says.
fn node_json(g: &Graph, id: aetia_model::NodeId, until: Option<Timestamp>) -> serde_json::Value {
    let n = g.node(id);
    serde_json::json!({
        "id": id.0,
        "entity": format!("{:032x}", n.entity().0),
        "kind": n.kind().name(),
        "host": n.host(),
        "first_ts": format_rfc3339(n.first_ts()),
        "last_ts": format_rfc3339(n.last_ts()),
        "pid": n.pid(),
        "ppid": n.ppid(),
        "uid": n.uid(),
        "path": n.path(),
        // Every name of a file that had several, where `path` is the first one
        // read. An empty list, never null, for a file of one name.
        "names": names_json(g, id, until),
        // `Group`'s only attribute, and the one typed attribute the text and
        // dot renderers showed while this document did not: the same query
        // read differently by format. Added with the severance bound below,
        // because both move this document's version and it moves once.
        "gid": n.gid(),
        "cmdline": n.cmdline(),
        "exe_path": n.exe_path(),
        // Every program the process started, where the two above are only the
        // first one read. An empty list, never null, for any other kind.
        "programs": programs_json(g, id, until),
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
        "source_offsets": e.source_offsets(),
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
    host: Option<&str>,
) -> serde_json::Value {
    let c = g.counts();
    let until = kind.until(sg.at);
    serde_json::json!({
        "query": {
            "kind": kind.name(),
            "selector": selector,
            "host": host,
            "target": sg.target.0,
            // The id renumbers on every rebuild — a different --limit, a
            // changed record order, a new adapter revision. A consumer that
            // stores the target and compares it across rebuilds needs
            // something that survives one, and this is it.
            "entity": format!("{:032x}", g.node(sg.target).entity().0),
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
        "nodes": sg.nodes.iter().map(|n| node_json(g, *n, until)).collect::<Vec<_>>(),
        "edges": sg.edges.iter().map(|e| edge_json(g, *e)).collect::<Vec<_>>(),
        "roots": sg.roots.iter().map(|n| n.0).collect::<Vec<_>>(),
        "truncated_at": sg.truncated_at.iter().map(|n| n.0).collect::<Vec<_>>(),
        "severed_at": sg.severed_at.iter().map(|n| n.0).collect::<Vec<_>>(),
        "severed": sg
            .severed_at
            .iter()
            .map(|n| {
                let v = g.node(*n);
                serde_json::json!({
                    "node": n.0,
                    "direction": severance_direction(&v),
                    // The first reason recorded for the node, not all of them.
                    "reason": v.severance_reason(),
                })
            })
            .collect::<Vec<_>>(),
    })
}

/// One document per invocation: a selector can name several entities, and a
/// consumer must never have to branch on whether it got one document or many.
///
/// `identity` is in the document rather than only in the docs because this is
/// the surface that gets stored and compared: node ids are an index into THIS
/// document and renumber on the next build, while entity ids come from the
/// telemetry source and do not.
///
/// `provenance` says what the snapshot was built from, so an answer published
/// out of this document can be read without the shell history that produced it
/// — which Appendix A §5 requires of a recorded result. It sits here rather
/// than inside each result because it describes the SNAPSHOT, not any one
/// answer, and a selector may match several entities.
///
/// It is a different statement from `results[].result.complete`. That one
/// describes the walk: whether this answer stopped somewhere it should not.
/// This one describes the graph underneath it. An answer from a truncated
/// build can legitimately be `complete: true` when nothing it traversed was
/// severed, and a reader who conflates the two will trust a partial graph.
pub fn wrap_json_results(g: &Graph, results: Vec<serde_json::Value>) -> String {
    let r = g.report();
    let v = serde_json::json!({
        "schema_version": 9,
        "identity": "node ids are local to this document and renumber on every build; nodes[].entity is the identity that survives one",
        "provenance": {
            // Whether `--verify` checked every section checksum before this
            // answer was computed: a fact about this read, where the rest of
            // the block is about the build. `false` means nothing was checked,
            // never that a check failed, because a failed one prints no
            // document.
            "verified": g.verified(),
            "read": { "truncated": r.truncated },
            "limit_applied": r.limit_applied,
            // A sibling of `limit_applied`, not a member of `read`: the
            // collapse happens at freeze. It belongs here because an edge in
            // this document may stand for several records, and
            // `edges[].source_offsets` is the only other sign of it.
            "deduped": r.deduped,
            // Always null, and present for the reason the inspect document
            // carries the same key: a reader of `severed_at: []` and
            // `result.complete` must not take them for a measure of what the
            // input lost. A severance mark exists only where a drop named the
            // entity it severed, and how many drops named nothing is read
            // before the freeze and is not persisted, so no snapshot can
            // answer it. `null` says "not stored", which is a different fact
            // from 0. A build report is where the number is said.
            "drops_naming_nothing": serde_json::Value::Null,
            // Empty when the snapshot recorded no manifest, which is a
            // different statement from the key being absent: one says nothing
            // was recorded, the other says nothing about anything.
            "inputs": r.inputs.iter().map(|i| serde_json::json!({
                "name": &*i.name,
                "records": i.records,
            })).collect::<Vec<_>>(),
        },
        "results": results,
    });
    format!("{}\n", aetia_json::to_string_pretty_sorted(&v))
}

pub fn render_json_subgraph(g: &Graph, sg: &Subgraph, kind: QueryKind, selector: &str) -> String {
    wrap_json_results(g, vec![subgraph_json(g, sg, kind, selector, None)])
}

/// `path` emits the same document as every other query: one
/// `{schema_version, results: [...]}`, with exactly ONE element whatever the
/// outcome. A negative is an element with `"route": null`, not an empty array.
///
/// A consumer must never branch on document shape, and making it branch on
/// WHICH QUERY ran, or on which outcome it got, is the same demand wearing a
/// different hat. Always emitting one element makes path's two outcomes the
/// same shape for the first time, so `jq '.results[0].result.complete'` works
/// for every query and every outcome. `nodes`, `edges` and `severed_at` are
/// always present and empty when there is nothing to list.
///
/// `severed_at` and `severed` are siblings of `nodes`/`edges` rather than
/// fields of `result`: they are per-node lists, while `result` holds the
/// answer's own properties — `complete`, `hops`, `start_ts`, `end_ts`, and
/// `route`, which names the resolved pair the route belongs to. The rationale
/// is NOT "`result` holds scalars", as this comment once claimed: `route` is an
/// object, so its own output falsified it. They
/// have the closure queries' shape exactly: `severed_at` is bare ids, `severed`
/// is one object per node. A consumer writing `.results[0].severed_at[]` must
/// get the same type from `why` and from `path`, the same no-branching-on-which-
/// query rule as the envelope above.
///
/// `complete` is read from the answer and not computed here. It used to be a
/// presentation concern, because `aetia_query::Path` was an `Option` with no
/// incomplete form to describe and a field on it would have churned the query
/// crate for display. There is an incomplete form now: completeness is a
/// property of the SEARCH, of what it could and could not see, so it belongs on
/// the answer the search returns and this layer only reports it.
pub fn render_json_path(g: &Graph, q: &PathQuery, a: &PathAnswer) -> String {
    let p = a.route.as_ref();
    let result = serde_json::json!({
        // The resolved endpoints when a route was found, null when none was.
        "route": p.and_then(|p| Some(serde_json::json!({
            "from": p.nodes.first()?.0,
            "to": p.nodes.last()?.0,
        }))),
        "complete": a.complete,
        "hops": p.map(|p| p.hops()),
        "start_ts": p.map(|p| format_rfc3339(p.start_ts)),
        "end_ts": p.map(|p| format_rfc3339(p.end_ts)),
    });
    let nodes: Vec<_> = p
        .map(|p| p.nodes.iter().map(|n| node_json(g, *n, None)).collect())
        .unwrap_or_default();
    let edges: Vec<_> = p
        .map(|p| p.edges.iter().map(|e| edge_json(g, *e)).collect())
        .unwrap_or_default();
    let severed: Vec<_> = a
        .severed_at
        .iter()
        .map(|n| {
            serde_json::json!({
                "node": n.0,
                // Derived from the node's flags by the SAME function the
                // closure queries use, so the key means the same thing here as
                // it does in `why`: what the node lost, never which way the
                // search was walking. Emitted even though every node in this
                // list is severed outbound: a consumer that reads `direction`
                // must not have to know which query produced the document. Do
                // not drop it as redundant, and do not hard-code it back to
                // "outbound" — a node severed both ways would then read `both`
                // from `why` and `outbound` from here for the same severance.
                "direction": severance_direction(&g.node(*n)),
                "reason": g.node(*n).severance_reason(),
            })
        })
        .collect();
    let element = serde_json::json!({
        "query": {
            "kind": "path",
            "from": q.from,
            "to": q.to,
            "host": q.host,
            "after": format_rfc3339(q.after),
            "from_matches": q.from_matches,
            "to_matches": q.to_matches,
        },
        "result": result,
        "nodes": nodes,
        "edges": edges,
        "severed_at": a.severed_at.iter().map(|n| n.0).collect::<Vec<_>>(),
        "severed": severed,
    });
    wrap_json_results(g, vec![element])
}
