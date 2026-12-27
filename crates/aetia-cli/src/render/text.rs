use std::collections::BTreeMap;

use aetia_graph::Graph;
use aetia_model::{NodeId, NodeKind};
use aetia_query::{PathAnswer, Subgraph, TruncationReason};

use crate::query_cmd::QueryKind;
use crate::render::{collapse, completeness_statement, verification_statement, PathQuery};
use crate::time::{format_rfc3339, format_time_of_day};

/// The record ordinal behind an edge, or `?` when the snapshot cannot say.
///
/// `None` reaches here only from a rotted offset index, where `source_offsets`
/// fails closed rather than panicking. Rendered as a visible `?` rather than
/// substituted with a number: `rec#0` would send an operator to a record that
/// did not produce this edge, which is worse than admitting the gap. The same
/// `?` the node columns already use for an absent pid or port.
fn render_record(offset: Option<u64>) -> String {
    offset
        .map(|o| o.to_string())
        .unwrap_or_else(|| "?".to_string())
}

/// One line describing a node, dense enough to identify it without a lookup.
pub fn describe_node(g: &Graph, id: NodeId) -> String {
    let n = g.node(id);
    match n.kind() {
        NodeKind::Process => format!(
            "Process {} {}",
            n.pid().map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
            n.cmdline().or_else(|| n.exe_path()).unwrap_or("(unknown)")
        ),
        NodeKind::File => format!("File {}", n.path().unwrap_or("(unnamed)")),
        NodeKind::NetworkEndpoint => format!(
            "NetworkEndpoint {}:{}",
            n.remote_addr().unwrap_or("?"),
            n.remote_port()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "?".into())
        ),
        NodeKind::Pipe => "Pipe".to_string(),
        NodeKind::UnixSocket => {
            format!("UnixSocket {}", n.path().unwrap_or("(unnamed)"))
        }
        NodeKind::User => format!("User {}", n.username().unwrap_or("(unnamed)")),
        NodeKind::Group => format!(
            "Group {}",
            n.gid()
                .map(|g| g.to_string())
                .unwrap_or_else(|| "(unknown)".into())
        ),
    }
}

/// Every role this node holds, and the drop reason when it is severed.
///
/// Roles are not exclusive, the same rule `dot.rs` follows: a `why` on a node
/// whose only ancestry was dropped makes the TARGET the severed frontier, and
/// a single-label chain would print `[target]` and suppress the only marker
/// saying why the answer is incomplete.
///
/// The reason rides along because text is the default format: Appendix A tells
/// an operator to read the reason to tell an expected gap from damage, and
/// until now only `--format json` carried it.
fn label(g: &Graph, sg: &Subgraph, id: NodeId) -> String {
    let mut roles: Vec<&str> = Vec::new();
    if id == sg.target {
        roles.push("target");
    }
    if sg.truncated_at.contains(&id) {
        roles.push("truncated frontier");
    }
    if sg.severed_at.contains(&id) {
        roles.push("severed frontier");
    }
    if sg.roots.contains(&id) {
        roles.push("root");
    }
    if roles.is_empty() {
        return String::new();
    }
    let mut out = format!(" [{}]", roles.join(" + "));
    if sg.severed_at.contains(&id) {
        if let Some(reason) = g.node(id).severance_reason() {
            out.push_str(&format!("   severance: {reason}"));
        }
    }
    out
}

/// Render a closure result as an indented tree with evidence on every edge.
///
/// Every rendered relation carries its timestamp and the offset of the
/// telemetry record that produced it. That chain — result to edge to canonical
/// event to original record — is the defensibility claim made visible; without
/// it the tool is merely asserting that the graph is right.
pub fn render_text_subgraph(
    g: &Graph,
    sg: &Subgraph,
    kind: QueryKind,
    selector: &str,
    matched: usize,
) -> String {
    let mut out = String::new();
    let noun = if matched == 1 { "match" } else { "matches" };
    out.push_str(&format!(
        "{} {}   ({} {}: {:032x}, at {})\n\n",
        kind.name(),
        selector,
        matched,
        noun,
        g.node(sg.target).entity().0,
        format_rfc3339(sg.at)
    ));

    // Children keyed by parent, so the tree can be walked from the roots down
    // towards the target for a backward query, and outward for a forward one.
    let collapsed = collapse(g, &sg.edges);
    let mut children: BTreeMap<NodeId, Vec<&crate::render::CollapsedEdge>> = BTreeMap::new();
    for e in &collapsed {
        children.entry(e.src).or_default().push(e);
    }

    // Where the drawn shape begins, derived from the edges actually being
    // drawn rather than from which query produced them.
    //
    // `roots`, `truncated_at` and `severed_at` are LABELS, not starting points,
    // and using them as starting points is only accidentally right. For a backward
    // closure the roots happen to be sources, so the tree walks down to the
    // target. For a FORWARD closure — `impact`, `descendants` — the roots are
    // the sinks where influence stopped, and walking src -> dst from a sink
    // renders one node of four. For `ancestors` and `descendants` both lists
    // are empty by construction and there is nothing to start from at all.
    //
    // Structural roots are right in every one of those cases, including a
    // truncated backward closure: the frontier node is a src whose own
    // parents were never traversed, so it is a structural root itself and
    // still renders under its `[truncated frontier]` label. A severed frontier
    // is the same: a src whose parents were dropped at ingest, so it is a
    // structural root and renders under `[severed frontier]`.
    let mut starts: Vec<NodeId> = structural_roots(sg, &collapsed);
    if starts.is_empty() {
        starts = sg.roots.clone();
        starts.extend(sg.truncated_at.iter().copied());
        starts.sort_unstable();
        starts.dedup();
    }
    if starts.is_empty() {
        // A single-node result, or a pure cycle, has no structural root.
        starts = vec![sg.target];
    }

    let mut seen: Vec<NodeId> = Vec::new();
    for start in starts {
        walk(g, sg, &children, start, 0, &mut seen, &mut out);
    }

    // Anything in the result the walk never reached (a cycle upstream of the
    // target has no structural root) is drawn under an explicit label, so a
    // partial tree can never pass for the whole result.
    let mut labelled = false;
    for node in sg.nodes.iter().copied() {
        if seen.contains(&node) {
            continue;
        }
        if !labelled {
            out.push_str("\n(in the result but unreachable from any start node above:)\n");
            labelled = true;
        }
        walk(g, sg, &children, node, 0, &mut seen, &mut out);
    }

    out.push('\n');
    out.push_str(&format!(
        "complete: {}   roots: {}   truncated: {}   severed: {}   nodes: {}   edges: {}",
        sg.complete,
        sg.roots.len(),
        sg.truncated_at.len(),
        sg.severed_at.len(),
        sg.nodes.len(),
        sg.edges.len()
    ));
    if collapsed.len() != sg.edges.len() {
        out.push_str(&format!(" ({} shown after collapse)", collapsed.len()));
    }
    if let Some(reason) = sg.truncation_reason {
        out.push_str(&format!(
            "   truncation: {}",
            match reason {
                TruncationReason::MaxNodes => "max-nodes",
                TruncationReason::MaxEdges => "max-edges",
                TruncationReason::MaxDepth => "max-depth",
            }
        ));
    }
    out.push('\n');
    out.push_str(verification_statement(g.verified()));
    out.push('\n');
    out
}

/// Nodes of `sg` that are the source of some rendered edge and the destination
/// of none, ascending. These are where the drawn shape begins, whichever query
/// produced it and whichever direction it was traversed in.
fn structural_roots(sg: &Subgraph, collapsed: &[crate::render::CollapsedEdge]) -> Vec<NodeId> {
    let mut sources: Vec<NodeId> = collapsed.iter().map(|e| e.src).collect();
    sources.sort_unstable();
    sources.dedup();
    let mut destinations: Vec<NodeId> = collapsed.iter().map(|e| e.dst).collect();
    destinations.sort_unstable();
    destinations.dedup();
    sources
        .into_iter()
        .filter(|n| sg.contains_node(*n) && destinations.binary_search(n).is_err())
        .collect()
}

fn walk(
    g: &Graph,
    sg: &Subgraph,
    children: &BTreeMap<NodeId, Vec<&crate::render::CollapsedEdge>>,
    node: NodeId,
    depth: usize,
    seen: &mut Vec<NodeId>,
    out: &mut String,
) {
    let pad = "   ".repeat(depth);
    out.push_str(&format!(
        "{pad}{}{}\n",
        describe_node(g, node),
        label(g, sg, node)
    ));

    if seen.contains(&node) {
        out.push_str(&format!("{pad}   (already shown above)\n"));
        return;
    }
    seen.push(node);

    let Some(edges) = children.get(&node) else {
        return;
    };
    for e in edges {
        let times = if e.count == 1 {
            format_time_of_day(e.first_ts)
        } else {
            format!(
                "{}->{}",
                format_time_of_day(e.first_ts),
                format_time_of_day(e.last_ts)
            )
        };
        let count = if e.count == 1 {
            String::new()
        } else {
            format!(" x{}", e.count)
        };
        let extra = if e.count > 1 {
            format!(" (+{})", e.count - 1)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "{pad}   +- {:?}{count}  {times}  rec#{}{extra}\n",
            e.kind,
            render_record(g.edge(e.representative).source_offset()),
        ));
        walk(g, sg, children, e.dst, depth + 2, seen, out);
    }
}

/// Whether a path answer can be believed, and what was lost if it cannot.
///
/// Never empty: the statement line is printed on both outcomes, for the reason
/// `completeness_statement` records. Only the `severed:` lines below it are
/// conditional, and they appear exactly when `severed_at` is non-empty.
///
/// The statement is one line and is not wrapped. An earlier shape broke the
/// sentence with a hard-coded mid-sentence `\n`, which is a fixed break and
/// not a wrap: a two-digit severed count pushed the first line longer, and
/// `grep "so this absence is unproven"` never matched the output. This project
/// shipped a mis-rendered summary line for its whole life from exactly that
/// construct. The terminal wraps; the renderer does not.
///
/// Node labels and reasons use `describe_node` and `severance_reason`, the same
/// two pieces the closure renderer's `label` is built from, so a severed node
/// reads the same whichever query printed it. The reason is read PER NODE, not
/// once for the list: an operator told by Appendix A to read it is pointed at
/// one telemetry record, and the wrong node's reason points at the wrong one.
fn completeness_block(g: &Graph, a: &PathAnswer, proven: &str, unproven: &str) -> String {
    let mut out = completeness_statement(a, proven, unproven);
    out.push('\n');
    for n in &a.severed_at {
        match g.node(*n).severance_reason() {
            Some(reason) => {
                out.push_str(&format!("  severed: {} ({reason})\n", describe_node(g, *n)))
            }
            None => out.push_str(&format!("  severed: {}\n", describe_node(g, *n))),
        }
    }
    // Beside the claim it bounds: "this absence is proven" is about the ingest,
    // and says nothing of whether the bytes still say what they said.
    out.push_str(verification_statement(g.verified()));
    out.push('\n');
    out
}

pub fn render_text_path(g: &Graph, q: &PathQuery, a: &PathAnswer) -> String {
    let Some(p) = a.route.as_ref() else {
        // Still an answer, and still carries the anchor and the match counts:
        // "no route from either of the two files you named" is a different
        // statement from "no route from the one file you named".
        return format!(
            "no path from {} to {} at or after {}\n{}\n{}",
            q.from,
            q.to,
            format_rfc3339(q.after),
            q.counts(),
            completeness_block(g, a, "this absence is proven", "this absence is unproven")
        );
    };
    let mut out = String::new();
    out.push_str(&format!(
        "path   hops: {}   from {} to {}\n",
        p.hops(),
        format_rfc3339(p.start_ts),
        format_rfc3339(p.end_ts)
    ));
    out.push_str(&format!(
        "after: {}   {}\n",
        format_rfc3339(q.after),
        q.counts()
    ));
    if let (Some(first), Some(last)) = (p.nodes.first(), p.nodes.last()) {
        out.push_str(&format!("resolved: node#{} -> node#{}\n", first.0, last.0));
    }
    // Before the route, not after it: a reader who stops at the first screenful
    // must still see that the route below may not be the shortest.
    out.push_str(&completeness_block(
        g,
        a,
        "no shorter route is hidden",
        "a shorter route may exist that this graph cannot show",
    ));
    out.push('\n');
    for (i, node) in p.nodes.iter().enumerate() {
        out.push_str(&format!("{}{}\n", "   ".repeat(i), describe_node(g, *node)));
        if let Some(edge) = p.edges.get(i) {
            let e = g.edge(*edge);
            let extra = match e.source_offsets().len() {
                0 | 1 => String::new(),
                n => format!(" (+{})", n - 1),
            };
            out.push_str(&format!(
                "{}+- {:?}  {}  rec#{}{extra}\n",
                "   ".repeat(i),
                e.kind(),
                format_time_of_day(e.ts()),
                render_record(e.source_offset())
            ));
        }
    }
    out
}
