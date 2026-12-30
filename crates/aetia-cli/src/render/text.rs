use std::collections::{BTreeMap, HashMap, HashSet};

use aetia_graph::Graph;
use aetia_model::{NodeId, NodeKind, Timestamp};
use aetia_query::{PathAnswer, Subgraph, TruncationReason};

use crate::query_cmd::QueryKind;
use crate::render::{
    collapse, completeness_statement, file_names, on_host, on_other_host, program_starts,
    verification_statement, visible, CollapsedEdge, Labelled, PathQuery,
};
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

/// The programs a process started after its first, for the end of its line.
///
/// It keeps the name of the first, so one that became another was shown as what
/// it no longer was: an nginx started through `limits` read as `limits`. Starts
/// of one path in a row are one program here, and only the last of several is
/// named, since a line has to stay one line. The JSON lists every start.
fn later_programs(g: &Graph, id: NodeId, until: Option<Timestamp>) -> String {
    let mut paths: Vec<Option<&str>> = program_starts(g, id, until)
        .iter()
        .map(|p| p.path)
        .collect();
    paths.dedup();
    let Some(last) = paths.last().filter(|_| paths.len() > 1) else {
        return String::new();
    };
    let between = match paths.len() - 2 {
        0 => String::new(),
        n => format!(", then {n} more"),
    };
    format!("{between}, then {}", last.unwrap_or("(unnamed)"))
}

/// The other names of a file, for the end of its line: the last one, which it
/// most likely has now, and how many more. The JSON lists every name.
fn other_names(g: &Graph, id: NodeId, until: Option<Timestamp>) -> String {
    let first = g.node(id).path();
    let mut others = file_names(g, id, until);
    others.retain(|n| Some(n.path) != first);
    match others.last() {
        None => String::new(),
        Some(last) if others.len() == 1 => format!(" (also {})", last.path),
        Some(last) => format!(" (also {} and {} more)", last.path, others.len() - 1),
    }
}

/// One line describing a node, dense enough to identify it without a lookup.
///
/// A process is given the programs it started up to `until`, or all of them,
/// and a file its names.
/// That reads every edge into it, so a caller that draws a node many times asks
/// once and keeps the answer.
pub fn describe_node(g: &Graph, id: NodeId, until: Option<Timestamp>) -> String {
    visible(&described(g, id, until))
}

/// The description itself. Separate so that `describe_node` escapes it once,
/// at the one place both text and `dot` take it from, rather than at each
/// attribute it reads.
fn described(g: &Graph, id: NodeId, until: Option<Timestamp>) -> String {
    let n = g.node(id);
    match n.kind() {
        NodeKind::Process => format!(
            "Process {} {}{}",
            n.pid().map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
            n.cmdline().or_else(|| n.exe_path()).unwrap_or("(unknown)"),
            later_programs(g, id, until)
        ),
        NodeKind::File => format!(
            "File {}{}",
            n.path().unwrap_or("(unnamed)"),
            other_names(g, id, until)
        ),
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
fn label(g: &Graph, target: NodeId, labelled: &Labelled, id: NodeId) -> String {
    let mut roles: Vec<&str> = Vec::new();
    if id == target {
        roles.push("target");
    }
    if labelled.truncated.contains(&id) {
        roles.push("truncated frontier");
    }
    if labelled.severed.contains(&id) {
        roles.push("severed frontier");
    }
    if labelled.roots.contains(&id) {
        roles.push("root");
    }
    if roles.is_empty() {
        return String::new();
    }
    let mut out = format!(" [{}]", roles.join(" + "));
    if labelled.severed.contains(&id) {
        if let Some(reason) = g.node(id).severance_reason() {
            out.push_str(&format!("   severance: {}", visible(reason)));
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
    let host = on_host(g, sg.target);
    let host = if host.is_empty() {
        host
    } else {
        format!(",{host}")
    };
    out.push_str(&format!(
        "{} {}   ({} {}: {:032x}{host}, at {})\n\n",
        kind.name(),
        visible(selector),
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

    let labelled = Labelled::of(sg);
    let mut tree = Tree {
        g,
        target: sg.target,
        labelled: &labelled,
        children: &children,
        seen: HashSet::new(),
        until: kind.until(sg.at),
        described: HashMap::new(),
        deepest: 0,
    };
    for start in starts {
        tree.walk(start, &mut out);
    }

    // Anything in the result the walk never reached (a cycle upstream of the
    // target has no structural root) is drawn under an explicit label, so a
    // partial tree can never pass for the whole result.
    let mut labelled = false;
    for node in sg.nodes.iter().copied() {
        if tree.seen.contains(&node) {
            continue;
        }
        if !labelled {
            out.push_str("\n(in the result but unreachable from any start node above:)\n");
            labelled = true;
        }
        tree.walk(node, &mut out);
    }
    out.push_str(&depth_note(tree.deepest, LEVELS_PER_STEP));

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

/// Two indent levels per step of a closure tree: one for the edge line, one for
/// the node under it.
const LEVELS_PER_STEP: usize = 2;

/// How deep a line is indented before it carries its step number instead.
///
/// A real answer goes far past any screen: one E3 `why` is 459 levels deep, so
/// its last lines began in column 1,377. And indentation that never stops makes
/// the output grow with the SQUARE of the depth, whatever the input's size: a
/// 16,000-step route printed 769 MB.
const MAX_INDENT: usize = 40;

/// The left margin of a line `level` indent levels deep.
fn margin(level: usize, levels_per_step: usize) -> String {
    let pad = "   ".repeat(level.min(MAX_INDENT));
    if level > MAX_INDENT {
        format!("{pad}[{}] ", level / levels_per_step)
    } else {
        pad
    }
}

/// What the `[n]` of a deep line means, when any was printed.
fn depth_note(deepest: usize, levels_per_step: usize) -> String {
    if deepest <= MAX_INDENT {
        return String::new();
    }
    format!(
        "\n(indentation stops at step {}: past it [n] is the step, and an edge marked [n] leaves \
the nearest node above it marked [n])\n",
        MAX_INDENT / levels_per_step
    )
}

struct Tree<'a> {
    g: &'a Graph,
    target: NodeId,
    labelled: &'a Labelled,
    children: &'a BTreeMap<NodeId, Vec<&'a CollapsedEdge>>,
    seen: HashSet<NodeId>,
    until: Option<Timestamp>,
    /// A node is drawn once for every edge into it, and describing one reads
    /// every edge into it.
    described: HashMap<NodeId, String>,
    deepest: usize,
}

impl Tree<'_> {
    /// Draw the tree under `start`, each node expanded where it is first met.
    ///
    /// On an explicit stack, not by recursion: the depth is the length of a
    /// causal chain, which the telemetry decides. Recursing overflowed the
    /// thread's stack, and so killed the process, on a sound snapshot of a
    /// 4,000-step chain.
    fn walk(&mut self, start: NodeId, out: &mut String) {
        // The edge a node is reached by travels with it, so that it is printed
        // directly above the node and after everything under its older sibling.
        let mut pending: Vec<(Option<&CollapsedEdge>, NodeId, usize)> = vec![(None, start, 0)];
        while let Some((edge, node, level)) = pending.pop() {
            self.deepest = self.deepest.max(level);
            if let Some(e) = edge {
                self.edge_line(e, level - LEVELS_PER_STEP, out);
            }
            let pad = margin(level, LEVELS_PER_STEP);
            let described = self
                .described
                .entry(node)
                .or_insert_with(|| describe_node(self.g, node, self.until));
            out.push_str(&format!(
                "{pad}{described}{}{}\n",
                on_other_host(self.g, node, self.target),
                label(self.g, self.target, self.labelled, node)
            ));
            if !self.seen.insert(node) {
                out.push_str(&format!("{pad}   (already shown above)\n"));
                continue;
            }
            let edges = self.children.get(&node).map_or(&[][..], |v| v);
            pending.extend(
                edges
                    .iter()
                    .rev()
                    .map(|e| (Some(*e), e.dst, level + LEVELS_PER_STEP)),
            );
        }
    }

    /// The line for an edge leaving a node drawn at `level`.
    fn edge_line(&self, e: &CollapsedEdge, level: usize, out: &mut String) {
        let pad = margin(level, LEVELS_PER_STEP);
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
            render_record(self.g.edge(e.representative).source_offset()),
        ));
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
        let reason = g
            .node(*n)
            .severance_reason()
            .map_or_else(String::new, |r| format!(" ({r})"));
        out.push_str(&format!(
            "  severed: {}{}{reason}\n",
            describe_node(g, *n, None),
            on_host(g, *n)
        ));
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
            "no path from {} to {}{} at or after {}\n{}\n{}",
            visible(q.from),
            visible(q.to),
            q.narrowed(),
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
        out.push_str(&format!(
            "resolved: node#{}{} -> node#{}{}\n",
            first.0,
            on_host(g, *first),
            last.0,
            on_host(g, *last)
        ));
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
        out.push_str(&format!(
            "{}{}{}\n",
            margin(i, 1),
            describe_node(g, *node, None),
            on_other_host(g, *node, p.nodes[0])
        ));
        if let Some(edge) = p.edges.get(i) {
            let e = g.edge(*edge);
            let extra = match e.source_offsets().len() {
                0 | 1 => String::new(),
                n => format!(" (+{})", n - 1),
            };
            out.push_str(&format!(
                "{}+- {:?}  {}  rec#{}{extra}\n",
                margin(i, 1),
                e.kind(),
                format_time_of_day(e.ts()),
                render_record(e.source_offset())
            ));
        }
    }
    out.push_str(&depth_note(p.nodes.len().saturating_sub(1), 1));
    out
}
