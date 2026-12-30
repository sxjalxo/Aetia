use std::collections::HashSet;

use aetia_graph::Graph;
use aetia_model::{NodeId, Timestamp};
use aetia_query::{PathAnswer, Subgraph};

use crate::query_cmd::QueryKind;
use crate::render::json::reason_name;
use crate::render::text::describe_node;
use crate::render::{
    collapse, completeness_statement, verification_statement, visible, Labelled, PathQuery,
};
use crate::time::format_rfc3339;

/// A label's text: control characters made visible first, since a quoted DOT
/// label holds a raw newline happily and a terminal obeys an escape sequence,
/// then the two characters DOT itself reads.
fn escape(s: &str) -> String {
    visible(s).replace('\\', "\\\\").replace('"', "\\\"")
}

/// A node's label: what it is, and on a second line the host it is on, if known.
fn node_label(g: &Graph, id: NodeId, until: Option<Timestamp>) -> String {
    let what = escape(&describe_node(g, id, until));
    match g.node(id).host() {
        Some(host) => format!("{what}\\non {}", escape(host)),
        None => what,
    }
}

/// A comment and not part of the label: it is a fact about the file this was
/// drawn from, for whoever opens the source, and not about the picture.
fn verification_comment(g: &Graph) -> String {
    format!("  // {}\n", verification_statement(g.verified()))
}

/// Graphviz output for eyeballing a result. No stability guarantee: this is a
/// picture, not an interface.
pub fn render_dot_subgraph(g: &Graph, sg: &Subgraph, kind: QueryKind) -> String {
    let mut out = String::from("digraph aetia {\n  rankdir=TB;\n  node [shape=box];\n");
    out.push_str(&verification_comment(g));
    // Name every cause: an answer can be truncated, severed, or both.
    let mut causes: Vec<String> = Vec::new();
    if let Some(r) = sg.truncation_reason {
        causes.push(format!("truncated ({})", reason_name(r)));
    }
    if !sg.severed_at.is_empty() {
        causes.push("severed".to_string());
    }
    if !causes.is_empty() {
        out.push_str(&format!(
            "  label=\"INCOMPLETE: {}\";\n  labelloc=t;\n",
            causes.join(", ")
        ));
    }
    let labelled = Labelled::of(sg);
    for n in &sg.nodes {
        // Roles are not exclusive: a target that is also a budget frontier
        // must show both, or its incompleteness disappears.
        let mut labels: Vec<String> = Vec::new();
        let mut role = String::new();
        if *n == sg.target {
            role.push_str(", style=filled, fillcolor=lightgrey");
            labels.push("target".to_string());
        }
        if labelled.truncated.contains(n) {
            if *n != sg.target {
                role.push_str(", style=dashed");
            }
            labels.push("truncated frontier".to_string());
        }
        if labelled.severed.contains(n) {
            // No `truncated_at` test here: the closure partitions the two, so
            // a node in `severed_at` is never in `truncated_at` and the arm
            // above cannot have set a style.
            if *n != sg.target {
                role.push_str(", style=dashed");
            }
            // With the reason, because a picture of an incomplete answer that
            // cannot say whether the gap is expected or damage is not much of
            // an explanation.
            labels.push(match g.node(*n).severance_reason() {
                Some(reason) => format!("severed frontier: {}", escape(reason)),
                None => "severed frontier".to_string(),
            });
        }
        if labelled.roots.contains(n) {
            role.push_str(", peripheries=2");
            labels.push("root".to_string());
        }
        if !labels.is_empty() {
            role.push_str(&format!(", xlabel=\"{}\"", labels.join(" + ")));
        }
        out.push_str(&format!(
            "  n{} [label=\"{}\"{}];\n",
            n.0,
            node_label(g, *n, kind.until(sg.at)),
            role
        ));
    }
    for e in collapse(g, &sg.edges) {
        let label = if e.count == 1 {
            format!("{:?}", e.kind)
        } else {
            format!("{:?} x{}", e.kind, e.count)
        };
        out.push_str(&format!(
            "  n{} -> n{} [label=\"{}\"];\n",
            e.src.0, e.dst.0, label
        ));
    }
    out.push_str("}\n");
    out
}

/// The graph-label note stating whether a path answer can be believed.
///
/// Carried on both outcomes, and worded by the shared `completeness_statement`
/// so the picture and the text cannot say different things about the same
/// answer: the count-and-plural wording used to exist here and in `text.rs`
/// independently, which is one sentence in two places.
fn completeness_note(a: &PathAnswer, proven: &str, unproven: &str) -> String {
    format!("   {}", completeness_statement(a, proven, unproven))
}

pub fn render_dot_path(g: &Graph, q: &PathQuery, a: &PathAnswer) -> String {
    let mut out = String::from("digraph aetia {\n  rankdir=LR;\n  node [shape=box];\n");
    out.push_str(&verification_comment(g));
    let p = a.route.as_ref();
    let header = match p {
        Some(_) => format!(
            "path   after: {}   {}{}",
            format_rfc3339(q.after),
            q.counts(),
            completeness_note(
                a,
                "no shorter route is hidden",
                "a shorter route may exist that this graph cannot show"
            )
        ),
        // An empty digraph rather than a sentence: a reader piping this into
        // graphviz gets a drawing that says there is no route, not a parse
        // error that says the tool broke.
        None => format!(
            "no path from {} to {}{} at or after {}   {}{}",
            q.from,
            q.to,
            q.narrowed(),
            format_rfc3339(q.after),
            q.counts(),
            completeness_note(a, "this absence is proven", "this absence is unproven")
        ),
    };
    out.push_str(&format!(
        "  label=\"{}\";\n  labelloc=t;\n",
        escape(&header)
    ));
    let Some(p) = p else {
        out.push_str("}\n");
        return out;
    };
    // Only severed nodes ON THE ROUTE are marked, the way the closure renderer
    // marks a severed frontier. Severed nodes the search expanded but the route
    // never visits are not drawn: this renders the route, and inventing nodes
    // and edges for it would misrepresent the picture. They are counted in the
    // graph label above, which is where the incompleteness lives.
    let severed: HashSet<NodeId> = a.severed_at.iter().copied().collect();
    for n in &p.nodes {
        let role = if severed.contains(n) {
            let what = match g.node(*n).severance_reason() {
                Some(reason) => format!("severed frontier: {}", escape(reason)),
                None => "severed frontier".to_string(),
            };
            format!(", style=dashed, xlabel=\"{what}\"")
        } else {
            String::new()
        };
        out.push_str(&format!(
            "  n{} [label=\"{}\"{}];\n",
            n.0,
            node_label(g, *n, None),
            role
        ));
    }
    for (i, e) in p.edges.iter().enumerate() {
        out.push_str(&format!(
            "  n{} -> n{} [label=\"{:?}\"];\n",
            p.nodes[i].0,
            p.nodes[i + 1].0,
            g.edge(*e).kind()
        ));
    }
    out.push_str("}\n");
    out
}
