use aetia_graph::Graph;
use aetia_query::{Path, Subgraph};

use crate::render::collapse;
use crate::render::text::describe_node;

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Graphviz output for eyeballing a result. No stability guarantee: this is a
/// picture, not an interface.
pub fn render_dot_subgraph(g: &Graph, sg: &Subgraph) -> String {
    let mut out = String::from("digraph aetia {\n  rankdir=TB;\n  node [shape=box];\n");
    for n in &sg.nodes {
        let role = if *n == sg.target {
            ", style=filled, fillcolor=lightgrey, xlabel=\"target\""
        } else if sg.truncated_at.contains(n) {
            ", style=dashed, xlabel=\"truncated frontier\""
        } else if sg.roots.contains(n) {
            ", peripheries=2, xlabel=\"root\""
        } else {
            ""
        };
        out.push_str(&format!(
            "  n{} [label=\"{}\"{}];\n",
            n.0,
            escape(&describe_node(g, *n)),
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

pub fn render_dot_path(g: &Graph, p: &Path) -> String {
    let mut out = String::from("digraph aetia {\n  rankdir=LR;\n  node [shape=box];\n");
    for n in &p.nodes {
        out.push_str(&format!(
            "  n{} [label=\"{}\"];\n",
            n.0,
            escape(&describe_node(g, *n))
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
