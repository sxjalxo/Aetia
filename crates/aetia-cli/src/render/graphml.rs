//! GraphML output for a query answer.
//!
//! Unlike `dot.rs`, this is an interface: it carries its own document version,
//! declares typed keys, renders kinds through `name()` rather than `{:?}`, and
//! is byte-stable for a given answer. A change to what it emits is a change to
//! a published contract.

use aetia_graph::Graph;
use aetia_query::Subgraph;

use crate::query_cmd::QueryKind;
use crate::render::json::{reason_name, severance_direction};
use crate::time::format_rfc3339;

/// This document's own version. Independent of the snapshot format and of the
/// query, inspect, bench, eval and label-file versions, and moved only for a
/// reason specific to this document.
pub const EXPORT_SCHEMA_VERSION: u32 = 1;

/// `(key id suffix, attr.name, attr.type)`, declared in this order. GraphML
/// requires every `<key>` before the first `<graph>`, and every key id to be
/// unique in the document, which is why the id and the name are separate:
/// `kind` is a property of both nodes and edges.
const GRAPH_KEYS: &[(&str, &str, &str)] = &[
    ("export_schema_version", "export_schema_version", "int"),
    ("query_kind", "query_kind", "string"),
    ("selector", "selector", "string"),
    ("target_node", "target_node", "string"),
    ("target_entity", "target_entity", "string"),
    ("at", "at", "string"),
    ("complete", "complete", "boolean"),
    ("truncation_reason", "truncation_reason", "string"),
    ("source", "source", "string"),
    ("snapshot_format_version", "snapshot_format_version", "int"),
    ("snapshot_node_count", "snapshot_node_count", "int"),
    ("snapshot_edge_count", "snapshot_edge_count", "int"),
    ("read_truncated", "read_truncated", "boolean"),
    // Absence means no limit was applied. Declared with no <default>: a `0`
    // default would turn "uncapped" into "capped at zero".
    ("limit_applied", "limit_applied", "long"),
    ("deduped", "deduped", "boolean"),
    ("unrepresentable_chars", "unrepresentable_chars", "int"),
];

const NODE_KEYS: &[(&str, &str, &str)] = &[
    ("kind", "kind", "string"),
    ("entity", "entity", "string"),
    ("first_ts", "first_ts", "string"),
    ("last_ts", "last_ts", "string"),
    ("pid", "pid", "int"),
    ("ppid", "ppid", "int"),
    ("uid", "uid", "int"),
    ("gid", "gid", "int"),
    ("local_port", "local_port", "int"),
    ("remote_port", "remote_port", "int"),
    ("path", "path", "string"),
    ("cmdline", "cmdline", "string"),
    ("exe_path", "exe_path", "string"),
    ("username", "username", "string"),
    ("local_addr", "local_addr", "string"),
    ("remote_addr", "remote_addr", "string"),
    ("is_target", "is_target", "boolean"),
    ("is_root", "is_root", "boolean"),
    ("is_truncated_frontier", "is_truncated_frontier", "boolean"),
    ("is_severed_frontier", "is_severed_frontier", "boolean"),
    ("severance_reason", "severance_reason", "string"),
    ("severed_direction", "severed_direction", "string"),
];

const EDGE_KEYS: &[(&str, &str, &str)] = &[
    ("edge_kind", "kind", "string"),
    ("ts", "ts", "string"),
    ("source_offsets", "source_offsets", "string"),
    ("source_offset_count", "source_offset_count", "int"),
];

const DESC: &str = "An Aetia query answer. The edge set is the traversal tree plus every \
time-valid edge the walk crossed between two included nodes, and NOT the full induced \
subgraph on those nodes: an edge between two included nodes that the walk never crossed \
is absent. Node ids are local to this document and renumber on every build; \
d_entity is the identity that survives one. d_unrepresentable_chars counts characters \
replaced with U+FFFD across this whole document because XML 1.0 cannot hold them; \
it counts replacements performed, so the same character in two graphs counts twice.";

/// Left in the first graph by `graphml_subgraph` and replaced by the wrapper,
/// which alone knows the document's final count. No telemetry value can
/// contain it: `xml_escape` has already turned every `<` into `&lt;`.
const UNREPRESENTABLE_PLACEHOLDER: &str = "<!--unrepresentable_chars-->\n";

/// `<data key="d_NAME">VALUE</data>`, escaped, counting anything replaced.
fn datum(out: &mut String, indent: &str, key: &str, value: &str, replaced: &mut u64) {
    out.push_str(&format!(
        "{indent}<data key=\"d_{key}\">{}</data>\n",
        xml_escape(value, replaced)
    ));
}

/// An absent Option emits NOTHING. Absent and empty are different facts: an
/// empty cmdline is a process started with an empty command line, and no
/// cmdline is a process whose command line the telemetry never carried.
fn opt_datum(out: &mut String, indent: &str, key: &str, value: Option<&str>, replaced: &mut u64) {
    if let Some(v) = value {
        datum(out, indent, key, v, replaced);
    }
}

fn flag(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// ONE `<graph>` element for one answer, with no XML prologue. `index` is the
/// caller's position in the result list and becomes `g{index}`; node and edge
/// ids carry it too, because GraphML ids are unique across the document and
/// the same node can appear in two graphs.
pub fn graphml_subgraph(
    g: &Graph,
    sg: &Subgraph,
    kind: QueryKind,
    selector: &str,
    index: usize,
    replaced: &mut u64,
) -> String {
    let r = g.report();
    let c = g.counts();
    let mut out = format!("  <graph id=\"g{index}\" edgedefault=\"directed\">\n");
    let ind = "    ";
    datum(
        &mut out,
        ind,
        "export_schema_version",
        &EXPORT_SCHEMA_VERSION.to_string(),
        replaced,
    );
    datum(&mut out, ind, "query_kind", kind.name(), replaced);
    datum(&mut out, ind, "selector", selector, replaced);
    datum(
        &mut out,
        ind,
        "target_node",
        &sg.target.0.to_string(),
        replaced,
    );
    datum(
        &mut out,
        ind,
        "target_entity",
        &format!("{:032x}", g.node(sg.target).entity().0),
        replaced,
    );
    datum(&mut out, ind, "at", &format_rfc3339(sg.at), replaced);
    datum(&mut out, ind, "complete", flag(sg.complete), replaced);
    opt_datum(
        &mut out,
        ind,
        "truncation_reason",
        sg.truncation_reason.map(reason_name),
        replaced,
    );
    datum(&mut out, ind, "source", &r.source_name, replaced);
    datum(
        &mut out,
        ind,
        "snapshot_format_version",
        &aetia_graph::FORMAT_VERSION.to_string(),
        replaced,
    );
    datum(
        &mut out,
        ind,
        "snapshot_node_count",
        &c.nodes.to_string(),
        replaced,
    );
    datum(
        &mut out,
        ind,
        "snapshot_edge_count",
        &c.edges.to_string(),
        replaced,
    );
    datum(&mut out, ind, "read_truncated", flag(r.truncated), replaced);
    opt_datum(
        &mut out,
        ind,
        "limit_applied",
        r.limit_applied.map(|n| n.to_string()).as_deref(),
        replaced,
    );
    datum(&mut out, ind, "deduped", flag(r.deduped), replaced);
    out.push_str(UNREPRESENTABLE_PLACEHOLDER);

    let ind = "      ";
    for &id in &sg.nodes {
        let n = g.node(id);
        out.push_str(&format!("    <node id=\"g{index}_n{}\">\n", id.0));
        datum(&mut out, ind, "kind", n.kind().name(), replaced);
        datum(
            &mut out,
            ind,
            "entity",
            &format!("{:032x}", n.entity().0),
            replaced,
        );
        datum(
            &mut out,
            ind,
            "first_ts",
            &format_rfc3339(n.first_ts()),
            replaced,
        );
        datum(
            &mut out,
            ind,
            "last_ts",
            &format_rfc3339(n.last_ts()),
            replaced,
        );
        let num = |v: Option<u32>| v.map(|v| v.to_string());
        opt_datum(&mut out, ind, "pid", num(n.pid()).as_deref(), replaced);
        opt_datum(&mut out, ind, "ppid", num(n.ppid()).as_deref(), replaced);
        opt_datum(&mut out, ind, "uid", num(n.uid()).as_deref(), replaced);
        opt_datum(&mut out, ind, "gid", num(n.gid()).as_deref(), replaced);
        opt_datum(
            &mut out,
            ind,
            "local_port",
            n.local_port().map(|p| p.to_string()).as_deref(),
            replaced,
        );
        opt_datum(
            &mut out,
            ind,
            "remote_port",
            n.remote_port().map(|p| p.to_string()).as_deref(),
            replaced,
        );
        opt_datum(&mut out, ind, "path", n.path(), replaced);
        opt_datum(&mut out, ind, "cmdline", n.cmdline(), replaced);
        opt_datum(&mut out, ind, "exe_path", n.exe_path(), replaced);
        opt_datum(&mut out, ind, "username", n.username(), replaced);
        opt_datum(&mut out, ind, "local_addr", n.local_addr(), replaced);
        opt_datum(&mut out, ind, "remote_addr", n.remote_addr(), replaced);
        // Independent booleans, so no role masks another: a target can also be
        // a root, or a severed frontier.
        datum(&mut out, ind, "is_target", flag(id == sg.target), replaced);
        datum(
            &mut out,
            ind,
            "is_root",
            flag(sg.roots.contains(&id)),
            replaced,
        );
        datum(
            &mut out,
            ind,
            "is_truncated_frontier",
            flag(sg.truncated_at.contains(&id)),
            replaced,
        );
        let severed = sg.severed_at.contains(&id);
        datum(
            &mut out,
            ind,
            "is_severed_frontier",
            flag(severed),
            replaced,
        );
        if severed {
            opt_datum(
                &mut out,
                ind,
                "severance_reason",
                n.severance_reason(),
                replaced,
            );
            // The one derivation JSON uses, so the interfaces cannot drift.
            datum(
                &mut out,
                ind,
                "severed_direction",
                severance_direction(&n),
                replaced,
            );
        }
        out.push_str("    </node>\n");
    }
    for &id in &sg.edges {
        let e = g.edge(id);
        out.push_str(&format!(
            "    <edge id=\"g{index}_e{}\" source=\"g{index}_n{}\" target=\"g{index}_n{}\">\n",
            id.0,
            e.src().0,
            e.dst().0
        ));
        datum(&mut out, ind, "edge_kind", e.kind().name(), replaced);
        datum(&mut out, ind, "ts", &format_rfc3339(e.ts()), replaced);
        let offs = e.source_offsets();
        if !offs.is_empty() {
            let joined: Vec<String> = offs.iter().map(|o| o.to_string()).collect();
            datum(&mut out, ind, "source_offsets", &joined.join(" "), replaced);
        }
        datum(
            &mut out,
            ind,
            "source_offset_count",
            &offs.len().to_string(),
            replaced,
        );
        out.push_str("    </edge>\n");
    }
    out.push_str("  </graph>\n");
    out
}

/// The prologue, `<desc>`, every key declaration, the graphs, and the closing
/// tag. `replaced` is the count `xml_escape` accumulated over every fragment.
pub fn wrap_graphml_graphs(graphs: Vec<String>, replaced: u64) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n");
    // `DESC` holds no user data, so it is written literally; everything
    // derived from telemetry goes through `xml_escape`.
    out.push_str(&format!("  <desc>{DESC}</desc>\n"));
    for (scope, keys) in [
        ("graph", GRAPH_KEYS),
        ("node", NODE_KEYS),
        ("edge", EDGE_KEYS),
    ] {
        for (id, name, ty) in keys {
            out.push_str(&format!(
                "  <key id=\"d_{id}\" for=\"{scope}\" attr.name=\"{name}\" attr.type=\"{ty}\"/>\n"
            ));
        }
    }
    for (i, graph) in graphs.iter().enumerate() {
        // The count is known only now. It goes in the first graph, whose
        // placeholder the fragment left for exactly this; later graphs carry
        // none.
        if i == 0 {
            debug_assert_eq!(graph.matches(UNREPRESENTABLE_PLACEHOLDER).count(), 1);
            out.push_str(&graph.replace(
                UNREPRESENTABLE_PLACEHOLDER,
                &format!("    <data key=\"d_unrepresentable_chars\">{replaced}</data>\n"),
            ));
        } else {
            out.push_str(&graph.replace(UNREPRESENTABLE_PLACEHOLDER, ""));
        }
    }
    out.push_str("</graphml>\n");
    out
}

/// One answer as one document.
pub fn render_graphml_subgraph(
    g: &Graph,
    sg: &Subgraph,
    kind: QueryKind,
    selector: &str,
) -> String {
    let mut replaced = 0;
    let graph = graphml_subgraph(g, sg, kind, selector, 0, &mut replaced);
    wrap_graphml_graphs(vec![graph], replaced)
}

/// Escape the five XML entities and replace characters XML 1.0 cannot hold.
///
/// This is a single pass over `chars()`, and the output is never rescanned, so
/// an entity is never escaped twice. That guarantee comes from the structure of
/// the loop, not from the order of the arms.
///
/// The `Char` production of XML 1.0 is `#x9 | #xA | #xD | [#x20-#xD7FF] |
/// [#xE000-#xFFFD] | [#x10000-#x10FFFF]`. Surrogates (U+D800-U+DFFF) cannot
/// occur in a Rust `&str`, so the only scalars this function must replace are
/// the C0 controls other than tab, newline and carriage return, and U+FFFE and
/// U+FFFF. Each becomes U+FFFD and `replaced` counts it, because the value is
/// altered: a value changed in silence is the one thing this project treats as
/// a defect rather than a limitation. U+FFFD itself is legal and passes through
/// untouched, and scalars at or above U+10000 are legal and are never replaced.
fn xml_escape(s: &str, replaced: &mut u64) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {
                out.push('\u{fffd}');
                *replaced += 1;
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ampersand_is_escaped_before_everything_else() {
        let mut n = 0;
        // If `&` is replaced last, the `&` of `&lt;` is escaped again and the
        // output reads `&amp;lt;`. This is the classic hand-written-XML defect.
        assert_eq!(xml_escape("a&<b", &mut n), "a&amp;&lt;b");
        assert_eq!(n, 0);
    }

    #[test]
    fn all_five_entities_are_escaped() {
        let mut n = 0;
        assert_eq!(xml_escape("&<>\"'", &mut n), "&amp;&lt;&gt;&quot;&apos;");
        assert_eq!(n, 0);
    }

    #[test]
    fn a_c0_control_character_is_replaced_and_counted() {
        let mut n = 0;
        // XML 1.0 forbids this character outright: `&#x1;` is as invalid as the
        // raw byte, so escaping cannot help and the value must change.
        assert_eq!(xml_escape("/tmp/a\u{1}b", &mut n), "/tmp/a\u{fffd}b");
        assert_eq!(n, 1);
    }

    #[test]
    fn tab_newline_and_carriage_return_survive() {
        let mut n = 0;
        assert_eq!(xml_escape("a\tb\nc\rd", &mut n), "a\tb\nc\rd");
        assert_eq!(n, 0, "the three legal controls must not be counted");
    }

    #[test]
    fn the_counter_accumulates_across_calls() {
        let mut n = 0;
        xml_escape("\u{1}", &mut n);
        xml_escape("\u{2}\u{3}", &mut n);
        assert_eq!(n, 3, "one counter spans a whole document");
    }

    #[test]
    fn the_two_illegal_scalars_at_the_end_of_the_bmp_are_replaced() {
        let mut n = 0;
        // U+FFFE and U+FFFF are outside XML 1.0's Char production. U+FFFD is
        // inside it, so it is legal XML and must pass through unchanged.
        assert_eq!(
            xml_escape("a\u{fffe}b\u{ffff}c", &mut n),
            "a\u{fffd}b\u{fffd}c"
        );
        assert_eq!(n, 2);
        let mut m = 0;
        assert_eq!(xml_escape("a\u{fffd}b", &mut m), "a\u{fffd}b");
        assert_eq!(m, 0, "U+FFFD is legal XML and is not a replacement");
    }

    #[test]
    fn the_c0_boundary_is_exact_at_both_ends() {
        let mut n = 0;
        // U+0000 and U+001F are illegal; U+0020, the space, is the first legal
        // scalar and must survive. A `<= 0x20` guard would eat every space in
        // every command line this project renders.
        assert_eq!(
            xml_escape("\u{0}a\u{1f}b c", &mut n),
            "\u{fffd}a\u{fffd}b c"
        );
        assert_eq!(n, 2);
    }

    #[test]
    fn legal_scalars_above_the_bmp_survive() {
        let mut n = 0;
        // Everything from U+10000 up is legal in XML 1.0 in full, high
        // noncharacters included. Over-replacement discards a value the model
        // can hold, which is as wrong as emitting an illegal one.
        assert_eq!(
            xml_escape("a\u{10000}b\u{1fffe}c\u{10ffff}d", &mut n),
            "a\u{10000}b\u{1fffe}c\u{10ffff}d"
        );
        assert_eq!(n, 0);
    }

    #[test]
    fn the_legal_c1_range_and_the_surrogate_boundary_survive() {
        let mut n = 0;
        // U+007F to U+009F are discouraged in XML 1.0 but not excluded, and
        // U+D7FF and U+E000 sit either side of the surrogate block, which a
        // Rust &str cannot contain at all.
        assert_eq!(
            xml_escape("a\u{7f}b\u{9f}c\u{d7ff}d\u{e000}e", &mut n),
            "a\u{7f}b\u{9f}c\u{d7ff}d\u{e000}e"
        );
        assert_eq!(n, 0);
    }

    use crate::query_cmd::QueryKind;
    use aetia_graph::Graph;
    use aetia_model::{EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeAttrs, NodeKind};
    use aetia_query::{why, Budgets};

    /// A two-node graph whose file path carries a character XML cannot hold.
    fn graph_with_a_control_character_in_a_path() -> Graph {
        let mut b = aetia_graph::GraphBuilder::new("fixture", "graphml-test");
        let proc_attrs = NodeAttrs {
            pid: Some(1),
            cmdline: Some("sh -c 'x & y'".to_string()),
            ..NodeAttrs::default()
        };
        let file_attrs = NodeAttrs {
            path: Some("/tmp/a\u{1}b".to_string()),
            ..NodeAttrs::default()
        };
        b.push(Event {
            ts: aetia_model::Timestamp(1_000),
            kind: EdgeKind::Write,
            src: EntityRef {
                id: EntityId(1),
                kind: NodeKind::Process,
                attrs: proc_attrs,
            },
            dst: EntityRef {
                id: EntityId(2),
                kind: NodeKind::File,
                attrs: file_attrs,
            },
            source_offset: 7,
        });
        b.freeze(Fidelity::unqualified())
    }

    #[test]
    fn the_document_declares_its_own_version_and_nothing_elses() {
        let g = aetia_fixtures::wget_drop();
        let target = g.nodes_by_path("/tmp/vUgefal")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/vUgefal");
        assert!(out.contains(r#"<data key="d_export_schema_version">1</data>"#));
        // The snapshot's own version is reported, and is a different number.
        assert!(out.contains(&format!(
            r#"<data key="d_snapshot_format_version">{}</data>"#,
            aetia_graph::FORMAT_VERSION
        )));
        // And nothing else: no other document's schema version leaks in. The
        // only version-bearing keys are this document's and the snapshot's.
        for (id, _, _) in GRAPH_KEYS.iter().chain(NODE_KEYS).chain(EDGE_KEYS) {
            if id.contains("version") {
                assert!(
                    matches!(*id, "export_schema_version" | "snapshot_format_version"),
                    "unexpected version key {id}"
                );
            }
        }
        assert!(
            !out.contains("\"schema_version\""),
            "JSON's key must not appear"
        );
        assert_eq!(
            out.matches(r#"<data key="d_export_schema_version">"#)
                .count(),
            1
        );
    }

    #[test]
    fn the_replacement_count_is_the_total_across_every_graph() {
        let two = |n: usize| {
            let mut b = aetia_graph::GraphBuilder::new("fixture", "graphml-test");
            b.push(Event {
                ts: aetia_model::Timestamp(1_000),
                kind: EdgeKind::Write,
                src: EntityRef {
                    id: EntityId(1),
                    kind: NodeKind::Process,
                    attrs: NodeAttrs::default(),
                },
                dst: EntityRef {
                    id: EntityId(2),
                    kind: NodeKind::File,
                    attrs: NodeAttrs {
                        path: Some(format!("/tmp/x{}", "\u{1}".repeat(n))),
                        ..NodeAttrs::default()
                    },
                },
                source_offset: 1,
            });
            b.freeze(Fidelity::unqualified())
        };
        let (g1, g2) = (two(1), two(2));
        let mut replaced = 0;
        let mut frags = Vec::new();
        for (i, g) in [&g1, &g2].into_iter().enumerate() {
            let t = aetia_model::NodeId(1);
            let sg = why(g, t, g.node(t).last_ts(), Budgets::unlimited());
            let before = replaced;
            frags.push(graphml_subgraph(
                g,
                &sg,
                QueryKind::Why,
                "x",
                i,
                &mut replaced,
            ));
            assert_eq!(
                replaced - before,
                (i + 1) as u64,
                "fragment {i}'s own count"
            );
        }
        let out = wrap_graphml_graphs(frags, replaced);
        assert_eq!(out.matches(r#"key="d_unrepresentable_chars""#).count(), 1);
        assert!(out.contains(r#"<data key="d_unrepresentable_chars">3</data>"#));
    }

    #[test]
    fn an_absent_attribute_emits_no_data_element() {
        let g = graph_with_a_control_character_in_a_path();
        let target = g.nodes_by_path("/tmp/a\u{1}b")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "x");
        // The file node has no cmdline. Absent and empty are different facts,
        // so absence is the missing element, never an empty one.
        assert!(!out.contains(r#"<data key="d_cmdline"></data>"#));
        // The process node does carry one, so the key is not simply unused.
        assert!(out.contains(r#"<data key="d_cmdline">sh -c &apos;x &amp; y&apos;</data>"#));
    }

    #[test]
    fn a_replaced_character_is_counted_in_the_document() {
        let g = graph_with_a_control_character_in_a_path();
        let target = g.nodes_by_path("/tmp/a\u{1}b")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "x");
        assert!(out.contains(r#"<data key="d_unrepresentable_chars">1</data>"#));
        assert!(out.contains("/tmp/a\u{fffd}b"));
    }

    #[test]
    fn limit_applied_is_the_number_when_set_and_absent_when_not() {
        let g = aetia_fixtures::wget_drop();
        let target = g.nodes_by_path("/tmp/vUgefal")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/vUgefal");
        assert!(g.report().limit_applied.is_none());
        // Not 0 and not false: absence is the statement "no limit".
        assert!(!out.contains(r#"key="d_limit_applied""#));
        assert!(out.contains(
            r#"id="d_limit_applied" for="graph" attr.name="limit_applied" attr.type="long"/>"#
        ));

        let mut b = aetia_graph::GraphBuilder::new("fixture", "graphml-test").with_limit(4096);
        b.push(Event {
            ts: aetia_model::Timestamp(1_000),
            kind: EdgeKind::Write,
            src: EntityRef {
                id: EntityId(1),
                kind: NodeKind::Process,
                attrs: NodeAttrs::default(),
            },
            dst: EntityRef {
                id: EntityId(2),
                kind: NodeKind::File,
                attrs: NodeAttrs::default(),
            },
            source_offset: 1,
        });
        let g = b.freeze(Fidelity::unqualified());
        assert_eq!(g.report().limit_applied, Some(4096));
        let sg = why(
            &g,
            aetia_model::NodeId(1),
            g.node(aetia_model::NodeId(1)).last_ts(),
            Budgets::unlimited(),
        );
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "x");
        assert!(out.contains(r#"<data key="d_limit_applied">4096</data>"#));
    }

    #[test]
    fn a_clean_answer_states_a_zero_rather_than_omitting_it() {
        let g = aetia_fixtures::wget_drop();
        let target = g.nodes_by_path("/tmp/vUgefal")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/vUgefal");
        assert!(out.contains(r#"<data key="d_unrepresentable_chars">0</data>"#));
    }

    #[test]
    fn two_results_are_one_document_with_two_graphs() {
        let g = aetia_fixtures::wget_drop();
        let target = g.nodes_by_path("/tmp/vUgefal")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let mut replaced = 0;
        let a = graphml_subgraph(&g, &sg, QueryKind::Why, "a", 0, &mut replaced);
        let b = graphml_subgraph(&g, &sg, QueryKind::Why, "b", 1, &mut replaced);
        let out = wrap_graphml_graphs(vec![a, b], replaced);
        assert_eq!(out.matches("<graphml").count(), 1, "one document, not two");
        assert!(out.contains(r#"<graph id="g0""#));
        assert!(out.contains(r#"<graph id="g1""#));
        assert!(!out.contains(UNREPRESENTABLE_PLACEHOLDER));
        // GraphML node and edge ids are unique across the document, and the
        // same node appears in both graphs, so an id must carry its graph.
        let mut ids: Vec<&str> = out
            .match_indices(" id=\"")
            .map(|(i, _)| out[i + 5..].split('"').next().unwrap())
            .collect();
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total, "every id in the document is unique");
    }

    #[test]
    fn a_severed_answer_carries_the_role_and_the_reason() {
        let g = aetia_fixtures::severed_frontier();
        // `/tmp/payload`, the selector the existing severed-frontier goldens
        // use (`tests/golden.rs:71-93`).
        let target = g.nodes_by_path("/tmp/payload")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/payload");
        assert!(out.contains(r#"<data key="d_is_target">true</data>"#));
        assert!(!sg.severed_at.is_empty(), "the fixture exists for this");
        assert!(out.contains(r#"<data key="d_is_severed_frontier">true</data>"#));
        // A severed frontier without its reason cannot say whether the gap is
        // expected or damage.
        assert!(out.contains(r#"<data key="d_severance_reason">"#));
        // The pipe lost an inbound edge. Swapped arms would read `outbound`.
        assert!(out.contains(r#"<data key="d_severed_direction">inbound</data>"#));
        assert!(!out.contains(r#"<data key="d_severed_direction">outbound</data>"#));
    }

    #[test]
    fn a_node_can_be_the_target_and_a_severed_frontier_at_once() {
        // `severed_frontier()`'s target is not itself severed (its pipe is), so
        // the fixture cannot show both roles on one node. This graph does: the
        // process the query starts from has no inbound edge and lost one.
        let mut b = aetia_graph::GraphBuilder::new("fixture", "graphml-test");
        b.push(Event {
            ts: aetia_model::Timestamp(1_000),
            kind: EdgeKind::Write,
            src: EntityRef {
                id: EntityId(1),
                kind: NodeKind::Process,
                attrs: NodeAttrs::default(),
            },
            dst: EntityRef {
                id: EntityId(2),
                kind: NodeKind::File,
                attrs: NodeAttrs {
                    path: Some("/tmp/severed-target".to_string()),
                    ..NodeAttrs::default()
                },
            },
            source_offset: 1,
        });
        b.note_drop(
            &[aetia_model::Attribution {
                entity: EntityId(1),
                severed: aetia_model::Severed::Inbound,
            }],
            "a write whose subject was never defined",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = aetia_model::NodeId(0);
        assert_eq!(g.node(target).kind(), NodeKind::Process);
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        assert!(
            sg.severed_at.contains(&sg.target),
            "the target is itself a severed frontier"
        );
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "x");
        let start = out
            .find(&format!("<node id=\"g0_n{}\"", sg.target.0))
            .expect("the target's own node element");
        let element = &out[start..out[start..].find("</node>").unwrap() + start];
        assert!(element.contains(r#"<data key="d_is_target">true</data>"#));
        assert!(element.contains(r#"<data key="d_is_severed_frontier">true</data>"#));
        assert!(element.contains(r#"<data key="d_severance_reason">a write whose"#));
    }

    #[test]
    fn a_truncated_answer_carries_its_reason() {
        let g = aetia_fixtures::wget_drop();
        let target = g.nodes_by_path("/tmp/vUgefal")[0];
        let budgets = Budgets {
            max_nodes: Some(2),
            max_edges: None,
            max_depth: None,
        };
        let sg = why(&g, target, g.node(target).last_ts(), budgets);
        assert!(!sg.complete, "a 2-node budget must truncate this fixture");
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/vUgefal");
        assert!(out.contains(r#"<data key="d_complete">false</data>"#));
        // Spelled as the JSON interface spells it (`reason_name`), so the two
        // interfaces do not disagree about one answer.
        assert!(out.contains(r#"<data key="d_truncation_reason">max-nodes</data>"#));
        assert!(out.contains(r#"<data key="d_is_truncated_frontier">true</data>"#));
    }

    #[test]
    fn every_stored_edge_is_one_element_with_its_offsets() {
        let g = aetia_fixtures::wget_drop();
        let target = g.nodes_by_path("/tmp/vUgefal")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/vUgefal");
        // No display collapse: `render::collapse` folds (src, dst, kind) for
        // text and DOT, and an interface must show what the snapshot holds.
        assert_eq!(out.matches("<edge id=").count(), sg.edges.len());
        for e in &sg.edges {
            let offs: Vec<String> = g
                .edge(*e)
                .source_offsets()
                .iter()
                .map(|o| o.to_string())
                .collect();
            if !offs.is_empty() {
                assert!(out.contains(&format!(
                    r#"<data key="d_source_offsets">{}</data>"#,
                    offs.join(" ")
                )));
            }
        }
    }

    #[test]
    fn key_ids_are_unique_across_the_three_scopes() {
        // `kind` names a property of both nodes and edges. Two `<key>` elements
        // with one id is not a valid document, so the ids must differ even
        // where `attr.name` does not.
        let mut ids: Vec<&str> = GRAPH_KEYS
            .iter()
            .chain(NODE_KEYS)
            .chain(EDGE_KEYS)
            .map(|(id, _, _)| *id)
            .collect();
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total);
    }

    #[test]
    fn every_data_key_is_declared_in_a_table() {
        let g = aetia_fixtures::severed_frontier();
        let target = g.nodes_by_path("/tmp/payload")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/payload");
        let declared: Vec<String> = GRAPH_KEYS
            .iter()
            .chain(NODE_KEYS)
            .chain(EDGE_KEYS)
            .map(|(id, _, _)| format!("d_{id}"))
            .collect();
        for (i, _) in out.match_indices("<data key=\"") {
            let key = out[i + 11..].split('"').next().unwrap();
            assert!(declared.iter().any(|d| d == key), "undeclared key {key}");
        }
    }
}
