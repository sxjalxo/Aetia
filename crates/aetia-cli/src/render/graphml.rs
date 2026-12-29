//! GraphML output for a query answer.
//!
//! Unlike `dot.rs`, this is an interface: it carries its own document version,
//! declares typed keys, renders kinds through `name()` rather than `{:?}`, and
//! is byte-stable for a given answer. A change to what it emits is a change to
//! a published contract.

use std::collections::HashSet;

use aetia_graph::Graph;
use aetia_model::{EdgeId, NodeId, Timestamp};
use aetia_query::{PathAnswer, Subgraph};

use crate::query_cmd::QueryKind;
use crate::render::json::{names_json, programs_json, reason_name, severance_direction};
use crate::render::{Labelled, PathQuery};
use crate::time::format_rfc3339;

/// This document's own version. Independent of the snapshot format and of the
/// query, inspect, bench, eval and label-file versions, and moved only for a
/// reason specific to this document.
pub const EXPORT_SCHEMA_VERSION: u32 = 6;

/// `(key id suffix, attr.name, attr.type)`, declared in this order. GraphML
/// requires every `<key>` before the first `<graph>`, and every key id to be
/// unique in the document, which is why the id and the name are separate:
/// `kind` is a property of both nodes and edges.
const GRAPH_KEYS: &[(&str, &str, &str)] = &[
    ("export_schema_version", "export_schema_version", "int"),
    ("query_kind", "query_kind", "string"),
    ("selector", "selector", "string"),
    ("to_selector", "to_selector", "string"),
    // Only when one was given.
    ("host_filter", "host_filter", "string"),
    ("target_node", "target_node", "string"),
    ("target_entity", "target_entity", "string"),
    ("at", "at", "string"),
    ("after", "after", "string"),
    ("from_matches", "from_matches", "long"),
    ("to_matches", "to_matches", "long"),
    ("complete", "complete", "boolean"),
    ("truncation_reason", "truncation_reason", "string"),
    ("source", "source", "string"),
    ("snapshot_format_version", "snapshot_format_version", "int"),
    ("snapshot_node_count", "snapshot_node_count", "long"),
    ("snapshot_edge_count", "snapshot_edge_count", "long"),
    ("read_truncated", "read_truncated", "boolean"),
    // Absence means no limit was applied. Declared with no <default>: a `0`
    // default would turn "uncapped" into "capped at zero".
    ("limit_applied", "limit_applied", "long"),
    ("deduped", "deduped", "boolean"),
    ("verified", "verified", "boolean"),
    ("unrepresentable_chars", "unrepresentable_chars", "long"),
    // Emitted only when the graph's OWN data was altered, which `selector` can
    // be. Without it a document could count a replacement no element owned.
    (
        "graph_unrepresentable_keys",
        "unrepresentable_keys",
        "string",
    ),
];

const NODE_KEYS: &[(&str, &str, &str)] = &[
    ("kind", "kind", "string"),
    ("entity", "entity", "string"),
    ("first_ts", "first_ts", "string"),
    ("last_ts", "last_ts", "string"),
    ("pid", "pid", "long"),
    ("ppid", "ppid", "long"),
    ("uid", "uid", "long"),
    ("gid", "gid", "long"),
    ("local_port", "local_port", "int"),
    ("remote_port", "remote_port", "int"),
    ("path", "path", "string"),
    ("cmdline", "cmdline", "string"),
    ("exe_path", "exe_path", "string"),
    ("username", "username", "string"),
    ("local_addr", "local_addr", "string"),
    ("remote_addr", "remote_addr", "string"),
    ("host", "host", "string"),
    // Each a list, as JSON text. GraphML has no list type, and any separator
    // can be part of a name.
    ("names", "names", "string"),
    ("programs", "programs", "string"),
    ("is_target", "is_target", "boolean"),
    ("is_root", "is_root", "boolean"),
    ("is_truncated_frontier", "is_truncated_frontier", "boolean"),
    ("is_severed_frontier", "is_severed_frontier", "boolean"),
    ("severance_reason", "severance_reason", "string"),
    ("severed_direction", "severed_direction", "string"),
    // Path documents only: emitted on every node there, and nowhere else.
    ("on_route", "on_route", "boolean"),
    // Emitted only on an element whose own data was altered, so its
    // absence is the usual case and means nothing here was changed.
    ("unrepresentable_keys", "unrepresentable_keys", "string"),
];

const EDGE_KEYS: &[(&str, &str, &str)] = &[
    ("edge_kind", "kind", "string"),
    ("ts", "ts", "string"),
    ("source_offsets", "source_offsets", "string"),
    ("source_offset_count", "source_offset_count", "long"),
    // Emitted only on an element whose own data was altered, so its
    // absence is the usual case and means nothing here was changed.
    (
        "edge_unrepresentable_keys",
        "unrepresentable_keys",
        "string",
    ),
];

const DESC: &str = "An Aetia query answer. The edge set is the traversal tree plus every \
time-valid edge the walk crossed between two included nodes, and NOT the full induced \
subgraph on those nodes: an edge between two included nodes that the walk never crossed \
is absent. Node ids are local to this document and renumber on every build; \
d_entity is the identity that survives one. A `path` answer holds the route's hops \
in order, the edges between them, and any node the search found severed. \
d_unrepresentable_chars counts characters \
replaced with U+FFFD across this whole document because XML 1.0 cannot hold them; \
it counts replacements performed, so the same character in two graphs counts twice. \
A graph, node or edge whose own data was altered carries d_unrepresentable_keys, \
as key=count pairs; an element without it was not altered. Every replacement happens \
inside exactly one element, so those counts sum over the document to \
d_unrepresentable_chars. Scanning for U+FFFD cannot find an alteration, because \
U+FFFD is legal XML and a value may have carried one already. The characters \
themselves are not recoverable from this document.";

/// Left in every graph by `graphml_subgraph` and replaced by the wrapper,
/// which alone knows the document's final count. No telemetry value can
/// contain it: `xml_escape` has already turned every `<` into `&lt;`.
const UNREPRESENTABLE_PLACEHOLDER: &str = "<!--unrepresentable_chars-->\n";

/// What `xml_escape` altered: the document-wide total, and the attribute names
/// altered within the element being written.
///
/// The total answers "how many", which the document has always carried. `here`
/// is what makes an alteration locatable: a reader cannot find one by scanning
/// for U+FFFD, because U+FFFD is legal XML and a value may have held one
/// already, so a substituted character and an original one are the same bytes.
/// Each element clears `here` as it opens and emits the names as it closes, so
/// a name is attributed to the element whose data carried it and to no other.
#[derive(Default)]
pub struct Replaced {
    /// Replacements performed across the whole document. One character in two
    /// graphs counts twice, because it was performed twice.
    total: u64,
    /// Attribute keys altered within the element currently being written, and
    /// how many characters each lost. Counts rather than bare names, so the
    /// records reconcile: every replacement happens inside exactly one
    /// element’s datum, so the per-element counts over a whole document sum
    /// to `total`. A test asserts that identity.
    here: std::collections::BTreeMap<String, u64>,
}

impl Replaced {
    /// The document-wide count, for `wrap_graphml_graphs`.
    pub fn total(&self) -> u64 {
        self.total
    }
}

/// `<data key="d_NAME">VALUE</data>`, escaped, counting anything replaced and
/// recording this key as altered when it was.
fn datum(out: &mut String, indent: &str, key: &str, value: &str, replaced: &mut Replaced) {
    let before = replaced.total;
    let escaped = xml_escape(value, &mut replaced.total);
    if replaced.total != before {
        // `+=`, not `=`: `opt_datum` emits at most one datum per key, but the
        // count is per key and a future caller emitting the same key twice must
        // add rather than overwrite, or the sum identity would silently break.
        *replaced.here.entry(key.to_string()).or_insert(0) += replaced.total - before;
    }
    out.push_str(&format!("{indent}<data key=\"d_{key}\">{escaped}</data>\n"));
}

/// Emit `d_unrepresentable_keys` for the element being closed, if its data was
/// altered, and clear the record for the next one.
///
/// Written directly rather than through `datum`: the value is this renderer's
/// own key names, never telemetry, so it needs no escaping and must not count
/// itself as a replacement.
/// `key` is the declared id, which differs between the two scopes because a
/// GraphML id must be unique across the document even where `attr.name` is
/// shared — the same reason `edge_kind` carries the name `kind`.
fn close_unrepresentable(out: &mut String, indent: &str, key: &str, replaced: &mut Replaced) {
    if !replaced.here.is_empty() {
        let pairs: Vec<String> = replaced
            .here
            .iter()
            .map(|(k, n)| format!("{k}={n}"))
            .collect();
        out.push_str(&format!(
            "{indent}<data key=\"d_{key}\">{}</data>\n",
            pairs.join(" ")
        ));
        replaced.here.clear();
    }
}

/// An absent Option emits NOTHING. Absent and empty are different facts: an
/// empty cmdline is a process started with an empty command line, and no
/// cmdline is a process whose command line the telemetry never carried.
fn opt_datum(
    out: &mut String,
    indent: &str,
    key: &str,
    value: Option<&str>,
    replaced: &mut Replaced,
) {
    if let Some(v) = value {
        datum(out, indent, key, v, replaced);
    }
}

/// A list as the JSON document has it, and nothing for an empty one. JSON
/// escapes the control characters itself, and the two others XML cannot hold are
/// escaped here, so nothing in a list is ever replaced.
fn list_datum(
    out: &mut String,
    indent: &str,
    key: &str,
    list: Vec<serde_json::Value>,
    replaced: &mut Replaced,
) {
    if !list.is_empty() {
        let text = serde_json::Value::Array(list).to_string();
        let text = text.replace('\u{fffe}', "\\ufffe");
        let text = text.replace('\u{ffff}', "\\uffff");
        datum(out, indent, key, &text, replaced);
    }
}

fn flag(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// What differs between one graph and the next. A closure answer names a
/// target and an observation time; a path answer names two endpoints and a
/// start bound, and has a target only when a route was found.
struct Head<'a> {
    kind: &'a str,
    selector: &'a str,
    host: Option<&'a str>,
    target: Option<NodeId>,
    at: Option<Timestamp>,
    complete: bool,
    truncation_reason: Option<&'a str>,
    /// `(to selector, after, from_matches, to_matches)`, path answers only.
    path: Option<(&'a str, Timestamp, usize, usize)>,
}

/// Which of the independent role flags a node carries in its graph.
struct Roles {
    target: bool,
    root: bool,
    truncated: bool,
    severed: bool,
    /// `Some` only in a path document, where a node may be present without
    /// being a hop. Absent elsewhere, where it would mean nothing.
    on_route: Option<bool>,
}

/// The graph-level data, in a fixed order, ending in the placeholder. Absent
/// facts emit nothing.
fn graph_open(g: &Graph, index: usize, h: &Head, replaced: &mut Replaced) -> String {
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
    datum(&mut out, ind, "query_kind", h.kind, replaced);
    datum(&mut out, ind, "selector", h.selector, replaced);
    if let Some((to, ..)) = h.path {
        datum(&mut out, ind, "to_selector", to, replaced);
    }
    opt_datum(&mut out, ind, "host_filter", h.host, replaced);
    if let Some(t) = h.target {
        // A node reference in GraphML is an element id, as an edge's `source`
        // and `target` are, so this is built exactly as `node_element` builds
        // the id and cannot drift from it.
        datum(
            &mut out,
            ind,
            "target_node",
            &format!("g{index}_n{}", t.0),
            replaced,
        );
        datum(
            &mut out,
            ind,
            "target_entity",
            &format!("{:032x}", g.node(t).entity().0),
            replaced,
        );
    }
    if let Some(at) = h.at {
        datum(&mut out, ind, "at", &format_rfc3339(at), replaced);
    }
    if let Some((_, after, from_matches, to_matches)) = h.path {
        datum(&mut out, ind, "after", &format_rfc3339(after), replaced);
        datum(
            &mut out,
            ind,
            "from_matches",
            &from_matches.to_string(),
            replaced,
        );
        datum(
            &mut out,
            ind,
            "to_matches",
            &to_matches.to_string(),
            replaced,
        );
    }
    datum(&mut out, ind, "complete", flag(h.complete), replaced);
    opt_datum(
        &mut out,
        ind,
        "truncation_reason",
        h.truncation_reason,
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
    datum(&mut out, ind, "verified", flag(g.verified()), replaced);
    // The graph's own data is altered like any other: `selector` is text the
    // operator typed, and querying a file whose name holds a control character
    // is the very case 13.5 exists for. Emitted before the placeholder so the
    // document-wide total the wrapper fills in reads last.
    close_unrepresentable(&mut out, ind, "graph_unrepresentable_keys", replaced);
    out.push_str(UNREPRESENTABLE_PLACEHOLDER);
    out
}

/// One `<node>` element. The single place a node is written, for every query.
/// `until` bounds the lists, as `QueryKind::until` says.
fn node_element(
    out: &mut String,
    g: &Graph,
    index: usize,
    id: NodeId,
    until: Option<Timestamp>,
    roles: Roles,
    replaced: &mut Replaced,
) {
    let ind = "      ";
    let n = g.node(id);
    replaced.here.clear();
    out.push_str(&format!("    <node id=\"g{index}_n{}\">\n", id.0));
    datum(out, ind, "kind", n.kind().name(), replaced);
    datum(
        out,
        ind,
        "entity",
        &format!("{:032x}", n.entity().0),
        replaced,
    );
    datum(
        out,
        ind,
        "first_ts",
        &format_rfc3339(n.first_ts()),
        replaced,
    );
    datum(out, ind, "last_ts", &format_rfc3339(n.last_ts()), replaced);
    let num = |v: Option<u32>| v.map(|v| v.to_string());
    opt_datum(out, ind, "pid", num(n.pid()).as_deref(), replaced);
    opt_datum(out, ind, "ppid", num(n.ppid()).as_deref(), replaced);
    opt_datum(out, ind, "uid", num(n.uid()).as_deref(), replaced);
    opt_datum(out, ind, "gid", num(n.gid()).as_deref(), replaced);
    opt_datum(
        out,
        ind,
        "local_port",
        n.local_port().map(|p| p.to_string()).as_deref(),
        replaced,
    );
    opt_datum(
        out,
        ind,
        "remote_port",
        n.remote_port().map(|p| p.to_string()).as_deref(),
        replaced,
    );
    opt_datum(out, ind, "path", n.path(), replaced);
    opt_datum(out, ind, "cmdline", n.cmdline(), replaced);
    opt_datum(out, ind, "exe_path", n.exe_path(), replaced);
    opt_datum(out, ind, "username", n.username(), replaced);
    opt_datum(out, ind, "local_addr", n.local_addr(), replaced);
    opt_datum(out, ind, "remote_addr", n.remote_addr(), replaced);
    opt_datum(out, ind, "host", n.host(), replaced);
    list_datum(out, ind, "names", names_json(g, id, until), replaced);
    list_datum(out, ind, "programs", programs_json(g, id, until), replaced);
    // Independent booleans, so no role masks another: a target can also be
    // a root, or a severed frontier.
    datum(out, ind, "is_target", flag(roles.target), replaced);
    datum(out, ind, "is_root", flag(roles.root), replaced);
    datum(
        out,
        ind,
        "is_truncated_frontier",
        flag(roles.truncated),
        replaced,
    );
    datum(
        out,
        ind,
        "is_severed_frontier",
        flag(roles.severed),
        replaced,
    );
    if roles.severed {
        opt_datum(out, ind, "severance_reason", n.severance_reason(), replaced);
        // The one derivation JSON uses, so the interfaces cannot drift.
        datum(
            out,
            ind,
            "severed_direction",
            severance_direction(&n),
            replaced,
        );
    }
    if let Some(on) = roles.on_route {
        datum(out, ind, "on_route", flag(on), replaced);
    }
    close_unrepresentable(out, ind, "unrepresentable_keys", replaced);
    out.push_str("    </node>\n");
}

/// One `<edge>` element, one per stored edge: no display collapse.
fn edge_element(out: &mut String, g: &Graph, index: usize, id: EdgeId, replaced: &mut Replaced) {
    let ind = "      ";
    let e = g.edge(id);
    replaced.here.clear();
    out.push_str(&format!(
        "    <edge id=\"g{index}_e{}\" source=\"g{index}_n{}\" target=\"g{index}_n{}\">\n",
        id.0,
        e.src().0,
        e.dst().0
    ));
    datum(out, ind, "edge_kind", e.kind().name(), replaced);
    datum(out, ind, "ts", &format_rfc3339(e.ts()), replaced);
    let offs = e.source_offsets();
    if !offs.is_empty() {
        let joined: Vec<String> = offs.iter().map(|o| o.to_string()).collect();
        datum(out, ind, "source_offsets", &joined.join(" "), replaced);
    }
    datum(
        out,
        ind,
        "source_offset_count",
        &offs.len().to_string(),
        replaced,
    );
    close_unrepresentable(out, ind, "edge_unrepresentable_keys", replaced);
    out.push_str("    </edge>\n");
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
    host: Option<&str>,
    index: usize,
    replaced: &mut Replaced,
) -> String {
    let head = Head {
        kind: kind.name(),
        selector,
        host,
        target: Some(sg.target),
        at: Some(sg.at),
        complete: sg.complete,
        truncation_reason: sg.truncation_reason.map(reason_name),
        path: None,
    };
    let mut out = graph_open(g, index, &head, replaced);
    let labelled = Labelled::of(sg);
    for &id in &sg.nodes {
        let roles = Roles {
            target: id == sg.target,
            root: labelled.roots.contains(&id),
            truncated: labelled.truncated.contains(&id),
            severed: labelled.severed.contains(&id),
            on_route: None,
        };
        let until = kind.until(sg.at);
        node_element(&mut out, g, index, id, until, roles, replaced);
    }
    for &id in &sg.edges {
        edge_element(&mut out, g, index, id, replaced);
    }
    out.push_str("  </graph>\n");
    out
}

/// A `path` answer as one `<graph>` fragment: the route's hops in order and the
/// edges between them. A negative answer is a graph with no hops, not no graph.
///
/// Nodes the search expanded and found severed are emitted too, whether or not
/// they lie on the route, after the hops in ascending id order. Document order
/// is a rendering detail: route membership is stated by `d_on_route` on every
/// node, and the hops' order by the edges.
///
/// This is a deliberate extension of the JSON shape, not a copy of it: JSON's
/// `severed` array lists a severed node as id, direction and reason, and its
/// `nodes` hold only the route. Here a severed node is a full node, carrying
/// its own attributes as well, because an unproven absence that did not say
/// where the search hit the gap would be a number with no place. It carries the
/// same flags and goes through the same emitter as every other node.
///
/// `is_root` and `is_truncated_frontier` are false throughout: a path search
/// has neither concept. `is_target` marks the route's last node.
pub fn graphml_path(
    g: &Graph,
    q: &PathQuery,
    a: &PathAnswer,
    index: usize,
    replaced: &mut Replaced,
) -> String {
    let route = a.route.as_ref();
    let target = route.and_then(|p| p.nodes.last().copied());
    let head = Head {
        kind: "path",
        selector: q.from,
        host: q.host,
        target,
        at: None,
        complete: a.complete,
        truncation_reason: None,
        path: Some((q.to, q.after, q.from_matches, q.to_matches)),
    };
    let mut out = graph_open(g, index, &head, replaced);
    let hops: &[NodeId] = route.map_or(&[], |p| &p.nodes);
    let on_route: HashSet<NodeId> = hops.iter().copied().collect();
    let severed: HashSet<NodeId> = a.severed_at.iter().copied().collect();
    let off_route = a.severed_at.iter().filter(|n| !on_route.contains(n));
    for &id in hops.iter().chain(off_route) {
        let roles = Roles {
            target: Some(id) == target,
            root: false,
            truncated: false,
            severed: severed.contains(&id),
            on_route: Some(on_route.contains(&id)),
        };
        node_element(&mut out, g, index, id, None, roles, replaced);
    }
    for &id in route.map_or(&[][..], |p| &p.edges) {
        edge_element(&mut out, g, index, id, replaced);
    }
    out.push_str("  </graph>\n");
    out
}

/// One `path` answer as one document.
pub fn render_graphml_path(g: &Graph, q: &PathQuery, a: &PathAnswer) -> String {
    let mut replaced = Replaced::default();
    let graph = graphml_path(g, q, a, 0, &mut replaced);
    wrap_graphml_graphs(vec![graph], replaced.total())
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
    for graph in &graphs {
        // The count is known only now. Every fragment left one placeholder,
        // and every graph carries the document-wide total, like the other
        // document-level facts.
        debug_assert_eq!(graph.matches(UNREPRESENTABLE_PLACEHOLDER).count(), 1);
        let filled = graph.replace(
            UNREPRESENTABLE_PLACEHOLDER,
            &format!("    <data key=\"d_unrepresentable_chars\">{replaced}</data>\n"),
        );
        assert!(!filled.contains(UNREPRESENTABLE_PLACEHOLDER));
        out.push_str(&filled);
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
    let mut replaced = Replaced::default();
    let graph = graphml_subgraph(g, sg, kind, selector, None, 0, &mut replaced);
    wrap_graphml_graphs(vec![graph], replaced.total())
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
            // Every value is element content, never an attribute value, so a
            // literal tab or newline is read back unchanged. A literal CR is
            // not: XML 1.0 section 2.11 makes a parser turn CR and CRLF into
            // LF before the application sees the data. A character reference
            // is still plain text at that stage and resolves to CR afterwards,
            // so the value is preserved and nothing is counted.
            '\t' | '\n' => out.push(c),
            '\r' => out.push_str("&#13;"),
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
        // The classic hand-written-XML defect is escaping `&` after `<`, which
        // turns `&lt;` into `&amp;lt;`. `xml_escape` is a single pass whose
        // output is never rescanned, so it cannot happen here by construction;
        // this pins that it stays so.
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
    fn tab_and_newline_pass_through_and_carriage_return_is_a_reference() {
        let mut n = 0;
        assert_eq!(xml_escape("a\tb\nc\rd", &mut n), "a\tb\nc&#13;d");
        assert_eq!(n, 0, "the three legal controls must not be counted");
    }

    #[test]
    fn a_carriage_return_reference_resolves_back_to_a_carriage_return() {
        let mut n = 0;
        let escaped = xml_escape("a\r\nb\r", &mut n);
        assert!(
            !escaped.contains('\r'),
            "no literal CR may reach the document"
        );
        assert_eq!(quick_xml::escape::unescape(&escaped).unwrap(), "a\r\nb\r");
        assert_eq!(n, 0, "the value is preserved, so nothing is counted");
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
        assert!(out.contains(r#"<data key="d_export_schema_version">6</data>"#));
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
        let mut replaced = Replaced::default();
        let mut frags = Vec::new();
        for (i, g) in [&g1, &g2].into_iter().enumerate() {
            let t = aetia_model::NodeId(1);
            let sg = why(g, t, g.node(t).last_ts(), Budgets::unlimited());
            let before = replaced.total();
            frags.push(graphml_subgraph(
                g,
                &sg,
                QueryKind::Why,
                "x",
                None,
                i,
                &mut replaced,
            ));
            assert_eq!(
                replaced.total() - before,
                (i + 1) as u64,
                "fragment {i}'s own count"
            );
        }
        let out = wrap_graphml_graphs(frags, replaced.total());
        // One per graph, each carrying the document-wide total (1 + 2).
        assert_eq!(out.matches(r#"key="d_unrepresentable_chars""#).count(), 2);
        assert_eq!(
            out.matches(r#"<data key="d_unrepresentable_chars">3</data>"#)
                .count(),
            2
        );
        assert!(!out.contains(UNREPRESENTABLE_PLACEHOLDER));
    }

    /// The count says how many characters were replaced; it never said which
    /// attribute or which element. A reader cannot recover that by scanning
    /// the document either: U+FFFD is legal XML and passes through untouched,
    /// so a substituted character and one the value already held are the same
    /// bytes. Measured against the renderer as it stood, the document for this
    /// fixture carried `<data key="d_unrepresentable_chars">1</data>` and
    /// `<data key="d_path">/tmp/a\u{fffd}b</data>`, and nothing that said the
    /// path was the altered value.
    #[test]
    fn an_altered_element_names_the_attributes_that_were_altered() {
        let g = graph_with_a_control_character_in_a_path();
        let target = g.nodes_by_path("/tmp/a\u{1}b")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "x");

        // The document-wide count is unchanged: this adds a location, it does
        // not re-count.
        assert!(out.contains(r#"<data key="d_unrepresentable_chars">1</data>"#));

        // The altered node names the attribute that was altered.
        let altered = node_element_text(&out, target);
        assert!(
            altered.contains(r#"<data key="d_unrepresentable_keys">path=1</data>"#),
            "the altered node must name `path`: {altered}"
        );

        // Every other element was untouched, so none carries the key: absence
        // is the statement that nothing here was changed.
        // One datum in the whole document: the declaration is written as
        // `<key id="d_..."`, so this pattern counts data elements only.
        assert_eq!(
            out.matches(r#"<data key="d_unrepresentable_keys">"#)
                .count(),
            1,
            "exactly one element was altered, so exactly one says so"
        );
        // The key is declared for both scopes, each under its own id.
        assert!(out.contains(r#"<key id="d_unrepresentable_keys" for="node""#));
        assert!(out.contains(r#"<key id="d_edge_unrepresentable_keys" for="edge""#));
        for other in sg.nodes.iter().filter(|n| **n != target) {
            assert!(
                !node_element_text(&out, *other).contains("d_unrepresentable_keys"),
                "an untouched node must carry no alteration record"
            );
        }
    }

    /// Sum every element's record and it must equal the document-wide count.
    ///
    /// This is the property the per-element records exist to provide, and it
    /// is what caught the graph scope being missing. Measured with the graph
    /// scope absent, a `why` whose selector and whose node path both held a
    /// `0x01` produced `<data key="d_unrepresentable_chars">2</data>` with one
    /// node naming `path` and nothing naming the other: the records accounted
    /// for 1 of 2, and `selector` is text the operator typed, so the case is
    /// reachable by querying a file whose name holds a control character --
    /// which is the case 13.5 exists for.
    #[test]
    fn every_replacement_is_owned_by_exactly_one_element() {
        let g = graph_with_a_control_character_in_a_path();
        let target = g.nodes_by_path("/tmp/a\u{1}b")[0];
        let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
        // The selector is the operator's text and reaches the graph's own data.
        let out = render_graphml_subgraph(&g, &sg, QueryKind::Why, "/tmp/a\u{1}b");

        let total: u64 = between(&out, r#"<data key="d_unrepresentable_chars">"#, "</data>")
            .expect("the document states a total")
            .parse()
            .expect("the total is a number");
        assert_eq!(total, 2, "one in the selector, one in the node's path");

        let mut owned = 0u64;
        let mut rest = out.as_str();
        while let Some(at) = rest.find(r#"<data key="d_"#) {
            rest = &rest[at..];
            let Some(value) = between(rest, ">", "</data>") else {
                break;
            };
            if rest.starts_with(r#"<data key="d_graph_unrepresentable_keys">"#)
                || rest.starts_with(r#"<data key="d_unrepresentable_keys">"#)
                || rest.starts_with(r#"<data key="d_edge_unrepresentable_keys">"#)
            {
                for pair in value.split(' ') {
                    let (key, n) = pair.split_once('=').expect("each record is key=count");
                    assert!(!key.is_empty(), "a record names its key");
                    owned += n.parse::<u64>().expect("each count is a number");
                }
            }
            rest = &rest[1..];
        }
        assert_eq!(
            owned, total,
            "every replacement must be owned by exactly one element"
        );

        // And the one in the selector is owned by the graph, not by a node.
        assert!(
            out.contains(r#"<data key="d_graph_unrepresentable_keys">selector=1</data>"#),
            "the graph owns its own altered datum: {out}"
        );
    }

    /// The first text between `open` and `close`, after `open`.
    fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
        let at = s.find(open)? + open.len();
        let end = s[at..].find(close)? + at;
        Some(&s[at..end])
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
        let mut replaced = Replaced::default();
        let a = graphml_subgraph(&g, &sg, QueryKind::Why, "a", None, 0, &mut replaced);
        let b = graphml_subgraph(&g, &sg, QueryKind::Why, "b", None, 1, &mut replaced);
        let out = wrap_graphml_graphs(vec![a, b], replaced.total());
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

    use crate::render::PathQuery;
    use aetia_fixtures::{DROPPED, NET};
    use aetia_model::Timestamp;
    use aetia_query::path;

    /// The pattern `crates/aetia-query/tests/path.rs` uses: a fixture entity
    /// id, not a path selector, because an endpoint is not addressed by path.
    fn node_of(g: &Graph, entity: u128) -> aetia_model::NodeId {
        g.node_by_entity(EntityId(entity))
            .expect("entity is in the fixture")
    }

    /// One node's own `<node>` element, so an assertion says which node
    /// carries a flag rather than that some node does.
    fn node_element_text(out: &str, n: aetia_model::NodeId) -> String {
        let start = out.find(&format!("<node id=\"g0_n{}\"", n.0)).unwrap();
        out[start..out[start..].find("</node>").unwrap() + start].to_string()
    }

    fn net_to_dropped<'a>(after: Timestamp) -> PathQuery<'a> {
        PathQuery {
            from: "addr:81.49.200.166",
            host: None,
            to: "/tmp/vUgefal",
            after,
            from_matches: 1,
            to_matches: 1,
        }
    }

    #[test]
    fn a_route_is_a_graph_of_its_hops() {
        let g = aetia_fixtures::wget_drop();
        let answer = path(
            &g,
            node_of(&g, NET),
            node_of(&g, DROPPED),
            Timestamp(i64::MIN),
        );
        let route = answer.route.as_ref().expect("this fixture has a route");
        let q = net_to_dropped(Timestamp(i64::MIN));
        let out = render_graphml_path(&g, &q, &answer);
        assert_eq!(out.matches("<graphml").count(), 1);
        assert_eq!(out.matches("<graph ").count(), 1);
        assert!(out.contains(r#"<data key="d_query_kind">path</data>"#));
        assert!(out.contains(r#"<data key="d_complete">true</data>"#));
        assert_eq!(out.matches("<node id=").count(), route.nodes.len());
        assert_eq!(out.matches("<edge id=").count(), route.edges.len());
        // Each edge joins consecutive route nodes: the order of the hops is
        // carried by the edges.
        for (i, e) in route.edges.iter().enumerate() {
            assert!(out.contains(&format!(
                "<edge id=\"g0_e{}\" source=\"g0_n{}\" target=\"g0_n{}\">",
                e.0,
                route.nodes[i].0,
                route.nodes[i + 1].0
            )));
        }
        // Document order is a rendering detail; membership is `d_on_route`.
        assert_eq!(
            out.matches(r#"<data key="d_on_route">true</data>"#).count(),
            route.nodes.len()
        );
        assert!(!out.contains(r#"<data key="d_on_route">false</data>"#));
        // What was asked, and the endpoint match counts.
        assert!(out.contains(r#"<data key="d_selector">addr:81.49.200.166</data>"#));
        assert!(out.contains(r#"<data key="d_to_selector">/tmp/vUgefal</data>"#));
        assert!(out.contains(r#"<data key="d_from_matches">1</data>"#));
        assert!(out.contains(r#"<data key="d_to_matches">1</data>"#));
        assert!(out.contains(r#"<data key="d_after">"#));
        // A path has an `after`, not an `at`: absent, not a placeholder.
        assert!(!out.contains(r#"<data key="d_at">"#));
    }

    #[test]
    fn no_route_is_still_a_valid_document() {
        let g = aetia_fixtures::wget_drop();
        // A start bound after the first hop: the Recv edge at t=1000 is
        // excluded, so the chain cannot start.
        let answer = path(&g, node_of(&g, NET), node_of(&g, DROPPED), Timestamp(2_500));
        assert!(
            answer.route.is_none(),
            "the start bound excludes the first hop"
        );
        let q = net_to_dropped(Timestamp(2_500));
        let out = render_graphml_path(&g, &q, &answer);
        assert_eq!(out.matches("<graphml").count(), 1);
        assert!(
            out.contains(r#"<graph id="g0""#),
            "an empty graph, not an absent one"
        );
        assert_eq!(out.matches("<node id=").count(), 0);
        assert_eq!(out.matches("<edge id=").count(), 0);
        // No route means no target to name: absent, not a placeholder.
        assert!(!out.contains(r#"key="d_target_node""#));
        assert!(!out.contains(r#"key="d_target_entity""#));
        assert!(out.contains(r#"<data key="d_unrepresentable_chars">0</data>"#));
    }

    #[test]
    fn a_severed_node_off_the_route_is_still_in_the_document() {
        let g = aetia_fixtures::path_severed_frontier();
        let start = g.nodes_by_pid(100)[0];
        let island = g.nodes_by_path("/tmp/island")[0];
        let answer = path(&g, start, island, Timestamp(0));
        assert!(answer.route.is_none());
        assert_eq!(answer.severed_at.len(), 1);
        let q = PathQuery {
            from: "pid:100",
            host: None,
            to: "/tmp/island",
            after: Timestamp(0),
            from_matches: 1,
            to_matches: 1,
        };
        let out = render_graphml_path(&g, &q, &answer);
        // The absence is unproven, and the document must say where the search
        // hit the gap rather than only that it did.
        assert!(out.contains(r#"<data key="d_complete">false</data>"#));
        assert_eq!(out.matches("<node id=").count(), 1);
        assert!(out.contains(r#"<data key="d_is_severed_frontier">true</data>"#));
        assert!(out.contains(r#"<data key="d_severance_reason">"#));
        // The same derivation JSON uses.
        let want = crate::render::json::severance_direction(&g.node(answer.severed_at[0]));
        assert!(out.contains(&format!(r#"<data key="d_severed_direction">{want}</data>"#)));
    }

    #[test]
    fn a_found_route_past_severance_is_incomplete_and_flags_the_node() {
        let g = aetia_fixtures::path_severed_shallow();
        let start = g.nodes_by_pid(100)[0];
        let end = g.nodes_by_pid(101)[0];
        let answer = path(&g, start, end, Timestamp(0));
        assert!(answer.route.is_some() && !answer.complete);
        let q = PathQuery {
            from: "pid:100",
            host: None,
            to: "pid:101",
            after: Timestamp(0),
            from_matches: 1,
            to_matches: 1,
        };
        let out = render_graphml_path(&g, &q, &answer);
        assert!(out.contains(r#"<data key="d_complete">false</data>"#));
        // The severed node is the start of the route: severed AND on it, in
        // one element, so neither flag stands in for the other.
        let start_el = node_element_text(&out, start);
        assert!(start_el.contains(r#"<data key="d_is_severed_frontier">true</data>"#));
        assert!(start_el.contains(r#"<data key="d_on_route">true</data>"#));
        assert!(start_el.contains(r#"<data key="d_severed_direction">"#));
    }

    #[test]
    fn a_path_document_counts_replacements_in_its_one_counter() {
        let mut b = aetia_graph::GraphBuilder::new("fixture", "graphml-test");
        b.push(Event {
            ts: Timestamp(1_000),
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
                    path: Some("/tmp/a\u{1}b".to_string()),
                    ..NodeAttrs::default()
                },
            },
            source_offset: 1,
        });
        let g = b.freeze(Fidelity::unqualified());
        let answer = path(&g, node_of(&g, 1), node_of(&g, 2), Timestamp(i64::MIN));
        assert!(answer.route.is_some());
        let q = PathQuery {
            from: "pid:1",
            host: None,
            to: "sel\u{2}",
            after: Timestamp(i64::MIN),
            from_matches: 1,
            to_matches: 1,
        };
        let out = render_graphml_path(&g, &q, &answer);
        // One in the file path, one in the echoed selector.
        assert!(out.contains(r#"<data key="d_unrepresentable_chars">2</data>"#));
    }

    #[test]
    fn on_route_and_severed_are_independent_facts() {
        // No fixture has a route AND a severed node off it, so build one:
        // start writes `side` (first, so the search expands it first) and
        // `mid`; `end` reads `mid`. `side` lost its outbound edges.
        let mut b = aetia_graph::GraphBuilder::new("fixture", "graphml-test");
        let proc = |id: u128, pid: u32| {
            let mut r = EntityRef::new(EntityId(id), NodeKind::Process);
            r.attrs.pid = Some(pid);
            r
        };
        let file = |id: u128, path: &str| {
            let mut r = EntityRef::new(EntityId(id), NodeKind::File);
            r.attrs.path = Some(path.to_string());
            r
        };
        let ev = |ts, kind, src, dst, off| Event {
            ts: Timestamp(ts),
            kind,
            src,
            dst,
            source_offset: off,
        };
        b.push(ev(
            1_000,
            EdgeKind::Write,
            proc(1, 10),
            file(2, "/tmp/side"),
            1,
        ));
        b.push(ev(
            1_100,
            EdgeKind::Write,
            proc(1, 10),
            file(3, "/tmp/mid"),
            2,
        ));
        b.push(ev(
            2_000,
            EdgeKind::Read,
            file(3, "/tmp/mid"),
            proc(4, 11),
            3,
        ));
        b.note_drop(
            &[aetia_model::Attribution {
                entity: EntityId(2),
                severed: aetia_model::Severed::Outbound,
            }],
            "side's outbound edge was dropped",
        );
        let g = b.freeze(Fidelity::unqualified());
        let answer = path(&g, node_of(&g, 1), node_of(&g, 4), Timestamp(0));
        let route = answer.route.as_ref().expect("a route exists");
        let side = node_of(&g, 2);
        assert!(!route.nodes.contains(&side), "side is off the route");
        assert!(
            answer.severed_at.contains(&side),
            "and the search found it severed"
        );
        let q = PathQuery {
            from: "pid:10",
            host: None,
            to: "pid:11",
            after: Timestamp(0),
            from_matches: 1,
            to_matches: 1,
        };
        let out = render_graphml_path(&g, &q, &answer);
        let element = |n: aetia_model::NodeId| {
            let start = out.find(&format!("<node id=\"g0_n{}\"", n.0)).unwrap();
            out[start..out[start..].find("</node>").unwrap() + start].to_string()
        };
        for hop in &route.nodes {
            assert!(element(*hop).contains(r#"<data key="d_on_route">true</data>"#));
        }
        // Role flags, per element: the target is the LAST hop, not the first,
        // and a path has no roots and no truncated frontier.
        assert!(element(*route.nodes.last().unwrap())
            .contains(r#"<data key="d_is_target">true</data>"#));
        assert!(element(route.nodes[0]).contains(r#"<data key="d_is_target">false</data>"#));
        for n in route.nodes.iter().chain([&side]) {
            let el = element(*n);
            assert!(el.contains(r#"<data key="d_is_root">false</data>"#));
            assert!(el.contains(r#"<data key="d_is_truncated_frontier">false</data>"#));
        }
        assert!(!out.contains(r#"<data key="d_is_root">true</data>"#));
        assert!(!out.contains(r#"<data key="d_is_truncated_frontier">true</data>"#));
        let side_el = element(side);
        assert!(side_el.contains(r#"<data key="d_on_route">false</data>"#));
        assert!(side_el.contains(r#"<data key="d_is_severed_frontier">true</data>"#));
        // And a closure document never carries the key.
        let t = aetia_model::NodeId(0);
        let sg = why(&g, t, g.node(t).last_ts(), Budgets::unlimited());
        let closure = render_graphml_subgraph(&g, &sg, QueryKind::Why, "x");
        assert!(!closure.contains("<data key=\"d_on_route\""));
    }
}
