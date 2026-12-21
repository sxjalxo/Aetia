mod common;
use aetia_cli::cli::BudgetArgs;
use aetia_cli::{run_closure_query, Format, QueryKind};
use common::snapshot;

/// Byte-exact comparison against a committed expectation. This is what keeps
/// output stable: any change to a rendered line is either deliberate, and the
/// expectation is updated with it, or a regression this test names.
fn check(name: &str, actual: String) {
    let expected = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var("UPDATE_GOLDEN").is_ok() {
        std::fs::create_dir_all(expected.parent().unwrap()).unwrap();
        std::fs::write(&expected, &actual).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&expected)
        .unwrap_or_else(|_| panic!("missing golden file {name}; run with UPDATE_GOLDEN=1"));
    assert_eq!(actual, want, "golden mismatch for {name}");
}

fn run(fixture: &str, kind: QueryKind, selector: &str, format: Format) -> String {
    let (out, _) = run_closure_query(
        &snapshot(fixture),
        kind,
        selector,
        None,
        None,
        BudgetArgs {
            max_nodes: None,
            max_edges: None,
            max_depth: None,
        },
        format,
        false,
        false,
    )
    .unwrap();
    out
}

#[test]
fn why_wget_drop_text() {
    check(
        "why-wget-drop.txt",
        run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Text),
    );
}

#[test]
fn why_wget_drop_json() {
    check(
        "why-wget-drop.json",
        run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Json),
    );
}

#[test]
fn why_wget_drop_dot() {
    check(
        "why-wget-drop.dot",
        run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Dot),
    );
}

/// The second correctness claim, pinned in every format a reader might use.
/// `severed-frontier` had no golden at all, so nothing held the renderers to
/// saying WHY an answer is incomplete: the severed role, the reason beside it
/// and the severed count all have to survive here.
#[test]
fn why_severed_frontier_text() {
    check(
        "why-severed-frontier.txt",
        run(
            "severed-frontier",
            QueryKind::Why,
            "/tmp/payload",
            Format::Text,
        ),
    );
}

#[test]
fn why_severed_frontier_json() {
    check(
        "why-severed-frontier.json",
        run(
            "severed-frontier",
            QueryKind::Why,
            "/tmp/payload",
            Format::Json,
        ),
    );
}

#[test]
fn why_severed_frontier_dot() {
    check(
        "why-severed-frontier.dot",
        run(
            "severed-frontier",
            QueryKind::Why,
            "/tmp/payload",
            Format::Dot,
        ),
    );
}

#[test]
fn why_false_dependency_text() {
    check(
        "why-false-dependency.txt",
        run(
            "false-dependency",
            QueryKind::Why,
            "/tmp/vUgefal",
            Format::Text,
        ),
    );
}

#[test]
fn why_multi_root_text() {
    check(
        "why-multi-root.txt",
        run("multi-root", QueryKind::Why, "/tmp/staged", Format::Text),
    );
}

#[test]
fn why_recreated_path_text() {
    check(
        "why-recreated-path.txt",
        run(
            "recreated-path",
            QueryKind::Why,
            "/tmp/vUgefal",
            Format::Text,
        ),
    );
}

#[test]
fn why_recreated_path_json() {
    check(
        "why-recreated-path.json",
        run(
            "recreated-path",
            QueryKind::Why,
            "/tmp/vUgefal",
            Format::Json,
        ),
    );
}

/// What a GraphML document declared and used, gathered by a real parser.
struct Parsed {
    /// Key id -> the element it is declared `for`.
    keys: std::collections::BTreeMap<String, String>,
    /// Every `<data key=...>` seen, with the element enclosing it.
    data: Vec<(String, String)>,
    graphs: usize,
}

/// A malformed document that matches a malformed golden file passes forever,
/// so well-formedness is asserted by a parser rather than by comparison. This
/// also checks what a well-formed document can still get wrong: one
/// `<graphml>` root, every `<key>` before the first `<graph>`, unique key ids,
/// unique node and edge ids, every datum's key declared for the element that
/// encloses it, and every edge endpoint resolving to a node of its own graph.
fn parse_graphml(xml: &str) -> Result<Parsed, String> {
    use quick_xml::events::{BytesStart, Event};
    use quick_xml::reader::Reader;
    use std::collections::{BTreeMap, BTreeSet};

    let mut reader = Reader::from_str(xml);
    // `check_comments` is OFF by default, so the default reader is not a
    // well-formedness gate. Turn every check on, or this accepts documents a
    // stricter parser rejects.
    reader.config_mut().enable_all_checks(true);

    let mut p = Parsed {
        keys: Default::default(),
        data: Vec::new(),
        graphs: 0,
    };
    let mut stack: Vec<String> = Vec::new();
    let mut roots = 0;
    let mut seen_graph = false;
    let mut ids: BTreeSet<String> = BTreeSet::new();
    // The current graph's node ids and its edges' (source, target).
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    let mut edges: Vec<(String, String)> = Vec::new();

    // Handles one opening tag, whether or not it is self-closing.
    let mut open = |e: &BytesStart,
                    stack: &[String],
                    p: &mut Parsed,
                    nodes: &mut BTreeSet<String>,
                    edges: &mut Vec<(String, String)>|
     -> Result<String, String> {
        let name = e.name().as_ref().to_owned();
        // A malformed or duplicated attribute is not well-formed XML, so an
        // attribute error is an error here and is never skipped.
        let mut attrs: BTreeMap<String, String> = BTreeMap::new();
        for a in e.attributes() {
            let a = a.map_err(|err| format!("bad attribute on <{name}>: {err}"))?;
            let v = a
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|err| format!("bad attribute value on <{name}>: {err}"))?;
            attrs.insert(a.key.as_ref().to_owned(), v.into_owned());
        }
        let attr = |k: &str| attrs.get(k).cloned();
        match name.as_str() {
            "graphml" => {
                if !stack.is_empty() {
                    return Err("graphml is not the root".into());
                }
                roots += 1;
            }
            "key" => {
                if seen_graph {
                    return Err("a <key> follows the first <graph>".into());
                }
                let id = attr("id").ok_or("key without id")?;
                let scope = attr("for").ok_or("key without for")?;
                if p.keys.insert(id.clone(), scope).is_some() {
                    return Err(format!("key id {id} declared twice"));
                }
            }
            "graph" => {
                seen_graph = true;
                p.graphs += 1;
                nodes.clear();
                edges.clear();
            }
            "node" | "edge" => {
                let id = attr("id").ok_or_else(|| format!("{name} without id"))?;
                if !ids.insert(id.clone()) {
                    return Err(format!("duplicate id {id}"));
                }
                if name == "node" {
                    nodes.insert(id);
                } else {
                    let s = attr("source").ok_or("edge without source")?;
                    let t = attr("target").ok_or("edge without target")?;
                    edges.push((s, t));
                }
            }
            "data" => {
                let key = attr("key").ok_or("data without key")?;
                let parent = stack.last().cloned().unwrap_or_default();
                let scope = p
                    .keys
                    .get(&key)
                    .ok_or_else(|| format!("data key {key} is never declared"))?;
                if *scope != parent {
                    return Err(format!(
                        "key {key} is declared for {scope} but used inside <{parent}>"
                    ));
                }
                p.data.push((key, parent));
            }
            _ => {}
        }
        Ok(name)
    };

    loop {
        let ev = reader.read_event().map_err(|e| {
            format!(
                "not well-formed XML at position {}: {e}",
                reader.error_position()
            )
        })?;
        match ev {
            Event::Eof => break,
            Event::Start(e) => {
                let name = open(&e, &stack, &mut p, &mut nodes, &mut edges)?;
                stack.push(name);
            }
            Event::Empty(e) => {
                let name = open(&e, &stack, &mut p, &mut nodes, &mut edges)?;
                if name == "graph" {
                    // An empty graph has no edges to resolve.
                    edges.clear();
                }
            }
            Event::End(_) => {
                let closed = stack.pop();
                if closed.as_deref() == Some("graph") {
                    for (s, t) in &edges {
                        for end in [s, t] {
                            if !nodes.contains(end) {
                                return Err(format!(
                                    "edge endpoint {end} is not a node of its graph"
                                ));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // The reader does not report elements still open at end of input.
    if !stack.is_empty() {
        return Err(format!("unclosed elements at end of input: {stack:?}"));
    }
    if roots != 1 {
        return Err(format!("expected one <graphml> root, found {roots}"));
    }
    Ok(p)
}

fn assert_well_formed(xml: &str) -> Parsed {
    parse_graphml(xml).unwrap_or_else(|e| panic!("{e}"))
}

fn path_graphml(fixture: &str, from: &str, to: &str) -> String {
    let (out, _) =
        aetia_cli::run_path_query(&snapshot(fixture), from, to, "0", Format::Graphml, false)
            .unwrap();
    out
}

#[test]
fn the_harness_rejects_what_it_should() {
    // A parser that accepts malformed input silently is worse than none, so
    // the gate is shown to fail on each way a document can be broken, and for
    // the right reason: the error has to name the defect, not merely exist.
    let ok = "<graphml><key id=\"d_a\" for=\"node\"/><graph id=\"g0\" edgedefault=\"directed\"><node id=\"n0\"><data key=\"d_a\">x</data></node><node id=\"n1\"/><edge id=\"e0\" source=\"n0\" target=\"n1\"/></graph></graphml>";
    assert_well_formed(ok);
    let k = "<key id=\"d_a\" for=\"node\"/>";
    let broken: [(String, &str); 13] = [
        ("<graphml><graph></graphml></graph>".into(), "not well-formed"),
        ("<graphml><graph>".into(), "unclosed elements"),
        // a comment containing `--`, which only check_comments catches
        ("<graphml><!-- a -- b --></graphml>".into(), "not well-formed"),
        (format!("<graphml><graph/>{k}</graphml>"), "follows the first"),
        (
            "<graphml><key id=\"d_a\" for=\"node\"/><key id=\"d_a\" for=\"edge\"/></graphml>".into(),
            "declared twice",
        ),
        ("<graphml/><graphml/>".into(), "expected one <graphml> root"),
        // a duplicated attribute is not well-formed, on any element
        (
            format!("<graphml>{k}<graph><node id=\"n0\" id=\"n1\"/></graph></graphml>"),
            "bad attribute on <node>",
        ),
        (
            format!("<graphml>{k}<graph><node id=\"n0\"/><node id=\"n1\"/><edge id=\"e0\" source=\"n0\" source=\"n1\" target=\"n1\"/></graph></graphml>"),
            "bad attribute on <edge>",
        ),
        // declared, but for the wrong element
        (
            format!("<graphml>{k}<graph><node id=\"n0\"/><node id=\"n1\"/><edge id=\"e0\" source=\"n0\" target=\"n1\"><data key=\"d_a\">x</data></edge></graph></graphml>"),
            "declared for node but used inside <edge>",
        ),
        (
            "<graphml><graph><node id=\"n0\"><data key=\"d_zz\">x</data></node></graph></graphml>".into(),
            "never declared",
        ),
        // an edge to a node that does not exist
        (
            format!("<graphml>{k}<graph><node id=\"n0\"/><edge id=\"e0\" source=\"n0\" target=\"n9\"/></graph></graphml>"),
            "endpoint n9",
        ),
        // Scoped per graph: an endpoint declared only in an earlier graph does
        // not satisfy an edge in a later one. (The reverse order cannot catch
        // document-wide pooling, because the first graph is resolved before the
        // second is read.)
        (
            format!("<graphml>{k}<graph id=\"g0\"><node id=\"g0_n0\"/></graph><graph id=\"g1\"><node id=\"g1_n0\"/><edge id=\"g1_e0\" source=\"g1_n0\" target=\"g0_n0\"/></graph></graphml>"),
            "endpoint g0_n0",
        ),
        (
            format!("<graphml>{k}<graph><node id=\"n0\"/><node id=\"n0\"/></graph></graphml>"),
            "duplicate id n0",
        ),
    ];
    for (doc, want) in &broken {
        match parse_graphml(doc) {
            Ok(_) => panic!("accepted: {doc}"),
            Err(e) => assert!(
                e.contains(want),
                "rejected for the wrong reason ({e}): {doc}"
            ),
        }
    }
}

#[test]
fn why_wget_drop_graphml() {
    let out = run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Graphml);
    assert_well_formed(&out);
    check("why-wget-drop.graphml", out);
}

#[test]
fn why_severed_frontier_graphml() {
    let out = run(
        "severed-frontier",
        QueryKind::Why,
        "/tmp/payload",
        Format::Graphml,
    );
    assert_well_formed(&out);
    check("why-severed-frontier.graphml", out);
}

/// The end-to-end check that `path --format graphml` works: `run` drives
/// closure queries only, so a path answer goes through `run_path_query`.
#[test]
fn path_wget_drop_graphml() {
    let out = path_graphml("wget-drop", "pid:4721", "/tmp/vUgefal");
    let p = assert_well_formed(&out);
    // A path document declares and uses its own keys.
    for key in ["d_on_route", "d_to_selector", "d_after", "d_edge_kind"] {
        assert!(p.keys.contains_key(key), "{key} not declared");
    }
    check("path-wget-drop.graphml", out);
}

/// The graph-level target is a node reference, so its value must be the id of
/// a `<node>` that exists in the SAME graph, not merely a non-empty string.
fn assert_target_resolves(xml: &str) {
    for graph in xml.split("<graph ").skip(1) {
        let graph = graph.split("</graph>").next().unwrap();
        let Some(rest) = graph.split("<data key=\"d_target_node\">").nth(1) else {
            continue;
        };
        let value = rest.split("</data>").next().unwrap();
        assert!(
            graph.contains(&format!("<node id=\"{value}\">")),
            "d_target_node {value:?} is not a node of its own graph"
        );
    }
}

#[test]
fn the_target_datum_is_the_id_of_a_node_in_the_same_graph() {
    let docs = [
        run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Graphml),
        run(
            "severed-frontier",
            QueryKind::Why,
            "/tmp/payload",
            Format::Graphml,
        ),
        path_graphml("wget-drop", "pid:4721", "/tmp/vUgefal"),
    ];
    for xml in &docs {
        assert!(xml.contains("<data key=\"d_target_node\">g0_n"), "{xml}");
        assert_target_resolves(xml);
    }
}

#[test]
fn an_unreachable_path_is_a_well_formed_document() {
    // A negative answer is still an answer. Provenance edges run from cause
    // to effect, so nothing leads from the dropped file back to the process.
    let out = path_graphml("wget-drop", "/tmp/vUgefal", "pid:4721");
    assert_well_formed(&out);
    // No route: an empty graph that still says what was asked and that the
    // search was exhaustive, and names no target.
    assert!(!out.contains("<node") && !out.contains("<edge"), "{out}");
    assert!(!out.contains("d_target_node\">"), "{out}");
    assert!(
        out.contains("<data key=\"d_complete\">true</data>"),
        "{out}"
    );
}

#[test]
fn graphml_is_byte_stable_across_runs() {
    let a = run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Graphml);
    let b = run("wget-drop", QueryKind::Why, "/tmp/vUgefal", Format::Graphml);
    assert_eq!(
        a, b,
        "an interface may not differ between two runs of one answer"
    );
    let a = path_graphml("wget-drop", "pid:4721", "/tmp/vUgefal");
    let b = path_graphml("wget-drop", "pid:4721", "/tmp/vUgefal");
    assert_eq!(a, b);
}

#[test]
fn the_other_formats_did_not_move() {
    // The existing renderers are untouched by this work, and the existing
    // golden files are the evidence.
    for (name, format) in [
        ("txt", Format::Text),
        ("json", Format::Json),
        ("dot", Format::Dot),
    ] {
        let out = run("wget-drop", QueryKind::Why, "/tmp/vUgefal", format);
        check(&format!("why-wget-drop.{name}"), out);
    }
}
