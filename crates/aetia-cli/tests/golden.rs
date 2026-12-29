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
        None,
        BudgetArgs {
            max_nodes: None,
            max_edges: None,
            max_depth: None,
        },
        format,
        false,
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
    /// Key id -> the `attr.type` it declares, for the keys that declare one.
    /// GraphML makes the attribute optional, and a key without it promises
    /// nothing about the data under it.
    types: std::collections::BTreeMap<String, String>,
    /// Every `<data key=...>` seen, with the element enclosing it.
    data: Vec<(String, String)>,
    graphs: usize,
}

/// One `<graph>` still open: its own node ids, and its own edges' endpoints.
/// GraphML permits a `<graph>` nested inside a `<node>`, so more than one can
/// be open at once and each resolves its edges against its own nodes. One
/// shared set would be emptied by the nested graph and take the enclosing
/// graph's pending edges with it, skipping that graph's endpoint check
/// altogether.
#[derive(Default)]
struct Frame {
    nodes: std::collections::BTreeSet<String>,
    edges: Vec<(String, String)>,
}

/// The six types GraphML permits a `<key>` to declare.
const ATTR_TYPES: [&str; 6] = ["boolean", "int", "long", "float", "double", "string"];

/// Checks one datum's text against its key's declared `attr.type`. A declared
/// type is a promise to every consumer that reads the document typed, and a
/// golden file holding the same wrong text matches forever, so the promise is
/// checked rather than taken. A key declaring no type promises nothing and is
/// not checked.
fn check_datum(
    types: &std::collections::BTreeMap<String, String>,
    key: &str,
    text: &str,
) -> Result<(), String> {
    let Some(ty) = types.get(key) else {
        return Ok(());
    };
    // GraphML's `int` is 32-bit and its `long` 64-bit, so the narrower one is
    // checked against the narrower range: a value needing 64 bits under an
    // `int` key is a defect that a `long` check waves through.
    let ok = match ty.as_str() {
        "boolean" => matches!(text, "true" | "false" | "0" | "1"),
        "int" => text.parse::<i32>().is_ok(),
        "long" => text.parse::<i64>().is_ok(),
        "float" => text.parse::<f32>().is_ok(),
        "double" => text.parse::<f64>().is_ok(),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "data key {key} holds {text:?}, which does not match attr.type {ty:?}"
        ))
    }
}

/// A malformed document that matches a malformed golden file passes forever,
/// so well-formedness is asserted by a parser rather than by comparison. This
/// also checks what a well-formed document can still get wrong: one
/// `<graphml>` root, every `<key>` before the first `<graph>`, unique key ids,
/// unique node and edge ids, every datum's key declared for the element that
/// encloses it, every datum's text matching the `attr.type` its key declares,
/// and every edge endpoint resolving to a node of the graph that holds the
/// edge rather than of any graph nested inside it.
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
        types: Default::default(),
        data: Vec::new(),
        graphs: 0,
    };
    let mut stack: Vec<String> = Vec::new();
    let mut roots = 0;
    let mut seen_graph = false;
    let mut ids: BTreeSet<String> = BTreeSet::new();
    // One frame per `<graph>` still open, innermost last.
    let mut frames: Vec<Frame> = Vec::new();
    // The `<data>` still open, as (key id, the text read so far).
    let mut datum: Option<(String, String)> = None;

    // Handles one opening tag, whether or not it is self-closing.
    let mut open = |e: &BytesStart,
                    stack: &[String],
                    p: &mut Parsed,
                    frames: &mut Vec<Frame>,
                    datum: &mut Option<(String, String)>|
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
                if let Some(ty) = attr("attr.type") {
                    if !ATTR_TYPES.contains(&ty.as_str()) {
                        return Err(format!("key {id} declares an unknown attr.type {ty:?}"));
                    }
                    p.types.insert(id, ty);
                }
            }
            "graph" => {
                seen_graph = true;
                p.graphs += 1;
                frames.push(Frame::default());
            }
            "node" | "edge" => {
                let id = attr("id").ok_or_else(|| format!("{name} without id"))?;
                if !ids.insert(id.clone()) {
                    return Err(format!("duplicate id {id}"));
                }
                let frame = frames
                    .last_mut()
                    .ok_or_else(|| format!("<{name}> outside any <graph>"))?;
                if name == "node" {
                    frame.nodes.insert(id);
                } else {
                    let s = attr("source").ok_or("edge without source")?;
                    let t = attr("target").ok_or("edge without target")?;
                    frame.edges.push((s, t));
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
                p.data.push((key.clone(), parent));
                *datum = Some((key, String::new()));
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
                let name = open(&e, &stack, &mut p, &mut frames, &mut datum)?;
                stack.push(name);
            }
            Event::Empty(e) => {
                let name = open(&e, &stack, &mut p, &mut frames, &mut datum)?;
                if name == "graph" {
                    // A self-closing graph holds no nodes and no edges.
                    frames.pop();
                }
                if let Some((key, text)) = datum.take() {
                    // `<data key="k"/>` carries the empty string, which is a
                    // value for a `string` key and not one for any other.
                    check_datum(&p.types, &key, &text)?;
                }
            }
            Event::Text(e) => {
                if let Some((_, text)) = datum.as_mut() {
                    let raw = e.into_inner();
                    let unescaped = quick_xml::escape::unescape(&raw)
                        .map_err(|err| format!("bad text in <data>: {err}"))?;
                    text.push_str(&unescaped);
                }
            }
            Event::CData(e) => {
                if let Some((_, text)) = datum.as_mut() {
                    text.push_str(&e.into_inner());
                }
            }
            Event::End(_) => match stack.pop().as_deref() {
                Some("data") => {
                    if let Some((key, text)) = datum.take() {
                        check_datum(&p.types, &key, &text)?;
                    }
                }
                Some("graph") => {
                    let frame = frames.pop().ok_or("</graph> with no graph open")?;
                    for (s, t) in &frame.edges {
                        for end in [s, t] {
                            if !frame.nodes.contains(end) {
                                return Err(format!(
                                    "edge endpoint {end} is not a node of its graph"
                                ));
                            }
                        }
                    }
                }
                _ => {}
            },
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
    let (out, _) = aetia_cli::run_path_query(
        &snapshot(fixture),
        from,
        to,
        None,
        "0",
        Format::Graphml,
        false,
        false,
    )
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
    // GraphML permits a <graph> inside a <node>. The gate scopes its endpoint
    // check per graph; it does not forbid the nesting, so a consistent nested
    // document is accepted and both graphs are counted.
    let nested = "<graphml><key id=\"d_n\" for=\"node\" attr.name=\"n\" attr.type=\"long\"/><graph id=\"g0\"><node id=\"n0\"><data key=\"d_n\">7</data><graph id=\"g1\"><node id=\"n1\"/><node id=\"n2\"/><edge id=\"e1\" source=\"n1\" target=\"n2\"/></graph></node><node id=\"n3\"/><edge id=\"e0\" source=\"n0\" target=\"n3\"/></graph></graphml>";
    assert_eq!(assert_well_formed(nested).graphs, 2);
    let k = "<key id=\"d_a\" for=\"node\"/>";
    // A key that declares a type, which every key the renderer emits does.
    let kt = "<key id=\"d_n\" for=\"node\" attr.name=\"n\" attr.type=\"long\"/>";
    let broken: [(String, &str); 20] = [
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
        // A type GraphML does not define is a defect in the declaration itself,
        // caught before any datum is read against it.
        (
            "<graphml><key id=\"d_n\" for=\"node\" attr.type=\"longg\"/></graphml>".into(),
            "unknown attr.type",
        ),
        // A declared type is a promise about the text under it. A golden file
        // holding the same wrong text would match forever, so each of these is
        // caught by the parser and not by comparison.
        (
            format!("<graphml>{kt}<graph><node id=\"n0\"><data key=\"d_n\">x</data></node></graph></graphml>"),
            "does not match attr.type \"long\"",
        ),
        (
            format!("<graphml>{kt}<graph><node id=\"n0\"><data key=\"d_n\"/></node></graph></graphml>"),
            "holds \"\"",
        ),
        (
            "<graphml><key id=\"d_b\" for=\"node\" attr.type=\"boolean\"/><graph><node id=\"n0\"><data key=\"d_b\">maybe</data></node></graph></graphml>".into(),
            "does not match attr.type \"boolean\"",
        ),
        // `int` is 32-bit in GraphML and `long` is 64-bit, so a value needing
        // 64 bits under an `int` key is caught rather than parsed as a long.
        (
            "<graphml><key id=\"d_i\" for=\"node\" attr.type=\"int\"/><graph><node id=\"n0\"><data key=\"d_i\">2147483648</data></node></graph></graphml>".into(),
            "does not match attr.type \"int\"",
        ),
        // A <graph> nested inside a <node> must not take the enclosing graph's
        // pending edges with it: here the dangling endpoint is declared before
        // the nested graph opens, and the enclosing graph's check still runs.
        (
            format!("<graphml>{k}<graph id=\"g0\"><node id=\"n0\"/><edge id=\"e0\" source=\"n0\" target=\"n9\"/><node id=\"n1\"><graph id=\"g1\"><node id=\"g1_n0\"/></graph></node></graph></graphml>"),
            "endpoint n9",
        ),
        // Nor may a nested graph's node satisfy an edge of the graph around it.
        (
            format!("<graphml>{k}<graph id=\"g0\"><node id=\"n0\"/><node id=\"n1\"><graph id=\"g1\"><node id=\"n9\"/></graph></node><edge id=\"e0\" source=\"n0\" target=\"n9\"/></graph></graphml>"),
            "endpoint n9",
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

/// A node attribute declared one type in GraphML and held as another by the
/// model, caught by rendering one answer both ways.
///
/// `check_datum` already reads each datum against the `attr.type` its key
/// declares, which is internal consistency: a key declaring `string` where the
/// model holds a number satisfies it, because every number is also a string.
/// `limitations.md` recorded that gap -- "what the gate still does not check is
/// the declarations themselves" -- and it could not be closed while `gid` was
/// declared in GraphML and absent from the JSON, because the cross-check would
/// have tripped on a key with nothing to compare. The query document gained
/// `gid` at `schema_version` 5, so the two documents now carry the same typed
/// attributes and each can witness the other.
///
/// Measured before it was written: the declarations and the JSON agree today
/// for every shared field, on the committed fixtures and on a real E3 answer.
/// This is a regression guard, not a repair.
///
/// The numbers are chosen for the other half of a declaration, its width: any
/// that fits in 32 bits satisfies `int` and `long` alike.
///
/// The graph is built here with EVERY typed attribute populated, because the
/// committed fixtures leave six of them null in every document -- `gid`,
/// `local_addr`, `local_port`, `ppid`, `uid` and `username` -- and a null
/// witnesses no type. The test asserts that each one was witnessed, so a
/// fixture that stopped populating a field would fail here rather than quietly
/// reduce what is checked.
#[test]
fn every_graphml_node_declaration_agrees_with_the_model() {
    use aetia_model::{EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeKind, Timestamp};

    let mut src = EntityRef::new(EntityId(1), NodeKind::Process);
    // Each above 2^31 - 1, which a key declared `int` cannot hold.
    src.attrs.pid = Some(4_000_000_001);
    src.attrs.ppid = Some(4_000_000_002);
    src.attrs.uid = Some(4_000_000_003);
    src.attrs.gid = Some(4_000_000_004);
    src.attrs.cmdline = Some("/bin/sh -c id".to_string());
    src.attrs.exe_path = Some("/bin/sh".to_string());
    src.attrs.username = Some("operator".to_string());
    src.attrs.path = Some("/proc/4321".to_string());
    src.attrs.local_addr = Some("10.0.0.1".to_string());
    src.attrs.local_port = Some(1025);
    src.attrs.remote_addr = Some("10.0.0.2".to_string());
    src.attrs.remote_port = Some(443);

    let mut b = aetia_graph::GraphBuilder::new("test", "0.1.0");
    b.push(Event {
        ts: Timestamp(1),
        kind: EdgeKind::Write,
        src: src.clone(),
        dst: {
            let mut d = EntityRef::new(EntityId(2), NodeKind::File);
            d.attrs.path = Some("/tmp/out".to_string());
            d
        },
        source_offset: 1,
    });
    let dir = std::env::temp_dir().join(format!("aetia-decl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("decl.aetia");
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("snapshot");

    let render = |format| {
        let (out, _) = run_closure_query(
            &path,
            QueryKind::Why,
            "path:/tmp/out",
            None,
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
            false,
        )
        .expect("query");
        out
    };

    let parsed = assert_well_formed(&render(Format::Graphml));
    let doc: serde_json::Value = serde_json::from_str(&render(Format::Json)).expect("json");

    // Key id -> declared type, for the keys declared on nodes, with the `d_`
    // the renderer prefixes every id with stripped off: what is left is the
    // `attr.name`, which is the name the JSON document uses. A key whose
    // stripped id names no JSON field is skipped below rather than guessed at,
    // which is how the node-only labels (`is_root`, `on_route`) stay out.
    let declared: Vec<(String, String)> = parsed
        .keys
        .iter()
        .filter(|(_, for_)| *for_ == "node")
        .filter_map(|(id, _)| {
            let name = id.strip_prefix("d_")?.to_string();
            parsed.types.get(id).map(|t| (name, t.clone()))
        })
        .collect();
    assert!(!declared.is_empty(), "no node keys declared a type");

    let mut witnessed: Vec<&str> = Vec::new();
    for node in doc["results"][0]["nodes"].as_array().expect("nodes") {
        let obj = node.as_object().expect("node object");
        for (id, ty) in &declared {
            let Some(v) = obj.get(id.as_str()) else {
                continue;
            };
            if v.is_null() {
                continue;
            }
            let agrees = match ty.as_str() {
                "boolean" => v.is_boolean(),
                "int" | "long" => v.is_number(),
                "float" | "double" => v.is_number(),
                // A list is given as its JSON text.
                "string" => v.is_string() || v.is_array(),
                _ => true,
            };
            assert!(
                agrees,
                "GraphML declares {id} as {ty}, the model holds {v}: one of the two is wrong"
            );
            witnessed.push(id.as_str());
        }
    }

    // Every typed attribute both documents carry must have been witnessed with
    // a real value, or this test is checking less than it appears to.
    for want in [
        "pid",
        "ppid",
        "uid",
        "gid",
        "cmdline",
        "exe_path",
        "username",
        "path",
        "local_addr",
        "local_port",
        "remote_addr",
        "remote_port",
    ] {
        assert!(
            witnessed.contains(&want),
            "{want} was never witnessed with a non-null value; witnessed: {witnessed:?}"
        );
    }
}
