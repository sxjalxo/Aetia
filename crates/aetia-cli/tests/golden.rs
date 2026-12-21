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
/// also checks the structure a well-formed document can still get wrong: one
/// `<graphml>` root, every `<key>` before the first `<graph>`, and unique key
/// ids.
fn parse_graphml(xml: &str) -> Result<Parsed, String> {
    use quick_xml::events::{BytesStart, Event};
    use quick_xml::reader::Reader;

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

    // Handles one opening tag, whether or not it is self-closing.
    let mut open = |e: &BytesStart, stack: &[String], p: &mut Parsed| -> Result<String, String> {
        let name = e.name().as_ref().to_owned();
        let attr = |k: &str| -> Option<String> {
            e.attributes().flatten().find_map(|a| {
                (a.key.as_ref() == k).then(|| {
                    a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .unwrap()
                        .into_owned()
                })
            })
        };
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
            }
            "data" => {
                let key = attr("key").ok_or("data without key")?;
                p.data
                    .push((key, stack.last().cloned().unwrap_or_default()));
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
                let name = open(&e, &stack, &mut p)?;
                stack.push(name);
            }
            Event::Empty(e) => {
                open(&e, &stack, &mut p)?;
            }
            Event::End(_) => {
                stack.pop();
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

/// Well-formed, and every datum is declared for the element that holds it:
/// a node-scope key inside an `<edge>` is well-formed XML and a broken
/// document, and only the declared `for` can say so.
fn assert_well_formed(xml: &str) -> Parsed {
    let p = parse_graphml(xml).unwrap_or_else(|e| panic!("{e}"));
    for (key, parent) in &p.data {
        let scope = p
            .keys
            .get(key)
            .unwrap_or_else(|| panic!("data key {key} is never declared"));
        assert_eq!(
            scope, parent,
            "key {key} is declared for {scope} but used inside <{parent}>"
        );
    }
    p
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
    // the gate is shown to fail on each way a document can be broken.
    let ok = "<graphml><key id=\"d_a\" for=\"node\"/><graph><node id=\"n0\"><data key=\"d_a\">x</data></node></graph></graphml>";
    assert_well_formed(ok);
    let broken = [
        // mismatched end tag
        "<graphml><graph></graphml></graph>",
        // unclosed element
        "<graphml><graph>",
        // a comment containing `--`, which only check_comments catches
        "<graphml><!-- a -- b --></graphml>",
        // a key after the first graph
        "<graphml><graph/><key id=\"d_a\" for=\"node\"/></graphml>",
        // a duplicate key id
        "<graphml><key id=\"d_a\" for=\"node\"/><key id=\"d_a\" for=\"edge\"/></graphml>",
        // two roots
        "<graphml/><graphml/>",
    ];
    for doc in broken {
        assert!(parse_graphml(doc).is_err(), "accepted: {doc}");
    }
    // Declared, but for the wrong element.
    let wrong_scope = "<graphml><key id=\"d_a\" for=\"node\"/><graph><edge id=\"e0\"><data key=\"d_a\">x</data></edge></graph></graphml>";
    assert!(std::panic::catch_unwind(|| assert_well_formed(wrong_scope)).is_err());
    let undeclared =
        "<graphml><graph><node id=\"n0\"><data key=\"d_zz\">x</data></node></graph></graphml>";
    assert!(std::panic::catch_unwind(|| assert_well_formed(undeclared)).is_err());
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
