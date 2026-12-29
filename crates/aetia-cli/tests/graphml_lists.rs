//! The lists of a node, its names and its programs, in GraphML: the same as in
//! the query JSON, for every kind of answer.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aetia_cli::cli::BudgetArgs;
use aetia_cli::{run_closure_query, run_path_query, Format, QueryKind};
use aetia_graph::GraphBuilder;
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeKind, Timestamp};
use serde_json::{json, Value};

/// A name a list with a plain separator could not hold, with characters XML 1.0
/// cannot.
const ODD: &str = "/tmp/a;b \"c\" <d> & \n\u{1}\u{fffe}\u{ffff}e\\";

/// Process 1 runs two programs and writes a file, which is renamed twice.
/// Process 2 runs one program and reads the file.
fn snapshot(test: &str) -> PathBuf {
    let file = |id, path: &str| {
        let mut f = EntityRef::new(EntityId(id), NodeKind::File);
        f.attrs.path = Some(path.into());
        f
    };
    let process = |pid: u32| {
        let mut p = EntityRef::new(EntityId(pid.into()), NodeKind::Process);
        p.attrs.pid = Some(pid);
        p
    };
    let mut b = GraphBuilder::new("test", "0.1.0");
    for (ts, kind, src, dst) in [
        (1, EdgeKind::Exec, file(10, "/bin/sh"), process(1)),
        (2, EdgeKind::Write, process(1), file(20, "/tmp/new")),
        (3, EdgeKind::Rename, process(1), file(20, ODD)),
        (4, EdgeKind::Exec, file(11, "/bin/mv"), process(1)),
        (5, EdgeKind::Rename, process(1), file(20, "/tmp/last")),
        (6, EdgeKind::Exec, file(12, "/bin/cat"), process(2)),
        (7, EdgeKind::Read, file(20, "/tmp/last"), process(2)),
        (8, EdgeKind::Write, process(2), file(21, "/tmp/copy")),
    ] {
        b.push(Event {
            ts: Timestamp(ts),
            kind,
            src,
            dst,
            source_offset: ts as u64,
        });
    }
    let p = std::env::temp_dir().join(format!("aetia-lists-{test}-{}.aetia", std::process::id()));
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&p)
        .expect("write");
    p
}

fn closure(p: &Path, kind: QueryKind, selector: &str, at: Option<&str>, format: Format) -> String {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    run_closure_query(
        p, kind, selector, None, None, at, budgets, format, false, false, false,
    )
    .expect("query")
    .0
}

/// The two lists of each node, where a list is not empty.
type Lists = BTreeMap<(String, &'static str), Value>;

fn in_json(doc: &str) -> Lists {
    let v: Value = serde_json::from_str(doc).expect("json");
    let mut found = Lists::new();
    for n in v["results"][0]["nodes"].as_array().expect("nodes") {
        for key in ["names", "programs"] {
            if n[key] != json!([]) {
                found.insert((n["id"].to_string(), key), n[key].clone());
            }
        }
    }
    found
}

fn in_graphml(doc: &str) -> Lists {
    let mut found = Lists::new();
    for node in doc.split("<node id=\"g0_n").skip(1) {
        let (id, rest) = node.split_once('"').expect("an id");
        let body = rest.split("</node>").next().expect("a node");
        for key in ["names", "programs"] {
            let open = format!("<data key=\"d_{key}\">");
            if let Some((_, value)) = body.split_once(&open) {
                let value = value.split("</data>").next().expect("closed");
                let text = quick_xml::escape::unescape(value).expect("text");
                let list = serde_json::from_str(&text).expect("a list");
                found.insert((id.to_string(), key), list);
            }
        }
    }
    found
}

#[test]
fn every_answer_lists_what_the_json_lists() {
    let p = snapshot("same");
    let last = "path:/tmp/copy";
    // Two programs and one, and a file of three names.
    let whole = [1, 2, 3];
    for (kind, selector, at, want) in [
        (QueryKind::Why, last, None, &whole[..]),
        (QueryKind::Ancestors, last, None, &whole),
        (QueryKind::Impact, "pid:1", Some("0"), &whole),
        (QueryKind::Descendants, "pid:1", Some("0"), &whole),
        // The second program and the third name came after it.
        (QueryKind::Why, "path:/tmp/new", Some("3"), &[1, 2]),
    ] {
        let of = |format| closure(&p, kind, selector, at, format);
        let (json, graphml) = (in_json(&of(Format::Json)), in_graphml(&of(Format::Graphml)));
        let mut lengths: Vec<_> = json.values().map(|l| l.as_array().unwrap().len()).collect();
        lengths.sort_unstable();
        assert_eq!(lengths, want, "{selector} at {at:?}");
        assert_eq!(graphml, json, "{selector} at {at:?}");
    }
    let of = |format| {
        run_path_query(&p, "pid:1", last, None, "0", format, false, false)
            .expect("path")
            .0
    };
    let json = in_json(&of(Format::Json));
    assert_eq!(json.len(), 3);
    assert_eq!(in_graphml(&of(Format::Graphml)), json);
}

/// JSON has an escape for what XML cannot hold, so nothing is replaced in a
/// list, where the same character in `path` is.
#[test]
fn a_list_holds_a_name_xml_cannot() {
    let p = snapshot("odd");
    let out = closure(&p, QueryKind::Why, "path:/tmp/new", None, Format::Graphml);
    let lists = in_graphml(&out);
    let names = lists.iter().find(|(k, _)| k.1 == "names").expect("names").1;
    assert_eq!(names[1]["path"], ODD);
    assert!(out.contains("<data key=\"d_unrepresentable_chars\">0</data>"));
}
