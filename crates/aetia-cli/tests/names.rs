//! The names of a file, in an answer's text, DOT and JSON, and in `inspect`.

use std::path::PathBuf;

use aetia_cli::cli::BudgetArgs;
use aetia_cli::cli::InspectFormat;
use aetia_cli::inspect::inspect;
use aetia_cli::{run_closure_query, Format, QueryKind};
use aetia_graph::GraphBuilder;
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeKind, Timestamp};
use serde_json::{json, Value};

/// Process 1 writes a file of one name, one of two and one of four, and ends
/// each at the time its last name was seen.
fn snapshot() -> PathBuf {
    static FILE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let mut b = GraphBuilder::new("test", "0.1.0");
        let mut process = EntityRef::new(EntityId(1), NodeKind::Process);
        process.attrs.pid = Some(1);
        let seen = [
            (11, "/one", 10),
            (12, "/two.tmp", 10),
            (12, "/two", 20),
            (13, "/a", 10),
            (13, "/b", 20),
            (13, "/c", 30),
            (13, "/d", 40),
        ];
        for (id, name, ts) in seen {
            let mut file = EntityRef::new(EntityId(id), NodeKind::File);
            file.attrs.path = Some(name.into());
            b.push(Event {
                ts: Timestamp(ts),
                kind: EdgeKind::Write,
                src: process.clone(),
                dst: file,
                source_offset: ts as u64,
            });
        }
        let p = std::env::temp_dir().join(format!("aetia-names-{}.aetia", std::process::id()));
        b.freeze(Fidelity::unqualified())
            .write_snapshot(&p)
            .expect("write");
        p
    })
    .clone()
}

fn ask(selector: &str, at: Option<&str>, format: Format) -> String {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    let (kind, file) = (QueryKind::Why, &snapshot());
    run_closure_query(
        file, kind, selector, None, None, at, budgets, format, false, false, false,
    )
    .expect("query")
    .0
}

fn names(selector: &str, at: Option<&str>) -> Value {
    let v: Value = serde_json::from_str(&ask(selector, at, Format::Json)).expect("json");
    let nodes = v["results"][0]["nodes"].as_array().expect("nodes").clone();
    let file = nodes.iter().find(|n| n["kind"] == "File").expect("a file");
    file["names"].clone()
}

fn at(ns: u32) -> String {
    format!("1970-01-01T00:00:00.{ns:09}Z")
}

#[test]
fn a_line_names_the_first_and_the_last_name() {
    for (selector, want) in [
        ("path:/one", "File /one"),
        ("path:/two", "File /two.tmp (also /two)"),
        ("path:/two.tmp", "File /two.tmp (also /two)"),
        ("path:/b", "File /a (also /d and 2 more)"),
    ] {
        for format in [Format::Text, Format::Dot] {
            let out = ask(selector, None, format);
            assert!(out.contains(want), "{selector}: {out}");
            assert_eq!(out.contains("(also"), want.contains("(also"), "{out}");
        }
    }
}

#[test]
fn the_json_lists_every_name_and_the_time_it_was_first_seen() {
    let name = |path: &str, ts| json!({ "path": path, "ts": at(ts) });
    assert_eq!(names("path:/one", None), json!([]));
    assert_eq!(
        names("path:/two", None),
        json!([name("/two.tmp", 10), name("/two", 20)])
    );
}

/// An answer that ends at a time says nothing of what came after it.
#[test]
fn an_answer_about_an_earlier_time_leaves_later_names_out() {
    let when = at(20);
    let out = ask("path:/a", Some(&when), Format::Text);
    assert!(out.contains("File /a (also /b)"), "{out}");
    assert_eq!(names("path:/a", Some(&when)).as_array().unwrap().len(), 2);
}

#[test]
fn inspect_counts_the_other_names() {
    let text = inspect(&snapshot(), false, InspectFormat::Text).expect("text");
    assert!(
        text.contains("file names: 4 besides the first, of 2 files\n"),
        "{text}"
    );
    let doc = inspect(&snapshot(), false, InspectFormat::Json).expect("json");
    let v: Value = serde_json::from_str(&doc).expect("json");
    assert_eq!(v["file_names"], json!({ "files": 2, "later_names": 4 }));
    assert_eq!(v["schema_version"], 10);
}
