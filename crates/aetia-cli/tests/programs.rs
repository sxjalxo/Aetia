//! Which programs a process ran, in an answer's text, DOT and JSON.
//!
//! A process keeps the name of the first program it started. Each start is an
//! `Exec` edge, so the others are in the snapshot, and an answer lists them.

use std::path::PathBuf;

use aetia_cli::cli::BudgetArgs;
use aetia_cli::{run_closure_query, run_path_query, Format, QueryKind};
use aetia_graph::{Graph, GraphBuilder};
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeKind, Timestamp};
use serde_json::json;

fn process(pid: u32, name: &str) -> EntityRef {
    let mut p = EntityRef::new(EntityId(u128::from(pid)), NodeKind::Process);
    p.attrs.pid = Some(pid);
    p.attrs.exe_path = Some(name.to_string());
    p
}

fn file(id: u128, path: Option<&str>) -> EntityRef {
    let mut f = EntityRef::new(EntityId(1000 + id), NodeKind::File);
    f.attrs.path = path.map(str::to_string);
    f
}

/// - 1 starts one program and then reads a file.
/// - 2 starts `sh` at 10 and `atrun` at 20, and writes before, between and after.
/// - 3 starts `limits`, `env` twice from two files of one name, then `nginx`.
/// - 4 starts a program whose file has no name after `sh`.
/// - 5 starts nothing.
/// - 6 and 7 start two programs at one instant, from the same two files, in
///   opposite orders.
fn graph() -> Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");
    let mut n = 0;
    let mut push = |ts: i64, kind, src: &EntityRef, dst: &EntityRef| {
        n += 1;
        b.push(Event {
            ts: Timestamp(ts),
            kind,
            src: src.clone(),
            dst: dst.clone(),
            source_offset: n,
        });
    };
    let sh = file(1, Some("/bin/sh"));
    let one = process(1, "/bin/sh");
    push(10, EdgeKind::Exec, &sh, &one);
    push(20, EdgeKind::Read, &file(12, Some("/etc/one")), &one);
    push(30, EdgeKind::Write, &one, &file(11, Some("/out/1")));

    let two = process(2, "sh -c atrun");
    push(5, EdgeKind::Write, &two, &file(20, Some("/out/2-before")));
    push(10, EdgeKind::Exec, &sh, &two);
    push(15, EdgeKind::Write, &two, &file(21, Some("/out/2-between")));
    push(
        20,
        EdgeKind::Exec,
        &file(2, Some("/usr/libexec/atrun")),
        &two,
    );
    push(30, EdgeKind::Write, &two, &file(22, Some("/out/2-after")));

    let three = process(3, "limits");
    push(
        10,
        EdgeKind::Exec,
        &file(3, Some("/usr/bin/limits")),
        &three,
    );
    push(20, EdgeKind::Exec, &file(4, Some("/usr/bin/env")), &three);
    push(21, EdgeKind::Exec, &file(5, Some("/usr/bin/env")), &three);
    push(25, EdgeKind::Exec, &file(6, Some("/sbin/nginx")), &three);
    push(30, EdgeKind::Write, &three, &file(31, Some("/out/3")));

    let four = process(4, "/bin/sh");
    push(10, EdgeKind::Exec, &sh, &four);
    push(20, EdgeKind::Exec, &file(7, None), &four);
    push(30, EdgeKind::Write, &four, &file(41, Some("/out/4")));

    push(
        30,
        EdgeKind::Write,
        &process(5, "idle"),
        &file(51, Some("/out/5")),
    );

    let (limits, sshd) = (
        file(61, Some("/usr/bin/limits")),
        file(62, Some("/sbin/sshd")),
    );
    let (six, seven) = (process(6, "limits"), process(7, "sshd"));
    push(10, EdgeKind::Exec, &limits, &six);
    push(10, EdgeKind::Exec, &sshd, &six);
    push(10, EdgeKind::Exec, &sshd, &seven);
    push(10, EdgeKind::Exec, &limits, &seven);
    push(30, EdgeKind::Write, &six, &file(63, Some("/out/6")));
    push(30, EdgeKind::Write, &seven, &file(64, Some("/out/7")));
    b.freeze(Fidelity::unqualified())
}

fn snapshot() -> PathBuf {
    static FILE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let p = std::env::temp_dir().join(format!("aetia-programs-{}.aetia", std::process::id()));
        graph().write_snapshot(&p).expect("write");
        p
    })
    .clone()
}

fn ask(kind: QueryKind, selector: &str, at: Option<&str>, format: Format) -> String {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    run_closure_query(
        &snapshot(),
        kind,
        selector,
        None,
        None,
        at,
        budgets,
        format,
        false,
        false,
        false,
    )
    .expect("query")
    .0
}

fn why(selector: &str) -> String {
    ask(QueryKind::Why, selector, None, Format::Text)
}

/// The one line that describes process `pid`, without its indent.
fn line(out: &str, pid: u32) -> String {
    let start = format!("Process {pid} ");
    let mut found: Vec<&str> = out
        .lines()
        .map(str::trim_start)
        .filter(|l| l.starts_with(&start))
        .collect();
    found.dedup();
    assert_eq!(found.len(), 1, "{out}");
    found[0].to_string()
}

fn programs(doc: &str, pid: u32) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_str(doc).expect("json");
    let nodes = v["results"][0]["nodes"].as_array().expect("nodes").clone();
    let node = nodes.iter().find(|n| n["pid"] == pid).expect("the process");
    node["programs"].clone()
}

fn at(ns: u32) -> String {
    format!("1970-01-01T00:00:00.{ns:09}Z")
}

#[test]
fn a_process_that_ran_one_program_or_none_is_named_as_before() {
    assert_eq!(line(&why("/out/1"), 1), "Process 1 /bin/sh");
    assert_eq!(line(&why("/out/5"), 5), "Process 5 idle [root]");
}

#[test]
fn a_second_program_is_named_after_the_first() {
    assert_eq!(
        line(&why("/out/2-after"), 2),
        "Process 2 sh -c atrun, then /usr/libexec/atrun"
    );
}

#[test]
fn an_answer_names_no_program_that_was_started_after_its_time() {
    assert_eq!(line(&why("/out/2-between"), 2), "Process 2 sh -c atrun");
    let doc = ask(QueryKind::Why, "/out/2-between", None, Format::Json);
    assert_eq!(
        programs(&doc, 2),
        json!([{ "path": "/bin/sh", "ts": at(10) }])
    );
    // The time a program is started at is inside the answer.
    let on_time = ask(QueryKind::Why, "pid:2", Some("20"), Format::Text);
    assert!(line(&on_time, 2).contains(", then /usr/libexec/atrun"));
    let too_early = ask(QueryKind::Why, "pid:2", Some("19"), Format::Text);
    assert!(!too_early.contains(", then"), "{too_early}");
}

#[test]
fn an_answer_from_before_any_program_lists_none() {
    let doc = ask(QueryKind::Why, "/out/2-before", None, Format::Json);
    assert_eq!(programs(&doc, 2), json!([]));
}

#[test]
fn more_than_two_programs_are_shortened_to_the_first_and_the_last() {
    // `env` was started twice in a row and is one program here.
    assert_eq!(
        line(&why("/out/3"), 3),
        "Process 3 limits, then 1 more, then /sbin/nginx"
    );
}

#[test]
fn json_lists_every_start_with_its_time() {
    let doc = ask(QueryKind::Why, "/out/3", None, Format::Json);
    assert_eq!(
        programs(&doc, 3),
        json!([
            { "path": "/usr/bin/limits", "ts": at(10) },
            { "path": "/usr/bin/env", "ts": at(20) },
            { "path": "/usr/bin/env", "ts": at(21) },
            { "path": "/sbin/nginx", "ts": at(25) },
        ])
    );
}

#[test]
fn a_program_whose_file_has_no_name_is_still_listed() {
    assert_eq!(line(&why("/out/4"), 4), "Process 4 /bin/sh, then (unnamed)");
    let doc = ask(QueryKind::Why, "/out/4", None, Format::Json);
    assert_eq!(
        programs(&doc, 4),
        json!([
            { "path": "/bin/sh", "ts": at(10) },
            { "path": null, "ts": at(20) },
        ])
    );
}

#[test]
fn programs_started_at_one_instant_are_in_the_order_the_log_has_them() {
    assert_eq!(line(&why("/out/6"), 6), "Process 6 limits, then /sbin/sshd");
    assert_eq!(
        line(&why("/out/7"), 7),
        "Process 7 sshd, then /usr/bin/limits"
    );
}

#[test]
fn a_node_that_is_no_process_has_an_empty_list() {
    let doc = ask(QueryKind::Why, "/out/3", None, Format::Json);
    let v: serde_json::Value = serde_json::from_str(&doc).expect("json");
    let nodes = v["results"][0]["nodes"].as_array().expect("nodes");
    let files: Vec<_> = nodes.iter().filter(|n| n["kind"] == "File").collect();
    assert_eq!(files.len(), 5);
    assert!(files.iter().all(|n| n["programs"] == json!([])));
}

#[test]
fn an_answer_that_looks_forward_names_every_program() {
    // Asked from a time before the second program was started.
    for kind in [QueryKind::Impact, QueryKind::Descendants] {
        let text = ask(kind, "pid:2", Some("12"), Format::Text);
        assert!(
            line(&text, 2).starts_with("Process 2 sh -c atrun, then /usr/libexec/atrun"),
            "{text}"
        );
        let doc = ask(kind, "pid:2", Some("12"), Format::Json);
        assert_eq!(programs(&doc, 2).as_array().map(Vec::len), Some(2));
    }
}

#[test]
fn dot_names_the_programs_as_the_text_does() {
    let then = "Process 2 sh -c atrun, then /usr/libexec/atrun";
    assert!(ask(QueryKind::Why, "/out/2-after", None, Format::Dot).contains(then));
    assert!(ask(QueryKind::Impact, "pid:2", Some("12"), Format::Dot).contains(then));
    assert!(!ask(QueryKind::Why, "/out/2-between", None, Format::Dot).contains(", then"));
}

#[test]
fn a_route_names_every_program_of_its_processes() {
    let route = |format| {
        run_path_query(
            &snapshot(),
            "pid:2",
            "/out/2-between",
            None,
            "0",
            format,
            false,
            false,
        )
        .expect("query")
        .0
    };
    let then = "Process 2 sh -c atrun, then /usr/libexec/atrun";
    assert!(route(Format::Text).contains(then));
    assert!(route(Format::Dot).contains(then));
    let doc = route(Format::Json);
    assert_eq!(programs(&doc, 2).as_array().map(Vec::len), Some(2));
}
