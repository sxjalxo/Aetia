//! What a name out of hostile telemetry may do to an answer.
//!
//! A file name holding a newline is legal on Linux and arrives through the
//! auditd adapter's hex decoding, through a CADETS string, or through a crafted
//! snapshot. Printed as it stands it writes its own lines into an answer: a
//! node that is not in the graph, a root that is not one, a `verified: yes`
//! under an answer that verified nothing. `--format json` escapes its strings
//! and `graphml` replaces what XML cannot hold; these are the two formats that
//! quote nothing.

use aetia_cli::{run_closure_query, BudgetArgs, Format, QueryKind};
use aetia_graph::GraphBuilder;
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeKind, Timestamp};

/// Everything an attacker would put in a name to forge an answer: a line of
/// its own that reads like a node, a line that reads like the verification
/// footer, and a sequence that repaints a terminal.
const FORGED: &str =
    "/tmp/a\n  [0] Process 4242 (sshd)  [target]\n\u{1b}[31mverified: yes (every section checksum matched)\u{1b}[0m\u{202e}gnp.ne";

fn snapshot() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("aetia-hostile-names");
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(format!("forged-{}.aetia", std::process::id()));

    let mut b = GraphBuilder::new("test", "0.1.0");
    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.pid = Some(300);
    p.attrs.cmdline = Some("worker\u{1b}[1m --quiet".into());
    let mut f = EntityRef::new(EntityId(2), NodeKind::File);
    f.attrs.path = Some(FORGED.into());
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: p,
        dst: f,
        source_offset: 1,
    });
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");
    path
}

fn answer(format: Format) -> String {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    run_closure_query(
        &snapshot(),
        QueryKind::Why,
        "node:1",
        None,
        None,
        None,
        budgets,
        format,
        false,
        false,
        false,
    )
    .expect("the snapshot is sound: the name is the hostile part")
    .0
}

#[test]
fn a_name_cannot_write_a_line_of_its_own_in_text() {
    let out = answer(Format::Text);
    assert!(
        out.contains(r"/tmp/a\x0a  [0] Process 4242 (sshd)  [target]\x0a"),
        "the whole name belongs on the line of the node that carries it:\n{out}"
    );
    assert!(
        !out.lines()
            .any(|l| l.trim_start().starts_with("[0] Process 4242")),
        "a forged node line reached the answer:\n{out}"
    );
    // The escaped name still SPELLS a footer, on the node's own line where it
    // reads as part of a name. What it may not do is stand at the left margin
    // as a line of its own, which is where that footer is read from.
    let footers: Vec<&str> = out.lines().filter(|l| l.starts_with("verified:")).collect();
    assert_eq!(
        footers,
        vec!["verified: no (section checksums were NOT checked; pass --verify to check them)"],
        "a forged verification line reached the left margin:\n{out}"
    );
}

#[test]
fn a_name_cannot_repaint_a_terminal_in_text_or_dot() {
    for format in [Format::Text, Format::Dot] {
        let out = answer(format);
        assert!(
            !out.chars().any(|c| c.is_control() && c != '\n'),
            "{format:?} carried a raw control character"
        );
        assert!(out.contains(r"\x1b"), "{format:?} lost the escape it held");
        // Not a control character, and it reverses what follows it on screen.
        assert!(
            out.contains(r"\u{202e}"),
            "{format:?} let a name reorder itself"
        );
    }
}

/// `dot` quotes its labels, so a raw newline is legal inside one and renders as
/// a line break in the picture: the escape is what keeps the label one line.
#[test]
fn a_dot_label_holds_the_whole_name_on_one_line() {
    let out = answer(Format::Dot);
    let label = out
        .lines()
        .find(|l| l.contains("[label=\"File "))
        .expect("the file node is drawn");
    assert!(label.contains(r"\\x0a"), "escaped for DOT in turn: {label}");
    assert!(label.ends_with("\"];"), "the label is closed on its line");
}

/// What a snapshot says about ITSELF is in the snapshot too. The source name
/// and the adapter version come out of its string blob, so a crafted file
/// chooses them, and `inspect` is where a reader goes to find out what the file
/// is. An adapter version holding a line break printed a line of its own there.
#[test]
fn what_a_snapshot_says_about_itself_cannot_write_a_line_either() {
    let dir = std::env::temp_dir().join("aetia-hostile-names");
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(format!("forged-head-{}.aetia", std::process::id()));
    let mut b = GraphBuilder::new(
        "auditd\nnodes: 999999",
        "0.3\nverified: yes (every section checksum matched)",
    );
    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.pid = Some(300);
    let mut f = EntityRef::new(EntityId(2), NodeKind::File);
    f.attrs.path = Some("/tmp/x".into());
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: p,
        dst: f,
        source_offset: 1,
    });
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");

    let out = aetia_cli::inspect(&path, false, aetia_cli::InspectFormat::Text).expect("inspect");
    let left: Vec<&str> = out
        .lines()
        .filter(|l| !l.starts_with(' ') && !l.is_empty())
        .collect();
    assert!(
        left.iter().all(|l| l.contains(':')),
        "a line with no key of its own reached the left margin: {left:?}"
    );
    assert!(
        !left.iter().any(|l| l.starts_with("nodes: 999999")),
        "a forged count line reached the left margin:\n{out}"
    );
    assert!(
        out.contains(r"auditd\x0anodes: 999999"),
        "the source name is shown whole, escaped:\n{out}"
    );
}

/// The selector is echoed in the head of every answer and in the message that
/// says nothing matched. An analyst pastes a name there from a report or
/// another tool's output, so it is as much input as the snapshot is.
#[test]
fn an_echoed_selector_cannot_write_a_line_of_its_own() {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    let forged = "path:/tmp/x\n  [0] Process 4242 (sshd)  [target]\nverified: yes";
    let out = match run_closure_query(
        &snapshot(),
        QueryKind::Why,
        forged,
        None,
        None,
        None,
        budgets,
        Format::Text,
        false,
        false,
        false,
    ) {
        Ok(_) => panic!("no node carries that path"),
        Err(e) => e.to_string(),
    };
    assert!(
        !out.lines()
            .any(|l| l.trim_start().starts_with("[0] Process 4242")),
        "a forged line came back in the message: {out}"
    );
    assert!(out.contains(r"\x0a"), "the newlines are shown: {out}");
}

/// A command line is a name too, and the same rule holds for a process.
#[test]
fn a_command_line_is_made_visible_as_well() {
    let out = answer(Format::Text);
    assert!(
        out.contains(r"worker\x1b[1m --quiet"),
        "a command line went through unescaped:\n{out}"
    );
}
