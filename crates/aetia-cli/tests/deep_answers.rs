//! Answers far deeper than any fixture. The length of a causal chain is decided
//! by the telemetry, so nothing about rendering one may depend on it being
//! short.

use std::collections::BTreeSet;
use std::path::PathBuf;

use aetia_cli::{run_closure_query, run_path_query, BudgetArgs, ExitCode, Format, QueryKind};
use aetia_graph::GraphBuilder;
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeKind, Timestamp};

fn process(pid: u32) -> EntityRef {
    let mut p = EntityRef::new(EntityId(u128::from(pid)), NodeKind::Process);
    p.attrs.pid = Some(pid);
    p
}

/// A snapshot in which each `(parent, child)` is a spawn, in the order given.
fn spawns(name: &str, pairs: &[(u32, u32)]) -> PathBuf {
    let mut b = GraphBuilder::new("test", "0");
    for (i, (parent, child)) in pairs.iter().enumerate() {
        b.push(Event {
            ts: Timestamp(i as i64),
            kind: EdgeKind::Spawn,
            src: process(*parent),
            dst: process(*child),
            source_offset: i as u64,
        });
    }
    let p = std::env::temp_dir().join(format!("aetia-deep-{name}-{}.aetia", std::process::id()));
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&p)
        .expect("write");
    p
}

fn closure(p: &std::path::Path, kind: QueryKind, selector: &str) -> String {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    let (out, code) = run_closure_query(
        p,
        kind,
        selector,
        None,
        None,
        None,
        budgets,
        Format::Text,
        false,
        false,
        false,
    )
    .expect("query");
    assert_eq!(code, ExitCode::Ok);
    out
}

/// The text walk recursed once per step, so a 4,000-step chain in a sound
/// snapshot overflowed the stack and killed the process. A regression here
/// aborts this binary rather than failing the test.
///
/// The size is the other half: indenting every step made a 16,000-step route
/// 769 MB. Twice the depth must now be about twice the output.
#[test]
fn a_long_chain_renders_in_text_and_its_size_follows_its_length() {
    let sizes: Vec<[usize; 2]> = [10_000u32, 20_000]
        .iter()
        .map(|&n| {
            let pairs: Vec<_> = (1..=n).map(|i| (i, i + 1)).collect();
            let p = spawns(&format!("chain-{n}"), &pairs);
            let last = format!("pid:{}", n + 1);
            let why = closure(&p, QueryKind::Why, &last);
            let (path, _) =
                run_path_query(&p, "pid:1", &last, None, "0", Format::Text, false, false)
                    .expect("path");
            let _ = std::fs::remove_file(&p);
            for out in [&why, &path] {
                assert!(out.contains(&format!("[{n}] Process {}", n + 1)));
                assert!(out.contains("(indentation stops at step "));
            }
            [why.len(), path.len()]
        })
        .collect();
    for (short, long) in sizes[0].iter().zip(sizes[1]) {
        assert!(long < short * 5 / 2, "{short} bytes became {long}");
    }
}

/// Past the depth where indentation stops, the `[n]` marks have to carry the
/// whole shape. The tree is rebuilt here from the text alone, by the rule the
/// output states, and compared with the edges that made it.
#[test]
fn a_tree_deeper_than_its_indentation_can_still_be_read_back() {
    // Each step of the spine also spawns a leaf, later than the next step, so
    // the leaf's line comes after everything below its sibling.
    let mut pairs: Vec<(u32, u32)> = (1..60).map(|i| (i, i + 1)).collect();
    pairs.extend((1..60).map(|i| (i, 1000 + i)));
    let p = spawns("branching", &pairs);
    let out = closure(&p, QueryKind::Impact, "pid:1");
    let _ = std::fs::remove_file(&p);

    let mark = |body: &str| {
        body.strip_prefix('[')
            .and_then(|b| b.split_once("] "))
            .and_then(|(n, _)| n.parse::<u32>().ok())
    };
    // (indent, mark, pid) of every node line so far.
    let mut nodes: Vec<(usize, Option<u32>, u32)> = Vec::new();
    let mut parent = None;
    let mut read = BTreeSet::new();
    for line in out.lines() {
        let body = line.trim_start();
        let indent = line.len() - body.len();
        if body.contains("+- Spawn") {
            let above = nodes.iter().rev().find(|(at, m, _)| match mark(body) {
                Some(n) => *m == Some(n),
                None => m.is_none() && at + 3 == indent,
            });
            parent = Some(above.expect("an edge with no node above it").2);
        } else if let Some((_, rest)) = body.split_once("Process ") {
            let pid = rest.split(' ').next().unwrap().parse().unwrap();
            nodes.push((indent, mark(body), pid));
            if let Some(parent) = parent {
                read.insert((parent, pid));
            }
        }
    }
    assert!(nodes.iter().any(|n| n.1.is_some()), "nothing was past it");
    assert_eq!(read, pairs.into_iter().collect());
}

/// An answer that never gets that deep says nothing about it.
#[test]
fn a_shallow_answer_has_no_step_marks() {
    let p = spawns("shallow", &(1..=20).map(|i| (i, i + 1)).collect::<Vec<_>>());
    let out = closure(&p, QueryKind::Why, "pid:21");
    let _ = std::fs::remove_file(&p);
    assert!(!out.contains("indentation stops"), "{out}");
    assert!(!out.contains("[20]"), "{out}");
}
