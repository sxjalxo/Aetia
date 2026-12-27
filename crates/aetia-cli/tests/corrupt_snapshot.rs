mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use aetia_cli::{
    inspect, run_closure_query, run_path_query, BudgetArgs, CliError, ExitCode, Format,
    InspectFormat, QueryKind,
};
use common::snapshot;

const FIXTURE: &str = "wget-drop";

fn closure(p: &Path, kind: QueryKind, selector: &str, format: Format) -> Result<String, CliError> {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    run_closure_query(p, kind, selector, None, None, budgets, format, false, false).map(|r| r.0)
}

/// Every query shape, over the first and last node so that both directions
/// have something to walk.
fn every_query(p: &Path, last: u32) {
    let (a, b) = ("node:0".to_string(), format!("node:{last}"));
    for s in [&a, &b] {
        let _ = closure(p, QueryKind::Why, s, Format::Json);
        let _ = closure(p, QueryKind::Impact, s, Format::Text);
    }
    let _ = closure(p, QueryKind::Why, &b, Format::Dot);
    let _ = closure(p, QueryKind::Descendants, &a, Format::Graphml);
    let _ = closure(p, QueryKind::Why, "path:/tmp/vUgefal", Format::Text);
    let _ = closure(p, QueryKind::Why, "addr:81.49.200.166", Format::Text);
    let _ = run_path_query(p, &a, &b, "0", Format::Json, false);
}

/// `SECURITY.md` puts a panic reachable from a snapshot in scope, and `open`
/// hashes no section body, so every byte of one is reachable by a query. Every
/// byte is therefore tried: before this existed, 260 of 38,261 single-byte
/// flips across a CADETS snapshot panicked one of four queries.
#[test]
fn no_single_byte_flip_panics_a_query() {
    let sound = std::fs::read(snapshot(FIXTURE)).expect("fixture");
    let last = aetia_graph::Graph::open(&snapshot(FIXTURE))
        .expect("open")
        .counts()
        .nodes as u32
        - 1;
    let dir = std::env::temp_dir().join(format!("aetia-flips-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");

    const WORKERS: usize = 8;
    let panicked: Vec<usize> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|w| {
                let (sound, dir) = (&sound, &dir);
                s.spawn(move || {
                    let p = dir.join(format!("{w}.aetia"));
                    let mut bad = Vec::new();
                    for off in (w..sound.len()).step_by(WORKERS) {
                        let mut bytes = sound.clone();
                        bytes[off] ^= 0xFF;
                        std::fs::write(&p, &bytes).expect("write");
                        if catch_unwind(AssertUnwindSafe(|| every_query(&p, last))).is_err() {
                            bad.push(off);
                        }
                    }
                    bad
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        panicked.is_empty(),
        "a flip at {} of {} offsets panicked a query: {panicked:?}",
        panicked.len(),
        sound.len()
    );
}

/// A query that dropped something refuses, with the exit code of a failure and
/// not of "no match": every node kind is made unknown, so the target itself is
/// what gets dropped.
#[test]
fn a_query_over_a_corrupt_snapshot_refuses_rather_than_answering_short() {
    let mut bytes = std::fs::read(snapshot(FIXTURE)).expect("fixture");
    // The first section table entry is `NodeKind`: its offset and length.
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    assert_eq!(bytes[40], 1, "the first table entry is no longer NodeKind");
    let (off, len) = (u64_at(&bytes, 48) as usize, u64_at(&bytes, 56) as usize);
    bytes[off..off + len].fill(0x7f);
    let p = std::env::temp_dir().join(format!("aetia-kinds-{}.aetia", std::process::id()));
    std::fs::write(&p, &bytes).expect("write");

    assert!(
        inspect(&p, false, InspectFormat::Text).is_ok(),
        "the premise: nothing before a query notices"
    );
    let err = closure(&p, QueryKind::Why, "node:0", Format::Json).unwrap_err();
    let _ = std::fs::remove_file(&p);
    assert_eq!(err.exit_code(), ExitCode::Error, "{err}");
    let said = err.to_string();
    assert!(said.contains("the snapshot is corrupt"), "{said}");
    assert!(said.contains("inspect --verify"), "{said}");
}
