mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use aetia_cli::{
    inspect, run_closure_query, run_eval, run_path_query, BudgetArgs, Cli, CliError, ExitCode,
    Format, InspectFormat, QueryKind,
};
use clap::Parser;
use common::snapshot;

const FIXTURE: &str = "wget-drop";
/// The only one with files of several names, which have a section of their own.
const RENAMED: &str = "renamed";

fn closure(p: &Path, kind: QueryKind, selector: &str, format: Format) -> Result<String, CliError> {
    closure_verifying(p, kind, selector, format, false)
}

fn closure_verifying(
    p: &Path,
    kind: QueryKind,
    selector: &str,
    format: Format,
    verify: bool,
) -> Result<String, CliError> {
    let budgets = BudgetArgs {
        max_nodes: None,
        max_edges: None,
        max_depth: None,
    };
    run_closure_query(
        p, kind, selector, None, None, None, budgets, format, false, verify, false,
    )
    .map(|r| r.0)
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
    let _ = closure(p, QueryKind::Why, "path:/var/log/app.log.2", Format::Text);
    let _ = closure(p, QueryKind::Why, "addr:81.49.200.166", Format::Text);
    let _ = run_path_query(p, &a, &b, None, "0", Format::Json, false, false);
}

/// Every offset of `sound` at which `bad` holds for a copy with that one byte
/// flipped.
fn flips_where(sound: &[u8], tag: &str, bad: impl Fn(usize, &Path) -> bool + Sync) -> Vec<usize> {
    const WORKERS: usize = 8;
    let dir = std::env::temp_dir().join(format!("aetia-flips-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let mut found: Vec<usize> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|w| {
                let (dir, bad) = (&dir, &bad);
                s.spawn(move || {
                    let p = dir.join(format!("{w}.aetia"));
                    let mut found = Vec::new();
                    for off in (w..sound.len()).step_by(WORKERS) {
                        let mut bytes = sound.to_vec();
                        bytes[off] ^= 0xFF;
                        std::fs::write(&p, &bytes).expect("write");
                        if bad(off, &p) {
                            found.push(off);
                        }
                    }
                    found
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    });
    let _ = std::fs::remove_dir_all(&dir);
    found.sort_unstable();
    found
}

/// `SECURITY.md` puts a panic reachable from a snapshot in scope, and `open`
/// hashes no section body, so every byte of one is reachable by a query. Every
/// byte is therefore tried: before this existed, 260 of 38,261 single-byte
/// flips across a CADETS snapshot panicked one of four queries.
#[test]
fn no_single_byte_flip_panics_a_query() {
    for fixture in [FIXTURE, RENAMED] {
        let sound = std::fs::read(snapshot(fixture)).expect("fixture");
        let last = aetia_graph::Graph::open(&snapshot(fixture))
            .expect("open")
            .counts()
            .nodes as u32
            - 1;
        let panicked = flips_where(&sound, "panic", |_, p| {
            catch_unwind(AssertUnwindSafe(|| every_query(p, last))).is_err()
        });
        assert!(
            panicked.is_empty(),
            "{fixture}: a flip at {} of {} offsets panicked a query: {panicked:?}",
            panicked.len(),
            sound.len()
        );
    }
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

/// The offsets of every section body, read from the file's own table: a
/// 40-byte header holding the section count at 32, then 40-byte entries holding
/// an offset at 8 and a length at 16.
fn section_bodies(bytes: &[u8]) -> Vec<std::ops::Range<usize>> {
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
    (0..u32_at(32))
        .map(|i| 40 + 40 * i)
        .map(|e| u64_at(e + 8)..u64_at(e + 8) + u64_at(e + 16))
        .collect()
}

/// The sections that say WHERE to look rather than what was seen: the two
/// adjacency arrays, the two CSR offset arrays, and the starts of the edge
/// offset index. Every value in them is cross-checked against another --- an
/// entry must name an edge that names its owner, a range must not decrease and
/// must stay in bounds --- so unlike a path, a pid or a timestamp, a flipped
/// one cannot pass for a value a sound snapshot could hold.
const STRUCTURE: [u16; 5] = [25, 30, 31, 32, 33];

/// The bodies of `ids`, by the file's own table.
fn bodies_of(bytes: &[u8], ids: &[u16]) -> Vec<std::ops::Range<usize>> {
    let u16_at = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
    (0..u32_at(32))
        .map(|i| 40 + 40 * i)
        .filter(|&e| ids.contains(&u16_at(e)))
        .map(|e| u64_at(e + 8)..u64_at(e + 8) + u64_at(e + 16))
        .collect()
}

/// Every query shape's answer, each either the text of it or the exit code it
/// refused with. Comparable across snapshots, which is the point.
fn answers(p: &Path, last: u32) -> Vec<Result<String, ExitCode>> {
    let one = |r: Result<String, CliError>| r.map_err(|e| e.exit_code());
    let (a, b) = ("node:0".to_string(), format!("node:{last}"));
    vec![
        one(closure(p, QueryKind::Why, &b, Format::Json)),
        one(closure(p, QueryKind::Why, &a, Format::Json)),
        one(closure(p, QueryKind::Impact, &a, Format::Json)),
        one(closure(p, QueryKind::Ancestors, &b, Format::Json)),
        one(run_path_query(p, &a, &b, None, "0", Format::Json, false, false).map(|r| r.0)),
    ]
}

/// A flip in the structure must leave an answer that is the sound one, or no
/// answer at all. What it may NOT leave is a shorter answer calling itself
/// complete, or a lookup reporting that nothing matched: both read as a fact
/// about the world rather than about the file.
///
/// The in-adjacency failed this. An entry it could not follow was read as one
/// past the observation time, so the slice was cut there and every entry behind
/// it went too: `why` then answered with its target alone, `roots: 1`,
/// `complete: true`, exit 0. The forward direction passed the same test, which
/// is what made the asymmetry visible.
#[test]
fn a_flip_in_the_structure_refuses_or_answers_the_same() {
    for fixture in [FIXTURE, RENAMED] {
        let sound = std::fs::read(snapshot(fixture)).expect("fixture");
        let last = aetia_graph::Graph::open(&snapshot(fixture))
            .expect("open")
            .counts()
            .nodes as u32
            - 1;
        let honest = answers(&snapshot(fixture), last);
        let bodies = bodies_of(&sound, &STRUCTURE);
        assert!(!bodies.is_empty(), "{fixture}: no structural section found");
        let short = flips_where(&sound, "structure", |off, p| {
            bodies.iter().any(|b| b.contains(&off))
                && answers(p, last).iter().zip(&honest).any(|(got, want)| {
                    // Refused as corrupt is the other legitimate outcome. "No
                    // match" is not: a lookup that walks the wrong way and
                    // reports nothing is the fault, not the report of one.
                    !matches!(got, Err(ExitCode::Error)) && got != want
                })
        });
        assert!(
            short.is_empty(),
            "{fixture}: a flip at {} of {} structural bytes changed an answer without refusing: {short:?}",
            short.len(),
            bodies.iter().map(|b| b.len()).sum::<usize>(),
        );
    }
}

/// What `--verify` is for: a flip that leaves a legal value, which a query
/// otherwise answers from. Every byte of every section is refused, by a closure
/// and by a path; alignment padding holds nothing and is not covered.
#[test]
fn a_verified_query_refuses_a_flip_anywhere_in_a_section() {
    let sound = std::fs::read(snapshot(RENAMED)).expect("fixture");
    let bodies = section_bodies(&sound);
    let answered = flips_where(&sound, "verify", |off, p| {
        bodies.iter().any(|b| b.contains(&off))
            && (closure_verifying(p, QueryKind::Why, "node:0", Format::Json, true).is_ok()
                || run_path_query(p, "node:0", "node:1", None, "0", Format::Json, false, true)
                    .is_ok())
    });
    assert!(answered.is_empty(), "answered over a flip at {answered:?}");

    // The premise: without the flag some of the same bytes are answered from,
    // differently. If this ever finds none, the flag has nothing to add.
    let honest = closure(&snapshot(RENAMED), QueryKind::Why, "node:0", Format::Json).unwrap();
    let wrong = flips_where(&sound, "unverified", |_, p| {
        closure(p, QueryKind::Why, "node:0", Format::Json).is_ok_and(|a| a != honest)
    });
    assert!(!wrong.is_empty());
}

/// Every format of both query shapes says whether the check was made, and the
/// flag changes nothing else about an answer.
#[test]
fn every_answer_says_whether_its_snapshot_was_verified() {
    let p = snapshot(FIXTURE);
    let ask = |format, verify| {
        [
            closure_verifying(&p, QueryKind::Why, "node:0", format, verify).unwrap(),
            run_path_query(&p, "node:0", "node:1", None, "0", format, false, verify)
                .unwrap()
                .0,
        ]
    };
    const NO: &str =
        "verified: no (section checksums were NOT checked; pass --verify to check them)";
    const YES: &str = "verified: every section checksum matches";
    for (format, no, yes) in [
        (Format::Text, NO, YES),
        (Format::Dot, NO, YES),
        (Format::Json, "\"verified\": false", "\"verified\": true"),
        (
            Format::Graphml,
            "<data key=\"d_verified\">false</data>",
            "<data key=\"d_verified\">true</data>",
        ),
    ] {
        for (plain, checked) in ask(format, false).iter().zip(&ask(format, true)) {
            assert_eq!(plain.matches(no).count(), 1, "{format:?}: {plain}");
            assert_eq!(&plain.replace(no, yes), checked, "{format:?}");
        }
    }
}

#[test]
fn every_query_command_takes_verify() {
    for args in [
        &["why", "g.aetia", "node:0"][..],
        &["ancestors", "g.aetia", "node:0"],
        &["descendants", "g.aetia", "node:0"],
        &["impact", "g.aetia", "node:0"],
        &["path", "g.aetia", "node:0", "node:1", "--after", "0"],
    ] {
        let line = ["aetia"].iter().chain(args).chain(&["--verify"]);
        assert!(Cli::try_parse_from(line).is_ok(), "{args:?}");
    }
}

/// A recall figure is the number that gets published, so `eval` checks every
/// section itself rather than offering to. Before it did, 1,126 of these flips
/// were scored, and 49 changed the aggregate and still exited 0.
#[test]
fn eval_refuses_a_flip_anywhere_in_a_section_and_writes_no_document() {
    let labels = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/fixture-wget-drop.json");
    let sound = std::fs::read(snapshot(FIXTURE)).expect("fixture");
    let bodies = section_bodies(&sound);
    let scored = flips_where(&sound, "eval", |off, p| {
        let out = p.with_extension(format!("{off}.json"));
        bodies.iter().any(|b| b.contains(&off))
            && (run_eval(p, &labels, Some(&out), InspectFormat::Json).is_ok() || out.exists())
    });
    assert!(
        scored.is_empty(),
        "{} flips scored: {scored:?}",
        scored.len()
    );
}
