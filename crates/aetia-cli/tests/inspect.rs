use aetia_cli::{inspect, Cli, InspectFormat};
use clap::Parser;

/// The snapshot files are shared by every test in this binary, and the tests
/// run concurrently. Rewriting them per test truncates a file another test is
/// part-way through mmapping, which surfaces as a spurious `Snapshot(Truncated)`.
/// Write them exactly once per process instead.
fn snapshot(name: &str) -> std::path::PathBuf {
    static FIXTURES: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join("aetia-cli-inspect");
        aetia_fixtures::write_all(&dir).expect("fixtures");
        dir
    });
    dir.join(format!("{name}.aetia"))
}

#[test]
fn text_output_reports_shape_and_provenance_of_the_graph() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    assert!(out.contains("format version: 11"), "{out}");
    assert!(out.contains("nodes: 5"), "{out}");
    assert!(out.contains("edges: 4"), "{out}");
    assert!(out.contains("source: fixture"), "{out}");
    assert!(out.contains("events seen: 4"), "{out}");
}

#[test]
fn text_output_reports_every_drop_counter() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    for counter in [
        "mapped",
        "dropped",
        "malformed",
        "unsupported",
        "kind collisions",
    ] {
        assert!(out.contains(counter), "{counter} missing from:\n{out}");
    }
}

#[test]
fn duplicate_edges_are_reported_not_hidden() {
    let out = inspect(&snapshot("read-storm"), false, InspectFormat::Text).unwrap();
    assert!(out.contains("edges: 40000"), "{out}");
    assert!(out.contains("duplicate edges: 39999"), "{out}");
}

/// A snapshot outlives the build summary that announced its drops, so
/// `inspect` has to be able to say what the graph lost. Both halves of
/// "counted AND reported" live here: the severance marks the traversal reads,
/// and the attributions that landed on no node at all.
#[test]
fn severance_and_unattributable_drops_are_visible_in_a_snapshot() {
    let out = inspect(&snapshot("severed-frontier"), false, InspectFormat::Text).unwrap();
    assert!(
        out.contains("severed nodes: 1 (inbound 1, outbound 0;"),
        "{out}"
    );
    assert!(out.contains("unattributable drops: 0"), "{out}");

    let json = inspect(&snapshot("severed-frontier"), false, InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["severance"]["nodes"], 1);
    assert_eq!(v["severance"]["inbound"], 1);
    assert_eq!(v["severance"]["outbound"], 0);
    assert_eq!(v["report"]["unattributable_drops"], 0);
    // Null, not 0: how many drops named nothing is read before the freeze and
    // is not persisted, so no snapshot can answer it. A reader of the three
    // figures above must not take them for what the input lost.
    assert!(v["severance"]["drops_naming_nothing"].is_null(), "{json}");
}

/// The two figures and the sentence that says what they cover, in that order,
/// through the command rather than through the renderer.
#[test]
fn the_severance_figures_carry_their_scope_in_the_text_output() {
    let out = inspect(&snapshot("severed-frontier"), false, InspectFormat::Text).unwrap();
    let at_drops = out
        .find("unattributable drops:")
        .expect("the unattributable line");
    let at_note = out
        .find("count drops that named what was severed")
        .expect("the qualification");
    assert!(at_note > at_drops, "the note follows both figures: {out}");
    assert!(out.contains("not stored in a snapshot"), "{out}");
    assert!(
        out.contains("entities with a side the log never gives"),
        "{out}"
    );
}

#[test]
fn json_output_is_stable_and_parses() {
    let a = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    let b = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    assert_eq!(a, b, "machine output must be byte-stable across runs");

    let v: serde_json::Value = serde_json::from_str(&a).unwrap();
    assert_eq!(v["schema_version"], 9);
    assert_eq!(v["graph"]["node_count"], 5);
    assert_eq!(v["graph"]["edge_count"], 4);
    assert_eq!(v["report"]["source_name"], "fixture");
    assert!(
        v.get("elapsed").is_none(),
        "timings never enter machine output"
    );
}

#[test]
fn verify_succeeds_on_an_intact_snapshot() {
    let out = inspect(&snapshot("wget-drop"), true, InspectFormat::Text).unwrap();
    assert!(out.contains("verified"), "{out}");
}

#[test]
fn opening_a_file_that_is_not_a_snapshot_is_an_error() {
    let dir = std::env::temp_dir().join("aetia-cli-inspect");
    std::fs::create_dir_all(&dir).unwrap();
    let junk = dir.join("junk.aetia");
    std::fs::write(&junk, b"not a snapshot").unwrap();

    let err = inspect(&junk, false, InspectFormat::Text).unwrap_err();
    assert_eq!(err.exit_code().code(), 1);
}

#[test]
fn dot_format_is_refused_at_parse_time_not_silently_rendered_as_text() {
    let result = Cli::try_parse_from(["aetia", "inspect", "snap.aetia", "--format", "dot"]);
    assert!(
        result.is_err(),
        "inspect cannot produce dot, so --format dot must be rejected by the parser"
    );
}

#[test]
fn a_complete_snapshot_says_its_read_was_complete() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    assert!(out.contains("read: complete"), "{out}");
    assert!(!out.contains("PARTIAL"), "{out}");
}

#[test]
fn a_complete_snapshot_says_so_in_json() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["read"]["truncated"], serde_json::json!(false));
    assert_eq!(v["schema_version"], serde_json::json!(9));
}

/// A deduplicated snapshot and its plain twin, written once per process for
/// the same reason `snapshot` is. Built here rather than taken from the shared
/// fixtures because the collapse is the fact under test and no fixture carries
/// it: four identical records, so the deduplicated build really does collapse.
fn dedupe_pair() -> &'static (std::path::PathBuf, std::path::PathBuf) {
    use aetia_graph::GraphBuilder;
    use aetia_model::Fidelity;
    use aetia_model::{EdgeKind, EntityId, EntityRef, Event, NodeKind, Timestamp};

    static PAIR: std::sync::OnceLock<(std::path::PathBuf, std::path::PathBuf)> =
        std::sync::OnceLock::new();
    PAIR.get_or_init(|| {
        let dir = std::env::temp_dir().join("aetia-cli-inspect-dedupe");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let build = |name: &str, dedupe: bool| {
            let mut b = GraphBuilder::new("fixture", "0.1.0");
            if dedupe {
                b.dedupe_edges();
            }
            for off in 0..4u64 {
                b.push(Event {
                    ts: Timestamp(10),
                    kind: EdgeKind::Write,
                    src: EntityRef::new(EntityId(1), NodeKind::Process),
                    dst: EntityRef::new(EntityId(2), NodeKind::File),
                    source_offset: off,
                });
            }
            let path = dir.join(name);
            b.freeze(Fidelity::unqualified())
                .write_snapshot(&path)
                .expect("write");
            path
        };
        (build("deduped.aetia", true), build("plain.aetia", false))
    })
}

/// The finding this pins: an operator reading `duplicate edges: 3` beside
/// `edges: 1` has no way to tell deduplication from a broken counter unless the
/// snapshot says which it is.
#[test]
fn a_deduplicated_snapshot_says_so_in_text() {
    let (deduped, _) = dedupe_pair();
    let out = inspect(deduped, false, InspectFormat::Text).unwrap();
    assert!(out.contains("deduplicated: YES"), "{out}");
}

#[test]
fn a_plain_snapshot_says_it_was_not_deduplicated() {
    let (_, plain) = dedupe_pair();
    let out = inspect(plain, false, InspectFormat::Text).unwrap();
    assert!(out.contains("deduplicated: no"), "{out}");
    assert!(!out.contains("deduplicated: YES"), "{out}");
}

#[test]
fn the_collapse_is_a_key_in_the_inspect_document() {
    let (deduped, plain) = dedupe_pair();
    let read = |p: &std::path::Path| -> serde_json::Value {
        serde_json::from_str(&inspect(p, false, InspectFormat::Json).unwrap()).expect("json")
    };
    assert_eq!(read(deduped)["report"]["deduped"], serde_json::json!(true));
    assert_eq!(read(plain)["report"]["deduped"], serde_json::json!(false));
}

#[test]
fn the_checksum_line_keeps_the_last_word_under_verify() {
    let out = inspect(&snapshot("wget-drop"), true, InspectFormat::Text).unwrap();
    let read_at = out.find("read:").expect("read line");
    let verified_at = out.find("verified:").expect("verified line");
    assert!(
        read_at < verified_at,
        "design.md binds read: before verified::\n{out}"
    );
    assert!(
        out.trim_end()
            .lines()
            .last()
            .unwrap()
            .starts_with("verified:"),
        "{out}"
    );
}

/// Both documents state whether the section checksums were checked, and the
/// two modes no longer render the same bytes.
///
/// `--verify` added one text line and the JSON document had no key for it at
/// all, so `--format json` and `--verify --format json` were byte-identical:
/// a machine consumer could not tell a checked read from an unchecked one in
/// either direction. In the text the line's ABSENCE was the only signal, and
/// an absent line is not a statement.
///
/// What makes this worth saying: an unchecked read of a corrupt snapshot
/// succeeds. Measured on a 267,824-byte snapshot, 40 of 41 single-byte flips
/// were read with exit 0, and one changed a reported fact -- a node id in the
/// attribute-conflict sample -- with nothing in the output to say so. The same
/// 41 all fail under `--verify`.
#[test]
fn both_documents_say_whether_the_checksums_were_checked() {
    let unchecked = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    let checked = inspect(&snapshot("wget-drop"), true, InspectFormat::Text).unwrap();
    assert!(
        unchecked.contains("verified: no (section checksums were NOT checked"),
        "an unverified read must say so rather than stay silent: {unchecked}"
    );
    assert!(
        unchecked.contains("--verify"),
        "the line must name the flag that would check them: {unchecked}"
    );
    assert!(
        checked.contains("verified: every section checksum matches"),
        "{checked}"
    );

    let uj = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    let cj = inspect(&snapshot("wget-drop"), true, InspectFormat::Json).unwrap();
    assert_ne!(
        uj, cj,
        "the two modes rendered identical JSON, so the document says nothing about its own warrant"
    );
    let uv: serde_json::Value = serde_json::from_str(&uj).unwrap();
    let cv: serde_json::Value = serde_json::from_str(&cj).unwrap();
    assert_eq!(uv["verified"], serde_json::Value::Bool(false));
    assert_eq!(cv["verified"], serde_json::Value::Bool(true));
    // A false means nothing was checked, never that a check failed: a failed
    // check exits non-zero and prints no document at all.
    assert_eq!(uv["schema_version"], 9);
    assert_eq!(cv["schema_version"], 9);
}

/// An unchecked read of a corrupt snapshot succeeds, which is why the line
/// above has to be printed either way.
///
/// This is not a defect in the reader: `design.md` specifies the plain form
/// as O(1) and `--verify` as the thorough one, and the thorough one catches
/// every flip tried. The defect was that the output did not say which of the
/// two a reader was holding.
///
/// The byte is chosen by search rather than hardcoded, because a fixture's
/// layout is not a stable address: the test asserts that such a byte exists
/// near the end of the file, which is the claim, instead of pinning one
/// offset that a format change would silently move into a header.
#[test]
fn a_corrupt_snapshot_reads_clean_without_verify_and_fails_with_it() {
    let sound = std::fs::read(snapshot("wget-drop")).expect("read fixture");
    let dir = std::env::temp_dir().join(format!("aetia-corrupt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("corrupt.aetia");

    let mut found = None;
    for back in 1..=64usize {
        if back >= sound.len() {
            break;
        }
        let off = sound.len() - back;
        let mut bytes = sound.clone();
        bytes[off] ^= 0xFF;
        std::fs::write(&path, &bytes).expect("write");
        let checked = inspect(&path, true, InspectFormat::Text);
        if let (Ok(out), Err(_)) = (inspect(&path, false, InspectFormat::Text), checked) {
            found = Some((off, out));
            break;
        }
    }

    let (off, out) = found.expect(
        "no byte near the end of the snapshot was read clean without --verify \
         and refused with it; if the reader now checksums on every open, this \
         test and the `verified:` line it justifies should be revisited",
    );
    assert!(
        out.contains("verified: no (section checksums were NOT checked"),
        "byte {off} was corrupt and the read said nothing about it: {out}"
    );
}

#[test]
fn inspect_lists_each_host_and_its_nodes() {
    let out = inspect(&snapshot("two-hosts"), false, InspectFormat::Text).unwrap();
    assert!(
        out.contains("edges: 3\nhosts: 2 (alpha: 3 nodes, beta: 2 nodes)\nsource: "),
        "{out}"
    );
    let out = inspect(&snapshot("two-hosts"), false, InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["schema_version"], 9);
    assert_eq!(
        v["hosts"],
        serde_json::json!([{"name": "alpha", "nodes": 3}, {"name": "beta", "nodes": 2}])
    );
    assert_eq!(v["nodes_without_host"], 0);
}

#[test]
fn inspect_says_nothing_of_hosts_when_there_are_none() {
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Text).unwrap();
    assert!(!out.contains("host"), "{out}");
    let out = inspect(&snapshot("wget-drop"), false, InspectFormat::Json).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&v["hosts"], &v["nodes_without_host"]),
        (&serde_json::json!([]), &5.into())
    );
}
