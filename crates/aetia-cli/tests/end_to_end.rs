use aetia_cli::build;
use aetia_graph::Graph;
use aetia_model::{EdgeKind, NodeKind};
use aetia_query::{why, Budgets};

/// A directory private to one test, removed first so no stale snapshot from an
/// earlier run can satisfy an assertion.
fn fresh(test: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("aetia-e2e").join(test);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// The one line of a summary starting with `prefix`, whole.
fn line<'a>(summary: &'a str, prefix: &str) -> &'a str {
    summary
        .lines()
        .find(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("no line starting {prefix:?} in:\n{summary}"))
}

/// The whole pipeline: CDM Avro on disk, through the adapter, into a snapshot,
/// out through the query engine as an explanation.
#[test]
fn a_cadets_trace_answers_why_the_dropped_file_exists() {
    let d = fresh("a_cadets_trace_answers_why_the_dropped_file_exists");
    let input = aetia_fixtures::wget_drop_trace(&d).expect("fixture");
    let out = d.join("e2e.aetia");
    build(&input, &out, false, None, None).expect("build");

    let g = Graph::open(&out).expect("open");
    let target = g.nodes_by_path("/tmp/vUgefal")[0];
    let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());

    assert!(sg.complete);
    assert_eq!(sg.nodes.len(), 5, "endpoint, nginx, sh, wget, file");
    let mut who: Vec<(NodeKind, Option<u32>)> = sg
        .nodes
        .iter()
        .map(|n| (g.node(*n).kind(), g.node(*n).pid()))
        .collect();
    who.sort();
    let mut want = vec![
        (NodeKind::NetworkEndpoint, None),
        (NodeKind::Process, Some(4721)),
        (NodeKind::Process, Some(4988)),
        (NodeKind::Process, Some(4991)),
        (NodeKind::File, None),
    ];
    want.sort();
    assert_eq!(who, want);

    assert_eq!(sg.roots.len(), 1, "the network endpoint is the only root");
    let root = g.node(sg.roots[0]);
    assert_eq!(root.kind(), NodeKind::NetworkEndpoint);
    assert_eq!(root.remote_addr(), Some("81.49.200.166"));
}

#[test]
fn every_edge_in_the_answer_traces_back_to_its_record_ordinal() {
    let d = fresh("every_edge_in_the_answer_traces_back_to_its_record_ordinal");
    let input = aetia_fixtures::wget_drop_trace(&d).expect("fixture");
    let out = d.join("e2e-evidence.aetia");
    build(&input, &out, false, None, None).expect("build");

    let g = Graph::open(&out).expect("open");
    let target = g.nodes_by_path("/tmp/vUgefal")[0];
    let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());

    // Five entity records (ordinals 0-4) precede the four events (5-8).
    let mut got: Vec<(EdgeKind, u64)> = sg
        .edges
        .iter()
        .map(|e| (g.edge(*e).kind(), g.edge(*e).source_offset()))
        .collect();
    got.sort_by_key(|(_, o)| *o);
    assert_eq!(
        got,
        vec![
            (EdgeKind::Recv, 5),
            (EdgeKind::Spawn, 6),
            (EdgeKind::Spawn, 7),
            (EdgeKind::Write, 8),
        ]
    );
}

/// A real CDM18 file is a stream of three-field `TCCDMDatum` envelopes, not of
/// bare datum branches. Every other fixture in this repository encodes the
/// inner branch alone, so this is the one test that fails if the adapter loses
/// the ability to read a real trace: without the envelope unwrap in `variant`,
/// every record here is counted malformed and the snapshot comes out empty.
#[test]
fn a_trace_in_the_real_envelope_shape_builds_the_whole_graph() {
    let d = fresh("a_trace_in_the_real_envelope_shape_builds_the_whole_graph");
    let input = aetia_fixtures::envelope_trace(&d).expect("fixture");
    let out = d.join("envelope.aetia");
    let s = build(&input, &out, true, None, None).expect("strict: nothing here is damaged");

    assert_eq!(
        line(&s, "pass one:"),
        "pass one: records: 9   entities: 5   unsupported: 0   malformed: 0   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&s, "events seen:"),
        "events seen: 4   mapped: 4   dropped: 0   malformed: 0   unsupported: 0"
    );

    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().nodes, 5);
    assert_eq!(g.counts().edges, 4);
    assert_eq!(
        g.nodes_by_pid(4991).len(),
        1,
        "attributes survive the envelope"
    );

    let target = g.nodes_by_path("/tmp/vUgefal")[0];
    let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());
    assert!(sg.complete);
    assert_eq!(
        sg.nodes.len(),
        5,
        "the whole chain explains the dropped file"
    );
}

#[test]
fn the_malformed_fixture_is_counted_not_silently_skipped() {
    let d = fresh("the_malformed_fixture_is_counted_not_silently_skipped");
    let input = aetia_fixtures::malformed_trace(&d).expect("fixture");
    let out = d.join("malformed.aetia");
    let s = build(&input, &out, false, None, None).expect("non-strict build succeeds");

    assert_eq!(
        line(&s, "pass one:"),
        "pass one: records: 10   entities: 2   unsupported: 4   malformed: 1   \
         duplicates: 0   kind conflicts: 0"
    );
    assert_eq!(
        line(&s, "events seen:"),
        "events seen: 4   mapped: 1   dropped: 0   malformed: 1   unsupported: 2"
    );
    // Every drop the build reports, as whole lines and as a closed set: a
    // reason that changes wording, appears twice, or goes missing fails here.
    // GAP means this adapter has no mapping and v0.1 expects that; DAMAGE
    // means the input is not what CDM says it should be. The entity reasons
    // are defined by `unsupported_reason` in aetia-cadets, the event ones by
    // its `source.rs`.
    let mut drops: Vec<&str> = s
        .lines()
        .filter(|l| l.trim_start().starts_with("unsupported "))
        .collect();
    drops.sort_unstable();
    let expected = [
        // DAMAGE
        "  unsupported entity records: 1 x FileObject with an undecodable uuid",
        // GAP
        "  unsupported entity records: 1 x MemoryObject",
        // GAP
        "  unsupported entity records: 1 x Subject of type SUBJECT_THREAD",
        // DAMAGE
        "  unsupported entity records: 1 x Subject with a missing or unreadable type",
        // GAP: bookkeeping, not a flow this model represents.
        "  unsupported events: 1 x EVENT_OPEN on File",
        // DAMAGE: a dangling reference, not a missing mapping.
        "  unsupported events: 1 x EVENT_READ whose object was never defined",
    ];
    assert_eq!(
        drops, expected,
        "drop breakdown changed:
{s}"
    );

    let g = Graph::open(&out).expect("open");
    assert_eq!(g.counts().edges, 1, "the one mappable event still landed");
    assert_eq!(g.report().events_unsupported, 2);
    assert_eq!(g.nodes_by_path("/tmp/vUgefal").len(), 1);
}

#[test]
fn the_malformed_fixture_fails_a_strict_build() {
    let d = fresh("the_malformed_fixture_fails_a_strict_build");
    let input = aetia_fixtures::malformed_trace(&d).expect("fixture");
    let out = d.join("malformed-strict.aetia");
    let err = build(&input, &out, true, None, None).unwrap_err();
    assert!(err.to_string().contains("malformed = 1"), "{err}");
    assert!(!out.exists(), "a strict failure leaves no snapshot");
}
