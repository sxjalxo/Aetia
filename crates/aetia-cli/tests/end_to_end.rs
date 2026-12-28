use aetia_cli::{build, BuildOptions, SourceKind};
use aetia_graph::Graph;
use aetia_model::{EdgeKind, NodeKind, Timestamp};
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
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");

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
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");

    let g = Graph::open(&out).expect("open");
    let target = g.nodes_by_path("/tmp/vUgefal")[0];
    let sg = why(&g, target, g.node(target).last_ts(), Budgets::unlimited());

    // Five entity records (ordinals 0-4) precede the four events (5-8).
    let mut got: Vec<(EdgeKind, u64)> = sg
        .edges
        .iter()
        .map(|e| {
            (
                g.edge(*e).kind(),
                g.edge(*e).source_offset().expect("a sound snapshot"),
            )
        })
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
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .expect("strict: nothing here is damaged");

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
    let s = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("non-strict build succeeds");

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

    // Drop CLASS decides attribution. This fixture drops one of each class
    // over the SAME two nodes: `EVENT_OPEN on File` is a GAP that lost no
    // edge, so it marks nothing; `EVENT_READ whose object was never defined`
    // is DAMAGE that lost one, so it marks the subject it named, inbound,
    // because a read runs object-to-subject.
    let file = g.nodes_by_path("/tmp/vUgefal")[0];
    assert!(
        !g.node(file).severed_inbound() && !g.node(file).severed_outbound(),
        "a bookkeeping drop must not mark its endpoints: {:?}",
        g.node(file).severance_reason()
    );
    let proc = g
        .node_by_entity(aetia_model::EntityId(1))
        .expect("the writing process");
    assert!(g.node(proc).severed_inbound());
    assert!(
        !g.node(proc).severed_outbound(),
        "only the side the read would have filled is lost"
    );
    assert_eq!(
        g.node(proc).severance_reason(),
        Some("EVENT_READ whose object was never defined")
    );
}

#[test]
fn the_malformed_fixture_fails_a_strict_build() {
    let d = fresh("the_malformed_fixture_fails_a_strict_build");
    let input = aetia_fixtures::malformed_trace(&d).expect("fixture");
    let out = d.join("malformed-strict.aetia");
    let err = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions {
            strict: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("malformed = 1"), "{err}");
    assert!(!out.exists(), "a strict failure leaves no snapshot");
}

/// `docs/design.md` §8 calls `false-dependency` its decisive test because it
/// fails under a time-blind traversal. This is its counterpart: it must fail
/// under a severance-blind traversal. Before this plan, `why` returned a
/// confident answer labelling the severed node a root.
#[test]
fn a_severed_ancestor_chain_is_reported_not_presented_as_complete() {
    let name = "a_severed_ancestor_chain_is_reported_not_presented_as_complete";
    let input_of = aetia_fixtures::severed_frontier_trace;
    assert_severed_frontier(name, input_of);
}

/// Same trace, dropped event last in the file: severance must not depend on
/// record order.
#[test]
fn the_severed_frontier_does_not_depend_on_record_order() {
    assert_severed_frontier(
        "the_severed_frontier_does_not_depend_on_record_order",
        aetia_fixtures::severed_frontier_trace_drop_last,
    );
}

fn assert_severed_frontier(
    test: &str,
    fixture: fn(&std::path::Path) -> std::io::Result<std::path::PathBuf>,
) {
    let dir = fresh(test);
    let input = fixture(&dir).expect("fixture");
    let out = dir.join("severed.aetia");

    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("lenient build");
    // DAMAGE, not a gap: a write is a flow this model represents, so this drop
    // really did lose a causal edge. A bookkeeping drop would lose none and
    // would leave the answer complete, which is why it cannot be used here.
    assert!(
        summary.contains("unsupported events: 1 x EVENT_WRITE whose subject was never defined"),
        "{summary}"
    );
    // One mark, inbound, on the pipe: the stored counts the snapshot carries
    // and `inspect` reads without scanning.
    assert!(
        summary.contains("severed nodes: 1 (inbound 1, outbound 0;"),
        "{summary}"
    );
    // The writing process is defined by no record, so its half of the drop
    // cannot be placed on a node; the user must be told.
    assert!(summary.contains("unattributable drops: 1 "), "{summary}");

    // The summary scrolls away; the snapshot does not. `inspect` must be able
    // to describe its own drops.
    let described =
        aetia_cli::inspect(&out, false, aetia_cli::InspectFormat::Text).expect("inspect");
    assert!(
        described.contains("severed nodes: 1 (inbound 1, outbound 0;"),
        "{described}"
    );
    assert!(described.contains("unattributable drops: 1"), "{described}");

    let g = Graph::open(&out).expect("open");
    let target = g.nodes_by_path("/tmp/payload")[0];
    let sg = why(&g, target, Timestamp(i64::MAX), Budgets::default());

    assert!(
        !sg.complete,
        "the chain is severed, so this answer is not complete"
    );
    assert_eq!(sg.severed_at.len(), 1, "exactly one frontier was severed");
    assert!(
        !sg.roots.contains(&sg.severed_at[0]),
        "the severed frontier must not also be reported as a root"
    );
    assert_eq!(g.node(sg.severed_at[0]).kind(), NodeKind::Pipe);

    // Exit 3 comes from `complete`, not from a budget: no budget is set here.
    let (_, code) = aetia_cli::run_closure_query(
        &out,
        aetia_cli::QueryKind::Why,
        "/tmp/payload",
        None,
        None,
        None,
        aetia_cli::BudgetArgs {
            max_nodes: None,
            max_edges: None,
            max_depth: None,
        },
        aetia_cli::Format::Text,
        true,
        false,
        false,
    )
    .expect("query");
    assert_eq!(code.code(), 3);
}

/// A drop on an interior node changes nothing. Without this, the frontier-only
/// rule drifts into "any drop anywhere" and the flag stops carrying
/// information on real data.
#[test]
fn an_interior_drop_leaves_the_end_to_end_answer_complete() {
    let dir = fresh("an_interior_drop_leaves_the_end_to_end_answer_complete");
    let input = aetia_fixtures::pipe_flow_trace(&dir).expect("fixture");
    let out = dir.join("pipe.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    // Per-kind counts travel in the snapshot and reached no human until now:
    // nothing could say how many of the new pipe edges a build produced.
    assert!(
        summary.contains("node kinds: Process 2   File 1   Pipe 1"),
        "{summary}"
    );
    assert!(
        summary.contains("edge kinds: Write 1   PipeWrite 1   PipeRead 1"),
        "{summary}"
    );
    // The fixture really drops a record, and one of a class that loses an
    // edge, or this test proves nothing.
    assert!(
        summary.contains("unsupported events: 1 x EVENT_WRITE whose subject was never defined"),
        "{summary}"
    );

    let g = Graph::open(&out).expect("open");
    let target = g.nodes_by_path("/tmp/out")[0];
    let sg = why(&g, target, Timestamp(i64::MAX), Budgets::default());

    // The drop is attributed to a node the walk passes THROUGH.
    let pipe = *sg
        .nodes
        .iter()
        .find(|n| g.node(**n).kind() == NodeKind::Pipe)
        .expect("pipe in the answer");
    assert!(
        g.node(pipe).severed_inbound(),
        "the pipe carries the drop's mark"
    );
    assert!(
        g.incoming(pipe, Timestamp(i64::MAX)).next().is_some(),
        "and was walked past"
    );

    assert!(sg.severed_at.is_empty(), "{:?}", sg.severed_at);
    assert!(
        sg.complete,
        "pipe flow is now represented, so nothing is missing"
    );
}

/// Pipe flow reaches the writer through the pipe node, with both pipe edges and
/// the time filter respected.
#[test]
fn why_reaches_a_pipe_writer_through_the_pipe() {
    let dir = fresh("why_reaches_a_pipe_writer_through_the_pipe");
    let input = aetia_fixtures::pipe_flow_trace(&dir).expect("fixture");
    let out = dir.join("pipe.aetia");
    build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");

    let g = Graph::open(&out).expect("open");
    let target = g.nodes_by_path("/tmp/out")[0];
    let sg = why(&g, target, Timestamp(i64::MAX), Budgets::default());

    let kinds: std::collections::BTreeSet<&str> =
        sg.edges.iter().map(|e| g.edge(*e).kind().name()).collect();
    assert!(kinds.contains("PipeWrite"), "{kinds:?}");
    assert!(kinds.contains("PipeRead"), "{kinds:?}");
    assert!(
        sg.nodes.iter().any(|n| g.node(*n).kind() == NodeKind::Pipe),
        "the pipe itself is in the explanation"
    );

    // Before the write at ts 1000 the writer cannot have influenced anything;
    // reversed pipe directions would let it through.
    let early = why(&g, target, Timestamp(999), Budgets::default());
    assert!(
        !early.nodes.iter().any(|n| g.node(*n).pid() == Some(100)),
        "the writer must not be reached before it wrote"
    );
}

/// The reply came from the server, which no record joins to the client's socket.
/// An answer that stopped at the socket and called itself whole would be saying
/// the client is where the file came from.
#[test]
fn an_answer_that_ends_at_a_unix_socket_is_not_complete() {
    let d = fresh("an_answer_that_ends_at_a_unix_socket_is_not_complete");
    let input = aetia_fixtures::unix_socket_trace(&d).expect("fixture");
    let out = d.join("socket.aetia");
    let summary = build(
        std::slice::from_ref(&input),
        &out,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("build");
    let g = Graph::open(&out).expect("open");
    let r = g.report();
    assert_eq!((g.counts().edges, r.events_unsupported), (6, 0));
    assert_eq!(r.unattributable_drops, 0, "nothing was dropped:\n{summary}");

    let node = |n| g.node_by_entity(aetia_model::EntityId(n)).expect("node");
    let reply = g.nodes_by_path("/tmp/reply")[0];
    let sg = why(&g, reply, g.node(reply).last_ts(), Budgets::unlimited());
    assert!(!sg.complete);
    assert_eq!(sg.severed_at, [node(3)], "the client's own socket");
    assert!(sg.roots.is_empty(), "{:?}", sg.roots);
    let mut nodes = sg.nodes.clone();
    nodes.sort();
    let mut want = vec![node(1), node(3), reply];
    want.sort();
    assert_eq!(nodes, want, "not the request, which explains nothing here");
    assert_eq!(
        g.node(node(3)).severance_reason(),
        Some("a unix socket whose other side the log does not name")
    );

    // And forward: what the client asked for went somewhere this cannot follow.
    let sg = aetia_query::impact(&g, node(1), Timestamp(1), Budgets::unlimited());
    assert!(!sg.complete);
    assert_eq!(sg.severed_at.len(), 1, "{:?}", sg.severed_at);
}
