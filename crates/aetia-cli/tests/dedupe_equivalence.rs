//! The central claim of the deduplication work: collapsing exact-duplicate
//! edges changes no answer. Every assertion here is a thing that must NOT move.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use aetia_cli::{build, BudgetArgs, Format, QueryKind, SourceKind};
use aetia_graph::Graph;
use aetia_model::EdgeId;

/// A directory unique per process and per call: tests run in parallel.
fn temp(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "aetia-dedupe-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Compared as a multiset of `(src, dst, kind, ts)` rather than by edge id,
/// because ids renumber and the deduped build emits in grouped order. Each
/// edge contributes one row per source offset it carries, so a collapsed edge
/// standing for N records contributes the same N rows the N edges did.
fn edge_multiset(g: &Graph) -> Vec<(u32, u32, u8, i64)> {
    let mut v: Vec<_> = (0..g.counts().edges as u32)
        .flat_map(|i| {
            let e = g.edge(EdgeId(i));
            let row = (e.src().0, e.dst().0, e.kind() as u8, e.ts().0);
            std::iter::repeat_n(row, e.source_offsets().len())
        })
        .collect();
    v.sort_unstable();
    v
}

/// Every source offset in the graph, sorted. Nothing may be discarded.
fn offsets(g: &Graph) -> Vec<u64> {
    let mut v: Vec<u64> = (0..g.counts().edges as u32)
        .flat_map(|i| g.edge(EdgeId(i)).source_offsets().to_vec())
        .collect();
    v.sort_unstable();
    v
}

fn why_json(snapshot: &Path, selector: &str) -> serde_json::Value {
    let (out, _code) = aetia_cli::run_closure_query(
        snapshot,
        QueryKind::Why,
        selector,
        None,
        None,
        BudgetArgs {
            max_nodes: None,
            max_edges: None,
            max_depth: None,
        },
        Format::Json,
        false,
        false,
    )
    .expect("query");
    serde_json::from_str(&out).expect("json")
}

/// The node set of a document's first result, as `(entity, path)` pairs.
fn node_set(doc: &serde_json::Value) -> BTreeSet<(String, String)> {
    doc["results"][0]["nodes"]
        .as_array()
        .expect("nodes array")
        .iter()
        .map(|n| (n["entity"].to_string(), n["path"].to_string()))
        .collect()
}

/// Everything about a `why` document that dedupe must not move.
fn assert_same_answer(a: &serde_json::Value, b: &serde_json::Value, what: &str) {
    assert_eq!(node_set(a), node_set(b), "{what}: node set");
    for key in ["result", "roots", "severed", "severed_at", "truncated_at"] {
        assert_eq!(
            a["results"][0][key], b["results"][0][key],
            "{what}: results[0].{key}"
        );
    }
    assert_eq!(
        a["results"][0]["result"]["complete"], b["results"][0]["result"]["complete"],
        "{what}: complete"
    );
    assert_eq!(
        a["provenance"]["inputs"], b["provenance"]["inputs"],
        "{what}: provenance.inputs"
    );
}

#[test]
fn dedupe_preserves_every_scenario_fixture() {
    // builders() is called twice because freeze() consumes the builder.
    for ((name, plain), (_, mut dd)) in aetia_fixtures::builders()
        .into_iter()
        .zip(aetia_fixtures::builders())
    {
        let a = plain.freeze();
        dd.dedupe_edges();
        let b = dd.freeze();

        println!(
            "{name}: edges plain={} dedup={}",
            a.counts().edges,
            b.counts().edges
        );
        assert_eq!(a.counts().nodes, b.counts().nodes, "{name}: node count");
        assert_eq!(
            edge_multiset(&a),
            edge_multiset(&b),
            "{name}: edge multiset"
        );
        assert_eq!(offsets(&a), offsets(&b), "{name}: every offset survives");
        assert_eq!(
            a.report().duplicate_edges,
            b.report().duplicate_edges,
            "{name}: section 5's baseline figure"
        );
        assert_eq!(
            a.report().severed_nodes,
            b.report().severed_nodes,
            "{name}: severance marks nodes, not edges, so dedupe cannot touch it"
        );
    }
}

#[test]
fn dedupe_changes_no_answer_when_it_actually_collapses() {
    let dir = temp("doubled");
    let input = aetia_fixtures::wget_drop_trace(&dir).expect("fixture");
    let single = dir.join("single.aetia");
    let plain = dir.join("plain.aetia");
    let dd = dir.join("dedup.aetia");

    let doubled = vec![input.clone(), input.clone()];
    build(
        std::slice::from_ref(&input),
        &single,
        SourceKind::Cadets,
        false,
        None,
        None,
        false,
    )
    .expect("single");
    build(
        &doubled,
        &plain,
        SourceKind::Cadets,
        false,
        None,
        None,
        false,
    )
    .expect("plain");
    build(&doubled, &dd, SourceKind::Cadets, false, None, None, true).expect("dedup");

    let (gs, gp, gd) = (
        Graph::open(&single).expect("single"),
        Graph::open(&plain).expect("plain"),
        Graph::open(&dd).expect("dedup"),
    );

    // The collapse is real, and this is the assertion that keeps it real:
    // remove dedupe_edges() and the deduped count reads n * 2.
    let n = gs.counts().edges;
    println!(
        "doubled: single={n} plain={} dedup={}",
        gp.counts().edges,
        gd.counts().edges
    );
    assert!(n > 0, "the fixture must produce edges at all");
    assert_eq!(
        gp.counts().edges,
        n * 2,
        "the doubled trace must double the edges"
    );
    assert_eq!(gd.counts().edges, n, "dedupe must collapse it two-to-one");

    // And no answer moved.
    assert_eq!(gp.counts().nodes, gd.counts().nodes, "node count");
    assert_eq!(edge_multiset(&gp), edge_multiset(&gd), "edge multiset");
    assert_eq!(offsets(&gp), offsets(&gd), "every record stays reachable");
    assert_eq!(
        offsets(&gd).len() as u64,
        n * 2,
        "two offsets per collapsed edge"
    );

    // Query parity on the build that actually collapses.
    let (qp, qd) = (
        why_json(&plain, "/tmp/vUgefal"),
        why_json(&dd, "/tmp/vUgefal"),
    );
    assert!(!node_set(&qd).is_empty(), "the query must reach something");
    assert_same_answer(&qp, &qd, "why(/tmp/vUgefal) on the doubled trace");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dedupe_keeps_the_false_dependency_guarantee_through_auditd() {
    let dir = temp("auditd");
    let input = aetia_fixtures::auditd_false_dependency_trace(&dir).expect("trace");
    let plain = dir.join("plain.aetia");
    let dd = dir.join("dedup.aetia");
    let inputs = vec![input];
    build(
        &inputs,
        &plain,
        SourceKind::Auditd,
        false,
        None,
        None,
        false,
    )
    .expect("plain");
    build(&inputs, &dd, SourceKind::Auditd, false, None, None, true).expect("dedup");

    let (gp, gd) = (
        Graph::open(&plain).expect("plain"),
        Graph::open(&dd).expect("dedup"),
    );
    println!(
        "auditd: edges plain={} dedup={}",
        gp.counts().edges,
        gd.counts().edges
    );
    assert!(gp.counts().edges > 0, "the trace must produce edges");
    assert_eq!(gp.counts().nodes, gd.counts().nodes, "node count");
    assert_eq!(edge_multiset(&gp), edge_multiset(&gd), "edge multiset");
    assert_eq!(offsets(&gp), offsets(&gd), "every offset survives");

    let (qp, qd) = (
        why_json(&plain, "/var/tmp/payload"),
        why_json(&dd, "/var/tmp/payload"),
    );
    assert_same_answer(&qp, &qd, "why(/var/tmp/payload)");
    // The decisive claim: the secret is read after the payload is written, so
    // it is never in the explanation, in either build.
    for (label, doc) in [("plain", &qp), ("dedup", &qd)] {
        let nodes = node_set(doc);
        assert!(
            nodes.iter().any(|(_, p)| p.contains("/var/tmp/payload")),
            "{label}: the payload itself must be in the answer"
        );
        assert!(
            !nodes.iter().any(|(_, p)| p.contains("/var/lib/secret")),
            "{label}: the secret must not explain the payload"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
