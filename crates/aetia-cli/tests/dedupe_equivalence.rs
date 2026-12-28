//! The central claim of the deduplication work: collapsing exact-duplicate
//! edges changes no answer. Every assertion here is a thing that must NOT move.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use aetia_cli::{build, BudgetArgs, BuildOptions, Format, QueryKind, SourceKind};
use aetia_graph::Graph;
use aetia_model::EdgeId;
use aetia_model::Fidelity;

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
    query_json(snapshot, QueryKind::Why, selector)
}

fn query_json(snapshot: &Path, kind: QueryKind, selector: &str) -> serde_json::Value {
    let (out, _code) = aetia_cli::run_closure_query(
        snapshot,
        kind,
        selector,
        None,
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
        false,
    )
    .expect("query");
    serde_json::from_str(&out).expect("json")
}

fn query_text(snapshot: &Path, kind: QueryKind, selector: &str, format: Format) -> String {
    let (out, _code) = aetia_cli::run_closure_query(
        snapshot,
        kind,
        selector,
        None,
        None,
        None,
        BudgetArgs {
            max_nodes: None,
            max_edges: None,
            max_depth: None,
        },
        format,
        false,
        false,
        false,
    )
    .expect("query");
    out
}

/// The node set of a document's first result, as `(id, entity, path)` triples.
/// The id is in the key so a node missing both other fields cannot compare
/// equal to another such node.
fn node_set(doc: &serde_json::Value) -> BTreeSet<(String, String, String)> {
    doc["results"][0]["nodes"]
        .as_array()
        .expect("nodes array")
        .iter()
        .map(|n| {
            (
                n["id"].to_string(),
                n["entity"].to_string(),
                n["path"].to_string(),
            )
        })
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

    // The evidence chain: a collapsed edge must name every record it stands
    // for. Compared as rows weighted by offset count, and as the flattened
    // offset list, because the deduped document has fewer, fatter edges.
    let (rows_a, offs_a) = edge_rows(a);
    let (rows_b, offs_b) = edge_rows(b);
    assert_eq!(rows_a, rows_b, "{what}: edge rows weighted by offset count");
    assert_eq!(
        offs_a, offs_b,
        "{what}: every source offset in the document"
    );
}

/// `results[0].edges` as `(src, dst, kind, ts)` rows, one per source offset,
/// plus the flattened sorted offsets.
type Row = (String, String, String, String);

fn edge_rows(doc: &serde_json::Value) -> (Vec<Row>, Vec<u64>) {
    let mut rows = Vec::new();
    let mut offs = Vec::new();
    for e in doc["results"][0]["edges"].as_array().expect("edges array") {
        let o: Vec<u64> = e["source_offsets"]
            .as_array()
            .unwrap_or_else(|| panic!("edge has no source_offsets array: {e}"))
            .iter()
            .map(|x| x.as_u64().expect("u64 offset"))
            .collect();
        for _ in &o {
            rows.push((
                e["src"].to_string(),
                e["dst"].to_string(),
                e["kind"].to_string(),
                e["ts"].to_string(),
            ));
        }
        offs.extend(o);
    }
    rows.sort();
    offs.sort_unstable();
    (rows, offs)
}

#[test]
fn dedupe_preserves_every_scenario_fixture() {
    // builders() is called twice because freeze() consumes the builder.
    for ((name, plain), (_, mut dd)) in aetia_fixtures::builders()
        .into_iter()
        .zip(aetia_fixtures::builders())
    {
        let a = plain.freeze(Fidelity::unqualified());
        dd.dedupe_edges();
        let b = dd.freeze(Fidelity::unqualified());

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
        BuildOptions::default(),
    )
    .expect("single");
    build(
        &doubled,
        &plain,
        SourceKind::Cadets,
        BuildOptions::default(),
    )
    .expect("plain");
    build(
        &doubled,
        &dd,
        SourceKind::Cadets,
        BuildOptions {
            dedupe: true,
            ..Default::default()
        },
    )
    .expect("dedup");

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
    // One copy is the no-op parity case. Two copies collapse for real; the
    // auditd offset is the audit serial, so the duplicates carry IDENTICAL
    // offsets, and both must still be kept.
    for copies in [1usize, 2] {
        let dir = temp("auditd");
        let single = aetia_fixtures::auditd_false_dependency_trace(&dir).expect("trace");
        // The auditd adapter reads exactly one input, so the trace is repeated
        // inside one file rather than passed twice.
        let input = dir.join("repeated.log");
        let text = std::fs::read(&single).expect("read trace");
        std::fs::write(&input, text.repeat(copies)).expect("write repeated");
        let plain = dir.join("plain.aetia");
        let dd = dir.join("dedup.aetia");
        let inputs = vec![input];
        build(&inputs, &plain, SourceKind::Auditd, BuildOptions::default()).expect("plain");
        build(
            &inputs,
            &dd,
            SourceKind::Auditd,
            BuildOptions {
                dedupe: true,
                ..Default::default()
            },
        )
        .expect("dedup");

        let (gp, gd) = (
            Graph::open(&plain).expect("plain"),
            Graph::open(&dd).expect("dedup"),
        );
        let n = gp.counts().edges / copies as u64;
        println!(
            "auditd x{copies}: edges plain={} dedup={} offsets={}",
            gp.counts().edges,
            gd.counts().edges,
            offsets(&gd).len()
        );
        assert!(n > 0, "the trace must produce edges");
        assert_eq!(gd.counts().edges, n, "dedupe leaves one edge per record");
        assert_eq!(gp.counts().nodes, gd.counts().nodes, "node count");
        assert_eq!(edge_multiset(&gp), edge_multiset(&gd), "edge multiset");
        assert_eq!(offsets(&gp), offsets(&gd), "every offset survives");
        assert_eq!(
            offsets(&gd).len() as u64,
            n * copies as u64,
            "every record keeps an offset, equal or not"
        );

        let (qp, qd) = (
            why_json(&plain, "/var/tmp/payload"),
            why_json(&dd, "/var/tmp/payload"),
        );
        assert_same_answer(&qp, &qd, "why(/var/tmp/payload)");
        // The decisive claim: the secret is read after the payload is
        // written, so it is never in the explanation, in either build.
        for (label, doc) in [("plain", &qp), ("dedup", &qd)] {
            let nodes = node_set(doc);
            assert!(
                nodes.iter().any(|(_, _, p)| p.contains("/var/tmp/payload")),
                "{label} x{copies}: the payload itself must be in the answer"
            );
            assert!(
                !nodes.iter().any(|(_, _, p)| p.contains("/var/lib/secret")),
                "{label} x{copies}: the secret must not explain the payload"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// `--dedupe` and `--limit` set facts on the same builder in the same place in
/// `ingest_and_write`, and nothing exercised the two together. The failure this
/// guards is a bounded deduplicated build that loses the record of its own
/// bound, which would let a partial graph pass for a whole one.
#[test]
fn dedupe_with_a_limit_records_the_limit_and_answers_like_a_plain_prefix() {
    // split-a is eight records (three events); split-b is the final
    // EVENT_WRITE alone. Three copies of split-b make eleven records, so a
    // limit of ten cuts the last copy: the Write group is two records rather
    // than three, and it still collapses.
    const LIMIT: u64 = 10;
    let dir = temp("limit");
    let parts = aetia_fixtures::split_trace(&dir).expect("fixture");
    let inputs = vec![
        parts[0].clone(),
        parts[1].clone(),
        parts[1].clone(),
        parts[1].clone(),
    ];
    let plain = dir.join("plain.aetia");
    let dd = dir.join("dedup.aetia");
    build(
        &inputs,
        &plain,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(LIMIT),
            ..Default::default()
        },
    )
    .expect("plain");
    build(
        &inputs,
        &dd,
        SourceKind::Cadets,
        BuildOptions {
            limit: Some(LIMIT),
            dedupe: true,
            ..Default::default()
        },
    )
    .expect("dedup");
    let (gp, gd) = (
        Graph::open(&plain).expect("plain"),
        Graph::open(&dd).expect("dedup"),
    );

    // The bound survives the flag, on both builds and through the snapshot.
    for (label, g) in [("plain", &gp), ("dedup", &gd)] {
        assert_eq!(
            g.report().limit_applied,
            Some(LIMIT),
            "{label}: --limit must still be recorded under --dedupe"
        );
        assert!(
            !g.report().truncated,
            "{label}: a limit the operator asked for is not a truncated read"
        );
    }
    assert!(!gp.report().deduped, "the plain build is not deduplicated");
    assert!(gd.report().deduped, "the deduped build says so");

    // The limit must actually bite, or this proves nothing: eleven records
    // unbounded give six edges, ten give five.
    println!(
        "limit: plain={} dedup={}",
        gp.counts().edges,
        gd.counts().edges
    );
    assert_eq!(
        gp.counts().edges,
        5,
        "ten records are three events plus two"
    );
    assert_eq!(gd.counts().edges, 4, "the two Writes collapse into one");

    // And the bounded deduplicated build answers as the bounded plain one.
    assert_eq!(gp.counts().nodes, gd.counts().nodes, "node count");
    assert_eq!(edge_multiset(&gp), edge_multiset(&gd), "edge multiset");
    assert_eq!(offsets(&gp), offsets(&gd), "every record stays reachable");
    let (qp, qd) = (
        why_json(&plain, "/tmp/vUgefal"),
        why_json(&dd, "/tmp/vUgefal"),
    );
    assert!(!node_set(&qd).is_empty(), "the query must reach something");
    assert_same_answer(&qp, &qd, "why(/tmp/vUgefal) on a bounded build");
    assert_eq!(
        qp["provenance"]["limit_applied"], qd["provenance"]["limit_applied"],
        "the query document reports the same bound either way"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dedupe_collapses_a_mixed_graph_without_moving_an_answer() {
    // split-b.bin is the final EVENT_WRITE alone, so repeating it duplicates
    // exactly one of the four edges. The result is the shape E3 actually has:
    // one group of three alongside three edges that collapse not at all.
    // Groups of uniform size cannot catch a per-group offset-range bug.
    let dir = temp("mixed");
    let parts = aetia_fixtures::split_trace(&dir).expect("fixture");
    let inputs = vec![
        parts[0].clone(),
        parts[1].clone(),
        parts[1].clone(),
        parts[1].clone(),
    ];
    let plain = dir.join("plain.aetia");
    let dd = dir.join("dedup.aetia");
    build(&inputs, &plain, SourceKind::Cadets, BuildOptions::default()).expect("plain");
    build(
        &inputs,
        &dd,
        SourceKind::Cadets,
        BuildOptions {
            dedupe: true,
            ..Default::default()
        },
    )
    .expect("dedup");
    let (gp, gd) = (
        Graph::open(&plain).expect("plain"),
        Graph::open(&dd).expect("dedup"),
    );

    let mut sizes: Vec<usize> = (0..gd.counts().edges as u32)
        .map(|i| gd.edge(aetia_model::EdgeId(i)).source_offsets().len())
        .collect();
    sizes.sort_unstable();
    println!(
        "mixed: plain={} dedup={} sizes={sizes:?}",
        gp.counts().edges,
        gd.counts().edges
    );

    assert_eq!(
        gp.counts().edges,
        6,
        "three copies of the Write plus three singles"
    );
    assert_eq!(gd.counts().edges, 4, "only the Write group collapses");
    assert_eq!(gp.counts().nodes, gd.counts().nodes, "node count");
    assert_eq!(edge_multiset(&gp), edge_multiset(&gd), "edge multiset");
    assert_eq!(offsets(&gp), offsets(&gd), "every record stays reachable");
    // The non-uniformity is the point: one edge owns three offsets, three own one.
    assert_eq!(
        sizes,
        vec![1, 1, 1, 3],
        "a group of three beside three singles"
    );

    for (kind, selector) in [
        (QueryKind::Why, "/tmp/vUgefal"),
        (QueryKind::Ancestors, "/tmp/vUgefal"),
        (QueryKind::Descendants, "/tmp/vUgefal"),
        (QueryKind::Descendants, "node:0"),
        (QueryKind::Impact, "node:0"),
    ] {
        let (qp, qd) = (
            query_json(&plain, kind, selector),
            query_json(&dd, kind, selector),
        );
        assert!(
            !node_set(&qd).is_empty(),
            "{kind:?} {selector}: reaches something"
        );
        assert_same_answer(&qp, &qd, &format!("{kind:?} {selector} on the mixed graph"));
    }

    // The text and dot surfaces answer identically too. `collapse` once counted
    // edges, so the group of three read `x1` here and `x3` on the plain build.
    //
    // Text is compared whole except for its footer. The footer's `edges: N` is
    // the number of STORED edges (6 plain, 4 deduplicated), the same figure the
    // JSON document reports as the length of its `edges` array; it is a count
    // of edges by definition and is meant to differ. Every tree line, which is
    // where `x{count}`, `(+N)` and `rec#` live, must match byte for byte.
    let body = |t: &str| -> String {
        t.lines()
            .filter(|l| !l.starts_with("complete:"))
            .collect::<Vec<_>>()
            .join(
                "
",
            )
    };
    let (tp, td) = (
        query_text(&plain, QueryKind::Why, "/tmp/vUgefal", Format::Text),
        query_text(&dd, QueryKind::Why, "/tmp/vUgefal", Format::Text),
    );
    assert!(
        tp.contains("Write x3") && tp.contains("(+2)"),
        "the plain answer must show the group of three, or this proves nothing: {tp}"
    );
    assert_eq!(body(&tp), body(&td), "text tree differs between builds");
    // §7's worked example. The `(N shown after collapse)` parenthetical appears
    // when display rows and stored edges disagree, which here is true of the
    // plain build and false of the deduplicated one -- every group in this
    // answer sits at a single timestamp. Pinned so the design document's
    // example cannot drift away from the rule it illustrates.
    assert!(
        tp.contains("edges: 6 (4 shown after collapse)"),
        "plain footer: {tp}"
    );
    assert!(td.contains("edges: 4"), "footer counts stored edges: {td}");
    assert!(
        !td.contains("shown after collapse"),
        "deduplicated footer must be bare here: {td}"
    );

    let (dp, ddd) = (
        query_text(&plain, QueryKind::Why, "/tmp/vUgefal", Format::Dot),
        query_text(&dd, QueryKind::Why, "/tmp/vUgefal", Format::Dot),
    );
    assert!(dp.contains("x3"), "dot must show the group of three: {dp}");
    assert_eq!(dp, ddd, "dot answer differs between builds");

    // The path renderer names every record behind a collapsed edge too: the
    // Write standing for three records prints `(+2)`, and a plain build, where
    // every edge is one record, prints no `(+` anywhere.
    let path = |snap: &Path| {
        aetia_cli::run_path_query(
            snap,
            "pid:4721",
            "/tmp/vUgefal",
            None,
            "0",
            Format::Text,
            false,
            false,
        )
        .expect("path")
        .0
    };
    let (pp, pd) = (path(&plain), path(&dd));
    println!(
        "path plain:
{pp}
path dedup:
{pd}"
    );
    assert!(pd.contains("(+2)"), "the collapsed Write must say so: {pd}");
    assert!(!pp.contains("(+"), "a plain path has no multiplicity: {pp}");
    assert_eq!(
        pd.replace(" (+2)", ""),
        pp,
        "the path answers differ by more than the (+N) suffix"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
