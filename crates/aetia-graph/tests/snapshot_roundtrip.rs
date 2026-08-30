use aetia_graph::{Graph, GraphBuilder, SnapshotError, FORMAT_VERSION};
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, NodeId, NodeKind, Timestamp};

fn sample() -> Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");
    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.pid = Some(4991);
    p.attrs.cmdline = Some("wget http://host/x".into());
    let mut f = EntityRef::new(EntityId(2), NodeKind::File);
    f.attrs.path = Some("/tmp/vUgefal".into());
    let net = || EntityRef::new(EntityId(3), NodeKind::NetworkEndpoint);

    b.push(Event { ts: Timestamp(5), kind: EdgeKind::Recv, src: net(), dst: p.clone(), source_offset: 1 });
    b.push(Event { ts: Timestamp(10), kind: EdgeKind::Write, src: p.clone(), dst: f.clone(), source_offset: 2 });
    b.push(Event { ts: Timestamp(20), kind: EdgeKind::Write, src: p, dst: f, source_offset: 3 });
    b.freeze()
}

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("aetia-roundtrip");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn a_reopened_graph_is_indistinguishable_through_the_public_api() {
    let path = tmp("rt.aetia");
    let built = sample();
    built.write_snapshot(&path).expect("write");
    let opened = Graph::open(&path).expect("open");

    assert_eq!(opened.counts(), built.counts());

    for n in 0..built.counts().nodes as u32 {
        let (a, b) = (built.node(NodeId(n)), opened.node(NodeId(n)));
        assert_eq!(a.kind(), b.kind());
        assert_eq!(a.entity(), b.entity());
        assert_eq!(a.first_ts(), b.first_ts());
        assert_eq!(a.last_ts(), b.last_ts());
        assert_eq!(a.pid(), b.pid());
        assert_eq!(a.path(), b.path());
        assert_eq!(a.cmdline(), b.cmdline());
    }

    for n in 0..built.counts().nodes as u32 {
        let a: Vec<(u32, i64, u64)> = built
            .incoming(NodeId(n), Timestamp(i64::MAX))
            .map(|e| (e.src().0, e.ts().0, e.source_offset()))
            .collect();
        let b: Vec<(u32, i64, u64)> = opened
            .incoming(NodeId(n), Timestamp(i64::MAX))
            .map(|e| (e.src().0, e.ts().0, e.source_offset()))
            .collect();
        assert_eq!(a, b);
    }
}

#[test]
fn indexes_survive_the_round_trip() {
    let path = tmp("rt-index.aetia");
    sample().write_snapshot(&path).expect("write");
    let g = Graph::open(&path).expect("open");

    assert_eq!(g.nodes_by_path("/tmp/vUgefal").len(), 1);
    assert_eq!(g.nodes_by_pid(4991).len(), 1);
    assert_eq!(g.node_by_entity(EntityId(2)), Some(NodeId(2)));
}

#[test]
fn the_report_travels_inside_the_snapshot() {
    let path = tmp("rt-report.aetia");
    let built = sample();
    built.write_snapshot(&path).expect("write");
    let g = Graph::open(&path).expect("open");

    assert_eq!(g.report().source_name, "test");
    assert_eq!(g.report().adapter_version, "0.1.0");
    assert_eq!(g.report().events_seen, built.report().events_seen);
    assert_eq!(g.report().events_mapped, 3);
    assert_eq!(g.report().duplicate_edges, built.report().duplicate_edges);
    assert_eq!(g.report().node_count_of(NodeKind::Process), 1);
}

#[test]
fn a_file_that_is_not_a_snapshot_is_rejected() {
    let path = tmp("garbage.aetia");
    std::fs::write(&path, b"this is not a snapshot at all, not even close").unwrap();
    assert_eq!(Graph::open(&path).unwrap_err(), SnapshotError::BadMagic);
}

#[test]
fn a_wrong_format_version_is_a_hard_error() {
    let path = tmp("badver.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[8..12].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::UnsupportedVersion { found: FORMAT_VERSION + 1, expected: FORMAT_VERSION }
    );
}

#[test]
fn a_truncated_snapshot_fails_cleanly() {
    let path = tmp("short.aetia");
    sample().write_snapshot(&path).expect("write");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();

    assert_eq!(Graph::open(&path).unwrap_err(), SnapshotError::Truncated);
}

#[test]
fn verify_all_detects_a_corrupted_section() {
    let path = tmp("corrupt.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("header is still intact, so open succeeds");
    assert!(matches!(g.verify_all(), Err(SnapshotError::CorruptSection { .. })));
}
