use aetia_graph::{Graph, GraphBuilder, SnapshotError, FORMAT_VERSION};
use aetia_model::{Attribution, Fidelity, IngestReport, InputRecord, Severed};
use aetia_model::{EdgeId, EdgeKind, EntityId, EntityRef, Event, NodeId, NodeKind, Timestamp};

/// The frozen sample. Every test that does not need to record a fact about
/// the build itself uses this.
fn sample() -> Graph {
    builder_with_one_write().freeze(Fidelity::unqualified())
}

/// `sample()` one step earlier: still a builder, so a test can record a fact
/// about the read before the freeze seals the report.
fn builder_with_one_write() -> GraphBuilder {
    let mut b = GraphBuilder::new("test", "0.1.0");
    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.pid = Some(4991);
    p.attrs.cmdline = Some("wget http://host/x".into());
    let mut f = EntityRef::new(EntityId(2), NodeKind::File);
    f.attrs.path = Some("/tmp/vUgefal".into());
    let net = || EntityRef::new(EntityId(3), NodeKind::NetworkEndpoint);

    b.push(Event {
        ts: Timestamp(5),
        kind: EdgeKind::Recv,
        src: net(),
        dst: p.clone(),
        source_offset: 1,
    });
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: p.clone(),
        dst: f.clone(),
        source_offset: 2,
    });
    b.push(Event {
        ts: Timestamp(20),
        kind: EdgeKind::Write,
        src: p,
        dst: f,
        source_offset: 3,
    });
    b
}

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("aetia-roundtrip");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// Populates every node column and exercises several edge kinds, so the
/// round-trip comparison below is not comparing None against None. Kept
/// separate from `sample`, whose event count other tests assert on.
fn rich_sample() -> Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");

    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.pid = Some(4991);
    p.attrs.ppid = Some(1);
    p.attrs.uid = Some(1000);
    p.attrs.cmdline = Some("wget http://host/x".into());
    p.attrs.exe_path = Some("/usr/bin/wget".into());
    p.attrs.username = Some("analyst".into());
    p.attrs.host = Some("alpha".into());

    let mut f = EntityRef::new(EntityId(2), NodeKind::File);
    f.attrs.path = Some("/tmp/vUgefal".into());

    let net = || {
        let mut n = EntityRef::new(EntityId(3), NodeKind::NetworkEndpoint);
        n.attrs.local_addr = Some("10.0.0.2".into());
        n.attrs.local_port = Some(51344);
        n.attrs.remote_addr = Some("203.0.113.9".into());
        n.attrs.remote_port = Some(80);
        n
    };

    let mut user = EntityRef::new(EntityId(4), NodeKind::User);
    user.attrs.uid = Some(1000);
    user.attrs.username = Some("analyst".into());

    let mut child = EntityRef::new(EntityId(5), NodeKind::Process);
    child.attrs.pid = Some(5007);
    child.attrs.ppid = Some(4991);
    child.attrs.exe_path = Some("/bin/sh".into());

    b.push(Event {
        ts: Timestamp(5),
        kind: EdgeKind::Recv,
        src: net(),
        dst: p.clone(),
        source_offset: 1,
    });
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: p.clone(),
        dst: f.clone(),
        source_offset: 2,
    });
    b.push(Event {
        ts: Timestamp(20),
        kind: EdgeKind::Write,
        src: p.clone(),
        dst: f.clone(),
        source_offset: 3,
    });
    b.push(Event {
        ts: Timestamp(25),
        kind: EdgeKind::RunsAs,
        src: user,
        dst: p.clone(),
        source_offset: 4,
    });
    b.push(Event {
        ts: Timestamp(30),
        kind: EdgeKind::Spawn,
        src: p,
        dst: child.clone(),
        source_offset: 5,
    });
    // The child writes the same file the parent did. This is what makes the
    // out and in permutations differ, so a mix-up between the two CSR arrays
    // is observable rather than masked by a symmetric fixture.
    b.push(Event {
        ts: Timestamp(35),
        kind: EdgeKind::Write,
        src: child,
        dst: f,
        source_offset: 6,
    });
    b.freeze(Fidelity::unqualified())
}

#[test]
fn a_reopened_graph_is_indistinguishable_through_the_public_api() {
    let path = tmp("rt.aetia");
    let built = rich_sample();
    built.write_snapshot(&path).expect("write");
    let opened = Graph::open(&path).expect("open");

    assert_eq!(opened.counts(), built.counts());

    // Both adjacency directions, compared as full edge identity rather than a
    // projection, so a swap confined to one CSR array cannot hide either.
    type Adj = Vec<(u32, u32, u32, EdgeKind, i64, Option<u64>)>;
    let inc = |g: &Graph, n: u32| -> Adj {
        g.incoming(NodeId(n), Timestamp(i64::MAX))
            .map(|e| {
                (
                    e.id().0,
                    e.src().0,
                    e.dst().0,
                    e.kind(),
                    e.ts().0,
                    e.source_offset(),
                )
            })
            .collect()
    };
    let out = |g: &Graph, n: u32| -> Adj {
        g.outgoing(NodeId(n), Timestamp(i64::MIN))
            .map(|e| {
                (
                    e.id().0,
                    e.src().0,
                    e.dst().0,
                    e.kind(),
                    e.ts().0,
                    e.source_offset(),
                )
            })
            .collect()
    };

    // Comparing built against opened runs both sides through the same
    // accessor, so it cannot see an accessor wired to the wrong column on
    // BOTH paths. Pin the concrete values as well.
    let proc = built.node(NodeId(1));
    assert_eq!(proc.kind(), NodeKind::Process);
    assert_eq!(proc.pid(), Some(4991));
    assert_eq!(proc.ppid(), Some(1));
    assert_eq!(proc.uid(), Some(1000));
    assert_eq!(proc.cmdline(), Some("wget http://host/x"));
    assert_eq!(proc.exe_path(), Some("/usr/bin/wget"));
    assert_eq!(proc.username(), Some("analyst"));
    assert_eq!(proc.host(), Some("alpha"));
    assert_eq!(proc.path(), None);

    let ep = built.node(NodeId(0));
    assert_eq!(ep.kind(), NodeKind::NetworkEndpoint);
    assert_eq!(ep.local_addr(), Some("10.0.0.2"));
    assert_eq!(ep.local_port(), Some(51344));
    assert_eq!(ep.remote_addr(), Some("203.0.113.9"));
    assert_eq!(ep.remote_port(), Some(80));
    assert_eq!(built.node(NodeId(2)).path(), Some("/tmp/vUgefal"));
    assert_eq!(built.node(NodeId(3)).kind(), NodeKind::User);

    // Direction is not symmetric, so this pins outgoing against incoming.
    let out_kinds: Vec<EdgeKind> = out(&built, 1).iter().map(|e| e.3).collect();
    assert_eq!(
        out_kinds,
        vec![EdgeKind::Write, EdgeKind::Write, EdgeKind::Spawn]
    );
    let in_kinds: Vec<EdgeKind> = inc(&built, 1).iter().map(|e| e.3).collect();
    assert_eq!(in_kinds, vec![EdgeKind::Recv, EdgeKind::RunsAs]);
    assert!(out(&built, 0).len() == 1 && inc(&built, 0).is_empty());

    // Every NodeView accessor, so a swap between two node columns cannot hide.
    for n in 0..built.counts().nodes as u32 {
        let (a, b) = (built.node(NodeId(n)), opened.node(NodeId(n)));
        assert_eq!(a.id(), b.id());
        assert_eq!(a.kind(), b.kind());
        assert_eq!(a.entity(), b.entity());
        assert_eq!(a.first_ts(), b.first_ts());
        assert_eq!(a.last_ts(), b.last_ts());
        assert_eq!(a.pid(), b.pid());
        assert_eq!(a.ppid(), b.ppid());
        assert_eq!(a.uid(), b.uid());
        assert_eq!(a.local_port(), b.local_port());
        assert_eq!(a.remote_port(), b.remote_port());
        assert_eq!(a.path(), b.path());
        assert_eq!(a.cmdline(), b.cmdline());
        assert_eq!(a.exe_path(), b.exe_path());
        assert_eq!(a.username(), b.username());
        assert_eq!(a.host(), b.host());
        assert_eq!(a.local_addr(), b.local_addr());
        assert_eq!(a.remote_addr(), b.remote_addr());
    }

    // Every EdgeView accessor, likewise.
    for e in 0..built.counts().edges as u32 {
        let (a, b) = (built.edge(EdgeId(e)), opened.edge(EdgeId(e)));
        assert_eq!(a.id(), b.id());
        assert_eq!(a.src(), b.src());
        assert_eq!(a.dst(), b.dst());
        assert_eq!(a.kind(), b.kind());
        assert_eq!(a.ts(), b.ts());
        assert_eq!(a.source_offset(), b.source_offset());
    }

    for n in 0..built.counts().nodes as u32 {
        assert_eq!(inc(&built, n), inc(&opened, n));
        assert_eq!(out(&built, n), out(&opened, n));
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
        SnapshotError::UnsupportedVersion {
            found: FORMAT_VERSION + 1,
            expected: FORMAT_VERSION
        }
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
    // A byte of the Report section (60), not the file's last byte: an empty
    // trailing section leaves the file ending in zero padding written by
    // `resize` before its (empty) body, and no CRC covers that padding.
    let e = entry_of(&bytes, 60);
    let last = (u64_at(&bytes, e + 8) + u64_at(&bytes, e + 16)) as usize - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("header is still intact, so open succeeds");
    assert!(matches!(
        g.verify_all(),
        Err(SnapshotError::CorruptSection { .. })
    ));
}

/// `SectionId::NodeSevered`: non-empty for every graph, so `--verify` must
/// catch a flipped byte in it.
#[test]
fn verify_all_detects_a_corrupted_severance_column() {
    let path = tmp("corrupt-severed.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    let off = u64_at(&bytes, entry_of(&bytes, 70) + 8) as usize;
    bytes[off] ^= 0xFF;
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("open does not hash bodies");
    assert_eq!(
        g.verify_all().unwrap_err(),
        SnapshotError::CorruptSection { id: 70 }
    );
}

const HEADER_LEN: usize = 40;
const ENTRY_LEN: usize = 40;
/// `SectionId::OutEdges`, which the tests below forge by number because the
/// enum itself is crate-private.
const SECTION_OUT_EDGES: u16 = 31;
/// `SectionId::OutOffsets`, likewise.
const SECTION_OUT_OFFSETS: u16 = 30;
/// `SectionId::InEdges`, likewise.
const SECTION_IN_EDGES: u16 = 33;
/// `SectionId::EntityIndexKey`, likewise. The path and pid key sections are
/// declared further down, beside the tests that first needed them.
const SECTION_ENTITY_INDEX_KEY: u16 = 54;
/// `SectionId::NodeKind`, `NodeEntity` and `EdgeKind`, likewise.
const SECTION_NODE_KIND: u16 = 1;
const SECTION_NODE_ENTITY: u16 = 4;
const SECTION_EDGE_KIND: u16 = 22;
/// `SectionId::EdgeSrc` and `EdgeDst`, likewise.
const SECTION_EDGE_SRC: u16 = 20;
const SECTION_EDGE_DST: u16 = 21;
/// `SectionId::StringBlob`, likewise.
const SECTION_STRING_BLOB: u16 = 40;
/// `SectionId::EdgeOffsetStart`, likewise.
const SECTION_EDGE_OFFSET_START: u16 = 25;

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Re-stamp the header section count and table checksum after editing the
/// table in place, so the forged file passes every check up to the one the
/// test is actually aiming at.
fn reseal(bytes: &mut [u8], entries: usize) {
    let table = bytes[HEADER_LEN..HEADER_LEN + entries * ENTRY_LEN].to_vec();
    bytes[32..36].copy_from_slice(&(entries as u32).to_le_bytes());
    bytes[36..40].copy_from_slice(&crc32fast::hash(&table).to_le_bytes());
}

#[test]
fn a_snapshot_whose_table_omits_a_section_is_rejected() {
    let path = tmp("missing-section.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    // Drop the last table entry and re-seal the table. Section bodies stay
    // where they are, since entry offsets are absolute, so every surviving
    // entry still validates: only the hole is detectable.
    let entries = u32_at(&bytes, 32) as usize;
    let last = HEADER_LEN + (entries - 1) * ENTRY_LEN;
    let dropped = u16_at(&bytes, last);
    bytes[last..last + ENTRY_LEN].fill(0);
    reseal(&mut bytes, entries - 1);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection { id: dropped }
    );
}

#[test]
fn a_section_length_that_is_not_a_whole_number_of_elements_is_rejected() {
    let path = tmp("ragged-section.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    // Entry 1 is the node_first_ts column: 8 bytes per element. One extra
    // byte leaves a trailing partial element, which a cast would fault on.
    let entries = u32_at(&bytes, 32) as usize;
    let entry = HEADER_LEN + ENTRY_LEN;
    let id = u16_at(&bytes, entry);
    assert_eq!(
        u16_at(&bytes, entry + 2),
        8,
        "node_first_ts is an i64 column"
    );
    let len = u64_at(&bytes, entry + 16);
    bytes[entry + 16..entry + 24].copy_from_slice(&(len + 1).to_le_bytes());
    reseal(&mut bytes, entries);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection { id }
    );
}

/// Byte offset of the table entry for a section id.
fn entry_of(bytes: &[u8], id: u16) -> usize {
    let entries = u32_at(bytes, 32) as usize;
    (0..entries)
        .map(|i| HEADER_LEN + i * ENTRY_LEN)
        .find(|&at| u16_at(bytes, at) == id)
        .expect("section is present in the table")
}

#[test]
fn a_corrupted_string_blob_is_rejected_rather_than_panicking() {
    let path = tmp("bad-blob.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    // Flip one blob byte to something that is not valid UTF-8. The section
    // table still checksums, because open deliberately does not hash bodies.
    let e = entry_of(&bytes, 40);
    let off = u64_at(&bytes, e + 8) as usize;
    bytes[off] = 0xFF;
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection { id: 40 }
    );
}

#[test]
fn a_section_whose_declared_element_size_is_wrong_is_rejected() {
    let path = tmp("bad-elem-size.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    // node_first_ts is an i64 column. Declaring 4-byte elements keeps the
    // length divisible, so only a check against the real element type of the
    // section catches it before an accessor casts the bytes.
    let entries = u32_at(&bytes, 32) as usize;
    let e = entry_of(&bytes, 2);
    bytes[e + 2..e + 4].copy_from_slice(&4u16.to_le_bytes());
    let len = u64_at(&bytes, e + 16);
    bytes[e + 16..e + 24].copy_from_slice(&(len - 4).to_le_bytes());
    reseal(&mut bytes, entries);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection { id: 2 }
    );
}

#[test]
fn verify_all_accepts_an_intact_snapshot() {
    let path = tmp("verify-ok.aetia");
    sample().write_snapshot(&path).expect("write");
    // Covers the widened loop bound: it must walk every table entry without
    // running off the end or reporting a false positive.
    assert_eq!(Graph::open(&path).expect("open").verify_all(), Ok(()));
}

#[test]
fn verify_all_on_a_built_graph_is_a_deliberate_no_op() {
    // An owned graph has never been serialized, so there is nothing to check.
    // This is documented behaviour, not a silent pass.
    assert_eq!(sample().verify_all(), Ok(()));
}

/// (a) The header's node/edge counts are cross-checked against every section
/// whose length they determine. Here the out-edge array claims fewer elements
/// than the header says there are edges, which without the check opens
/// successfully and then panics inside `outgoing` on a slice range.
#[test]
fn a_section_shorter_than_the_header_declares_is_rejected() {
    let path = tmp("short-section.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    let entries = u32_at(&bytes, 32) as usize;
    let e = entry_of(&bytes, SECTION_OUT_EDGES);
    let len = u64_at(&bytes, e + 16);
    let count = u64_at(&bytes, e + 24);
    assert!(count >= 2, "fixture must have enough edges to shorten");
    bytes[e + 16..e + 24].copy_from_slice(&(len - 4).to_le_bytes());
    bytes[e + 24..e + 32].copy_from_slice(&(count - 1).to_le_bytes());
    reseal(&mut bytes, entries);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: SECTION_OUT_EDGES
        }
    );
}

/// (b) Bit-rot inside the out-edge body leaves every declared size intact, so
/// no open-path check can see it — section bodies are deliberately not hashed
/// there. The accessors must therefore fail closed on the value itself: the
/// out-of-range entry is dropped, and no query panics.
#[test]
fn bit_rot_inside_the_out_edge_body_does_not_panic_a_query() {
    let path = tmp("rotted-out-edges.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    let e = entry_of(&bytes, SECTION_OUT_EDGES);
    let off = u64_at(&bytes, e + 8) as usize;
    bytes[off] = 0x7f; // edge index 127 in a 3-edge graph
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("declared sizes are untouched, so open succeeds");
    for n in 0..g.counts().nodes as u32 {
        let out: Vec<EdgeId> = g
            .outgoing(NodeId(n), Timestamp(i64::MIN))
            .map(|e| e.id())
            .collect();
        let inc: Vec<EdgeId> = g
            .incoming(NodeId(n), Timestamp(i64::MAX))
            .map(|e| e.id())
            .collect();
        for id in out.iter().chain(&inc) {
            assert!(
                (id.0 as u64) < g.counts().edges,
                "an out-of-range edge index was followed"
            );
        }
    }
    // Failing closed is not enough on its own: an entry was dropped, so a caller must be told.
    assert_eq!(
        g.check_reads(),
        Err(SnapshotError::Inconsistent {
            id: SECTION_OUT_EDGES
        })
    );
    // The rot is real, and verify_all is where it is meant to be reported.
    assert_eq!(
        g.verify_all(),
        Err(SnapshotError::CorruptSection {
            id: SECTION_OUT_EDGES
        })
    );
}

/// (b) again, for the OTHER direction, which read an unfollowable entry as one
/// past the time bound and cut the slice there. The entries after it went with
/// it, and nothing was noted, so a backward query answered that the target was
/// a root: its whole ancestry gone, `complete: true`, exit 0. The in-adjacency
/// of `sample()` holds the two writes, so dropping the first takes the second
/// as well.
#[test]
fn bit_rot_inside_the_in_edge_body_is_noted_and_not_read_as_the_end_of_time() {
    let path = tmp("rotted-in-edges.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    let e = entry_of(&bytes, SECTION_IN_EDGES);
    let off = u64_at(&bytes, e + 8) as usize;
    bytes[off] = 0x7f; // edge index 127 in a 3-edge graph
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("declared sizes are untouched, so open succeeds");
    for n in 0..g.counts().nodes as u32 {
        for e in g.incoming(NodeId(n), Timestamp(i64::MAX)) {
            assert!(
                (e.id().0 as u64) < g.counts().edges,
                "an out-of-range edge index was followed"
            );
        }
    }
    assert_eq!(
        g.check_reads(),
        Err(SnapshotError::Inconsistent {
            id: SECTION_IN_EDGES
        }),
        "an entry that cannot be followed must be reported, not treated as out of time"
    );
}

/// A key index is binary-searched, so keys out of order do not fail: the search
/// walks the wrong way and reports that the graph holds no such entity. That is
/// the one answer a provenance tool must never give wrongly, and it was given
/// with exit 0 and nothing said. Each of the three indexes is checked the way
/// `name_rows` has always checked the file names.
fn reverse_rows(bytes: &mut [u8], id: u16, elem: usize) {
    let e = entry_of(bytes, id);
    let off = u64_at(bytes, e + 8) as usize;
    let len = u64_at(bytes, e + 16) as usize;
    let rows: Vec<Vec<u8>> = (0..len / elem)
        .map(|i| bytes[off + i * elem..off + (i + 1) * elem].to_vec())
        .collect();
    for (i, row) in rows.iter().rev().enumerate() {
        bytes[off + i * elem..off + (i + 1) * elem].copy_from_slice(row);
    }
}

#[test]
fn an_entity_index_out_of_order_is_noted_rather_than_answering_that_nothing_matches() {
    let path = tmp("unordered-entity-index.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    reverse_rows(&mut bytes, SECTION_ENTITY_INDEX_KEY, 16);
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("declared sizes are untouched, so open succeeds");
    assert_eq!(g.node_by_entity(EntityId(1)), None, "the search misses");
    assert_eq!(
        g.check_reads(),
        Err(SnapshotError::Inconsistent {
            id: SECTION_ENTITY_INDEX_KEY
        }),
        "a miss on an index that is out of order must be reported as one"
    );
}

#[test]
fn a_pid_index_out_of_order_is_noted_rather_than_answering_that_nothing_matches() {
    let path = tmp("unordered-pid-index.aetia");
    two_processes().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    reverse_rows(&mut bytes, SECTION_PID_INDEX_KEY, 4);
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("declared sizes are untouched, so open succeeds");
    assert!(g.nodes_by_pid(4991).is_empty(), "the search misses");
    assert_eq!(
        g.check_reads(),
        Err(SnapshotError::Inconsistent {
            id: SECTION_PID_INDEX_KEY
        })
    );
}

#[test]
fn a_path_index_out_of_order_is_noted_rather_than_answering_that_nothing_matches() {
    let path = tmp("unordered-path-index.aetia");
    two_processes().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    reverse_rows(&mut bytes, SECTION_PATH_INDEX_KEY, 4);
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("declared sizes are untouched, so open succeeds");
    assert!(g.nodes_by_path("/tmp/a").is_empty(), "the search misses");
    assert_eq!(
        g.check_reads(),
        Err(SnapshotError::Inconsistent {
            id: SECTION_PATH_INDEX_KEY
        })
    );
}

/// Two processes and two files, so each index has something to be out of order
/// about: one key cannot be.
fn two_processes() -> Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");
    for (i, (pid, path)) in [(4991u32, "/tmp/a"), (12u32, "/tmp/b")].iter().enumerate() {
        let mut p = EntityRef::new(EntityId(i as u128 + 1), NodeKind::Process);
        p.attrs.pid = Some(*pid);
        let mut f = EntityRef::new(EntityId(i as u128 + 10), NodeKind::File);
        f.attrs.path = Some((*path).into());
        b.push(Event {
            ts: Timestamp(10 + i as i64),
            kind: EdgeKind::Write,
            src: p,
            dst: f,
            source_offset: i as u64 + 1,
        });
    }
    b.freeze(Fidelity::unqualified())
}

/// (c) The same standard as (b), for the edge offset CSR. `open` compares only
/// the LAST start entry against the flat array's element count, so an INTERIOR
/// entry can rot with every declared size and that check still intact. The
/// accessor must therefore fail closed on the value itself, exactly as
/// `csr_slice` does for the adjacency, rather than slice with it and panic.
#[test]
fn bit_rot_inside_the_edge_offset_start_body_does_not_panic_a_query() {
    let path = tmp("rotted-edge-offset-start.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    // `edge_offset_start` is [0, 1, 2, 3] over three stored offsets. Entry 1
    // is interior: rotting it leaves the section's declared length at
    // edge_count + 1 and leaves the last entry equal to 3, so every open-path
    // check passes. Edge 0's end bound becomes 127 and edge 1's range inverts.
    // Edge 2's own bounds are intact, but with the starts out of order nothing
    // says its run is still its own.
    let e = entry_of(&bytes, SECTION_EDGE_OFFSET_START);
    let off = u64_at(&bytes, e + 8) as usize;
    bytes[off + 4] = 0x7f;
    std::fs::write(&path, &bytes).unwrap();

    let g = Graph::open(&path).expect("declared sizes and the last entry are untouched");
    let mut failed_closed = 0;
    for i in 0..g.counts().edges as u32 {
        let edge = g.edge(EdgeId(i));
        let offs = edge.source_offsets();
        if offs.is_empty() {
            failed_closed += 1;
        }
        for &o in offs {
            assert!(
                (1u64..=3).contains(&o),
                "edge {i} reported offset {o}, which the writer never stored"
            );
        }
    }
    assert_eq!(
        failed_closed, 3,
        "no edge may cite records once the starts are out of order"
    );

    // Failing closed is not enough on its own: an edge lost its evidence, so a caller must be told.
    assert_eq!(
        g.check_reads(),
        Err(SnapshotError::Inconsistent {
            id: SECTION_EDGE_OFFSET_START
        })
    );
    // The rot is real, and verify_all is where it is meant to be reported.
    assert_eq!(
        g.verify_all(),
        Err(SnapshotError::CorruptSection {
            id: SECTION_EDGE_OFFSET_START
        })
    );
}

/// The unsupported-record counter is part of the report's binary block, so it
/// has to survive serialization like every other counter.
#[test]
fn the_unsupported_record_count_travels_inside_the_snapshot() {
    let path = tmp("rt-unsupported.aetia");
    let mut b = GraphBuilder::new("test", "0.1.0");
    b.record_unsupported();
    b.record_unsupported();
    b.record_malformed();
    b.push(Event {
        ts: Timestamp(1),
        kind: EdgeKind::Write,
        src: EntityRef::new(EntityId(1), NodeKind::Process),
        dst: EntityRef::new(EntityId(2), NodeKind::File),
        source_offset: 7,
    });
    let built = b.freeze(Fidelity::unqualified());
    assert_eq!(built.report().events_unsupported, 2);

    built.write_snapshot(&path).expect("write");
    let g = Graph::open(&path).expect("open");
    assert_eq!(g.report().events_unsupported, 2);
    assert_eq!(g.report().events_malformed, 1);
    assert_eq!(g.report().events_seen, 4);
}

/// Likewise for the kind-collision counter.
#[test]
fn the_kind_collision_count_travels_inside_the_snapshot() {
    let path = tmp("rt-collisions.aetia");
    let mut b = GraphBuilder::new("test", "0.1.0");
    b.push(Event {
        ts: Timestamp(1),
        kind: EdgeKind::Write,
        src: EntityRef::new(EntityId(1), NodeKind::Process),
        dst: EntityRef::new(EntityId(2), NodeKind::File),
        source_offset: 1,
    });
    b.push(Event {
        ts: Timestamp(2),
        kind: EdgeKind::Read,
        src: EntityRef::new(EntityId(1), NodeKind::File),
        dst: EntityRef::new(EntityId(3), NodeKind::Process),
        source_offset: 2,
    });
    let built = b.freeze(Fidelity::unqualified());
    assert_eq!(built.report().kind_collisions, 1);
    assert_eq!(built.counts().nodes, 3);

    built.write_snapshot(&path).expect("write");
    assert_eq!(
        Graph::open(&path).expect("open").report().kind_collisions,
        1
    );
}

/// `a_corrupted_string_blob_is_rejected_rather_than_panicking` above catches
/// its corruption only indirectly: reading the report resolves the source name
/// out of the blob, and that lookup fails. A graph whose source and adapter
/// names are empty resolves them without touching the damaged bytes, so before
/// the blob was validated in `open` this file loaded cleanly and then answered
/// every path lookup wrongly — `nodes_by_path("")` returning every path-bearing
/// node, and the real path returning none.
#[test]
fn an_invalid_utf8_blob_is_rejected_even_when_the_report_still_resolves() {
    let path = tmp("bad-blob-silent.aetia");
    let mut b = GraphBuilder::new("", "");
    let mut f = EntityRef::new(EntityId(2), NodeKind::File);
    f.attrs.path = Some("/tmp/vUgefal".into());
    b.push(Event {
        ts: Timestamp(1),
        kind: EdgeKind::Write,
        src: EntityRef::new(EntityId(1), NodeKind::Process),
        dst: f,
        source_offset: 1,
    });
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");

    let mut bytes = std::fs::read(&path).unwrap();
    let e = entry_of(&bytes, SECTION_STRING_BLOB);
    let off = u64_at(&bytes, e + 8) as usize;
    assert!(
        u64_at(&bytes, e + 16) > 0,
        "the fixture must have a non-empty blob"
    );
    bytes[off] = 0xFF; // a lone 0xFF is not valid UTF-8 in any position
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: SECTION_STRING_BLOB
        }
    );
}

/// The three index pairs, forged by number because the enum is crate-private.
const SECTION_PATH_INDEX_KEY: u16 = 50;
const SECTION_PATH_INDEX_NODE: u16 = 51;
const SECTION_PID_INDEX_KEY: u16 = 52;
const SECTION_PID_INDEX_NODE: u16 = 53;
const SECTION_ENTITY_INDEX_NODE: u16 = 55;

/// Shrink a section's declared length by one element, leaving its body intact.
/// Section bodies are not checksummed on the open path, so this forges a file
/// whose table is internally consistent and whose declared sizes lie.
fn shrink_by_one_element(bytes: &mut [u8], id: u16) {
    let entry = entry_of(bytes, id);
    let elem_size = u16_at(bytes, entry + 2) as u64;
    let len = u64_at(bytes, entry + 16);
    let count = u64_at(bytes, entry + 24);
    assert!(count > 0, "section {id} must be non-empty for this test");
    bytes[entry + 16..entry + 24].copy_from_slice(&(len - elem_size).to_le_bytes());
    bytes[entry + 24..entry + 32].copy_from_slice(&(count - 1).to_le_bytes());
    let entries = u32_at(bytes, 32) as usize;
    reseal(bytes, entries);
}

/// The entity index maps every node without filtering, so the header's node
/// count determines its length exactly. Before this was enforced, `open`
/// accepted the short file and `node_by_entity` indexed past the end.
#[test]
fn a_short_entity_index_is_rejected_rather_than_panicking() {
    let path = tmp("short-entity-index.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    shrink_by_one_element(&mut bytes, SECTION_ENTITY_INDEX_NODE);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: SECTION_ENTITY_INDEX_NODE
        }
    );
}

/// The path index filters out pathless nodes, so its length is not derivable
/// from the header — but its two arrays are indexed as one, so they must agree.
#[test]
fn a_path_index_whose_arrays_disagree_is_rejected() {
    let path = tmp("ragged-path-index.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    shrink_by_one_element(&mut bytes, SECTION_PATH_INDEX_NODE);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: SECTION_PATH_INDEX_NODE
        }
    );
}

#[test]
fn a_pid_index_whose_arrays_disagree_is_rejected() {
    let path = tmp("ragged-pid-index.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    shrink_by_one_element(&mut bytes, SECTION_PID_INDEX_NODE);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: SECTION_PID_INDEX_NODE
        }
    );
}

/// An index key array longer than its node array is the same disagreement seen
/// from the other side, and must be rejected with the node array's id too.
#[test]
fn an_index_key_array_longer_than_its_node_array_is_rejected() {
    let path = tmp("long-path-key.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    // Shrink the KEY side instead; the pair still disagrees.
    shrink_by_one_element(&mut bytes, SECTION_PATH_INDEX_KEY);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: SECTION_PATH_INDEX_NODE
        }
    );
}

/// A pid index longer than the node count cannot be honest: every entry names
/// a node, and no node appears twice.
#[test]
fn an_index_longer_than_the_node_count_is_rejected() {
    let path = tmp("overlong-pid-index.aetia");
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    let node_count = u64_at(&bytes, 16);
    for id in [SECTION_PID_INDEX_KEY, SECTION_PID_INDEX_NODE] {
        let entry = entry_of(&bytes, id);
        let elem_size = u16_at(&bytes, entry + 2) as u64;
        let count = node_count + 1;
        bytes[entry + 16..entry + 24].copy_from_slice(&(count * elem_size).to_le_bytes());
        bytes[entry + 24..entry + 32].copy_from_slice(&count.to_le_bytes());
    }
    let entries = u32_at(&bytes, 32) as usize;
    reseal(&mut bytes, entries);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: SECTION_PID_INDEX_NODE
        }
    );
}

/// Severance must survive the snapshot, or a query over a mapped graph would
/// silently see a complete graph where a freshly built one does not.
#[test]
fn severance_survives_a_snapshot_round_trip() {
    let path = tmp("severance.aetia");

    let mut b = GraphBuilder::new("test", "0.1.0");
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: EntityRef::new(EntityId(1), NodeKind::Process),
        dst: EntityRef::new(EntityId(2), NodeKind::File),
        source_offset: 1,
    });
    b.note_drop(
        &[Attribution {
            entity: EntityId(2),
            severed: Severed::Inbound,
        }],
        "EVENT_CREATE_OBJECT on Pipe",
    );
    let built = b.freeze(Fidelity::unqualified());
    built.write_snapshot(&path).expect("write");

    let mapped = Graph::open(&path).expect("open");
    for g in [&built, &mapped] {
        let n = g.node_by_entity(EntityId(2)).expect("node 2");
        assert!(g.node(n).severed_inbound());
        assert!(!g.node(n).severed_outbound());
        assert_eq!(
            g.node(n).severance_reason(),
            Some("EVENT_CREATE_OBJECT on Pipe")
        );
        let other = g.node_by_entity(EntityId(1)).expect("node 1");
        assert!(!g.node(other).severed_inbound());
        assert_eq!(g.node(other).severance_reason(), None);
    }
}

/// The severance table is one row per severed node, so the header cannot pin
/// its length; its two arrays are indexed as one and must agree.
#[test]
fn a_severance_table_whose_arrays_disagree_is_rejected() {
    let path = tmp("ragged-severance.aetia");
    let mut b = GraphBuilder::new("test", "0.1.0");
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: EntityRef::new(EntityId(1), NodeKind::Process),
        dst: EntityRef::new(EntityId(2), NodeKind::File),
        source_offset: 1,
    });
    b.note_drop(
        &[Attribution {
            entity: EntityId(2),
            severed: Severed::Inbound,
        }],
        "r",
    );
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");
    let mut bytes = std::fs::read(&path).unwrap();

    shrink_by_one_element(&mut bytes, 72);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection { id: 72 }
    );
}

/// Several severed nodes with distinct reasons and an unsevered node between
/// them: the reason table is sparse relative to node ids, so each lookup is a
/// real binary search and each node must get its own row.
#[test]
fn each_severed_node_keeps_its_own_reason_and_direction() {
    let path = tmp("severance-many.aetia");
    let ev = |s: u128, d: u128, off: u64| Event {
        ts: Timestamp(off as i64),
        kind: EdgeKind::Write,
        src: EntityRef::new(EntityId(s), NodeKind::Process),
        dst: EntityRef::new(EntityId(d), NodeKind::File),
        source_offset: off,
    };
    let mut b = GraphBuilder::new("test", "0.1.0");
    // Node ids follow first appearance: entities 10, 11, 12, 13 are 0..=3.
    b.push(ev(10, 11, 1));
    b.push(ev(12, 13, 2));
    let sev = |e: u128, severed| Attribution {
        entity: EntityId(e),
        severed,
    };
    b.note_drop(&[sev(10, Severed::Outbound)], "reason-ten");
    b.note_drop(&[sev(12, Severed::Both)], "reason-twelve");
    b.note_drop(&[sev(13, Severed::Inbound)], "reason-thirteen");
    let built = b.freeze(Fidelity::unqualified());
    built.write_snapshot(&path).expect("write");
    let mapped = Graph::open(&path).expect("open");

    for g in [&built, &mapped] {
        // (entity, inbound, outbound, reason)
        let want = [
            (10, false, true, Some("reason-ten")),
            (11, false, false, None),
            (12, true, true, Some("reason-twelve")),
            (13, true, false, Some("reason-thirteen")),
        ];
        for (e, i, o, r) in want {
            let n = g.node(g.node_by_entity(EntityId(e)).expect("node"));
            assert_eq!(n.severed_inbound(), i, "entity {e} inbound");
            assert_eq!(n.severed_outbound(), o, "entity {e} outbound");
            assert_eq!(n.severance_reason(), r, "entity {e} reason");
        }

        // The report's severance counts are stored, not derived, so that
        // `inspect` stays O(1). A stored number is only as good as the thing
        // keeping it honest: it must equal what a scan of the marks finds,
        // before and after a round trip.
        let scan = (0..g.counts().nodes as u32)
            .map(|i| g.node(NodeId(i)))
            .fold((0u64, 0u64, 0u64), |(t, i, o), n| {
                let (si, so) = (n.severed_inbound(), n.severed_outbound());
                (
                    t + u64::from(si || so),
                    i + u64::from(si),
                    o + u64::from(so),
                )
            });
        let stored = (
            g.report().severed_nodes,
            g.report().severed_inbound,
            g.report().severed_outbound,
        );
        assert_eq!(stored, scan);
        assert_eq!(
            stored,
            (3, 2, 2),
            "three marked nodes, one of them both ways"
        );
    }
}

#[test]
fn degree_is_available_without_a_time_bound() {
    let g = rich_sample();
    // Degree is structural: every edge counts, no observation time involved.
    let mut out_total = 0u64;
    let mut in_total = 0u64;
    for i in 0..g.counts().nodes as u32 {
        out_total += g.out_degree(NodeId(i)) as u64;
        in_total += g.in_degree(NodeId(i)) as u64;
    }
    assert_eq!(
        out_total,
        g.counts().edges,
        "every edge leaves exactly one node"
    );
    // Totals cannot tell the two directions apart, so pin one asymmetric node
    // each way: the parent process (3 out: two writes and a spawn; 2 in: a
    // recv and a runs-as) and the file (0 out, 3 in: three writes).
    let p = g.node_by_entity(EntityId(1)).unwrap();
    let f = g.node_by_entity(EntityId(2)).unwrap();
    assert_eq!((g.out_degree(p), g.in_degree(p)), (3, 2));
    assert_eq!((g.out_degree(f), g.in_degree(f)), (0, 3));
    // An id outside the graph is empty, as for `outgoing`, not a panic.
    assert_eq!(g.out_degree(NodeId(u32::MAX)), 0);
    assert_eq!(g.in_degree(NodeId(u32::MAX)), 0);
    assert_eq!(
        in_total,
        g.counts().edges,
        "every edge enters exactly one node"
    );
}

#[test]
fn section_bytes_are_available_for_a_mapped_graph_only() {
    let path = tmp("section_bytes_are_available_for_a_mapped_graph_only");
    let built = rich_sample();
    assert!(
        built.section_bytes().is_none(),
        "a built graph has no sections, so the answer is absent rather than zero"
    );

    built.write_snapshot(&path).expect("write");
    let mapped = Graph::open(&path).expect("open");
    let bytes = mapped.section_bytes().expect("a mapped graph has sections");
    // Every section the format requires is present and reported.
    // Every section the format requires is present and non-empty where the
    // 42 is the number of sections the format declares, a bare literal because
    // `SectionId` is crate-private; adding a section deliberately fails this.
    assert_eq!(
        bytes.len(),
        43,
        "all declared sections are reported: {bytes:?}"
    );
    assert_eq!(
        bytes[&SECTION_OUT_OFFSETS],
        (built.counts().nodes + 1) * 4,
        "out-offsets is (node_count + 1) u32s, derived from the header"
    );
    // For this fixture the four CSR sections are all the same size (5 nodes,
    // 6 edges), so out-offsets alone cannot pin the id mapping. These three
    // have sizes distinct from each other and from it: 5, 6 and 80.
    let (nodes, edges) = (built.counts().nodes, built.counts().edges);
    assert_eq!(bytes[&SECTION_NODE_KIND], nodes, "one byte per node");
    assert_eq!(bytes[&SECTION_EDGE_KIND], edges, "one byte per edge");
    assert_eq!(
        bytes[&SECTION_NODE_ENTITY],
        nodes * 16,
        "sixteen bytes per node"
    );
    let total: u64 = bytes.values().sum();
    assert!(
        total > 0 && total < std::fs::metadata(&path).unwrap().len(),
        "section bodies sum to less than the file, which also holds header and table"
    );
}

#[test]
fn a_truncated_read_travels_inside_the_snapshot() {
    let path = tmp("rt-truncated.aetia");
    let mut b = builder_with_one_write();
    b.mark_truncated();
    let built = b.freeze(Fidelity::unqualified());
    built.write_snapshot(&path).expect("write");

    let g = Graph::open(&path).expect("open");
    assert!(
        g.report().truncated,
        "a partial graph must say so after a round trip"
    );
}

#[test]
fn a_complete_read_travels_as_complete() {
    let path = tmp("rt-complete.aetia");
    let built = sample();
    built.write_snapshot(&path).expect("write");

    let g = Graph::open(&path).expect("open");
    assert!(!g.report().truncated);
}

/// A deduplicated snapshot must explain its own construction. Without this the
/// collapse lives only in the process that performed it, and a reader meeting
/// `duplicate edges` far above `edges` cannot tell deduplication from a bug.
#[test]
fn a_deduplicated_build_travels_inside_the_snapshot() {
    let path = tmp("rt-deduped.aetia");
    let mut b = builder_with_one_write();
    b.dedupe_edges();
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");

    let g = Graph::open(&path).expect("open");
    assert!(
        g.report().deduped,
        "a collapsed edge table must say so after a round trip"
    );
}

#[test]
fn a_plain_build_travels_as_not_deduplicated() {
    let path = tmp("rt-not-deduped.aetia");
    sample().write_snapshot(&path).expect("write");
    assert!(!Graph::open(&path).expect("open").report().deduped);
}

fn a_graph_frozen_with(f: Fidelity) -> Graph {
    builder_with_one_write().freeze(f)
}

/// Each counter must survive write and reopen as its own number. A shared
/// slot or a transposed pair passes a one-counter test and fails this.
#[test]
fn the_three_fidelity_counters_survive_a_round_trip_distinctly() {
    let g = a_graph_frozen_with(Fidelity::checked_from(7, 3, 1).expect("in range"));
    let p = tmp("rt-fidelity.aetia");
    g.write_snapshot(&p).expect("write");
    let re = Graph::open(&p).expect("open");
    let r = re.report();
    assert_eq!(r.values_dropped, 7);
    assert_eq!(r.assumed_records, 3);
    assert_eq!(r.weakly_keyed_entities, 1);
}

/// `unqualified()` is the one construction that asserts three zeros without
/// an adapter behind them, and it is what every fixture freezes with. Nothing
/// else pins what it reads back, so a reader that zeroed the slots, or a
/// writer that left them uninitialised, would look identical to this on every
/// other test in this file.
#[test]
fn an_unqualified_build_reads_back_as_three_zeros() {
    let p = tmp("rt-fidelity-unqualified.aetia");
    a_graph_frozen_with(Fidelity::unqualified())
        .write_snapshot(&p)
        .expect("write");
    let re = Graph::open(&p).expect("open");
    let r = re.report();
    assert_eq!(r.values_dropped, 0);
    assert_eq!(r.assumed_records, 0);
    assert_eq!(r.weakly_keyed_entities, 0);
}

/// Strict by design: no migration path, and no reinterpretation of an
/// older block as a newer one.
#[test]
fn a_snapshot_claiming_format_seven_is_refused_by_version_not_misread() {
    let p = tmp("rt-old-seven.aetia");
    a_graph_frozen_with(Fidelity::unqualified())
        .write_snapshot(&p)
        .expect("write");
    // Rewrite the header's version word, leaving every payload byte as
    // format 8 wrote it: a reader that trusted the version would read 328
    // bytes of block as 312 and silently shift the arrays after it.
    let mut bytes = std::fs::read(&p).expect("read");
    bytes[8..12].copy_from_slice(&7u32.to_le_bytes());
    std::fs::write(&p, &bytes).expect("rewrite");
    // The variant and both numbers, compared exactly as the rest of this
    // suite compares errors: a substring of the Debug output passes for any
    // error whose name happens to contain "ersion", and says nothing about
    // WHICH version was found or expected. The 8 is spelled out rather than
    // taken from `FORMAT_VERSION`, so the next bump fails here and the author
    // has to decide what this test should then be rewriting the header to.
    assert_eq!(
        Graph::open(&p).expect_err("refused"),
        SnapshotError::UnsupportedVersion {
            found: 7,
            expected: 14
        }
    );
}

/// The refusal this format bump exists to guarantee: format 8 wrote a 328-byte
/// report block, and reading it under format 9's 432-byte layout would run 104
/// bytes past it into the next section.
#[test]
fn a_format_eight_snapshot_is_refused_rather_than_misread() {
    let p = tmp("rt-old-eight.aetia");
    a_graph_frozen_with(Fidelity::unqualified())
        .write_snapshot(&p)
        .expect("write");
    let mut bytes = std::fs::read(&p).expect("read");
    bytes[8..12].copy_from_slice(&8u32.to_le_bytes());
    std::fs::write(&p, &bytes).expect("rewrite");
    assert_eq!(
        Graph::open(&p).expect_err("refused"),
        SnapshotError::UnsupportedVersion {
            found: 8,
            expected: 14
        }
    );
}

/// The nearest miss, which is the one each bump is really about: format 13
/// wrote a 480-byte report block, and reading it under format 14's 496-byte
/// layout would run 16 bytes past it, into whatever follows. One row per bump,
/// as the size table beside `ReportBlock` keeps one. Format 12 was the
/// neighbour this test named before the bump, and the reading is the same.
#[test]
fn a_format_thirteen_snapshot_is_refused_rather_than_misread() {
    let p = tmp("rt-old-thirteen.aetia");
    a_graph_frozen_with(Fidelity::unqualified())
        .write_snapshot(&p)
        .expect("write");
    let mut bytes = std::fs::read(&p).expect("read");
    bytes[8..12].copy_from_slice(&13u32.to_le_bytes());
    std::fs::write(&p, &bytes).expect("rewrite");
    assert_eq!(
        Graph::open(&p).expect_err("refused"),
        SnapshotError::UnsupportedVersion {
            found: 13,
            expected: 14
        }
    );
}

/// The empty case, explicitly: a graph with no conflicts writes a zero-row
/// AttrConflict section, which the loader must accept and read back as empty.
/// The quick bench fixture has no conflicts either, so this is the only test
/// that names it.
#[test]
fn a_snapshot_with_no_conflicts_round_trips_an_empty_sample() {
    let p = tmp("rt-attr-conflicts-empty.aetia");
    sample().write_snapshot(&p).expect("write");
    let r = Graph::open(&p).expect("open").report().clone();
    assert_eq!(r.attr_conflicts, 0);
    assert_eq!(r.conflicts_by_attr, [0; aetia_model::AttrField::COUNT]);
    assert!(r.attr_conflict_samples.is_empty());
}

/// Node 0 conflicts on pid and on exe_path, and node 1 on path, so the sample
/// carries more than one attribute and more than one node: a reader that
/// dropped the node column or collapsed the attribute would still pass a
/// single-row test.
#[test]
fn a_snapshot_round_trips_the_histogram_and_the_sample() {
    let view = |pid: u32, exe: &str, host: &str, off: u64| {
        let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
        p.attrs.pid = Some(pid);
        p.attrs.exe_path = Some(exe.into());
        let mut f = EntityRef::new(EntityId(2), NodeKind::File);
        f.attrs.host = Some(host.into());
        Event {
            ts: Timestamp(off as i64),
            kind: EdgeKind::Write,
            src: p,
            dst: f,
            source_offset: off,
        }
    };
    let mut b = GraphBuilder::new("test", "0.1.0");
    b.push(view(1, "/bin/a", "alpha", 0));
    b.push(view(2, "/bin/b", "beta", 1));
    b.push(view(3, "/bin/b", "beta", 2));
    let g = b.freeze(Fidelity::unqualified());
    let before = g.report().clone();
    assert!(before.attr_conflicts > 0, "the fixture must conflict");
    assert!(before.attr_conflict_samples.len() >= 3);
    let nodes: std::collections::BTreeSet<u32> = before
        .attr_conflict_samples
        .iter()
        .map(|s| s.node)
        .collect();
    assert!(nodes.len() >= 2, "more than one node must be located");

    let p = tmp("rt-attr-conflicts.aetia");
    g.write_snapshot(&p).expect("write");
    let after = Graph::open(&p).expect("open").report().clone();

    assert_eq!(after.attr_conflicts, before.attr_conflicts);
    assert_eq!(after.conflicts_by_attr, before.conflicts_by_attr);
    assert_eq!(after.attr_conflict_samples, before.attr_conflict_samples);
}

#[test]
fn the_input_manifest_travels_inside_the_snapshot() {
    let path = tmp("rt-manifest.aetia");
    let mut b = builder_with_one_write();
    b.set_inputs(vec![
        InputRecord {
            name: "part-a.bin".into(),
            records: 5_000_000,
        },
        InputRecord {
            name: "part-b.bin".into(),
            records: 4_200_000,
        },
    ]);
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");

    let g = Graph::open(&path).expect("open");
    let m = &g.report().inputs;
    assert_eq!(m.len(), 2);
    assert_eq!(&*m[0].name, "part-a.bin");
    assert_eq!(m[0].records, 5_000_000);
    assert_eq!(&*m[1].name, "part-b.bin");
    assert_eq!(m[1].records, 4_200_000);
}

#[test]
fn a_snapshot_with_no_inputs_recorded_round_trips_empty() {
    let path = tmp("rt-manifest-empty.aetia");
    sample().write_snapshot(&path).expect("write");
    assert!(Graph::open(&path).expect("open").report().inputs.is_empty());
}

#[test]
fn an_ordinal_resolves_to_a_file_and_a_local_ordinal() {
    let r = IngestReport {
        inputs: vec![
            InputRecord {
                name: "a.bin".into(),
                records: 10,
            },
            InputRecord {
                name: "b.bin".into(),
                records: 5,
            },
        ],
        ..IngestReport::default()
    };
    assert_eq!(r.resolve_offset(0), Some(("a.bin", 0)));
    assert_eq!(r.resolve_offset(9), Some(("a.bin", 9)));
    assert_eq!(r.resolve_offset(10), Some(("b.bin", 0)), "the boundary");
    assert_eq!(r.resolve_offset(14), Some(("b.bin", 4)));
    assert_eq!(r.resolve_offset(15), None, "past the end of the trace");
    assert_eq!(
        IngestReport::default().resolve_offset(0),
        None,
        "no manifest"
    );
}

#[test]
fn an_input_with_zero_records_is_skipped_when_resolving() {
    let r = IngestReport {
        inputs: vec![
            InputRecord {
                name: "a.bin".into(),
                records: 3,
            },
            InputRecord {
                name: "unreached.bin".into(),
                records: 0,
            },
            InputRecord {
                name: "c.bin".into(),
                records: 2,
            },
        ],
        ..IngestReport::default()
    };
    assert_eq!(r.resolve_offset(3), Some(("c.bin", 0)));
}

#[test]
fn every_edge_carries_a_list_of_offsets_even_when_it_is_one() {
    let path = tmp("rt-offset-csr.aetia");
    let built = sample();
    built.write_snapshot(&path).expect("write");
    let g = Graph::open(&path).expect("open");

    for i in 0..g.counts().edges as u32 {
        let e = g.edge(aetia_model::EdgeId(i));
        assert_eq!(
            e.source_offsets().len(),
            1,
            "an undeduplicated build gives every edge exactly one offset"
        );
        assert_eq!(
            Some(e.source_offsets()[0]),
            e.source_offset(),
            "the scalar accessor is the first of the list"
        );
    }
}

#[test]
fn identical_edges_collapse_into_one_carrying_every_offset() {
    let mut b = GraphBuilder::new("t", "0.1.0");
    let p = || EntityRef::new(EntityId(1), NodeKind::Process);
    let f = || EntityRef::new(EntityId(2), NodeKind::File);
    for off in 0..34u64 {
        b.push(Event {
            ts: Timestamp(10),
            kind: EdgeKind::Write,
            src: p(),
            dst: f(),
            source_offset: off,
        });
    }
    b.dedupe_edges();
    let g = b.freeze(Fidelity::unqualified());

    assert_eq!(g.counts().edges, 1, "34 identical edges are one edge");
    let e = g.edge(EdgeId(0));
    assert_eq!(e.source_offsets().len(), 34, "and it keeps all 34 records");
    let mut got: Vec<u64> = e.source_offsets().to_vec();
    got.sort_unstable();
    assert_eq!(got, (0..34).collect::<Vec<u64>>());

    // Through the loader: the flat offset array no longer has one entry per
    // edge, and `open` must accept that.
    let path = tmp("dedupe-collapse.aetia");
    g.write_snapshot(&path).expect("write");
    let opened = Graph::open(&path).expect("a deduplicated snapshot opens");
    assert_eq!(opened.counts().edges, 1);
    let mut again: Vec<u64> = opened.edge(EdgeId(0)).source_offsets().to_vec();
    again.sort_unstable();
    assert_eq!(again, (0..34).collect::<Vec<u64>>());
}

#[test]
fn edges_differing_only_in_time_are_not_collapsed() {
    let mut b = GraphBuilder::new("t", "0.1.0");
    let p = || EntityRef::new(EntityId(1), NodeKind::Process);
    let f = || EntityRef::new(EntityId(2), NodeKind::File);
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: p(),
        dst: f(),
        source_offset: 1,
    });
    b.push(Event {
        ts: Timestamp(20),
        kind: EdgeKind::Write,
        src: p(),
        dst: f(),
        source_offset: 2,
    });
    b.dedupe_edges();
    let g = b.freeze(Fidelity::unqualified());

    assert_eq!(
        g.counts().edges,
        2,
        "a different timestamp is a different edge: collapsing these is how a \
         false dependency gets manufactured, and it is out of scope"
    );
}

#[test]
fn dedupe_does_not_change_the_duplicate_edge_metric() {
    let plain = builder_with_one_write();
    let mut deduped = builder_with_one_write();
    deduped.dedupe_edges();
    assert_eq!(
        plain
            .freeze(Fidelity::unqualified())
            .report()
            .duplicate_edges,
        deduped
            .freeze(Fidelity::unqualified())
            .report()
            .duplicate_edges,
        "section 5 keeps this figure as the baseline a reduction must beat"
    );
}

#[test]
fn a_deduplicated_graph_keeps_its_adjacency_through_a_reopen() {
    // Duplicates interleaved with distinct edges on several nodes, so a CSR
    // built from the pre-collapse rows would point at rows that do not exist.
    let mut b = GraphBuilder::new("t", "0.1.0");
    let ent = |i, k| EntityRef::new(EntityId(i), k);
    for (ts, off) in [(10, 0u64), (10, 1), (20, 2), (10, 3), (20, 4)] {
        b.push(Event {
            ts: Timestamp(ts),
            kind: EdgeKind::Write,
            src: ent(1, NodeKind::Process),
            dst: ent(2, NodeKind::File),
            source_offset: off,
        });
    }
    for off in 5..8u64 {
        b.push(Event {
            ts: Timestamp(15),
            kind: EdgeKind::Write,
            src: ent(3, NodeKind::Process),
            dst: ent(2, NodeKind::File),
            source_offset: off,
        });
    }
    b.dedupe_edges();
    let g = b.freeze(Fidelity::unqualified());
    let path = tmp("dedupe-adj.aetia");
    g.write_snapshot(&path).expect("write");
    let o = Graph::open(&path).expect("open");
    for graph in [&g, &o] {
        assert_eq!(graph.counts().edges, 3);
        let out: Vec<(i64, usize)> = graph
            .outgoing(NodeId(0), Timestamp(i64::MIN))
            .map(|e| (e.ts().0, e.source_offsets().len()))
            .collect();
        assert_eq!(out, vec![(10, 3), (20, 2)]);
        // Pinned per edge and in order, not by length and a sum: the file node
        // has incoming edges from two different sources, and a length-and-sum
        // assertion passes just as well when the collapse has handed the wrong
        // offset slice to the wrong edge, or returned them out of time order.
        // Incoming adjacency is ascending by timestamp (`freeze.rs` pins that),
        // so the ts 15 edge from node 2 must sit between node 0's two.
        let inc: Vec<(i64, u32, usize)> = graph
            .incoming(NodeId(1), Timestamp(i64::MAX))
            .map(|e| (e.ts().0, e.src().0, e.source_offsets().len()))
            .collect();
        assert_eq!(inc, vec![(10, 0, 3), (15, 2, 3), (20, 0, 2)]);
        assert_eq!(
            inc.iter().map(|x| x.2).sum::<usize>(),
            8,
            "all eight records are still reachable through the incoming half"
        );
    }
}

/// With `EdgeOffset`'s length no longer pinned to the edge count, shrinking it
/// by one element passes every other open-path check. Only the comparison
/// against the last `EdgeOffsetStart` entry catches it.
#[test]
fn a_deduplicated_snapshot_with_a_short_offset_array_is_rejected() {
    const EDGE_OFFSET: u16 = 24;
    const EDGE_OFFSET_START: u16 = 25;
    let mut b = GraphBuilder::new("t", "0.1.0");
    for off in 0..5u64 {
        b.push(Event {
            ts: Timestamp(10),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(1), NodeKind::Process),
            dst: EntityRef::new(EntityId(2), NodeKind::File),
            source_offset: off,
        });
    }
    b.dedupe_edges();
    let path = tmp("short-edge-offset.aetia");
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    Graph::open(&path).expect("the unforged file opens");

    let entries = u32_at(&bytes, 32) as usize;
    let e = entry_of(&bytes, EDGE_OFFSET);
    let len = u64_at(&bytes, e + 16);
    let count = u64_at(&bytes, e + 24);
    assert_eq!(count, 5, "fixture keeps every offset on one edge");
    bytes[e + 16..e + 24].copy_from_slice(&(len - 8).to_le_bytes());
    bytes[e + 24..e + 32].copy_from_slice(&(count - 1).to_le_bytes());
    reseal(&mut bytes, entries);
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(
        Graph::open(&path).unwrap_err(),
        SnapshotError::CorruptSection {
            id: EDGE_OFFSET_START
        }
    );
}

/// The absent-value sentinel in the `u32` attribute columns is `u32::MAX`,
/// which is also the number Linux uses for an unset login uid, so a uid
/// genuinely equal to 4294967295 cannot be told from one the source never
/// gave. This pins that it reads back as `None` on BOTH stores rather than
/// as `Some(4294967295)` on one of them, which would be worse than the
/// collision: the two paths would disagree about the same snapshot.
///
/// `docs/limitations.md` records the loss and `NONE_U32` carries the reason
/// at its definition. The auditd adapter rejects such a record before it
/// reaches a column; the CADETS adapter parses `Principal.userId` without a
/// guard, so this is the path that value takes.
#[test]
fn a_uid_equal_to_the_absent_sentinel_reads_back_as_absent() {
    let mut b = GraphBuilder::new("test", "0.1.0");
    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.uid = Some(u32::MAX);
    p.attrs.pid = Some(7);
    let f = EntityRef::new(EntityId(2), NodeKind::File);
    b.push(Event {
        ts: Timestamp(1),
        kind: EdgeKind::Write,
        src: p,
        dst: f,
        source_offset: 0,
    });
    let built = b.freeze(Fidelity::unqualified());

    let path = tmp("uid-sentinel.aetia");
    built.write_snapshot(&path).expect("write");
    let opened = Graph::open(&path).expect("open");

    for (store, g) in [("built", &built), ("opened", &opened)] {
        let proc = g.node(NodeId(0));
        assert_eq!(proc.kind(), NodeKind::Process, "{store}");
        // The neighbouring attribute survives, so this is the sentinel
        // colliding and not the whole node losing its attributes.
        assert_eq!(proc.pid(), Some(7), "{store}");
        assert_eq!(proc.uid(), None, "{store}: u32::MAX must read as absent");
    }
}

/// A gid survives a write and a read, and an absent one stays absent rather
/// than arriving as zero -- gid 0 is root, so the sentinel and the value must
/// never collapse into each other.
#[test]
fn a_group_nodes_gid_round_trips_and_absent_is_not_zero() {
    let mut b = GraphBuilder::new("test", "0.1.0");
    let mut g1000 = EntityRef::new(EntityId(1), NodeKind::Group);
    g1000.attrs.gid = Some(1000);
    let mut g0 = EntityRef::new(EntityId(2), NodeKind::Group);
    g0.attrs.gid = Some(0);
    let gnone = EntityRef::new(EntityId(3), NodeKind::Group);
    let mut p = EntityRef::new(EntityId(4), NodeKind::Process);
    p.attrs.pid = Some(7);
    for (i, g) in [g1000, g0, gnone].into_iter().enumerate() {
        b.push(Event {
            ts: Timestamp(1 + i as i64),
            kind: EdgeKind::RunsAsGroup,
            src: g,
            dst: p.clone(),
            source_offset: i as u64,
        });
    }
    let built = b.freeze(Fidelity::unqualified());

    let path = tmp("rt-gid.aetia");
    built.write_snapshot(&path).expect("write");
    let opened = Graph::open(&path).expect("open");

    let gid_of = |g: &Graph, entity: u128| {
        let n = (0..g.counts().nodes as u32)
            .map(|i| g.node(NodeId(i)))
            .find(|n| n.entity() == EntityId(entity))
            .expect("node present");
        assert_eq!(n.kind(), NodeKind::Group);
        n.gid()
    };
    for (store, g) in [("built", &built), ("opened", &opened)] {
        assert_eq!(gid_of(g, 1), Some(1000), "{store}");
        assert_eq!(
            gid_of(g, 2),
            Some(0),
            "{store}: root is a value, not absence"
        );
        assert_eq!(
            gid_of(g, 3),
            None,
            "{store}: absent must not read as Some(0)"
        );
    }
}

/// `sample()` with one byte of one section's body replaced, opened.
fn rotted(name: &str, section: u16, at: usize, value: u8) -> Graph {
    let path = tmp(name);
    sample().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    let e = entry_of(&bytes, section);
    let off = u64_at(&bytes, e + 8) as usize;
    bytes[off + at] = value;
    std::fs::write(&path, &bytes).unwrap();
    Graph::open(&path).expect("open does not read section bodies")
}

/// Walk every edge from both ends and read what a renderer reads.
fn walk(g: &Graph) {
    for n in 0..g.counts().nodes as u32 {
        if g.try_node(NodeId(n)).is_none() {
            continue; // where a selector stops too
        }
        for e in g
            .outgoing(NodeId(n), Timestamp(i64::MIN))
            .chain(g.incoming(NodeId(n), Timestamp(i64::MAX)))
        {
            let _ = (e.kind(), g.node(e.src()).kind(), g.node(e.dst()).kind());
        }
    }
}

/// An unknown kind or an endpoint past the node table used to panic inside a
/// query: `kind()` trusted a check `open` never made, and an endpoint indexed
/// the node columns directly. Each is dropped now, and noted.
#[test]
fn an_unknown_kind_or_endpoint_is_noted_rather_than_followed() {
    for (section, name) in [
        (SECTION_NODE_KIND, "rotted-node-kind.aetia"),
        (SECTION_EDGE_KIND, "rotted-edge-kind.aetia"),
        (SECTION_EDGE_SRC, "rotted-edge-src.aetia"),
        (SECTION_EDGE_DST, "rotted-edge-dst.aetia"),
    ] {
        let g = rotted(name, section, 0, 0x7f);
        assert_eq!(g.check_reads(), Ok(()), "nothing has been read yet");
        walk(&g);
        assert_eq!(
            g.check_reads(),
            Err(SnapshotError::Inconsistent { id: section }),
            "{name}"
        );
    }
}

/// `bytes` with section `id`'s u32 entries replaced and every checksum made
/// right again: what a deliberate file looks like, and `verify_all` accepts it.
fn crafted(name: &str, g: &Graph, id: u16, entries: &[u32]) -> Graph {
    let path = tmp(name);
    g.write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    let e = entry_of(&bytes, id);
    let (off, len) = (
        u64_at(&bytes, e + 8) as usize,
        u64_at(&bytes, e + 16) as usize,
    );
    assert_eq!(len, entries.len() * 4, "the section's shape is kept");
    for (i, v) in entries.iter().enumerate() {
        bytes[off + 4 * i..off + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    let crc = crc32fast::hash(&bytes[off..off + len]);
    bytes[e + 32..e + 36].copy_from_slice(&crc.to_le_bytes());
    let sections = u32_at(&bytes, 32) as usize;
    reseal(&mut bytes, sections);
    std::fs::write(&path, &bytes).unwrap();
    let g = Graph::open(&path).expect("every declared size is kept");
    assert_eq!(g.verify_all(), Ok(()), "a checksum is not authentication");
    g
}

/// Two edges can each hold an in-range run of offsets that overlap, and neither
/// shows it. Before the starts were checked as a whole, a 1.2 MB file built
/// this way was answered with 579 MB that said `verified: true`, every edge
/// citing records that belong to others.
#[test]
fn an_edge_does_not_cite_records_that_belong_to_another() {
    // Edges 0 and 2 both claim all three records; only edge 1's run inverts,
    // and nothing reads edge 1.
    let g = crafted(
        "overlapping-offsets.aetia",
        &sample(),
        SECTION_EDGE_OFFSET_START,
        &[0, 3, 0, 3],
    );
    for i in [0, 2] {
        let edge = g.edge(EdgeId(i));
        let cited = edge.source_offsets();
        assert!(cited.is_empty(), "edge {i} cited {cited:?}");
    }
    assert_eq!(
        g.check_reads(),
        Err(SnapshotError::Inconsistent {
            id: SECTION_EDGE_OFFSET_START
        })
    );
}

/// Offsets that give many nodes the whole adjacency array made a walk cost
/// nodes x edges, all of it rejected one entry at a time and refused only at
/// the end. The first rejection ends it.
#[test]
fn a_walk_stops_at_the_first_corrupt_read() {
    let sound = sample();
    let owners: Vec<NodeId> = (0..sound.counts().nodes as u32)
        .map(NodeId)
        .filter(|&n| sound.out_degree(n) > 0)
        .collect();
    assert!(owners.len() > 1, "the premise: a second node to walk on to");
    let g = rotted("stopped-walk.aetia", SECTION_EDGE_KIND, 0, 0x7f);
    let before = g.out_degree(owners[1]);
    assert!(before > 0);
    walk(&g);
    assert!(g.check_reads().is_err());
    for n in owners {
        assert_eq!(g.out_degree(n), 0, "node {n:?} was still walked");
    }
}

/// An adjacency entry can rot into another edge that exists. In range is not
/// enough: following it would attribute one entity's edge to another.
#[test]
fn an_adjacency_entry_naming_another_nodes_edge_is_not_followed() {
    let sound = sample();
    let first = (0..sound.counts().nodes as u32)
        .find_map(|n| sound.outgoing(NodeId(n), Timestamp(i64::MIN)).next())
        .expect("an edge");
    let other = (0..sound.counts().edges as u32)
        .map(|e| sound.edge(EdgeId(e)))
        .find(|e| e.src() != first.src())
        .expect("an edge from another node");

    let g = rotted(
        "misfiled-edge.aetia",
        SECTION_OUT_EDGES,
        0,
        other.id().0 as u8,
    );
    let followed = g
        .outgoing(first.src(), Timestamp(i64::MIN))
        .any(|e| e.src() != first.src());
    assert!(!followed, "another node's edge was reported as this node's");
    assert!(g.check_reads().is_err());
}

/// The checks must hold for every sound graph, including one whose edge kind
/// does not permit its endpoints' stored kinds. An id reused under a second
/// kind keeps the first, so such an edge is legitimate and is still followed.
#[test]
fn a_kind_collision_is_not_mistaken_for_corruption() {
    let mut b = GraphBuilder::new("test", "0.1.0");
    for (kind, dst, ts) in [
        (EdgeKind::Write, NodeKind::File, 1),
        (EdgeKind::Send, NodeKind::NetworkEndpoint, 2),
    ] {
        b.push(Event {
            ts: Timestamp(ts),
            kind,
            src: EntityRef::new(EntityId(1), NodeKind::Process),
            dst: EntityRef::new(EntityId(2), dst),
            source_offset: ts as u64,
        });
    }
    let path = tmp("kind-collision.aetia");
    let built = b.freeze(Fidelity::unqualified());
    assert_eq!(built.report().kind_collisions, 1, "the premise");
    built.write_snapshot(&path).expect("write");

    let g = Graph::open(&path).expect("open");
    assert_eq!(g.outgoing(NodeId(0), Timestamp(i64::MIN)).count(), 2);
    assert_eq!(g.check_reads(), Ok(()));
}

/// `SectionId::Host`, spelt as a number for the reason the others here are.
const SECTION_HOST: u16 = 91;

/// Files 1 and 2 on beta and file 3 on alpha, written by a process with no host.
fn on_hosts() -> Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");
    for (n, host) in [(1u128, "beta"), (2, "beta"), (3, "alpha")] {
        let mut f = EntityRef::new(EntityId(n), NodeKind::File);
        f.attrs.host = Some(host.into());
        b.push(Event {
            ts: Timestamp(n as i64),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(9), NodeKind::Process),
            dst: f,
            source_offset: n as u64,
        });
    }
    b.freeze(Fidelity::unqualified())
}

fn hosts_of(g: &Graph) -> Vec<(String, u64)> {
    let hosts = g.report().hosts.iter();
    hosts.map(|h| (h.name.clone(), h.nodes)).collect()
}

#[test]
fn each_node_keeps_its_host_and_the_report_counts_them() {
    let path = tmp("rt-hosts.aetia");
    let built = on_hosts();
    built.write_snapshot(&path).expect("write");
    let opened = Graph::open(&path).expect("open");
    opened.verify_all().expect("sound");
    for g in [&built, &opened] {
        assert_eq!(
            hosts_of(g),
            [("alpha".to_string(), 1), ("beta".to_string(), 2)]
        );
        let host = |e| {
            let id = g.node_by_entity(EntityId(e)).expect("a node");
            g.node(id).host().map(str::to_string)
        };
        assert_eq!(host(1).as_deref(), Some("beta"));
        assert_eq!(host(3).as_deref(), Some("alpha"));
        assert_eq!(host(9), None);
    }
}

/// `SectionId::NodeHost`.
const SECTION_NODE_HOST: u16 = 17;

/// A node naming a host the list lacks would be passed over by `--host`
/// without a word, so reading it is reported.
#[test]
fn a_node_on_a_host_the_list_lacks_is_not_believed() {
    let refused = Err(SnapshotError::Inconsistent {
        id: SECTION_NODE_HOST,
    });
    // The second node's host becomes string 0, the source name, which is
    // text and no host.
    let changed = crafted(
        "rt-unlisted-host.aetia",
        &on_hosts(),
        SECTION_NODE_HOST,
        &[u32::MAX, 0, 2, 3],
    );
    assert_eq!(changed.check_reads(), Ok(()), "nothing is read yet");
    assert_eq!(changed.node(NodeId(1)).host(), None);
    assert_eq!(changed.check_reads(), refused);

    // The list emptied, with the column as it was.
    let path = tmp("rt-emptied-hosts.aetia");
    on_hosts().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    let e = entry_of(&bytes, SECTION_HOST);
    // The length and the element count.
    bytes[e + 16..e + 32].fill(0);
    bytes[e + 32..e + 36].copy_from_slice(&crc32fast::hash(&[]).to_le_bytes());
    let sections = u32_at(&bytes, 32) as usize;
    reseal(&mut bytes, sections);
    std::fs::write(&path, &bytes).unwrap();
    let emptied = Graph::open(&path).expect("open");
    assert_eq!(emptied.verify_all(), Ok(()));
    assert_eq!(hosts_of(&emptied), []);
    assert_eq!(emptied.node(NodeId(1)).host(), None);
    assert_eq!(emptied.check_reads(), refused);
}

#[test]
fn a_graph_with_no_hosts_lists_none() {
    let path = tmp("rt-no-hosts.aetia");
    sample().write_snapshot(&path).expect("write");
    assert_eq!(hosts_of(&Graph::open(&path).expect("open")), []);
}

#[test]
fn a_host_list_that_cannot_be_true_is_refused() {
    let path = tmp("rt-bad-hosts.aetia");
    on_hosts().write_snapshot(&path).expect("write");
    let good = std::fs::read(&path).unwrap();
    let at = u64_at(&good, entry_of(&good, SECTION_HOST) + 8) as usize;
    // Each row is a name word and a count word. In turn: a name past the string
    // table, more nodes than there are, two counts that only fit because they
    // wrap, a host with no nodes, one name twice, and the two rows swapped.
    let [alpha, alphas, beta, betas] = [0, 8, 16, 24].map(|i| u64_at(&good, at + i));
    let cases: [&[(usize, u64)]; 6] = [
        &[(at, 0x00ff_ffff)],
        &[(at + 8, 5)],
        &[(at + 8, u64::MAX), (at + 24, 2)],
        &[(at + 8, 0)],
        &[(at + 16, alpha)],
        &[
            (at, beta),
            (at + 8, betas),
            (at + 16, alpha),
            (at + 24, alphas),
        ],
    ];
    for case in cases {
        let mut bytes = good.clone();
        for &(at, value) in case {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            Graph::open(&path).unwrap_err(),
            SnapshotError::CorruptSection { id: SECTION_HOST },
            "{case:?}"
        );
    }

    // Offsets may overlap, so rows can name ascending suffixes of one long
    // string and have each of them copied. Two paths here, so that the two
    // names are not neighbours in the offsets.
    let mut b = GraphBuilder::new("test", "0.1.0");
    for (n, path, host) in [(1u128, "p1", "beta"), (2, "p2", "beta"), (3, "p3", "alpha")] {
        let mut f = EntityRef::new(EntityId(n), NodeKind::File);
        f.attrs.path = Some(path.into());
        f.attrs.host = Some(host.into());
        b.push(Event {
            ts: Timestamp(n as i64),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(9), NodeKind::Process),
            dst: f,
            source_offset: n as u64,
        });
    }
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    let text = u64_at(&bytes, entry_of(&bytes, 40) + 16) as u32;
    let offsets = u64_at(&bytes, entry_of(&bytes, 41) + 8) as usize;
    let rows = u64_at(&bytes, entry_of(&bytes, SECTION_HOST) + 8) as usize;
    // String 2 becomes the text from byte 4, "0.1.0...", and string 4 the whole
    // of it, "test0.1.0...", which sorts after.
    for (id, value) in [(2, 4), (3, text), (4, 0), (5, text)] {
        bytes[offsets + 4 * id..offsets + 4 * id + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (row, name) in [(0, 2u32), (1, 4)] {
        bytes[rows + 16 * row..rows + 16 * row + 4].copy_from_slice(&name.to_le_bytes());
    }
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(
        Graph::open(&path).map(|g| hosts_of(&g)),
        Err(SnapshotError::CorruptSection { id: SECTION_HOST })
    );
}

/// Counts what each thread holds from the heap, so that a test can say how much
/// `open` needed while other tests run beside it.
struct Counting;

thread_local! {
    /// Bytes held now, and the most held since the last reset.
    static HELD: std::cell::Cell<(isize, isize)> = const { std::cell::Cell::new((0, 0)) };
}

fn count(change: isize) {
    let _ = HELD.try_with(|h| {
        let (now, peak) = h.get();
        h.set((now + change, peak.max(now + change)));
    });
}

// SAFETY: every call goes to the system allocator unchanged. The counter is a
// `Cell` with no destructor, so counting never allocates.
unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        count(layout.size() as isize);
        std::alloc::System.alloc(layout)
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: std::alloc::Layout) {
        count(-(layout.size() as isize));
        std::alloc::System.dealloc(at, layout)
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Open the file and say how many bytes `open` held at its peak.
fn open_and_measure(path: &std::path::Path) -> (Result<Graph, SnapshotError>, usize) {
    let before = HELD.with(|h| {
        let (now, _) = h.get();
        h.set((now, now));
        now
    });
    let g = Graph::open(path);
    let peak = HELD.with(|h| h.get().1);
    (g, (peak - before) as usize)
}

/// `SectionId::StringOffsets`, `Manifest` and `AttrConflict`.
const SECTION_STRING_OFFSETS: u16 = 41;
const SECTION_MANIFEST: u16 = 80;
const SECTION_ATTR_CONFLICT: u16 = 90;

/// Point section `id` at a new body of u32 words, put at the end of the file,
/// and make every checksum right again.
fn replace_section(bytes: &mut Vec<u8>, id: u16, words: &[u32]) {
    let e = entry_of(bytes, id);
    let body: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let width = u16_at(bytes, e + 2) as usize;
    assert_eq!(body.len() % width, 0, "whole rows");
    bytes.resize(bytes.len().next_multiple_of(64), 0);
    let off = bytes.len();
    bytes.extend_from_slice(&body);
    for (at, v) in [(8, off), (16, body.len()), (24, body.len() / width)] {
        bytes[e + at..e + at + 8].copy_from_slice(&(v as u64).to_le_bytes());
    }
    bytes[e + 32..e + 36].copy_from_slice(&crc32fast::hash(&body).to_le_bytes());
    let sections = u32_at(bytes, 32) as usize;
    reseal(bytes, sections);
}

/// The number of rows, and the length of the one string they all name.
const ROWS: u32 = 1_000;
const LONG: usize = 100_000;

/// One process seen under three command lines. The last two are `lost`, so the
/// sample holds that value twice.
fn builder_losing(lost: &str) -> GraphBuilder {
    let mut b = GraphBuilder::new("test", "0.1.0");
    for (n, cmdline) in [(0u64, "kept"), (1, lost), (2, lost)] {
        let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
        p.attrs.cmdline = Some(cmdline.into());
        b.push(Event {
            ts: Timestamp(n as i64),
            kind: EdgeKind::Write,
            src: p,
            dst: EntityRef::new(EntityId(2), NodeKind::File),
            source_offset: n,
        });
    }
    b
}

/// A sound file: one input may be given many times. With a copy for each row it
/// took 100 MB to open.
#[test]
fn opening_many_inputs_of_one_name_holds_the_name_once() {
    let path = tmp("rt-one-name-many-inputs.aetia");
    let name: std::sync::Arc<str> = "n".repeat(LONG).into();
    let inputs: Vec<InputRecord> = (0..ROWS)
        .map(|n| InputRecord {
            name: name.clone(),
            records: n.into(),
        })
        .collect();
    let mut b = builder_with_one_write();
    b.set_inputs(inputs.clone());
    b.freeze(Fidelity::unqualified())
        .write_snapshot(&path)
        .expect("write");

    let (g, held) = open_and_measure(&path);
    let g = g.expect("a sound file opens");
    assert_eq!(g.verify_all(), Ok(()));
    assert!(g.report().inputs == inputs, "every row reads back");
    let file = std::fs::metadata(&path).unwrap().len() as usize;
    assert!(held < 4 * file, "{held} bytes held for a file of {file}");
}

/// No build samples this many conflicts, so this file is written by hand.
#[test]
fn opening_many_conflicts_over_one_value_holds_the_value_once() {
    let path = tmp("rt-one-value-many-conflicts.aetia");
    let lost = "v".repeat(LONG);
    let built = builder_losing(&lost).freeze(Fidelity::unqualified());
    built.write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).unwrap();
    let row = u64_at(&bytes, entry_of(&bytes, SECTION_ATTR_CONFLICT) + 8) as usize;
    let row = [0, 4, 8].map(|i| u32_at(&bytes, row + i));
    replace_section(
        &mut bytes,
        SECTION_ATTR_CONFLICT,
        &row.repeat(ROWS as usize),
    );
    std::fs::write(&path, &bytes).unwrap();

    let (g, held) = open_and_measure(&path);
    let g = g.expect("the rows are readable");
    assert_eq!(g.verify_all(), Ok(()));
    let samples = &g.report().attr_conflict_samples;
    assert_eq!(samples.len(), ROWS as usize);
    let first = &built.report().attr_conflict_samples[0];
    assert!(samples.iter().all(|s| s == first), "every row reads back");
    let file = bytes.len();
    assert!(held < 4 * file, "{held} bytes held for a file of {file}");
}

/// Offsets may overlap, so rows can each name a different string and still have
/// the same bytes copied for every one. No build writes strings that overlap.
#[test]
fn rows_naming_overlapping_strings_are_refused() {
    let path = tmp("rt-overlapping-names.aetia");
    let built = builder_losing(&"v".repeat(LONG)).freeze(Fidelity::unqualified());
    built.write_snapshot(&path).expect("write");
    let good = std::fs::read(&path).unwrap();
    let e = entry_of(&good, SECTION_STRING_OFFSETS);
    let (off, strings) = (u64_at(&good, e + 8) as usize, u64_at(&good, e + 24) as u32);
    let mut offsets: Vec<u32> = (0..strings as usize)
        .map(|i| u32_at(&good, off + 4 * i))
        .collect();
    let end = *offsets.last().unwrap();
    // The text from byte 0, from byte 1, and so on, each to the end.
    offsets.extend((0..ROWS).flat_map(|start| [start, end]));
    let names = (0..ROWS).map(|n| strings + 2 * n);

    for (section, rows) in [
        (
            SECTION_MANIFEST,
            names.clone().flat_map(|n| [n, 0, 1, 0]).collect::<Vec<_>>(),
        ),
        (
            SECTION_ATTR_CONFLICT,
            names.flat_map(|n| [0, 0, n]).collect(),
        ),
    ] {
        let mut bytes = good.clone();
        replace_section(&mut bytes, SECTION_STRING_OFFSETS, &offsets);
        replace_section(&mut bytes, section, &rows);
        std::fs::write(&path, &bytes).unwrap();
        let (g, held) = open_and_measure(&path);
        assert_eq!(
            g.map(|_| "opened"),
            Err(SnapshotError::CorruptSection { id: section })
        );
        let file = bytes.len();
        assert!(held < 4 * file, "{held} bytes held for a file of {file}");
    }
}

/// The rows may add up to more than the whole text of a sound file, because the
/// manifest, the sample and the report itself can all name one string.
#[test]
fn a_sound_snapshot_that_repeats_its_names_still_opens() {
    let path = tmp("rt-repeated-names.aetia");
    let name = "audit.log".repeat(100);
    let mut b = builder_losing(&name);
    b.set_inputs(
        [3, 0, 5]
            .map(|records| InputRecord {
                name: name.as_str().into(),
                records,
            })
            .to_vec(),
    );
    let built = b.freeze(Fidelity::unqualified());
    built.write_snapshot(&path).expect("write");
    let opened = Graph::open(&path).expect("a sound file opens");
    assert_eq!(opened.report(), built.report());
    assert_eq!(opened.report().attr_conflict_samples.len(), 2);

    let bytes = std::fs::read(&path).unwrap();
    let text = u64_at(&bytes, entry_of(&bytes, SECTION_STRING_BLOB) + 16) as usize;
    assert!(5 * name.len() > text, "the rows name more than the text");
}
