use aetia_graph::{GraphBuilder, FORMAT_VERSION, MAGIC};
use aetia_model::Fidelity;
use aetia_model::{EdgeKind, EntityId, EntityRef, Event, NodeKind, Timestamp};

fn sample() -> aetia_graph::Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");
    let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
    p.attrs.pid = Some(4991);
    let mut f = EntityRef::new(EntityId(2), NodeKind::File);
    f.attrs.path = Some("/tmp/vUgefal".into());
    b.push(Event {
        ts: Timestamp(10),
        kind: EdgeKind::Write,
        src: p,
        dst: f,
        source_offset: 42,
    });
    b.freeze(Fidelity::unqualified())
}

#[test]
fn snapshot_starts_with_the_magic_and_version() {
    let dir = std::env::temp_dir().join("aetia-test-write-1");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("g.aetia");
    sample().write_snapshot(&path).expect("write");

    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(&bytes[0..8], &MAGIC);
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    assert_eq!(version, FORMAT_VERSION);
    let node_count = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let edge_count = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    assert_eq!(node_count, 2);
    assert_eq!(edge_count, 1);
}

/// Identical input must produce identical bytes. Reproducibility is verified
/// by hash comparison, not by inspection.
#[test]
fn two_writes_of_the_same_graph_are_byte_identical() {
    let dir = std::env::temp_dir().join("aetia-test-write-2");
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a.aetia");
    let b = dir.join("b.aetia");

    sample().write_snapshot(&a).expect("write a");
    sample().write_snapshot(&b).expect("write b");

    assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
}

#[test]
fn every_section_starts_on_a_64_byte_boundary() {
    let dir = std::env::temp_dir().join("aetia-test-write-3");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("g.aetia");
    sample().write_snapshot(&path).expect("write");

    let bytes = std::fs::read(&path).unwrap();
    let section_count = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
    for i in 0..section_count {
        let base = 40 + i * 40;
        let offset = u64::from_le_bytes(bytes[base + 8..base + 16].try_into().unwrap());
        assert_eq!(
            offset % 64,
            0,
            "section {i} is misaligned at offset {offset}"
        );
    }
}
