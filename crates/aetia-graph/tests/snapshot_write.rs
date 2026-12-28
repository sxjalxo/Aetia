use aetia_graph::{GraphBuilder, FORMAT_VERSION, MAGIC};
use aetia_model::Fidelity;
use aetia_model::{EdgeId, EdgeKind, EntityId, EntityRef, Event, NodeKind, Timestamp};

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

/// More edges than `sample`, so that its snapshot is the longer file.
fn larger() -> aetia_graph::Graph {
    let mut b = GraphBuilder::new("test", "0.1.0");
    for pid in 1..200u32 {
        let mut p = EntityRef::new(EntityId(u128::from(pid)), NodeKind::Process);
        p.attrs.pid = Some(pid);
        b.push(Event {
            ts: Timestamp(10),
            kind: EdgeKind::Write,
            src: p,
            dst: EntityRef::new(EntityId(1000), NodeKind::File),
            source_offset: u64::from(pid),
        });
    }
    b.freeze(Fidelity::unqualified())
}

fn fresh(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("aetia-replace-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A query reads the file as it goes, so a rebuild that emptied it would take
/// the pages out from under one: on Linux that ends the process.
#[test]
fn replacing_a_snapshot_does_not_disturb_one_that_is_open() {
    let dir = fresh("open");
    let path = dir.join("g.aetia");
    larger().write_snapshot(&path).expect("write");
    let old = aetia_graph::Graph::open(&path).expect("open");
    // Read through, because `verify_all` holds the file to its own table and
    // would pass over whatever is there now.
    let pids = || -> Vec<_> {
        let edges = (0..old.counts().edges as u32).map(|i| old.edge(EdgeId(i)));
        edges.map(|e| old.node(e.src()).pid()).collect()
    };
    let before = pids();

    sample().write_snapshot(&path).expect("replace");
    assert_eq!(pids(), before);
    let new = aetia_graph::Graph::open(&path).expect("open");
    assert_eq!(new.counts().edges, 1);

    drop((old, new));
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["g.aetia"], "nothing else is left behind");
}

/// Replacing a file by name does not ask whether the file may be written.
#[test]
fn a_read_only_snapshot_is_not_replaced() {
    let path = fresh("read-only").join("g.aetia");
    larger().write_snapshot(&path).expect("write");
    let before = std::fs::read(&path).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions).unwrap();
    if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
        return; // root may write anything
    }
    assert!(sample().write_snapshot(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// A snapshot closed to other users stays closed, and a link still leads to
/// the file it named.
#[cfg(unix)]
#[test]
fn a_replaced_snapshot_keeps_its_mode_and_its_link() {
    use std::os::unix::fs::PermissionsExt;
    let dir = fresh("link");
    let (path, link) = (dir.join("g.aetia"), dir.join("latest.aetia"));
    larger().write_snapshot(&path).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink("g.aetia", &link).unwrap();

    sample().write_snapshot(&link).expect("replace");
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let new = aetia_graph::Graph::open(&path).expect("open");
    assert_eq!(new.counts().edges, 1);
}

/// What is not a file cannot be replaced by one: the null device would become
/// a file, for a user who may do that.
#[cfg(unix)]
#[test]
fn a_device_is_written_to_and_not_replaced() {
    use std::os::unix::fs::FileTypeExt;
    let link = fresh("device").join("null");
    std::os::unix::fs::symlink("/dev/null", &link).unwrap();
    // It has no disk to be flushed to, which is an error here.
    let _ = sample().write_snapshot(&link);
    let kind = std::fs::metadata("/dev/null").unwrap().file_type();
    assert!(kind.is_char_device());
}
