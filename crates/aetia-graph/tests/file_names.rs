//! A file keeps every name it was seen under, and any of them finds it.

use aetia_graph::{Graph, GraphBuilder, SnapshotError};
use aetia_model::{
    AttrField, EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeId, NodeKind, Timestamp,
};

const FILE_NAME: u16 = 92;

fn seen(id: u128, name: &str, ts: i64) -> Event {
    let mut file = EntityRef::new(EntityId(id), NodeKind::File);
    file.attrs.path = Some(name.into());
    Event {
        ts: Timestamp(ts),
        kind: EdgeKind::Write,
        src: EntityRef::new(EntityId(1), NodeKind::Process),
        dst: file,
        source_offset: ts as u64,
    }
}

fn graph(events: impl IntoIterator<Item = Event>) -> Graph {
    let mut b = GraphBuilder::new("t", "t-1");
    for e in events {
        b.push(e);
    }
    b.freeze(Fidelity::unqualified())
}

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("aetia-file-names-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    dir.join(name)
}

fn reopened(g: &Graph, name: &str) -> Graph {
    let path = tmp(name);
    g.write_snapshot(&path).expect("write");
    let g = Graph::open(&path).expect("open");
    g.verify_all().expect("sound");
    g
}

fn names(g: &Graph, id: u128) -> Vec<(&str, i64)> {
    let node = g.node_by_entity(EntityId(id)).expect("a node");
    let names = g.node(node).names();
    names.iter().map(|n| (n.path, n.ts.0)).collect()
}

/// File 2 has three names, file 3 has one of them too, and file 4 has one name.
fn named() -> Graph {
    graph([
        seen(2, "/a.tmp", 10),
        seen(3, "/z", 11),
        seen(2, "/b", 20),
        seen(2, "/a.tmp", 25),
        seen(2, "/b", 30),
        seen(3, "/b", 35),
        seen(2, "/c", 40),
        seen(4, "/d", 50),
    ])
}

#[test]
fn a_file_keeps_each_name_with_the_time_it_was_first_seen() {
    let built = named();
    let opened = reopened(&built, "names.aetia");
    for g in [&built, &opened] {
        assert_eq!(names(g, 2), [("/a.tmp", 10), ("/b", 20), ("/c", 40)]);
        assert_eq!(names(g, 3), [("/z", 11), ("/b", 35)]);
        assert_eq!(names(g, 4), [], "its one name is its path");
        assert_eq!(names(g, 1), [], "not a file");
        assert_eq!(g.file_name_counts(), (2, 3));
        assert_eq!(g.check_reads(), Ok(()));
    }
}

#[test]
fn a_file_is_found_by_each_of_its_names() {
    let built = named();
    let opened = reopened(&built, "found.aetia");
    for g in [&built, &opened] {
        let at = |id| g.node_by_entity(EntityId(id)).expect("a node");
        for (name, files) in [
            ("/a.tmp", vec![at(2)]),
            ("/b", vec![at(2), at(3)]),
            ("/c", vec![at(2)]),
            ("/d", vec![at(4)]),
            ("/e", vec![]),
        ] {
            assert_eq!(g.nodes_at_path(name), files, "{name}");
        }
        assert_eq!(g.node(at(2)).path(), Some("/a.tmp"), "the first one seen");
    }
}

/// A log is not always in the order of its times.
#[test]
fn names_are_in_the_order_of_their_times() {
    let g = graph([
        seen(2, "/late", 50),
        seen(2, "/early", 60),
        seen(2, "/early", 10),
        seen(2, "/late", 40),
    ]);
    assert_eq!(names(&g, 2), [("/early", 10), ("/late", 40)]);
}

/// The event of a rename has both names, and may be the first of the file.
#[test]
fn a_file_first_seen_in_a_rename_has_both_names() {
    let mut e = seen(2, "/new", 10);
    e.kind = EdgeKind::Rename;
    e.dst.attrs.former_path = Some("/old".into());
    let g = graph([e.clone()]);
    assert_eq!(names(&g, 2), [("/old", 10), ("/new", 10)]);
    assert_eq!(g.node(NodeId(1)).path(), Some("/old"));

    let g = graph([seen(2, "/old", 5), e.clone(), e]);
    assert_eq!(names(&g, 2), [("/old", 5), ("/new", 10)]);
}

#[test]
fn a_windows_name_is_one_name_in_any_case() {
    let g = graph([
        seen(2, r"C:\Temp\A.exe", 10),
        seen(2, r"c:\temp\a.exe", 20),
        seen(2, r"C:\Temp\B.exe", 30),
        seen(2, r"C:\TEMP\b.exe", 40),
        seen(3, "/tmp/a", 50),
        seen(3, "/tmp/A", 60),
    ]);
    assert_eq!(
        names(&g, 2),
        [(r"C:\Temp\A.exe", 10), (r"C:\Temp\B.exe", 30)]
    );
    assert_eq!(names(&g, 3), [("/tmp/a", 50), ("/tmp/A", 60)]);
    assert_eq!(g.nodes_at_path(r"c:\TEMP\B.EXE").len(), 1);
}

/// Nothing is thrown away, so there is no conflict to count.
#[test]
fn a_second_name_is_a_conflict_only_of_what_is_no_file() {
    assert_eq!(named().report().attr_conflicts, 0);

    let connect = |name: &str, ts| {
        let mut e = seen(2, name, ts);
        e.kind = EdgeKind::ConnectUnix;
        e.dst.kind = NodeKind::UnixSocket;
        e
    };
    let g = graph([connect("/a", 1), connect("/b", 2)]);
    let r = g.report();
    assert_eq!(r.conflicts_by_attr[AttrField::Path.as_index()], 1);
    assert_eq!(names(&g, 2), []);
}

#[test]
fn a_build_gives_the_same_bytes_each_time() {
    let bytes = |name| {
        let path = tmp(name);
        named().write_snapshot(&path).expect("write");
        std::fs::read(path).expect("read")
    };
    assert_eq!(bytes("one.aetia"), bytes("two.aetia"));
}

/// The rows of `named()` with one word changed. Each row is a node, a name and
/// the two halves of a time.
fn changed(file: &str, word: usize, value: u32) -> Graph {
    let path = tmp(file);
    named().write_snapshot(&path).expect("write");
    let mut bytes = std::fs::read(&path).expect("read");
    let word_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let entry = (40..)
        .step_by(40)
        .find(|&e| u16::from_le_bytes([bytes[e], bytes[e + 1]]) == FILE_NAME)
        .expect("the section");
    let body = word_at(&bytes, entry + 8) as usize;
    bytes[body + 4 * word..body + 4 * word + 4].copy_from_slice(&value.to_le_bytes());
    std::fs::write(&path, bytes).expect("write");
    Graph::open(&path).expect("a body is not read on opening")
}

/// Rows that no build writes are not believed, and the answer is refused.
#[test]
fn a_changed_list_of_names_is_noticed_when_it_is_read() {
    // The second of five rows: to a node out of order, and to no string.
    let string_offsets = 41;
    for (file, word, value, section) in [
        ("order.aetia", 4, 9, FILE_NAME),
        ("string.aetia", 5, 9_999, string_offsets),
    ] {
        let g = changed(file, word, value);
        let all: Vec<_> = (0..g.counts().nodes as u32).collect();
        for n in all {
            let _ = g.node(NodeId(n)).names();
        }
        assert_eq!(
            g.check_reads(),
            Err(SnapshotError::Inconsistent { id: section }),
            "{file}"
        );
    }
}
