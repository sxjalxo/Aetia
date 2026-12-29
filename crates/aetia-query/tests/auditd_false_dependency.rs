//! The false-dependency guarantee, proven for a second, structurally different
//! adapter (Linux auditd) by running a time-respecting walk rather than by
//! inspecting the shape of the events.
//!
//! The auditd adapter synthesises entity ids by hashing, so nodes are looked up
//! by path, not by id.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use aetia_auditd::{AuditdSource, ADAPTER_VERSION};
use aetia_graph::{Graph, GraphBuilder};
use aetia_model::{EdgeKind, Fidelity, NodeId, Source, SourceError, Timestamp};
use aetia_query::{ancestors, default_observation_time, descendants, Budgets};

const WORKER: &str = "/opt/app/worker";
const PAYLOAD: &str = "/var/tmp/payload";
const SECRET: &str = "/var/lib/secret";
const PID: u32 = 300;

fn build_graph() -> Graph {
    graph_of(aetia_fixtures::auditd_false_dependency_trace)
}

/// Drive the adapter into a builder and freeze it.
fn graph_of(trace: fn(&Path) -> std::io::Result<PathBuf>) -> Graph {
    // Unique per call: the tests run in parallel and each removes its own dir.
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "aetia-auditd-fd-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let trace = trace(&dir).expect("write the auditd trace");

    let mut source = AuditdSource::open(&trace).expect("open the trace");
    let name = source.name();
    let mut builder = GraphBuilder::new(name, ADAPTER_VERSION);
    for item in source.events() {
        match item {
            Ok(ev) => {
                builder.push(ev);
            }
            Err(SourceError::UnsupportedRecord { kind, touched }) => {
                builder.note_drop(&touched, &kind);
                builder.record_unsupported();
            }
            Err(_) => builder.record_malformed(),
        }
    }
    let g = builder.freeze(Fidelity::unqualified());
    let _ = std::fs::remove_dir_all(&dir);
    g
}

/// A node by path. A missing node is an adapter defect, not a test bug, so the
/// message names the path.
fn by_path(g: &Graph, path: &str) -> NodeId {
    let nodes = g.nodes_by_path(path);
    assert!(
        !nodes.is_empty(),
        "the adapter produced no node for {path}; the fixture or adapter is broken"
    );
    nodes[0]
}

/// The single process, found by pid. Chosen over following the `Read` edge's
/// destination or the `Exec` edge from the worker because it depends on no edge
/// direction or kind, so it cannot hide an edge defect that the walk should
/// expose. The fixture has exactly one process; asserted below.
fn process(g: &Graph) -> NodeId {
    let nodes = g.nodes_by_pid(PID);
    assert_eq!(nodes.len(), 1, "expected exactly one node for pid {PID}");
    nodes[0]
}

/// The property the whole time model exists for, on the auditd adapter.
#[test]
fn a_read_after_the_write_is_not_an_ancestor_of_what_was_written() {
    let g = build_graph();
    let payload = by_path(&g, PAYLOAD);
    let secret = by_path(&g, SECRET);
    let worker = by_path(&g, WORKER);
    let at = default_observation_time(&g, payload);
    let sg = ancestors(&g, payload, at, Budgets::unlimited());

    assert!(
        sg.contains_node(process(&g)),
        "the writing process is an ancestor"
    );
    assert!(
        sg.contains_node(worker),
        "the writer's executable is an ancestor"
    );
    assert!(
        !sg.contains_node(secret),
        "{SECRET} was read AFTER the write to {PAYLOAD} and cannot have influenced it"
    );
}

/// The same graph with the bound moved past the read does contain the secret.
/// This is what proves the previous test is testing something: without it, that
/// test would also pass if the secret were simply absent from the graph.
#[test]
fn the_secret_is_reachable_when_the_bound_is_moved_past_the_read() {
    let g = build_graph();
    let secret = by_path(&g, SECRET);
    let sg = ancestors(&g, process(&g), Timestamp(i64::MAX), Budgets::unlimited());
    assert!(
        sg.contains_node(secret),
        "with the bound after the read, the secret IS an ancestor of the process"
    );
}

/// What was in a deleted file did not reach whoever read the next file to get
/// its inode.
#[test]
fn a_file_that_got_the_inode_of_another_does_not_link_their_programs() {
    let g = graph_of(aetia_fixtures::auditd_inode_reuse_trace);
    let one = |nodes: &[NodeId]| {
        assert_eq!(nodes.len(), 1);
        nodes[0]
    };
    let pid = |pid| one(g.nodes_by_pid(pid));
    let below = |n| descendants(&g, n, Timestamp(0), Budgets::unlimited());

    let old = below(pid(800));
    assert!(old.contains_node(one(g.nodes_by_path("/tmp/old"))));
    assert!(old.contains_node(pid(801)));
    let new = below(pid(802));
    assert!(new.contains_node(one(g.nodes_by_path("/tmp/new"))));
    for later in [803, 804] {
        assert!(new.contains_node(pid(later)));
        assert!(
            !old.contains_node(pid(later)),
            "{later} never saw the old file"
        );
    }
}

/// Asked about the moment before, the deletion is no part of the answer.
#[test]
fn what_deleted_a_file_is_an_ancestor_only_once_it_did() {
    let g = graph_of(aetia_fixtures::auditd_deletion_trace);
    let old = made_by(&g, 900);
    let (made, removed) = (g.nodes_by_pid(900)[0], g.nodes_by_pid(902)[0]);
    let above = |at| ancestors(&g, old, at, Budgets::unlimited());
    let last = default_observation_time(&g, old);
    assert!(above(last).contains_node(made) && above(last).contains_node(removed));
    let before = above(Timestamp(last.0 - 1));
    assert!(before.contains_node(made) && !before.contains_node(removed));
}

/// The one file process `pid` created.
fn made_by(g: &Graph, pid: u32) -> NodeId {
    let p = g.nodes_by_pid(pid)[0];
    let edges = g.outgoing(p, Timestamp(i64::MIN));
    let mut made = edges.filter(|e| e.kind() == EdgeKind::Create);
    let file = made.next().expect("a file").dst();
    assert!(made.next().is_none());
    file
}

/// The file at `/tmp/old` is one of two, and either name finds what replaced it.
#[test]
fn a_renamed_file_is_found_by_both_names_and_leads_to_who_renamed_it() {
    let g = graph_of(aetia_fixtures::auditd_deletion_trace);
    let new = by_path(&g, "/tmp/new");
    assert_eq!(g.nodes_at_path("/tmp/old").len(), 2);
    assert!(g.nodes_at_path("/tmp/old").contains(&new));
    let last = default_observation_time(&g, new);
    let above = ancestors(&g, new, last, Budgets::unlimited());
    assert!(above.contains_node(g.nodes_by_pid(902)[0]));
}
