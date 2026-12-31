//! A socket node is a SINK, and that is what keeps a shared socket from
//! joining unrelated processes.
//!
//! The argument is short: every edge kind's `endpoints()` names one legal
//! `(src, dst)` pair, `Event::validate` enforces both ends, and no edge kind
//! THE AUDITD ADAPTER emits names an endpoint or a socket as `src`. So a bus
//! socket that two hundred processes connect to has two hundred inbound edges
//! and no outbound ones, and a walk that reaches it stops there.
//!
//! That is a property of the ADAPTERS, not of the model, and the two differ:
//! an audit log records the `connect` and nothing through the socket, while a
//! CDM trace records reads and writes through it, which since format 13 are
//! `SocketRead` and `SocketWrite` and make the object transit -- as
//! `PipeWrite` and `PipeRead` have always made a pipe transit. These tests
//! build from the auditd adapter and pin what IT emits, so that adding an
//! `accept` mapping there cannot land quietly. `docs/limitations.md` carries
//! what transit through a shared CDM socket means for an answer.

use std::sync::atomic::{AtomicU32, Ordering};

use aetia_auditd::{AuditdSource, ADAPTER_VERSION};
use aetia_graph::{Graph, GraphBuilder};
use aetia_model::{EdgeId, Fidelity, NodeId, NodeKind, Source, SourceError, Timestamp};
use aetia_query::{descendants, path, Budgets};

const ALPHA: u32 = 500;
const BETA: u32 = 501;

fn build_graph() -> Graph {
    // Unique per call: the tests run in parallel and each removes its own dir.
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "aetia-socket-sink-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let trace = aetia_fixtures::auditd_shared_socket_trace(&dir).expect("write the auditd trace");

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

fn only_process(g: &Graph, pid: u32) -> NodeId {
    let nodes = g.nodes_by_pid(pid);
    assert_eq!(nodes.len(), 1, "expected exactly one node for pid {pid}");
    nodes[0]
}

fn kinds_present(g: &Graph) -> Vec<NodeKind> {
    (0..g.counts().nodes as u32)
        .map(|i| g.node(NodeId(i)).kind())
        .collect()
}

/// The structural pin. `File` is deliberately NOT included: `Read` is
/// `(File, Process)`, so file-mediated flow is transitive on purpose, and a
/// pin that caught files would be pinning the wrong thing.
#[test]
fn no_edge_in_a_built_graph_starts_at_an_endpoint_or_socket() {
    let g = build_graph();
    let kinds = kinds_present(&g);

    // Non-vacuity first: two empty checks are trivially satisfied, and a
    // fixture that stopped producing either kind would silently gut this.
    assert!(g.counts().edges > 0, "the fixture produced no edges");
    assert!(
        kinds.contains(&NodeKind::UnixSocket),
        "the fixture produced no UnixSocket node; it cannot pin anything"
    );
    assert!(
        kinds.contains(&NodeKind::NetworkEndpoint),
        "the fixture produced no NetworkEndpoint node; this pin covers both"
    );

    for i in 0..g.counts().edges as u32 {
        let e = g.edge(EdgeId(i));
        let src = g.node(e.src()).kind();
        assert!(
            !matches!(src, NodeKind::NetworkEndpoint | NodeKind::UnixSocket),
            "edge {i} ({:?}) starts at a {src:?}. An endpoint with an out-edge \
             is a transit node, and a shared socket then joins every process \
             that touched it. If this is intended, the traversal policy that \
             was refused on the grounds that it could not happen now has to \
             be designed.",
            e.kind()
        );
    }
}

/// The behavioural pin: the worst case, walked rather than argued.
#[test]
fn two_processes_sharing_one_socket_are_not_linked() {
    let g = build_graph();
    let alpha = only_process(&g, ALPHA);
    let beta = only_process(&g, BETA);

    // Both really do reach the socket, or the rest proves nothing.
    let from_alpha = descendants(&g, alpha, Timestamp(i64::MIN), Budgets::unlimited());
    let from_beta = descendants(&g, beta, Timestamp(i64::MIN), Budgets::unlimited());
    let reaches_socket = |sg: &aetia_query::Subgraph| {
        (0..g.counts().nodes as u32)
            .map(NodeId)
            .any(|n| g.node(n).kind() == NodeKind::UnixSocket && sg.contains_node(n))
    };
    assert!(reaches_socket(&from_alpha), "alpha must reach the socket");
    assert!(reaches_socket(&from_beta), "beta must reach the socket");

    // And neither reaches the other THROUGH it.
    assert!(
        !from_alpha.contains_node(beta),
        "alpha reached beta through the shared socket"
    );
    assert!(
        !from_beta.contains_node(alpha),
        "beta reached alpha through the shared socket"
    );

    // `None` alone would be satisfied by a severed walk, so completeness is
    // asserted beside it: the route is absent, and its absence is proven.
    for (from, to, name) in [
        (alpha, beta, "alpha -> beta"),
        (beta, alpha, "beta -> alpha"),
    ] {
        let answer = path(&g, from, to, Timestamp(i64::MIN));
        assert!(
            answer.complete,
            "{name}: the walk was incomplete, so a missing route proves nothing"
        );
        assert!(
            answer.route.is_none(),
            "{name}: a route exists through the shared socket"
        );
    }
}
