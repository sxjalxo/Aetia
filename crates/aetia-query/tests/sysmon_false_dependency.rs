//! The false-dependency guarantee, proven for a THIRD, structurally different
//! adapter (Windows Sysmon) by running a time-respecting walk rather than by
//! inspecting the shape of the events.
//!
//! Section 10 asks a third adapter's version for the two details that make the
//! test non-circular, and this adds both. The process is found by
//! `nodes_by_pid` and asserted unique, never by following an edge, so finding
//! the traversal target cannot mask the edge defect the walk exists to detect.
//! And this adapter finds its nodes by a third means: the CDM fixtures use
//! constant `EntityId`s and look nodes up by id, auditd synthesises ids by
//! hashing and looks them up by path, and the one node here that has neither a
//! path nor a stable id -- the network endpoint -- is found by scanning for its
//! node kind. Three adapters, three lookups, no shared helper that a single
//! defect could fool.
//!
//! **The shape had to change, because Sysmon has no file read.** It maps event
//! ids 1, 3 and 11 only, so there is no `Read` edge to place after the write
//! the way the CADETS and auditd versions do. What it does have is `Accept`,
//! which runs endpoint -> process, and that is the same structure: an edge
//! INTO the writing process, arriving after the write, whose source must not
//! become an ancestor of what was written. Translating the property rather
//! than copying the fixture is the point -- a third adapter that could only be
//! tested by reproducing another adapter's event list would not be independent
//! evidence of anything.
//!
//! This drives `map_record`, the adapter's real mapping, over records built
//! here instead of reading a `.evtx` file. The container parser is bypassed
//! deliberately: the property under test is about edges and timestamps, the
//! `evtx` crate reads rather than writes, and the two writers the adapter does
//! expose produce an empty file or a deliberately damaged one, neither of
//! which can carry a record that maps. Nothing between a record and an edge is
//! skipped.

use aetia_graph::{Graph, GraphBuilder};
use aetia_model::{Fidelity, NodeId, NodeKind, Timestamp};
use aetia_query::{ancestors, default_observation_time, Budgets};
use aetia_sysmon::{map_record, Identities, Mapped, ADAPTER_VERSION};
use serde_json::{json, Value};

const WORKER: &str = r"C:\Program Files\App\worker.exe";
const PAYLOAD: &str = r"C:\ProgramData\App\payload.bin";
const PEER: &str = "198.51.100.7";
const PID: u32 = 300;
const PPID: u32 = 4;
const GUID: &str = "{11111111-0000-0000-0000-000000000001}";
const PARENT_GUID: &str = "{11111111-0000-0000-0000-000000000000}";

/// One Sysmon record. `UtcTime` carries the event time; `RecordNumber` is the
/// source offset, so each record is locatable the way a real one would be.
fn record(num: u64, event_id: u64, utc: &str, data: Value) -> Value {
    json!({
        "Event": {
            "System": {
                "EventID": event_id,
                "EventRecordID": num,
            },
            "EventData": data,
        }
    })
    .as_object()
    .map(|o| {
        let mut o = o.clone();
        // UtcTime lives in EventData for every id this adapter maps.
        o["Event"]["EventData"]["UtcTime"] = json!(utc);
        Value::Object(o)
    })
    .expect("object")
}

/// The three records, in time order: the worker starts, writes the payload,
/// and only afterwards accepts an inbound connection from the peer.
fn trace() -> Vec<Value> {
    vec![
        record(
            1,
            1,
            "2026-01-01 00:00:00.100",
            json!({
                "ProcessGuid": GUID,
                "ParentProcessGuid": PARENT_GUID,
                "Image": WORKER,
                "ParentImage": r"C:\Windows\System32\services.exe",
                "User": r"CORP\alice",
                "ProcessId": PID,
                "ParentProcessId": PPID,
            }),
        ),
        record(
            2,
            11,
            "2026-01-01 00:00:00.200",
            json!({
                "ProcessGuid": GUID,
                "TargetFilename": PAYLOAD,
                "Image": WORKER,
                "ProcessId": PID,
            }),
        ),
        // AFTER the write. Inbound, so the edge runs peer -> process.
        record(
            3,
            3,
            "2026-01-01 00:00:00.300",
            json!({
                "ProcessGuid": GUID,
                "Initiated": false,
                "SourceIp": PEER,
                "SourcePort": 4444,
                "Image": WORKER,
                "ProcessId": PID,
            }),
        ),
    ]
}

/// Drive the adapter's mapping into a builder and freeze it. A record that
/// fails to map is a fixture or adapter defect here, not something to count
/// past: the test would then be asserting over a graph it did not mean to
/// build, so it fails loudly instead.
fn build_graph() -> Graph {
    let mut ids = Identities::new();
    let mut builder = GraphBuilder::new("sysmon", ADAPTER_VERSION);
    for (i, r) in trace().iter().enumerate() {
        match map_record(r, &mut ids) {
            Mapped::Events(evs) => {
                assert!(!evs.is_empty(), "record {i} mapped to no events");
                for ev in evs {
                    builder.push(ev);
                }
            }
            Mapped::Unsupported { event_id } => {
                panic!("record {i} (event {event_id}) is unsupported; the fixture is wrong")
            }
            Mapped::Malformed { reason } => {
                panic!("record {i} is malformed: {reason}")
            }
        }
    }
    builder.freeze(Fidelity::unqualified())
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

/// The single process, found by pid. Chosen over following the `Create` edge's
/// source or the `Exec` edge from the worker image because it depends on no
/// edge direction or kind, so it cannot hide an edge defect that the walk
/// should expose. The parent carries `PPID` and the child `PID`, so this is
/// unambiguous; asserted below.
fn process(g: &Graph) -> NodeId {
    let nodes = g.nodes_by_pid(PID);
    assert_eq!(nodes.len(), 1, "expected exactly one node for pid {PID}");
    nodes[0]
}

/// The peer, found by node kind. It has no path and its id is a hash of the
/// address and port, so neither of the other adapters' lookups reaches it.
/// Scanning asserts uniqueness, which also pins that the fixture produced one
/// endpoint rather than silently none.
fn peer(g: &Graph) -> NodeId {
    let found: Vec<NodeId> = (0..g.counts().nodes as u32)
        .map(NodeId)
        .filter(|&id| g.node(id).kind() == NodeKind::NetworkEndpoint)
        .collect();
    assert_eq!(found.len(), 1, "expected exactly one network endpoint");
    assert_eq!(
        g.node(found[0]).remote_addr(),
        Some(PEER),
        "the endpoint is the peer the fixture named"
    );
    found[0]
}

/// The property the whole time model exists for, on the Sysmon adapter.
#[test]
fn a_connection_accepted_after_the_write_is_not_an_ancestor_of_what_was_written() {
    let g = build_graph();
    let payload = by_path(&g, PAYLOAD);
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
        !sg.contains_node(peer(&g)),
        "{PEER} was accepted AFTER the write to {PAYLOAD} and cannot have influenced it"
    );
}

/// The same graph with the bound moved past the accept does contain the peer.
/// This is what proves the previous test is testing something: without it, that
/// test would also pass if the peer were simply absent from the graph.
#[test]
fn the_peer_is_reachable_when_the_bound_is_moved_past_the_accept() {
    let g = build_graph();
    let sg = ancestors(&g, process(&g), Timestamp(i64::MAX), Budgets::unlimited());
    assert!(
        sg.contains_node(peer(&g)),
        "with the bound after the accept, the peer IS an ancestor of the process"
    );
}
