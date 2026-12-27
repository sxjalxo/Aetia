use std::collections::{HashMap, HashSet};

use aetia_graph::Graph;
use aetia_model::{EdgeId, NodeId, Timestamp};

use crate::{Path, PathAnswer, QueryStats};

/// A node's arrival and predecessor edge, specific to one BFS hop level.
///
/// Levels are kept separate rather than folded into one global map: a node
/// can be re-relaxed at a later level with an earlier arrival, and if that
/// later, cheaper relaxation overwrote a single global predecessor pointer,
/// reconstruction would stitch together predecessors recorded at different
/// hop levels, producing a path longer than the level at which the target
/// was actually first found. See `came_from` invariants below.
struct LevelEntry {
    arrival: Timestamp,
    pred: Option<(NodeId, EdgeId)>,
}

/// One fewest-hop, time-respecting path from `from` to `to`.
///
/// Constraint: edge timestamps are non-decreasing along the path and the first
/// edge is at or after `start_at`. `start_at` is required rather than
/// defaulted: a path has two endpoints and no natural observation time, and
/// inferring `now()` over a recorded trace would be meaningless.
///
/// The search is organized into hop levels, level `k` holding every node
/// reached in exactly `k` hops along some improving arrival chain, each with
/// the arrival time and predecessor edge used to reach it AT THAT LEVEL.
/// Predecessor pointers are level-local by construction: level `k + 1` is
/// built by expanding level `k`'s entries, so a predecessor recorded for a
/// level-`(k + 1)` entry always names a node present in level `k`.
/// Reconstruction exploits this directly — it looks a node up in the specific
/// level its predecessor pointer names, walking level `k`, then `k - 1`, and
/// so on to level 0, rather than at whatever level currently holds that
/// node's best-ever arrival. A node can therefore appear in more than one
/// level, each occurrence with its own predecessor, and only the occurrence
/// on the path actually taken to `to` is ever read back.
///
/// A single global earliest-arrival map exists purely to decide whether a
/// newly discovered arrival is worth keeping at all: a candidate arrival that
/// is not strictly earlier than the best ever seen for that node, at any
/// level, is pruned outright. That pruning is sound — a later, non-improving
/// arrival admits a subset of the onward edges an earlier one already
/// admitted, so continuing from it can never yield a shorter path — but it is
/// a pruning decision only, never a source of predecessor pointers used in
/// reconstruction.
///
/// v0.1 returns one path and makes no claim about how many exist. With
/// duplicate telemetry edges preserved, "distinct path" has several defensible
/// definitions, and picking one silently would import display semantics into
/// the query layer.
///
/// `from` and `to` must be node ids of `g`. An id out of range cannot have
/// any route, so it yields a route-less answer; nothing was expanded, so that
/// answer is complete.
pub fn path(g: &Graph, from: NodeId, to: NodeId, start_at: Timestamp) -> PathAnswer {
    let began = std::time::Instant::now();
    let mut stats = QueryStats::default();

    // `severed` is sorted and deduplicated only here, at the exits, so the
    // hot loop stays a push plus a membership check.
    fn answer(
        route: Option<Path>,
        mut severed: Vec<NodeId>,
        stats: QueryStats,
        forced_incomplete: bool,
    ) -> PathAnswer {
        severed.sort_unstable();
        severed.dedup();
        PathAnswer {
            complete: severed.is_empty() && !forced_incomplete,
            route,
            severed_at: severed,
            stats,
        }
    }

    // `from` is the one caller-supplied node id in the search: every other
    // node arrives as an edge destination and is in range by construction.
    // `severed_outbound` indexes raw slices, so an out-of-range id would
    // panic rather than fail closed. Guard it here, where the precondition
    // belongs, rather than widening a graph accessor from another crate.
    let n = g.counts().nodes as usize;
    if from.0 as usize >= n || to.0 as usize >= n {
        stats.elapsed = began.elapsed();
        return answer(None, Vec::new(), stats, false);
    }

    // Severance is collected per EXPANDED node, not per frontier node, which
    // is deliberately NOT `closure.rs`'s frontier-only rule. A closure's
    // answer is a node set, and a severed interior node still contributed its
    // surviving edges to that set. A path's answer is an existence and
    // minimality claim, which any dropped edge anywhere in the explored
    // region can falsify. Different claims, different rules — do not "fix"
    // this into agreement with `closure.rs`.
    let mut severed: Vec<NodeId> = Vec::new();
    let mut noted: HashSet<NodeId> = HashSet::new();

    if from == to {
        // The answer is one node, and `nodes_in_result` is the size of the
        // ANSWER, not the work done. Reporting zero here would report zero for
        // something the query did measure, which is what this project forbids
        // of `stats` everywhere else.
        stats.nodes_in_result = 1;
        stats.elapsed = began.elapsed();
        return answer(
            Some(Path {
                nodes: vec![from],
                edges: Vec::new(),
                start_ts: start_at,
                end_ts: start_at,
            }),
            Vec::new(),
            stats,
            false,
        );
    }

    let mut levels: Vec<HashMap<NodeId, LevelEntry>> = vec![HashMap::from([(
        from,
        LevelEntry {
            arrival: start_at,
            pred: None,
        },
    )])];
    let mut global_best: HashMap<NodeId, Timestamp> = HashMap::from([(from, start_at)]);

    let found_level = loop {
        let current = levels.len() - 1;
        if levels[current].contains_key(&to) {
            break current;
        }

        // `levels[current]` is a `HashMap`, whose iteration order is not
        // guaranteed stable across runs. Expanding it in an arbitrary order
        // would let which of several same-timestamp candidates wins a
        // within-level tie depend on that order, breaking determinism. Sort
        // the node set once per level instead.
        let mut order: Vec<NodeId> = levels[current].keys().copied().collect();
        order.sort_unstable();

        let mut next: HashMap<NodeId, LevelEntry> = HashMap::new();
        for node in order {
            stats.frontier_pops += 1;
            if g.node(node).severed_outbound() && noted.insert(node) {
                severed.push(node);
            }
            let entry = &levels[current][&node];
            for e in g.outgoing(node, entry.arrival) {
                stats.edges_examined += 1;
                let (dst, ts) = (e.dst(), e.ts());

                // Global pruning only: a candidate that does not strictly
                // improve on the best arrival ever seen for `dst`, at any
                // level, admits no more than an earlier occurrence already
                // did, so it is dropped before it can affect any predecessor
                // pointer.
                let dominated = global_best.get(&dst).is_some_and(|best| ts >= *best);
                if dominated {
                    continue;
                }
                global_best.insert(dst, ts);

                // Within-level dedup: keep the earliest arrival recorded for
                // `dst` at this level specifically, so which of several
                // sources at this level wins is deterministic.
                let improves_level = next.get(&dst).is_none_or(|e| ts < e.arrival);
                if improves_level {
                    next.insert(
                        dst,
                        LevelEntry {
                            arrival: ts,
                            pred: Some((node, e.id())),
                        },
                    );
                }
            }
        }

        if next.is_empty() {
            stats.elapsed = began.elapsed();
            return answer(None, severed, stats, false);
        }

        levels.push(next);
        stats.depth_reached = levels.len() as u32 - 1;
    };

    // Reconstruct by walking predecessor pointers backwards, level by level.
    // The walk takes exactly `found_level` steps by construction; bounding it
    // by the graph's node count is a defensive guard against an unstated
    // invariant ever being violated elsewhere, so a bug there fails closed
    // (returns an incomplete, route-less answer) rather than looping or
    // panicking on a missing entry.
    let guard = g.counts().nodes as usize;
    let mut nodes = vec![to];
    let mut edges: Vec<EdgeId> = Vec::new();
    let mut cursor = to;
    let mut level_idx = found_level;
    let mut steps = 0usize;

    while level_idx > 0 {
        if steps >= guard {
            stats.elapsed = began.elapsed();
            return answer(None, severed, stats, true);
        }
        steps += 1;

        let Some(entry) = levels[level_idx].get(&cursor) else {
            stats.elapsed = began.elapsed();
            return answer(None, severed, stats, true);
        };
        let Some((prev, edge)) = entry.pred else {
            stats.elapsed = began.elapsed();
            return answer(None, severed, stats, true);
        };

        nodes.push(prev);
        edges.push(edge);
        cursor = prev;
        level_idx -= 1;
    }

    if cursor != from {
        stats.elapsed = began.elapsed();
        return answer(None, severed, stats, true);
    }

    nodes.reverse();
    edges.reverse();

    let start_ts = edges.first().map_or(start_at, |e| g.edge(*e).ts());
    let end_ts = edges.last().map_or(start_at, |e| g.edge(*e).ts());
    stats.nodes_in_result = nodes.len() as u64;
    stats.elapsed = began.elapsed();
    answer(
        Some(Path {
            nodes,
            edges,
            start_ts,
            end_ts,
        }),
        severed,
        stats,
        false,
    )
}
