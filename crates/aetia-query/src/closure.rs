use std::collections::HashMap;

use aetia_graph::Graph;
use aetia_model::{EdgeId, NodeId, Timestamp};

use crate::{Budgets, QueryStats, Subgraph, TruncationReason};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// Follow incoming edges: what influenced this.
    Backward,
    /// Follow outgoing edges: what this influenced.
    ///
    /// Unused until Tasks 4-6 (`descendants`, `why`, `impact`) land and
    /// construct it; `#[allow(dead_code)]` covers the gap.
    #[allow(dead_code)]
    Forward,
}

/// The observation time a query uses when the caller names none: the target's
/// last observed activity. Never `now()` — the graph describes a recorded
/// past, and wall-clock time is not a fact about it.
pub fn default_observation_time(g: &Graph, target: NodeId) -> Timestamp {
    g.node(target).last_ts()
}

/// Time-respecting closure.
///
/// The traversal state is `(node, bound)`, not `node`. A plain visited set
/// would be wrong: reaching a node later, on the backward walk, widens its
/// admissible window, so the node must be re-expanded. Termination follows
/// from `best` moving monotonically per node over a finite set of timestamps.
pub(crate) fn closure(
    g: &Graph,
    start: NodeId,
    at: Timestamp,
    dir: Direction,
    budgets: Budgets,
    classify: bool,
) -> Subgraph {
    let began = std::time::Instant::now();

    let mut best: HashMap<NodeId, Timestamp> = HashMap::new();
    let mut nodes: Vec<NodeId> = vec![start];
    let mut edges: Vec<EdgeId> = Vec::new();
    let mut truncated_at: Vec<NodeId> = Vec::new();
    let mut reason: Option<TruncationReason> = None;
    let mut stats = QueryStats::default();

    // (node, bound, depth). A queue rather than a stack so `depth` is the hop
    // distance from the start, which is what a depth budget should mean.
    let mut frontier = std::collections::VecDeque::from([(start, at, 0u32)]);
    best.insert(start, at);

    while let Some((n, bound, depth)) = frontier.pop_front() {
        stats.depth_reached = stats.depth_reached.max(depth);

        if budgets.max_depth.is_some_and(|d| depth >= d) {
            reason.get_or_insert(TruncationReason::MaxDepth);
            truncated_at.push(n);
            continue;
        }

        let mut hit_budget = false;
        let neighbours: Vec<(NodeId, EdgeId, Timestamp)> = match dir {
            Direction::Backward => g
                .incoming(n, bound)
                .map(|e| (e.src(), e.id(), e.ts()))
                .collect(),
            Direction::Forward => g
                .outgoing(n, bound)
                .map(|e| (e.dst(), e.id(), e.ts()))
                .collect(),
        };

        for (other, edge, ts) in neighbours {
            stats.edges_examined += 1;

            if budgets.max_edges.is_some_and(|m| edges.len() as u32 >= m) {
                reason.get_or_insert(TruncationReason::MaxEdges);
                hit_budget = true;
                break;
            }
            edges.push(edge);

            // Relaxation, not a visited set. Backward: a later arrival admits
            // strictly more history. Forward: an earlier arrival admits
            // strictly more future.
            let improves = match (dir, best.get(&other)) {
                (_, None) => true,
                (Direction::Backward, Some(&seen)) => ts > seen,
                (Direction::Forward, Some(&seen)) => ts < seen,
            };
            if !improves {
                continue;
            }

            if !best.contains_key(&other) {
                if budgets.max_nodes.is_some_and(|m| nodes.len() as u32 >= m) {
                    reason.get_or_insert(TruncationReason::MaxNodes);
                    hit_budget = true;
                    break;
                }
                nodes.push(other);
            }
            best.insert(other, ts);
            frontier.push_back((other, ts, depth + 1));
        }

        if hit_budget {
            truncated_at.push(n);
        }
    }

    nodes.sort_unstable();
    nodes.dedup();
    edges.sort_unstable();
    edges.dedup();
    truncated_at.sort_unstable();
    truncated_at.dedup();

    stats.nodes_visited = nodes.len() as u64;
    stats.elapsed = began.elapsed();

    let roots = if classify {
        let mut roots: Vec<NodeId> = nodes
            .iter()
            .copied()
            .filter(|n| !truncated_at.contains(n))
            .filter(|n| {
                let bound = best.get(n).copied().unwrap_or(at);
                match dir {
                    Direction::Backward => g.incoming(*n, bound).next().is_none(),
                    Direction::Forward => g.outgoing(*n, bound).next().is_none(),
                }
            })
            .collect();
        roots.sort_unstable();
        roots
    } else {
        Vec::new()
    };

    Subgraph {
        nodes,
        edges,
        target: start,
        at,
        roots,
        complete: reason.is_none(),
        truncation_reason: reason,
        truncated_at,
        stats,
    }
}

/// Everything that influenced `target` at or before `at`.
pub fn ancestors(g: &Graph, target: NodeId, at: Timestamp, budgets: Budgets) -> Subgraph {
    closure(g, target, at, Direction::Backward, budgets, false)
}
