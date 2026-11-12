use std::collections::HashMap;

use aetia_graph::Graph;
use aetia_model::{EdgeId, NodeId, Timestamp};

use crate::{Budgets, QueryStats, Subgraph, TruncationReason};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// Follow incoming edges: what influenced this.
    Backward,
    /// Follow outgoing edges: what this influenced.
    Forward,
}

/// The observation time a BACKWARD query uses when the caller names none: the
/// target's last observed activity. Never `now()` — the graph describes a
/// recorded past, and wall-clock time is not a fact about it.
pub fn default_observation_time(g: &Graph, target: NodeId) -> Timestamp {
    g.node(target).last_ts()
}

/// The mirror for a FORWARD query: the source's first observed activity, so
/// the default admits everything the source went on to influence.
///
/// It lives beside its backward counterpart rather than in a caller: one rule
/// with two directions, stated once, so a second consumer cannot re-derive
/// half of it differently.
pub fn default_forward_observation_time(g: &Graph, source: NodeId) -> Timestamp {
    g.node(source).first_ts()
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
        stats.frontier_pops += 1;
        stats.depth_reached = stats.depth_reached.max(depth);

        if budgets.max_depth.is_some_and(|d| depth >= d) {
            // Peek before blaming the budget: a node with nothing left to
            // expand in this direction is a genuine terminal, not a
            // truncated frontier, even though the cap technically applies.
            // Reporting it as truncated would mark an exhaustive answer
            // incomplete and, once `classify` is used, drop a real root.
            let has_more = match dir {
                Direction::Backward => g.incoming(n, bound).next().is_some(),
                Direction::Forward => g.outgoing(n, bound).next().is_some(),
            };
            if has_more {
                reason.get_or_insert(TruncationReason::MaxDepth);
                truncated_at.push(n);
            }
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

            match best.get(&other) {
                Some(&seen) => {
                    // `other` is already included. The edge to it is kept
                    // regardless of whether it relaxes the bound further:
                    // an edge between two nodes that are both in the result
                    // is a time-valid causal link, and dropping it would
                    // misrepresent the explanation (see `Subgraph::edges`).
                    edges.push(edge);

                    // Relaxation, not a visited set. Backward: a later
                    // arrival admits strictly more history. Forward: an
                    // earlier arrival admits strictly more future.
                    let improves = match dir {
                        Direction::Backward => ts > seen,
                        Direction::Forward => ts < seen,
                    };
                    if improves {
                        best.insert(other, ts);
                        frontier.push_back((other, ts, depth + 1));
                    }
                }
                None => {
                    // Not yet included: gate on the node budget BEFORE
                    // committing the edge. If the budget rejects `other`,
                    // the edge must not be added either — an edge whose
                    // endpoint is absent from `nodes` is a dangling
                    // reference every consumer of `Subgraph` would trip on.
                    if budgets.max_nodes.is_some_and(|m| nodes.len() as u32 >= m) {
                        reason.get_or_insert(TruncationReason::MaxNodes);
                        hit_budget = true;
                        break;
                    }
                    nodes.push(other);
                    edges.push(edge);
                    best.insert(other, ts);
                    frontier.push_back((other, ts, depth + 1));
                }
            }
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

    stats.nodes_in_result = nodes.len() as u64;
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

/// Everything `source` influenced at or after `at`. The exact mirror of
/// `ancestors`: one traversal implementation, two directions, so the two can
/// never drift apart in semantics.
pub fn descendants(g: &Graph, source: NodeId, at: Timestamp, budgets: Budgets) -> Subgraph {
    closure(g, source, at, Direction::Forward, budgets, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ancestors` always calls `closure` with `classify: false`, so the
    /// public integration tests in `tests/ancestors.rs` cannot see `roots`.
    /// This exercises `classify: true` directly (available to Tasks 4-6 via
    /// `pub(crate)`) to pin the fix for the depth-budget-peek bug: a depth
    /// cap equal to the graph's actual depth must not evict a true
    /// structural root from `roots` just because the cap technically fired.
    #[test]
    fn a_depth_budget_matching_the_graphs_depth_still_classifies_the_real_root() {
        let g = aetia_fixtures::wget_drop();
        let target = g
            .node_by_entity(aetia_model::EntityId(aetia_fixtures::DROPPED))
            .expect("entity is in the fixture");
        let net = g
            .node_by_entity(aetia_model::EntityId(aetia_fixtures::NET))
            .expect("entity is in the fixture");

        let budgets = Budgets {
            max_depth: Some(4),
            ..Budgets::default()
        };
        let sg = closure(
            &g,
            target,
            Timestamp(i64::MAX),
            Direction::Backward,
            budgets,
            true,
        );

        assert!(sg.complete, "the depth cap is never actually reached");
        assert_eq!(sg.truncation_reason, None);
        assert!(
            sg.roots.contains(&net),
            "the true structural root must still be classified as a root"
        );
    }
}
