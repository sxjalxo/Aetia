use std::collections::HashMap;

use aetia_graph::Graph;
use aetia_model::{EdgeId, NodeId, Timestamp};

use crate::{Path, QueryStats};

/// One fewest-hop, time-respecting path from `from` to `to`.
///
/// Constraint: edge timestamps are non-decreasing along the path and the first
/// edge is at or after `start_at`. `start_at` is required rather than
/// defaulted: a path has two endpoints and no natural observation time, and
/// inferring `now()` over a recorded trace would be meaningless.
///
/// The search state is `(node, arrival)`, not `node`. Given `A -10:00-> X`,
/// `A -10:10-> X` and `X -10:05-> B`, marking `X` visited on the 10:10 arrival
/// would wrongly declare `B` unreachable. Earliest arrival dominates, because
/// it admits a superset of onward edges, so a node is re-expanded whenever it
/// is reached strictly earlier than before.
///
/// v0.1 returns one path and makes no claim about how many exist. With
/// duplicate telemetry edges preserved, "distinct path" has several defensible
/// definitions, and picking one silently would import display semantics into
/// the query layer.
pub fn path(g: &Graph, from: NodeId, to: NodeId, start_at: Timestamp) -> Option<Path> {
    let began = std::time::Instant::now();
    let mut stats = QueryStats::default();

    if from == to {
        stats.elapsed = began.elapsed();
        return Some(Path {
            nodes: vec![from],
            edges: Vec::new(),
            start_ts: start_at,
            end_ts: start_at,
            stats,
        });
    }

    // Earliest arrival seen at each node, and how we got there.
    let mut earliest: HashMap<NodeId, Timestamp> = HashMap::from([(from, start_at)]);
    let mut came_from: HashMap<NodeId, (NodeId, EdgeId)> = HashMap::new();

    // Level-synchronous by hop count, so the first level at which `to` appears
    // is a fewest-hop answer.
    let mut level: Vec<NodeId> = vec![from];
    let mut hops = 0u32;

    while !level.is_empty() {
        let mut next: Vec<NodeId> = Vec::new();

        for n in &level {
            let bound = earliest[n];
            for e in g.outgoing(*n, bound) {
                stats.edges_examined += 1;
                let (dst, ts) = (e.dst(), e.ts());

                // Strict improvement only. Equal arrivals change nothing about
                // what is reachable onward, and accepting them would make the
                // chosen predecessor depend on iteration order.
                let improves = earliest.get(&dst).is_none_or(|seen| ts < *seen);
                if !improves {
                    continue;
                }
                earliest.insert(dst, ts);
                came_from.insert(dst, (*n, e.id()));
                next.push(dst);
            }
        }

        hops += 1;
        stats.depth_reached = hops;

        if came_from.contains_key(&to) {
            let mut nodes = vec![to];
            let mut edges: Vec<EdgeId> = Vec::new();
            let mut cursor = to;
            while cursor != from {
                let (prev, edge) = came_from[&cursor];
                nodes.push(prev);
                edges.push(edge);
                cursor = prev;
            }
            nodes.reverse();
            edges.reverse();

            let start_ts = edges.first().map_or(start_at, |e| g.edge(*e).ts());
            let end_ts = edges.last().map_or(start_at, |e| g.edge(*e).ts());
            stats.nodes_visited = nodes.len() as u64;
            stats.elapsed = began.elapsed();
            return Some(Path {
                nodes,
                edges,
                start_ts,
                end_ts,
                stats,
            });
        }

        next.sort_unstable();
        next.dedup();
        level = next;
    }

    None
}
