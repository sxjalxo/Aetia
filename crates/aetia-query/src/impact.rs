use aetia_graph::Graph;
use aetia_model::{NodeId, Timestamp};

use crate::closure::{closure, Direction};
use crate::{Budgets, Subgraph};

/// Everything `source` influenced from `at` onwards, with terminals
/// classified. The forward twin of `why`: `roots` here are the nodes where
/// influence stopped — no time-valid outgoing edge — as distinct from nodes
/// where a budget stopped the walk.
pub fn impact(g: &Graph, source: NodeId, at: Timestamp, budgets: Budgets) -> Subgraph {
    closure(g, source, at, Direction::Forward, budgets, true)
}
