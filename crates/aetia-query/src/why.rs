use aetia_graph::Graph;
use aetia_model::{NodeId, Timestamp};

use crate::closure::{closure, Direction};
use crate::{Budgets, Subgraph};

/// The smallest defensible causal explanation of `target` as of `at`.
///
/// A backward closure, with its terminals classified: nodes with no time-valid
/// incoming edge are roots; nodes where a budget stopped the walk are a
/// truncated frontier. The two are reported separately and never merged.
///
/// Where the reduction comes from, stated plainly: under an exact closure
/// every reached node already lies on some root-to-target path, so there is no
/// pruning step to perform. The result is smaller than a naive reachability
/// answer because of the TIME FILTER, not because of pruning. Any claim
/// otherwise would be contradicted by the benchmark.
pub fn why(g: &Graph, target: NodeId, at: Timestamp, budgets: Budgets) -> Subgraph {
    closure(g, target, at, Direction::Backward, budgets, true)
}
