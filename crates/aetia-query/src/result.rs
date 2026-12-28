use aetia_model::{EdgeId, NodeId, Timestamp};

/// Deterministic traversal limits. There is deliberately no wall-clock budget:
/// a query whose result depends on machine load is not reproducible, and
/// reproducibility is the property this substrate sells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budgets {
    pub max_nodes: Option<u32>,
    pub max_edges: Option<u32>,
    pub max_depth: Option<u32>,
}

impl Budgets {
    pub fn unlimited() -> Self {
        Self::default()
    }
}

/// Which budget stopped the traversal. A node budget alone does not protect
/// against a two-node subgraph carrying forty thousand edges, which is why
/// these are three separate limits rather than one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TruncationReason {
    MaxNodes,
    MaxEdges,
    MaxDepth,
}

/// Work performed. `elapsed` exists for the benchmark harness; it must never
/// reach machine-readable output, comparisons, or output hashing, because a
/// duration makes otherwise identical results differ between runs.
#[derive(Clone, Copy, Debug, Default)]
pub struct QueryStats {
    /// Size of the answer, not work done: the number of nodes returned.
    /// Named for what it measures — the result can be two nodes while the
    /// traversal examined forty thousand edges to prove it, and under a
    /// depth budget while it performed forty thousand expansions as well.
    pub nodes_in_result: u64,
    /// Expansions actually performed. This is the work metric.
    ///
    /// Not every entry taken off the frontier is one. Under bound order a
    /// node's bound is final at its first pop, so a later entry for it is
    /// stale and is discarded without expanding anything; that discard is
    /// deliberately not counted, because counting it would report work the
    /// traversal did not do. Under the level order there are no stale
    /// entries to skip, and this counts each expansion performed, including
    /// a node expanded at more than one level.
    pub frontier_pops: u64,
    pub edges_examined: u64,
    pub depth_reached: u32,
    pub elapsed: std::time::Duration,
}

/// The result of a closure query: `ancestors`, `descendants`, `why`, `impact`.
#[derive(Clone, Debug)]
pub struct Subgraph {
    /// Sorted ascending, so output is deterministic.
    pub nodes: Vec<NodeId>,
    /// Sorted ascending.
    ///
    /// Not the traversal tree and not the full induced subgraph on `nodes`.
    /// It is the traversal tree PLUS every time-valid edge the walk crossed
    /// between two nodes that both ended up included, even one that did not
    /// relax either endpoint's bound — omitting a real causal link between
    /// two nodes already in the explanation would misrepresent it. But an
    /// edge between two included nodes that the walk never crossed (because
    /// the source's own, narrower bound never reached it) is still absent:
    /// this is not exhaustive edge discovery, only what the traversal saw.
    pub edges: Vec<EdgeId>,
    pub target: NodeId,
    /// The observation time the traversal actually used, echoed so a reader
    /// never has to guess which instant the answer describes.
    pub at: Timestamp,
    /// Terminals with no time-valid edge in the traversal direction.
    pub roots: Vec<NodeId>,
    /// Terminals reached when a budget ran out. Never reported as roots:
    /// an incomplete answer presented as a complete one is a lie. This list
    /// is disjoint from `roots` by construction.
    pub truncated_at: Vec<NodeId>,
    /// Terminals the walk stopped on whose edges in this direction were
    /// dropped at ingest, or were never in the log. Never reported as roots: the explanation stops here
    /// because data is missing, not because nothing came before. Disjoint from
    /// both `roots` and `truncated_at` by construction.
    pub severed_at: Vec<NodeId>,
    pub truncation_reason: Option<TruncationReason>,
    pub complete: bool,
    pub stats: QueryStats,
}

impl Subgraph {
    /// Check if a node is in this subgraph.
    ///
    /// This method uses binary search and requires `self.nodes` to be sorted
    /// ascending. Violating this invariant gives silent wrong answers: a binary
    /// search on an unsorted vector can report a present element as absent.
    pub fn contains_node(&self, id: NodeId) -> bool {
        debug_assert!(
            self.nodes.is_sorted(),
            "Subgraph::nodes must be sorted ascending"
        );
        self.nodes.binary_search(&id).is_ok()
    }

    /// Check if an edge is in this subgraph.
    ///
    /// This method uses binary search and requires `self.edges` to be sorted
    /// ascending. Violating this invariant gives silent wrong answers: a binary
    /// search on an unsorted vector can report a present element as absent.
    pub fn contains_edge(&self, id: EdgeId) -> bool {
        debug_assert!(
            self.edges.is_sorted(),
            "Subgraph::edges must be sorted ascending"
        );
        self.edges.binary_search(&id).is_ok()
    }
}

/// The answer to a `path` query: a route if one was found, and whether the
/// search could see enough of the graph to be believed.
#[derive(Clone, Debug)]
pub struct PathAnswer {
    /// The route, if one was found. `None` means no route IN THIS GRAPH —
    /// never "no route happened". Read `complete` before concluding anything
    /// from it.
    pub route: Option<Path>,
    /// False when the search expanded a node whose outbound edges were dropped
    /// at ingest. On a `None` route the absence is unproven; on a `Some` route
    /// a shorter route may be hidden.
    pub complete: bool,
    /// Sorted ascending: the expanded nodes whose outbound edges were dropped.
    /// Non-empty implies `!complete`; the converse does not hold, because a
    /// failed internal reconstruction is also reported as incomplete.
    pub severed_at: Vec<NodeId>,
    pub stats: QueryStats,
}

/// A route. Just the route: whether it can be believed lives on `PathAnswer`.
/// A path is not a subgraph and is not forced into one: they are different
/// concepts, and uniformity here would cost clarity.
#[derive(Clone, Debug)]
pub struct Path {
    /// Source first, target last.
    pub nodes: Vec<NodeId>,
    /// `edges[i]` connects `nodes[i]` to `nodes[i + 1]`.
    pub edges: Vec<EdgeId>,
    pub start_ts: Timestamp,
    pub end_ts: Timestamp,
}

impl Path {
    pub fn hops(&self) -> usize {
        self.nodes.len().saturating_sub(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EdgeId, NodeId, Timestamp};

    #[test]
    fn budgets_default_to_unlimited() {
        let b = Budgets::default();
        assert_eq!(b.max_nodes, None);
        assert_eq!(b.max_edges, None);
        assert_eq!(b.max_depth, None);
        assert_eq!(b, Budgets::unlimited());
    }

    #[test]
    fn membership_is_answered_without_scanning_callers() {
        let sg = Subgraph {
            nodes: vec![NodeId(1), NodeId(4), NodeId(9)],
            edges: vec![EdgeId(2), EdgeId(7)],
            target: NodeId(9),
            at: Timestamp(500),
            roots: vec![NodeId(1)],
            truncated_at: Vec::new(),
            severed_at: Vec::new(),
            truncation_reason: None,
            complete: true,
            stats: QueryStats::default(),
        };
        assert!(sg.contains_node(NodeId(4)));
        assert!(!sg.contains_node(NodeId(5)));
        assert!(sg.contains_edge(EdgeId(7)));
        assert!(!sg.contains_edge(EdgeId(8)));
    }

    #[test]
    fn a_path_reports_hops_as_one_less_than_its_nodes() {
        let p = Path {
            nodes: vec![NodeId(0), NodeId(1), NodeId(2)],
            edges: vec![EdgeId(0), EdgeId(1)],
            start_ts: Timestamp(10),
            end_ts: Timestamp(30),
        };
        assert_eq!(p.hops(), 2);
    }

    #[test]
    fn an_empty_path_reports_zero_hops() {
        let p = Path {
            nodes: Vec::new(),
            edges: Vec::new(),
            start_ts: Timestamp(0),
            end_ts: Timestamp(0),
        };
        assert_eq!(p.hops(), 0);
    }
}
