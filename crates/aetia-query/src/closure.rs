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

/// One frontier entry: the node, the time bound it was reached with, and the
/// hop count along the path that reached it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub node: NodeId,
    pub bound: Timestamp,
    pub depth: u32,
}

/// The container the walk takes its next expansion from.
///
/// Two implementations, selected in `closure` by whether a depth budget is
/// set. Everything else about the walk is shared. The per-pop body holds the
/// gate-before-commit ordering that stops a rejected endpoint leaving a
/// dangling edge, the rule that keeps an edge between two included nodes
/// even when it improves neither bound, and the peek that distinguishes a
/// genuine terminal from a depth-capped frontier. Each has its own test, and
/// a second copy of that body is how the three would drift apart.
pub(crate) trait Frontier {
    /// True when the order guarantees a node's bound is final at its first
    /// pop, so a later entry for the same node is stale.
    ///
    /// False for the level-synchronous order, and not because a narrower
    /// bound admits anything a wider one does not. It is the `depth` each
    /// entry carries: skipping every pop but the widest-bound one would
    /// expand a node only at the depth of the path that widened it, and a
    /// hop cap is a claim about the shallowest path instead. See `ByLevel`.
    const SKIPS_STALE: bool;

    fn push(&mut self, e: Entry);
    fn pop(&mut self) -> Option<Entry>;
}

/// A frontier entry keyed for the bound-ordered heap. `FWD` picks the
/// direction: a backward walk's bounds decrease along a path, so the widest
/// is the largest; a forward walk's increase, so the widest is the smallest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Keyed<const FWD: bool>(Entry);

impl<const FWD: bool> Ord for Keyed<FWD> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // `BinaryHeap` pops the GREATEST element, so the widest bound must
        // compare greatest. The forward case reverses the comparison rather
        // than negating the bound: `impact` passes `Timestamp(i64::MIN)` as
        // its permissive bound, and negating that overflows.
        let by_bound = if FWD {
            other.0.bound.cmp(&self.0.bound)
        } else {
            self.0.bound.cmp(&other.0.bound)
        };
        by_bound
            // The documented tie-break. `BinaryHeap` does not specify the
            // order among equal keys, and both the gated work counters and
            // every budget-truncated answer depend on it, so equal bounds
            // pop in ascending `NodeId`.
            .then_with(|| other.0.node.cmp(&self.0.node))
            // Never decides an order in practice: two live entries for one
            // node always carry distinct bounds, because a push happens only
            // on first discovery or on a strict improvement. Present so
            // `Ord` agrees with the derived `Eq`.
            .then_with(|| other.0.depth.cmp(&self.0.depth))
    }
}

impl<const FWD: bool> PartialOrd for Keyed<FWD> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Level-synchronous order, one expansion per node per level.
///
/// Every push in `walk` carries `depth + 1` of the entry it popped, and the
/// walk starts from a single entry at depth 0, so each level's membership is
/// complete before that level is served. Duplicate entries for one node
/// within a level can therefore be collapsed to a single entry at that
/// level's best bound: the one expansion admits a superset of the ones it
/// replaces, because `incoming` admits `ts <= bound` and `outgoing` admits
/// `ts >= bound`, and `closure` returns `nodes` and `edges` sorted and
/// deduped.
///
/// The collapse NEVER crosses a level. A node reached shallow with a narrow
/// bound and deep with a wide one needs both expansions under a hop cap: the
/// shallow one is the only one that survives the cap, and the deep one
/// admits more edges. `depth` therefore still means what a depth budget is a
/// claim about, and `SKIPS_STALE` stays false.
///
/// `FWD` picks which bound is wider, matching `walk`'s own improvement test:
/// a backward walk widens by moving later, a forward walk by moving earlier.
pub(crate) struct ByLevel<const FWD: bool> {
    /// The level being served, in the order its nodes were first reached.
    current: std::collections::VecDeque<Entry>,
    /// The level after it, same order, one entry per node.
    next: Vec<Entry>,
    /// Positions in `next` by node, so an improving push widens in place.
    index: HashMap<NodeId, usize>,
    /// The depth of the level currently being served.
    serving: u32,
}

impl<const FWD: bool> ByLevel<FWD> {
    fn new(start: Entry) -> Self {
        Self {
            serving: start.depth,
            current: std::collections::VecDeque::from([start]),
            next: Vec::new(),
            index: HashMap::new(),
        }
    }

    /// True when `candidate` is the wider of the two bounds.
    fn wider(held: Timestamp, candidate: Timestamp) -> bool {
        if FWD {
            candidate < held
        } else {
            candidate > held
        }
    }
}

impl<const FWD: bool> Frontier for ByLevel<FWD> {
    const SKIPS_STALE: bool = false;

    fn push(&mut self, e: Entry) {
        // The invariant the collapse rests on. `walk` only ever pushes
        // `depth + 1` of the entry it popped, so everything buffered here
        // belongs to the level after the one being served. Checking against
        // the served depth, not against the first buffered entry, catches a
        // mixed level and also a systematic wrong depth, which would agree
        // with itself and pass silently.
        debug_assert_eq!(
            e.depth,
            self.serving + 1,
            "walk must push exactly one level deeper than the level being served"
        );
        if let Some(&i) = self.index.get(&e.node) {
            if Self::wider(self.next[i].bound, e.bound) {
                self.next[i].bound = e.bound;
            }
            return;
        }
        self.index.insert(e.node, self.next.len());
        self.next.push(e);
    }

    fn pop(&mut self) -> Option<Entry> {
        if self.current.is_empty() {
            self.current.extend(self.next.drain(..));
            self.index.clear();
            if let Some(f) = self.current.front() {
                self.serving = f.depth;
            }
        }
        self.current.pop_front()
    }
}

/// Widest bound first, so each node is expanded exactly once, at its final
/// bound.
///
/// Sound because `incoming` admits `ts <= bound` and `outgoing` admits
/// `ts >= bound`, so a bound is monotonic along a walk: once a node is
/// popped, no entry still in the heap can widen it. WHEN NO BUDGET FIRES the
/// answer is unchanged, because every edge admissible at a narrower bound is
/// also admissible at the widest one, so the single scan loses nothing, and
/// `closure` already returns `nodes` and `edges` sorted and deduped.
///
/// A budget that fires stops the walk partway, so which nodes it has reached
/// by then depends on the order it went in. The reasoning above is about one
/// expansion of one node; it does not extend to a truncated answer, and the
/// budgeted benchmark case is pinned to the eight nodes THIS order reaches.
pub(crate) struct ByBound<const FWD: bool>(std::collections::BinaryHeap<Keyed<FWD>>);

impl<const FWD: bool> ByBound<FWD> {
    fn new(start: Entry) -> Self {
        Self(std::collections::BinaryHeap::from([Keyed(start)]))
    }
}

impl<const FWD: bool> Frontier for ByBound<FWD> {
    const SKIPS_STALE: bool = true;

    fn push(&mut self, e: Entry) {
        self.0.push(Keyed(e));
    }

    fn pop(&mut self) -> Option<Entry> {
        self.0.pop().map(|k| k.0)
    }
}

/// Time-respecting closure.
///
/// The traversal state is `(node, bound)`, not `node`. A plain visited set
/// would be wrong: reaching a node later, on the backward walk, widens its
/// admissible window. Termination follows from `best` moving monotonically
/// per node over a finite set of timestamps.
pub(crate) fn closure(
    g: &Graph,
    start: NodeId,
    at: Timestamp,
    dir: Direction,
    budgets: Budgets,
    classify: bool,
) -> Subgraph {
    let first = Entry {
        node: start,
        bound: at,
        depth: 0,
    };
    // A depth budget is a claim about hop distance from the target, so a
    // query that sets one walks level by level and expands each node once
    // per level. With no depth budget the frontier is ordered by bound,
    // which expands each node exactly once. See `ByLevel` and `ByBound` for
    // why neither changes the answer when no budget fires, and
    // `docs/design.md` §6 for what each does and does not promise.
    match (budgets.max_depth, dir) {
        (Some(_), Direction::Backward) => walk(
            g,
            start,
            at,
            dir,
            budgets,
            classify,
            ByLevel::<false>::new(first),
        ),
        (Some(_), Direction::Forward) => walk(
            g,
            start,
            at,
            dir,
            budgets,
            classify,
            ByLevel::<true>::new(first),
        ),
        (None, Direction::Backward) => walk(
            g,
            start,
            at,
            dir,
            budgets,
            classify,
            ByBound::<false>::new(first),
        ),
        (None, Direction::Forward) => walk(
            g,
            start,
            at,
            dir,
            budgets,
            classify,
            ByBound::<true>::new(first),
        ),
    }
}

fn walk<F: Frontier>(
    g: &Graph,
    start: NodeId,
    at: Timestamp,
    dir: Direction,
    budgets: Budgets,
    classify: bool,
    mut frontier: F,
) -> Subgraph {
    let began = std::time::Instant::now();

    let mut best: HashMap<NodeId, Timestamp> = HashMap::new();
    let mut nodes: Vec<NodeId> = vec![start];
    let mut edges: Vec<EdgeId> = Vec::new();
    let mut truncated_at: Vec<NodeId> = Vec::new();
    let mut reason: Option<TruncationReason> = None;
    let mut stats = QueryStats::default();

    best.insert(start, at);

    while let Some(Entry {
        node: n,
        bound,
        depth,
    }) = frontier.pop()
    {
        // A node relaxed after this entry was pushed will be popped again
        // at that wider bound, which admits everything this entry would.
        // Not counted in `frontier_pops`, whose documented meaning is
        // expansions performed. Never taken under the level order, where
        // the skipped entry is the one carrying the shallower `depth`.
        if F::SKIPS_STALE && best.get(&n) != Some(&bound) {
            continue;
        }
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
                        frontier.push(Entry {
                            node: other,
                            bound: ts,
                            depth: depth + 1,
                        });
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
                    frontier.push(Entry {
                        node: other,
                        bound: ts,
                        depth: depth + 1,
                    });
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

    // A structural terminal: in the result, not truncated, and with nothing
    // left to expand in this direction. `severed_at` and `roots` partition
    // these by whether the data that would have continued the walk was
    // dropped at ingest or left out of the log.
    //
    // The severance bit is checked FIRST so that a graph with no severance at
    // all pays one byte load per node and never touches the adjacency.
    let is_terminal = |n: NodeId| {
        let bound = best.get(&n).copied().unwrap_or(at);
        match dir {
            Direction::Backward => g.incoming(n, bound).next().is_none(),
            Direction::Forward => g.outgoing(n, bound).next().is_none(),
        }
    };
    let is_severed = |n: NodeId| match dir {
        Direction::Backward => g.node(n).severed_inbound(),
        Direction::Forward => g.node(n).severed_outbound(),
    };

    // Computed regardless of `classify`: `complete` must be honest even when
    // the caller did not ask for root labels.
    let mut severed_at: Vec<NodeId> = nodes
        .iter()
        .copied()
        // Belt-and-braces: a truncated node already fails `is_terminal`, since
        // it is only pushed to `truncated_at` when the walk saw it still had
        // an in-direction edge. Redundant today; it keeps the documented
        // disjointness from depending on that two-step argument.
        .filter(|n| truncated_at.binary_search(n).is_err())
        .filter(|n| is_severed(*n))
        .filter(|n| is_terminal(*n))
        .collect();
    severed_at.sort_unstable();

    let roots = if classify {
        let mut roots: Vec<NodeId> = nodes
            .iter()
            .copied()
            .filter(|n| truncated_at.binary_search(n).is_err())
            .filter(|n| severed_at.binary_search(n).is_err())
            .filter(|n| is_terminal(*n))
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
        complete: reason.is_none() && severed_at.is_empty(),
        truncation_reason: reason,
        truncated_at,
        severed_at,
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
    use aetia_graph::GraphBuilder;
    use aetia_model::Fidelity;
    use aetia_model::{Attribution, EdgeKind, EntityId, EntityRef, Event, NodeKind, Severed};

    /// An inverted comparison in `ByLevel::wider`, in either direction, is
    /// invisible to every fixture in the suite: the backward fixture's
    /// duplicate is covered only by its pop count, and no forward fixture has
    /// a within-level duplicate at all. This pins it directly: two pushes for
    /// one node at one level collapse to a single entry holding the wider
    /// bound, which is the later timestamp backward and the earlier forward.
    #[test]
    fn by_level_keeps_the_wider_bound_of_a_within_level_duplicate() {
        fn survivor<const FWD: bool>() -> Timestamp {
            let at = |bound, depth| Entry {
                node: NodeId(7),
                bound: Timestamp(bound),
                depth,
            };
            let mut f = ByLevel::<FWD>::new(at(0, 0));
            f.push(at(10, 1));
            f.push(at(30, 1));
            f.push(at(20, 1));
            assert_eq!(f.pop().map(|e| e.depth), Some(0));
            let kept = f.pop().expect("one entry survives the level");
            assert_eq!(kept.depth, 1);
            assert!(f.pop().is_none(), "the pushes collapsed to one entry");
            kept.bound
        }
        assert_eq!(survivor::<false>(), Timestamp(30), "backward: later");
        assert_eq!(survivor::<true>(), Timestamp(10), "forward: earlier");
    }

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

    /// The tie-break is a contract, not an implementation detail:
    /// `BinaryHeap` does not specify the order among equal keys, and the
    /// gated work counters would stop being reproducible without it.
    #[test]
    fn the_heap_key_orders_by_bound_then_ascending_node() {
        let e = |node: u32, bound: i64| Entry {
            node: NodeId(node),
            bound: Timestamp(bound),
            depth: 0,
        };
        // A generic `fn`, not a closure: a closure's parameter type is
        // fixed at its first use, so one could not drain both
        // `Keyed<false>` and `Keyed<true>`.
        fn drain<const FWD: bool>(
            mut h: std::collections::BinaryHeap<Keyed<FWD>>,
        ) -> Vec<(u32, i64)> {
            std::iter::from_fn(move || h.pop())
                .map(|k| (k.0.node.0, k.0.bound.0))
                .collect()
        }
        let entries = [(5u32, 30i64), (3, 30), (9, 40), (1, 20)];

        let back: std::collections::BinaryHeap<Keyed<false>> =
            entries.into_iter().map(|(n, b)| Keyed(e(n, b))).collect();
        assert_eq!(
            drain(back),
            vec![(9, 40), (3, 30), (5, 30), (1, 20)],
            "backward: widest is largest, ties ascend by node"
        );

        let fwd: std::collections::BinaryHeap<Keyed<true>> =
            entries.into_iter().map(|(n, b)| Keyed(e(n, b))).collect();
        assert_eq!(
            drain(fwd),
            vec![(1, 20), (3, 30), (5, 30), (9, 40)],
            "forward: widest is smallest, ties still ascend by node"
        );
    }

    /// All edges are Process -> Process spawns: one kind that is legal between
    /// any two nodes, so chains of arbitrary entities build without ceremony.
    fn spawn_event(src: u128, dst: u128, ts: i64) -> Event {
        Event {
            ts: Timestamp(ts),
            kind: EdgeKind::Spawn,
            src: EntityRef::new(EntityId(src), NodeKind::Process),
            dst: EntityRef::new(EntityId(dst), NodeKind::Process),
            source_offset: ts as u64,
        }
    }

    /// The frontier-only rule. A severed node the walk TERMINATED on is a
    /// severed frontier, not a root, and the answer is not complete.
    #[test]
    fn a_severed_terminal_is_a_frontier_not_a_root() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(spawn_event(1, 2, 10));
        b.note_drop(
            &[Attribution {
                entity: EntityId(1),
                severed: Severed::Inbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(2)).expect("node 2");
        let severed = g.node_by_entity(EntityId(1)).expect("node 1");

        let sg = crate::why(&g, target, Timestamp(100), Budgets::default());

        assert_eq!(sg.severed_at, vec![severed]);
        assert!(
            !sg.roots.contains(&severed),
            "a severed terminal is not a root"
        );
        assert!(
            !sg.complete,
            "an answer that stops at a severed node is not complete"
        );
        assert_eq!(sg.truncation_reason, None, "no budget fired");
    }

    /// The other half of the rule, and the one most likely to be implemented
    /// wrong: a drop on a node the walk continued PAST changes nothing. On a
    /// real trace unmapped events are everywhere, so a rule that flipped
    /// `complete` for any drop anywhere would make every answer incomplete and
    /// the flag worthless.
    #[test]
    fn a_drop_on_an_interior_node_leaves_the_answer_complete() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        // 1 -> 2 -> 3, and the drop lands on the middle node.
        b.push(spawn_event(1, 2, 10));
        b.push(spawn_event(2, 3, 20));
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Inbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(3)).expect("node 3");

        let sg = crate::why(&g, target, Timestamp(100), Budgets::default());

        assert!(sg.severed_at.is_empty(), "the walk did not stop at node 2");
        assert!(sg.complete, "nothing is missing from this explanation");
    }

    /// Severance in the direction OPPOSITE to the walk is irrelevant: the node
    /// is still a genuine root for this query.
    #[test]
    fn severance_in_the_other_direction_still_leaves_a_root() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(spawn_event(1, 2, 10));
        b.note_drop(
            &[Attribution {
                entity: EntityId(1),
                severed: Severed::Outbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(2)).expect("node 2");
        let root = g.node_by_entity(EntityId(1)).expect("node 1");

        let sg = crate::why(&g, target, Timestamp(100), Budgets::default());

        assert_eq!(sg.roots, vec![root]);
        assert!(sg.severed_at.is_empty());
        assert!(sg.complete);
    }

    /// `ancestors` does not label roots, but its `complete` must still be
    /// honest — an incomplete answer presented as complete is a lie whether or
    /// not the caller asked for labels.
    #[test]
    fn a_closure_without_classification_still_reports_incompleteness() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(spawn_event(1, 2, 10));
        b.note_drop(
            &[Attribution {
                entity: EntityId(1),
                severed: Severed::Inbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(2)).expect("node 2");

        let sg = ancestors(&g, target, Timestamp(100), Budgets::default());

        assert!(!sg.complete);
        assert_eq!(sg.severed_at.len(), 1);
    }

    /// The Forward arm: `impact` walks outgoing edges, so it must read the
    /// OUTBOUND bit. Pins against a swapped accessor.
    #[test]
    fn a_severed_forward_terminal_is_a_frontier_not_a_root() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(spawn_event(1, 2, 10));
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Outbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );
        let g = b.freeze(Fidelity::unqualified());
        let source = g.node_by_entity(EntityId(1)).expect("node 1");
        let severed = g.node_by_entity(EntityId(2)).expect("node 2");

        let sg = crate::impact(&g, source, Timestamp(0), Budgets::default());

        assert_eq!(sg.severed_at, vec![severed]);
        assert!(!sg.roots.contains(&severed));
        assert!(!sg.complete);
    }

    /// Outcome regression: a node that is both truncated and severed lands in
    /// `truncated_at` only, and the answer is incomplete. This asserts the
    /// result, not the `severed_at` filter on `truncated_at`, which is
    /// redundant while `is_terminal` already excludes truncated nodes.
    #[test]
    fn a_node_both_truncated_and_severed_is_reported_as_truncated_only() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(spawn_event(1, 2, 10));
        b.push(spawn_event(2, 3, 20));
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Inbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(3)).expect("node 3");
        let mid = g.node_by_entity(EntityId(2)).expect("node 2");

        let budgets = Budgets {
            max_depth: Some(1),
            ..Budgets::default()
        };
        let sg = crate::why(&g, target, Timestamp(100), budgets);

        assert_eq!(sg.truncation_reason, Some(TruncationReason::MaxDepth));
        assert!(sg.truncated_at.contains(&mid));
        assert!(!sg.severed_at.contains(&mid));
        assert!(!sg.complete);
    }
}
