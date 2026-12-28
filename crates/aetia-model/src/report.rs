use std::sync::Arc;

use crate::event::AttrField;
use crate::{EdgeKind, NodeKind};

/// One input the build was given, in the order it was given, and how many
/// source records were counted from it. The manifest of these is what turns a
/// `source_offset` -- an ordinal over the whole logical trace -- back into a
/// file and an ordinal within it. Without it the evidence chain design.md §4
/// calls unbroken would depend on the operator's shell history.
///
/// A count of zero does not say why: an input that was read and held no
/// records, one a decode error or `--limit` stopped the read short of, and one
/// that was never reached all record `0`. The manifest cannot tell them apart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputRecord {
    /// Shared, because any number of inputs may have one name and a snapshot
    /// stores it once.
    pub name: Arc<str>,
    pub records: u64,
}

/// One host the graph has nodes of, and how many.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostRecord {
    pub name: String,
    pub nodes: u64,
}

/// One located attribute conflict: which node, which attribute, and the value
/// the merge threw away. The value that was KEPT is readable on the node
/// itself, since first-seen wins — this is the one that exists nowhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttrConflictSample {
    /// Node index within the graph, as the severance columns also use.
    pub node: u32,
    pub field: AttrField,
    /// Shared for the reason `InputRecord::name` is.
    pub discarded: Arc<str>,
}

/// How a graph was constructed. Travels inside the snapshot: a graph that
/// cannot explain its own construction has no standing to explain anything
/// else.
///
/// Deliberately carries no wall-clock time and nothing that identifies the
/// machine that ran the build — either would make two builds over identical
/// input differ, breaking the byte-identical snapshot guarantee. The hosts
/// listed are the ones in the log.
///
/// # Accounting identity
///
/// ```text
/// events_seen = events_mapped
///             + events_dropped
///             + events_malformed
///             + events_unsupported
///             + over-limit rejections
/// ```
///
/// Every record the builder is offered lands in exactly one of those buckets.
/// The last term has no field of its own, and deliberately so: an event
/// refused because `--limit` was already reached is not a data defect, and
/// counting it as one would make a truncated build look like a damaged trace.
/// It is recoverable from `limit_applied` together with the count of
/// `RejectReason::LimitReached` outcomes the caller observed.
///
/// The consequence worth stating plainly: whenever `limit_applied` is `Some`,
/// `events_seen` may exceed the sum of the four defect counters, and that is
/// correct rather than a lost record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestReport {
    pub source_name: String,
    pub adapter_version: String,
    pub events_seen: u64,
    pub events_mapped: u64,
    pub events_dropped: u64,
    pub events_malformed: u64,
    /// Records the adapter recognised but could not map onto the closed node
    /// and edge kinds. Dropped and counted, never silently absorbed:
    /// unexplained gaps in a provenance graph are worse than absent features.
    pub events_unsupported: u64,
    pub nodes_by_kind: [u64; NodeKind::COUNT],
    pub edges_by_kind: [u64; EdgeKind::COUNT],
    pub attr_conflicts: u64,
    /// `attr_conflicts` split by attribute, indexed by `AttrField::as_index()`.
    /// Always complete: it counts every conflict, including ones the sample
    /// below declined to keep.
    pub conflicts_by_attr: [u64; AttrField::COUNT],
    /// Up to four located conflicts per attribute, so at most 56 rows whatever
    /// the trace. Bounded on purpose: E3 records 583,836 conflicts, and a row
    /// per conflict would be storage nobody reads. A short sample is not a
    /// count — read `conflicts_by_attr` for how many there were.
    pub attr_conflict_samples: Vec<AttrConflictSample>,
    /// Times an entity id was seen carrying a node kind different from the one
    /// it was first interned with. Node identity is the entity id alone, so
    /// the first kind wins and the two entities collapse into one node. Whether
    /// the right response is a drop or a merge is a question for the adapter
    /// that first meets a source with cross-kind id reuse; until then this
    /// counter is the evidence that it happened at all.
    pub kind_collisions: u64,
    pub duplicate_edges: u64,
    /// Drop attributions naming an entity that never became a node, so there
    /// was nothing to mark. Counted rather than discarded: every record the
    /// build cannot use must land in a counter.
    pub unattributable_drops: u64,
    /// Nodes carrying a severance mark, and how many lost each side. A node
    /// severed both ways is counted once in `severed_nodes` and in both
    /// direction counters, so the two directions do not sum to the total.
    ///
    /// Stored rather than derived: the marks live one byte per node in the
    /// snapshot, and `inspect` is specified to be O(1) without `--verify`, so
    /// it must not scan that column to say how much was lost. Filled at
    /// freeze, where the nodes are walked once anyway.
    pub severed_nodes: u64,
    pub severed_inbound: u64,
    pub severed_outbound: u64,
    pub limit_applied: Option<u64>,
    /// The source's read did not reach the end of its input, so this graph is
    /// PARTIAL: records after that point were never read. Two things set it:
    /// a decode error (CADETS), which is damage, and a follow stop (auditd),
    /// which may or may not be: a limit or idle stop is not, a rotation or
    /// error stop may be. A followed build always sets it, whatever ended the
    /// follow, so `true` alone does not say the input was damaged.
    ///
    /// Distinct from `limit_applied` for a CADETS read, where one is a
    /// decode error and the other is a bound the operator asked for. Under
    /// `--follow --limit N` it is not: both are set on every snapshot,
    /// whichever stop fired first.
    /// Appendix A tells an operator to tell damage from a bound, and
    /// persisting this is what lets the snapshot answer that question once
    /// the build summary has scrolled away; for a followed build the
    /// answer is in the stop reason the build report names (which says
    /// whether a rotation or error stop may have lost records), not in this
    /// bit.
    pub truncated: bool,
    /// Edges identical in `(src, dst, kind, ts)` were collapsed into one at
    /// freeze, each keeping every source offset behind it.
    ///
    /// A property of how the build was run, like `truncated` and
    /// `limit_applied`, and persisted for the same reason: `duplicate_edges`
    /// is counted BEFORE the collapse, so on a deduplicated snapshot it can
    /// exceed the edge count. Without this flag that inversion is
    /// indistinguishable from a broken counter, and a deduplicated build that
    /// happened to collapse nothing is indistinguishable from a plain one.
    pub deduped: bool,
    /// Source attribute values the adapter read, could not convert, and
    /// discarded, in this build.
    ///
    /// Persisted for the reason `truncated` and `deduped` are: it qualifies
    /// the graph and is otherwise lost with the build report. The three
    /// fidelity counters are separate facts in three different units --
    /// values, records, entities -- and are never summed or compared.
    ///
    /// Not every discarded value: CADETS declares the conversion failures its
    /// attribute audit reaches -- eight of an entity's and one of an event's
    /// -- and nothing else, so a value dropped for having nowhere to go in
    /// the model is absent from this number. `Fidelity` says which values
    /// each adapter counts.
    pub values_dropped: u64,
    /// Records interpreted under an explicit fallback assumption, counted
    /// where it was applied whether or not the record went on to map. A read
    /// bound is not an assumption: that is `limit_applied`.
    pub assumed_records: u64,
    /// Distinct entities whose identity used a weaker key than the source
    /// offered. References to an already-issued identity do not add to it.
    pub weakly_keyed_entities: u64,
    /// The inputs the build was given, in order, with the record count taken
    /// from each. Empty when none was recorded.
    pub inputs: Vec<InputRecord>,
    /// Every host the graph has a node of, ascending by name. Counted at freeze
    /// and stored, so that neither `inspect` nor a query has to scan the nodes.
    /// Nodes with no known host are in none of them.
    pub hosts: Vec<HostRecord>,
}

impl IngestReport {
    /// Turn a `source_offset` -- an ordinal over the whole logical trace -- into
    /// the input it came from and its ordinal within that input. `None` when
    /// no manifest was recorded, or when the offset is past the last counted
    /// record.
    ///
    /// An input recorded with zero records is skipped, which is correct
    /// whatever the reason for the zero: it holds no ordinal to resolve.
    ///
    /// This is the step that keeps §4's evidence chain unbroken once a trace
    /// spans several files.
    pub fn resolve_offset(&self, offset: u64) -> Option<(&str, u64)> {
        let mut base = 0u64;
        for input in &self.inputs {
            let end = base.saturating_add(input.records);
            if offset < end {
                return Some((&input.name, offset - base));
            }
            base = end;
        }
        None
    }

    fn node_slot(kind: NodeKind) -> usize {
        kind as usize - 1
    }

    fn edge_slot(kind: EdgeKind) -> usize {
        kind as usize - 1
    }

    pub fn record_node(&mut self, kind: NodeKind) {
        self.nodes_by_kind[Self::node_slot(kind)] += 1;
    }

    pub fn record_edge(&mut self, kind: EdgeKind) {
        self.edges_by_kind[Self::edge_slot(kind)] += 1;
    }

    pub fn node_count_of(&self, kind: NodeKind) -> u64 {
        self.nodes_by_kind[Self::node_slot(kind)]
    }

    pub fn edge_count_of(&self, kind: EdgeKind) -> u64 {
        self.edges_by_kind[Self::edge_slot(kind)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EdgeKind, NodeKind};

    #[test]
    fn report_counts_per_kind() {
        let mut r = IngestReport::default();
        r.record_node(NodeKind::Process);
        r.record_node(NodeKind::Process);
        r.record_node(NodeKind::File);
        r.record_edge(EdgeKind::Write);

        assert_eq!(r.node_count_of(NodeKind::Process), 2);
        assert_eq!(r.node_count_of(NodeKind::File), 1);
        assert_eq!(r.node_count_of(NodeKind::Pipe), 0);
        assert_eq!(r.edge_count_of(EdgeKind::Write), 1);
        assert_eq!(r.edge_count_of(EdgeKind::Read), 0);
    }

    #[test]
    fn default_report_is_all_zero_and_carries_no_wall_clock() {
        let r = IngestReport::default();
        assert_eq!(r.events_seen, 0);
        assert_eq!(r.events_mapped, 0);
        assert_eq!(r.events_dropped, 0);
        assert_eq!(r.events_malformed, 0);
        assert_eq!(r.events_unsupported, 0);
        assert_eq!(r.attr_conflicts, 0);
        assert_eq!(r.kind_collisions, 0);
        assert_eq!(r.duplicate_edges, 0);
        assert_eq!(
            (r.severed_nodes, r.severed_inbound, r.severed_outbound),
            (0, 0, 0)
        );
        assert_eq!(r.limit_applied, None);
        assert_eq!(r.nodes_by_kind, [0; NodeKind::COUNT]);
        assert_eq!(r.edges_by_kind, [0; EdgeKind::COUNT]);
    }

    fn report_with(inputs: &[(&str, u64)]) -> IngestReport {
        IngestReport {
            inputs: inputs
                .iter()
                .map(|(name, records)| InputRecord {
                    name: (*name).into(),
                    records: *records,
                })
                .collect(),
            ..IngestReport::default()
        }
    }

    #[test]
    fn resolve_offset_covers_every_boundary() {
        // a.bin holds offsets 0..=2, the empty input holds none, b.bin 3..=4.
        let r = report_with(&[("a.bin", 3), ("empty.bin", 0), ("b.bin", 2)]);
        assert_eq!(r.resolve_offset(0), Some(("a.bin", 0)), "first of first");
        assert_eq!(r.resolve_offset(2), Some(("a.bin", 2)), "last of an input");
        assert_eq!(r.resolve_offset(3), Some(("b.bin", 0)), "first of next");
        assert_eq!(r.resolve_offset(4), Some(("b.bin", 1)), "last of last");
        assert_eq!(r.resolve_offset(5), None, "one past the end");
        assert_eq!(r.resolve_offset(u64::MAX), None, "far past the end");
    }

    #[test]
    fn resolve_offset_skips_a_zero_record_input_and_handles_no_manifest() {
        let leading = report_with(&[("empty.bin", 0), ("a.bin", 2)]);
        assert_eq!(leading.resolve_offset(0), Some(("a.bin", 0)));
        let only_empty = report_with(&[("empty.bin", 0)]);
        assert_eq!(only_empty.resolve_offset(0), None);
        assert_eq!(IngestReport::default().resolve_offset(0), None);
    }
}
