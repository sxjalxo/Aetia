use std::collections::{BTreeMap, HashMap};

use aetia_model::{
    AttrConflictSample, AttrField, Attribution, EdgeKind, EntityId, EntityRef, Event, EventInvalid,
    Fidelity, IngestReport, InputRecord, NodeAttrs, NodeId, NodeKind, Severed, Timestamp,
};

use crate::graph::{path_key, same_path};

/// How many located examples are kept per attribute. Four is enough to show a
/// pattern and small enough that the section stays O(1) in trace size: 14
/// attributes give at most 56 rows. The count in `conflicts_by_attr` is never
/// capped, so raising or lowering this changes only how much detail a snapshot
/// carries, never a published figure.
///
/// A named constant so the cap is declared once and two copies cannot drift.
const CONFLICT_SAMPLES_PER_ATTR: u64 = 4;

/// Severance bits on a node, packed into one byte per node in the snapshot.
pub const SEVERED_IN: u8 = 1;
pub const SEVERED_OUT: u8 = 2;

pub type EdgeIndex = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    InvalidEndpoints(EventInvalid),
    LimitReached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushOutcome {
    Accepted(EdgeIndex),
    Rejected(RejectReason),
}

#[derive(Clone, Debug)]
pub(crate) struct BuilderNode {
    pub(crate) entity: EntityId,
    pub(crate) kind: NodeKind,
    pub(crate) attrs: NodeAttrs,
    pub(crate) first_ts: Timestamp,
    pub(crate) last_ts: Timestamp,
    /// When `attrs.path` was first in use. Kept for a file only.
    pub(crate) path_ts: Timestamp,
    pub(crate) severed: u8,
    pub(crate) severance_reason: Option<String>,
}

/// The names of one file besides the first, in the order they were read, each
/// with the earliest time it was seen.
#[derive(Debug, Default)]
pub(crate) struct LaterNames {
    pub(crate) list: Vec<(String, Timestamp)>,
    /// Where each is in `list`, by its `path_key`.
    at: HashMap<String, usize>,
}

/// The drops that named one entity before it was a node.
#[derive(Debug)]
struct Deferred {
    severed: u8,
    /// The first one's, which is the one a node keeps.
    reason: String,
    drops: u64,
}

fn sides(severed: Severed) -> u8 {
    match severed {
        Severed::Inbound => SEVERED_IN,
        Severed::Outbound => SEVERED_OUT,
        Severed::Both => SEVERED_IN | SEVERED_OUT,
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BuilderEdge {
    pub(crate) src: NodeId,
    pub(crate) dst: NodeId,
    pub(crate) kind: EdgeKind,
    pub(crate) ts: Timestamp,
    pub(crate) source_offset: u64,
}

/// Construction-optimized, append-only, and deliberately not queryable.
/// The builder builds; the frozen graph answers questions.
#[derive(Debug)]
pub struct GraphBuilder {
    ids: HashMap<EntityId, NodeId>,
    pub(crate) nodes: Vec<BuilderNode>,
    pub(crate) edges: Vec<BuilderEdge>,
    /// By node, for the few files that have any.
    pub(crate) later_names: BTreeMap<u32, LaterNames>,
    report: IngestReport,
    limit: Option<u64>,
    /// Attributions whose entity was not a node when the drop arrived. Resolved
    /// at freeze, so marking does not depend on record order. One entry per
    /// entity, since a log can drop millions of events that name the same few.
    deferred: HashMap<EntityId, Deferred>,
    /// Drops that arrived naming nothing at all. Deliberately NOT part of
    /// `IngestReport`: that struct is persisted, and a new field in it moves
    /// the snapshot format and strands every snapshot on disk. This is read
    /// from the builder before `freeze`, so it reaches the build report and
    /// not the snapshot -- `inspect` on an existing file still shows the bare
    /// severance figures, which `docs/limitations.md` records.
    drops_without_attribution: u64,
    /// Collapse identical edges at freeze. See `dedupe_edges`.
    pub(crate) dedupe: bool,
}

impl GraphBuilder {
    pub fn new(source_name: &str, adapter_version: &str) -> Self {
        Self {
            ids: HashMap::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            later_names: BTreeMap::new(),
            report: IngestReport {
                source_name: source_name.to_string(),
                adapter_version: adapter_version.to_string(),
                ..IngestReport::default()
            },
            limit: None,
            deferred: HashMap::new(),
            drops_without_attribution: 0,
            dedupe: false,
        }
    }

    /// Stop accepting events after `limit` have been mapped. Recorded in the
    /// report so a bounded build can never be mistaken for a full one — and,
    /// for a CADETS read, kept distinct from `truncated`, which there is a
    /// decode error rather than a bound the operator asked for. Under
    /// `--follow --limit N` both are set on every snapshot, whichever stop
    /// fired first: `truncated` then records only that the read did not reach
    /// the end of the input.
    ///
    /// This counts mapped events, which is not what `aetia build --limit` means:
    /// that bounds how many SOURCE RECORDS each pass reads, so it usually stops
    /// a source before the builder ever reaches this. Keep both — this one is
    /// the graph layer's own backstop against a source that ignores its bound.
    pub fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self.report.limit_applied = Some(limit);
        self
    }

    /// Record that the source's read did not reach the end of its input, so
    /// the graph this builder freezes is PARTIAL. The cause is either a
    /// decode error (CADETS) or a follow stop (auditd); the flag does not say
    /// which. A limit or idle stop is not damage; a rotation or error stop
    /// may be, and the stop reason in the build report says which.
    ///
    /// Deliberately not on the `Source` trait: only an adapter reading a
    /// framed binary stream has the concept, and §4's seam stays two methods
    /// wide. The CLI holds both the adapter's counts and this builder, and
    /// passes the fact across the same way it passes `limit`.
    pub fn mark_truncated(&mut self) {
        self.report.truncated = true;
    }

    /// Record what the source qualified about its own output. Called by
    /// `freeze`, which takes the `Fidelity` from its caller so no build can
    /// reach a snapshot without one.
    pub(crate) fn set_fidelity(&mut self, f: Fidelity) {
        self.report.values_dropped = f.values_dropped;
        self.report.assumed_records = f.assumed_records;
        self.report.weakly_keyed_entities = f.weakly_keyed_entities;
    }

    /// Collapse edges identical in `(src, dst, kind, ts)` at freeze, keeping
    /// every one of their source offsets. This method runs only when something
    /// calls it: `aetia-graph` decides nothing, and it is `aetia build` that
    /// calls it unless `--no-dedupe` is given. Section 5's baseline, the graph
    /// that keeps every duplicate, is still reproducible, now by `--no-dedupe`
    /// at the command line or by not calling this method in a library.
    ///
    /// Recorded in the report as well as held for freeze, so a deduplicated
    /// snapshot can explain its own edge table once the build summary has
    /// scrolled away — the same reason `mark_truncated` and `with_limit`
    /// record theirs.
    pub fn dedupe_edges(&mut self) {
        self.dedupe = true;
        self.report.deduped = true;
    }

    /// Record the inputs this build was given, in order, with the record count
    /// taken from each. The CLI holds the paths; the builder does not open
    /// files and must not learn how. A count of zero does not say whether the
    /// input was empty or never reached.
    pub fn set_inputs(&mut self, inputs: Vec<InputRecord>) {
        self.report.inputs = inputs;
    }

    /// Record that a dropped record would have joined these entities.
    ///
    /// A node named by an attribution may not exist yet: its first mapped edge
    /// can arrive later in the file. Such an attribution is deferred and
    /// resolved at freeze, so marking is independent of record order.
    pub fn note_drop(&mut self, touched: &[Attribution], reason: &str) {
        // A drop that names nothing. Distinct from `unattributable_drops`,
        // which counts an attribution whose entity never became a node: there
        // the adapter said what was severed and the graph could not place it,
        // here the adapter said nothing at all. Both leave the severance
        // figures unmoved, and only the second is visible in them. Where every
        // drop is of this kind, `severed nodes` counts only entities with a
        // side the log never gives and says nothing of what the input lost.
        // The Sysmon adapter attributes none of its drops, which the `Source`
        // contract permits, so that is so of every snapshot it builds.
        if touched.is_empty() {
            self.drops_without_attribution += 1;
        }
        for a in touched {
            match self.ids.get(&a.entity) {
                Some(&id) => self.mark(id, sides(a.severed), reason),
                None => {
                    let d = self.deferred.entry(a.entity).or_insert_with(|| Deferred {
                        severed: 0,
                        reason: reason.to_string(),
                        drops: 0,
                    });
                    d.severed |= sides(a.severed);
                    d.drops += 1;
                }
            }
        }
    }

    /// Record that the log leaves out one side of an entity, though no record of
    /// it was dropped. No count of drops moves, and an entity that is no node
    /// yet is passed over: call this once every event has been pushed.
    pub fn note_severed(&mut self, side: Attribution, reason: &str) {
        if let Some(&id) = self.ids.get(&side.entity) {
            self.mark(id, sides(side.severed), reason);
        }
    }

    /// OR the severed side into the node; the first reason recorded wins.
    fn mark(&mut self, id: NodeId, severed: u8, reason: &str) {
        let node = &mut self.nodes[id.0 as usize];
        node.severed |= severed;
        if node.severance_reason.is_none() {
            node.severance_reason = Some(reason.to_string());
        }
    }

    /// Apply deferred attributions whose entity has since become a node. A
    /// reason an in-stream drop already recorded is never displaced. Those whose entity never became a node are counted in
    /// `unattributable_drops`.
    pub(crate) fn resolve_deferred(&mut self) {
        for (entity, d) in std::mem::take(&mut self.deferred) {
            match self.ids.get(&entity) {
                Some(&id) => self.mark(id, d.severed, &d.reason),
                None => self.report.unattributable_drops += d.drops,
            }
        }
    }

    pub fn report(&self) -> &IngestReport {
        &self.report
    }

    /// How many drops named nothing, so the severance figures could not move
    /// for them however much the input lost. Read before `freeze`: it is not
    /// persisted, for the reason given on the field.
    pub fn drops_without_attribution(&self) -> u64 {
        self.drops_without_attribution
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// A record the adapter could not parse at all. Counted, never fatal here;
    /// strict mode is the caller's decision.
    pub fn record_malformed(&mut self) {
        self.report.events_seen += 1;
        self.report.events_malformed += 1;
    }

    /// A record the adapter parsed but cannot express in the canonical model —
    /// the counterpart to `SourceError::UnsupportedRecord`. Counted, never
    /// silently absorbed.
    pub fn record_unsupported(&mut self) {
        self.report.events_seen += 1;
        self.report.events_unsupported += 1;
    }

    pub fn push(&mut self, ev: Event) -> PushOutcome {
        self.report.events_seen += 1;

        if let Some(limit) = self.limit {
            if self.report.events_mapped >= limit {
                return PushOutcome::Rejected(RejectReason::LimitReached);
            }
        }

        if let Err(invalid) = ev.validate() {
            self.report.events_dropped += 1;
            // The best-attributed drop there is: both endpoints are known. The
            // CADETS adapter cannot reach this today, but `push` is the
            // reusable seam, and a second adapter landing here would otherwise
            // get a silent severance hole.
            //
            // The edge kind says which end influences the other, so a record
            // with its endpoints swapped — the likeliest way to arrive here,
            // and what `validate` reports first — still marks the influencer
            // outbound and the influenced inbound.
            let (want_src, _) = ev.kind.endpoints();
            let (from, to) = if ev.src.kind != want_src && ev.dst.kind == want_src {
                (&ev.dst, &ev.src)
            } else {
                (&ev.src, &ev.dst)
            };
            let touched = [
                Attribution {
                    entity: from.id,
                    severed: Severed::Outbound,
                },
                Attribution {
                    entity: to.id,
                    severed: Severed::Inbound,
                },
            ];
            let reason = format!("{:?} edge with illegal endpoints", ev.kind);
            self.note_drop(&touched, &reason);
            return PushOutcome::Rejected(RejectReason::InvalidEndpoints(invalid));
        }

        let src = self.intern_node(&ev.src, ev.ts);
        let dst = self.intern_node(&ev.dst, ev.ts);

        // Format ceiling: edge indices are u32 everywhere — the edge table,
        // both CSR arrays, and EdgeId itself. Past 4.29G edges this cast
        // wraps and two distinct edges share an index.
        debug_assert!(
            self.edges.len() < EdgeIndex::MAX as usize,
            "edge count exceeds the u32 edge-index ceiling ({})",
            self.edges.len()
        );
        let index = self.edges.len() as EdgeIndex;
        self.edges.push(BuilderEdge {
            src,
            dst,
            kind: ev.kind,
            ts: ev.ts,
            source_offset: ev.source_offset,
        });
        self.report.record_edge(ev.kind);
        self.report.events_mapped += 1;

        PushOutcome::Accepted(index)
    }

    fn intern_node(&mut self, r: &EntityRef, ts: Timestamp) -> NodeId {
        match self.ids.get(&r.id) {
            Some(&id) => {
                let is_file =
                    r.kind == NodeKind::File && self.nodes[id.0 as usize].kind == NodeKind::File;
                if is_file {
                    self.note_names(id, r, ts);
                }
                let node = &mut self.nodes[id.0 as usize];
                // Identity is the entity id alone, so an id reused under a
                // second kind collapses into the node that claimed it first.
                // Counted, not resolved: changing node identity needs an
                // adapter that can say whether real sources do this.
                if node.kind != r.kind {
                    self.report.kind_collisions += 1;
                }
                let mut mask = node.attrs.merge_from(&r.attrs);
                if is_file {
                    // Another name is kept, not discarded.
                    mask &= !(1u16 << AttrField::Path.as_index());
                }
                self.report.attr_conflicts += u64::from(mask.count_ones());
                node.first_ts = node.first_ts.min(ts);
                node.last_ts = node.last_ts.max(ts);
                if mask != 0 {
                    self.note_attr_conflicts(id, mask, &r.attrs);
                }
                id
            }
            None => {
                let id = NodeId(self.nodes.len() as u32);
                let mut attrs = r.attrs.clone();
                let is_file = r.kind == NodeKind::File;
                if let Some(former) = attrs.former_path.take().filter(|_| is_file) {
                    attrs.path = Some(former.into());
                }
                self.nodes.push(BuilderNode {
                    entity: r.id,
                    kind: r.kind,
                    attrs,
                    first_ts: ts,
                    last_ts: ts,
                    path_ts: ts,
                    severed: 0,
                    severance_reason: None,
                });
                self.ids.insert(r.id, id);
                self.report.record_node(r.kind);
                if is_file {
                    self.note_names(id, r, ts);
                }
                id
            }
        }
    }

    /// Keep the names an event gives a file.
    fn note_names(&mut self, id: NodeId, r: &EntityRef, ts: Timestamp) {
        let given = [r.attrs.former_path.as_deref(), r.attrs.path.as_deref()];
        for name in given.into_iter().flatten() {
            let node = &mut self.nodes[id.0 as usize];
            match node.attrs.path.as_deref() {
                None => {
                    node.attrs.path = Some(name.to_string());
                    node.path_ts = ts;
                }
                Some(first) if same_path(first, name) => node.path_ts = node.path_ts.min(ts),
                Some(_) => {
                    let LaterNames { list, at } = self.later_names.entry(id.0).or_default();
                    let i = *at.entry(path_key(name)).or_insert_with(|| {
                        list.push((name.to_string(), ts));
                        list.len() - 1
                    });
                    list[i].1 = list[i].1.min(ts);
                }
            }
        }
    }

    /// Record which attributes disagreed on `id`, and keep a bounded sample of
    /// the values the merge discarded. `incoming` is the losing side: the
    /// winning value stays on the node and is readable there, so only this one
    /// needs storing.
    fn note_attr_conflicts(&mut self, id: NodeId, mask: u16, incoming: &NodeAttrs) {
        for field in AttrField::ALL {
            if mask & (1u16 << field.as_index()) == 0 {
                continue;
            }
            let seen = &mut self.report.conflicts_by_attr[field.as_index()];
            *seen += 1;
            if *seen <= CONFLICT_SAMPLES_PER_ATTR {
                if let Some(discarded) = incoming.attr_as_string(field) {
                    self.report.attr_conflict_samples.push(AttrConflictSample {
                        node: id.0,
                        field,
                        discarded: discarded.into(),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{
        Attribution, EdgeKind, EntityId, EntityRef, Event, NodeAttrs, NodeKind, Severed, Timestamp,
    };

    /// One event whose source process (entity 1) carries the given pid and uid.
    fn view(pid: u32, uid: Option<u32>, offset: u64) -> Event {
        let mut e = wget_writes_file(10, offset);
        e.src.attrs.pid = Some(pid);
        e.src.attrs.uid = uid;
        e
    }

    /// Two events naming the same entity, the second disagreeing on pid when
    /// `second` differs from `first`. Offsets stay unique across repeated calls.
    fn push_two_pid_views(b: &mut GraphBuilder, first: u32, second: u32) {
        let o = b.report().events_seen * 2;
        b.push(view(first, None, o));
        b.push(view(second, None, o + 1));
    }

    /// Two events naming the same entity, the second disagreeing on both pid
    /// and uid with the value `v`; the first always says 1 for both.
    fn push_conflicting_pid_and_uid(b: &mut GraphBuilder, v: u32) {
        let o = b.report().events_seen * 2;
        b.push(view(1, Some(1), o));
        b.push(view(v, Some(v), o + 1));
    }

    fn wget_writes_file(ts: i64, offset: u64) -> Event {
        let mut src = EntityRef::new(EntityId(1), NodeKind::Process);
        src.attrs = NodeAttrs {
            pid: Some(4991),
            ..NodeAttrs::default()
        };
        let mut dst = EntityRef::new(EntityId(2), NodeKind::File);
        dst.attrs = NodeAttrs {
            path: Some("/tmp/vUgefal".into()),
            ..NodeAttrs::default()
        };
        Event {
            ts: Timestamp(ts),
            kind: EdgeKind::Write,
            src,
            dst,
            source_offset: offset,
        }
    }

    #[test]
    fn first_push_creates_both_nodes_and_one_edge() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        let outcome = b.push(wget_writes_file(10, 100));

        assert_eq!(outcome, PushOutcome::Accepted(0));
        assert_eq!(b.node_count(), 2);
        assert_eq!(b.edge_count(), 1);
        assert_eq!(b.report().events_seen, 1);
        assert_eq!(b.report().events_mapped, 1);
        assert_eq!(b.report().node_count_of(NodeKind::Process), 1);
        assert_eq!(b.report().node_count_of(NodeKind::File), 1);
        assert_eq!(b.report().edge_count_of(EdgeKind::Write), 1);
    }

    #[test]
    fn repeated_entities_are_interned_to_the_same_node_id() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 100));
        b.push(wget_writes_file(20, 200));

        assert_eq!(b.node_count(), 2, "same entities must not create new nodes");
        assert_eq!(b.edge_count(), 2, "each event is its own edge");
        assert_eq!(b.report().node_count_of(NodeKind::Process), 1);
    }

    #[test]
    fn node_ids_are_assigned_in_first_seen_order() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 100));
        assert_eq!(b.nodes[0].entity, EntityId(1));
        assert_eq!(b.nodes[1].entity, EntityId(2));
    }

    #[test]
    fn first_and_last_activity_track_the_event_timestamps() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(30, 1));
        b.push(wget_writes_file(10, 2));
        b.push(wget_writes_file(20, 3));

        assert_eq!(b.nodes[0].first_ts, Timestamp(10));
        assert_eq!(b.nodes[0].last_ts, Timestamp(30));
    }

    #[test]
    fn a_conflict_is_counted_against_its_own_attribute() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        push_two_pid_views(&mut b, 1, 2);
        let r = b.report();
        assert_eq!(r.attr_conflicts, 1);
        assert_eq!(r.conflicts_by_attr[AttrField::Pid.as_index()], 1);
        assert_eq!(r.conflicts_by_attr[AttrField::Uid.as_index()], 0);
        assert_eq!(r.attr_conflict_samples.len(), 1);
        let s = &r.attr_conflict_samples[0];
        assert_eq!(s.field, AttrField::Pid);
        assert_eq!(&*s.discarded, "2", "the DISCARDED value, not the kept one");
    }

    #[test]
    fn the_sample_caps_at_four_per_attribute_but_the_count_keeps_rising() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        // One entity, ten further views each disagreeing on pid.
        for pid in 2..=11u32 {
            push_two_pid_views(&mut b, 1, pid);
        }
        let r = b.report();
        assert_eq!(r.conflicts_by_attr[AttrField::Pid.as_index()], 10);
        assert_eq!(
            r.attr_conflict_samples.len(),
            4,
            "the cap bounds the sample, never the count"
        );
        // WHICH rows survive, not just how many: the first four in push order.
        // The snapshot's bytes depend on this choice -- the discarded values
        // are interned into the string blob, so keeping the last four instead
        // would change the blob, its offsets and `section_bytes`.
        let kept: Vec<&str> = r
            .attr_conflict_samples
            .iter()
            .map(|s| &*s.discarded)
            .collect();
        assert_eq!(kept, ["2", "3", "4", "5"]);
    }

    #[test]
    fn the_cap_is_per_attribute_not_global() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        for v in 2..=11u32 {
            push_conflicting_pid_and_uid(&mut b, v);
        }
        let r = b.report();
        assert_eq!(r.conflicts_by_attr[AttrField::Pid.as_index()], 10);
        assert_eq!(r.conflicts_by_attr[AttrField::Uid.as_index()], 10);
        assert_eq!(
            r.attr_conflict_samples.len(),
            8,
            "four per attribute across two attributes is eight, not four"
        );
    }

    #[test]
    fn a_graph_with_no_conflicts_samples_nothing() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        push_two_pid_views(&mut b, 1, 1);
        let r = b.report();
        assert_eq!(r.attr_conflicts, 0);
        assert_eq!(r.conflicts_by_attr, [0; AttrField::COUNT]);
        assert!(r.attr_conflict_samples.is_empty());
    }

    #[test]
    fn conflicting_attributes_keep_the_first_value_and_are_counted() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 1));

        let mut later = wget_writes_file(20, 2);
        later.src.attrs.pid = Some(9999);
        b.push(later);

        assert_eq!(b.nodes[0].attrs.pid, Some(4991));
        assert_eq!(b.report().attr_conflicts, 1);
    }

    #[test]
    fn events_with_illegal_endpoints_are_rejected_and_counted() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        let bad = Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(1), NodeKind::File),
            dst: EntityRef::new(EntityId(2), NodeKind::Process),
            source_offset: 0,
        };
        let outcome = b.push(bad);

        assert!(matches!(
            outcome,
            PushOutcome::Rejected(RejectReason::InvalidEndpoints(_))
        ));
        assert_eq!(b.node_count(), 0, "a rejected event must not create nodes");
        assert_eq!(b.edge_count(), 0);
        assert_eq!(b.report().events_seen, 1);
        assert_eq!(b.report().events_mapped, 0);
        assert_eq!(b.report().events_dropped, 1);
    }

    /// A rejected event marks the endpoints it named. The attribution is
    /// deferred like any other naming a node that does not exist yet — a
    /// rejected event creates none — and lands when a later valid event
    /// interns them.
    #[test]
    fn a_rejected_event_attributes_both_of_its_known_endpoints() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        // A Write with its endpoints swapped. The process is the influencer
        // whichever order the record put the two in.
        b.push(Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(2), NodeKind::File),
            dst: EntityRef::new(EntityId(1), NodeKind::Process),
            source_offset: 0,
        });
        b.push(wget_writes_file(10, 1));

        let g = b.freeze(Fidelity::unqualified());
        assert_eq!(g.report().events_dropped, 1);
        assert_eq!(g.report().unattributable_drops, 0, "both ends are known");
        let node = |e: u128| {
            let id = g.node_by_entity(EntityId(e)).expect("node");
            g.node(id)
        };
        assert!(node(1).severed_outbound(), "the writer lost its outbound");
        assert!(!node(1).severed_inbound());
        assert!(node(2).severed_inbound(), "the file lost its inbound");
        assert!(!node(2).severed_outbound());
        assert_eq!(
            node(1).severance_reason(),
            Some("Write edge with illegal endpoints")
        );
    }

    #[test]
    fn malformed_records_are_counted_separately_from_drops() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.record_malformed();
        assert_eq!(b.report().events_seen, 1);
        assert_eq!(b.report().events_malformed, 1);
        assert_eq!(b.report().events_dropped, 0);
    }

    /// A record the adapter recognised but could not map. The CADETS adapter
    /// meets one immediately, and a drop it cannot count is exactly the
    /// unexplained gap the model's closed enums exist to prevent.
    #[test]
    fn unsupported_records_are_counted_separately_from_drops_and_malformed() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.record_unsupported();
        assert_eq!(b.report().events_seen, 1);
        assert_eq!(b.report().events_unsupported, 1);
        assert_eq!(b.report().events_malformed, 0);
        assert_eq!(b.report().events_dropped, 0);
        assert_eq!(b.node_count(), 0);
        assert_eq!(b.edge_count(), 0);
    }

    /// Node identity is the entity id, not (entity id, kind). Two entities of
    /// different kinds sharing one id therefore collapse into a single node,
    /// first kind winning. That behaviour is unchanged and deliberate; what is
    /// new is that it can no longer happen unobserved.
    #[test]
    fn an_id_reused_under_a_second_kind_is_counted_not_split() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(1), NodeKind::Process),
            dst: EntityRef::new(EntityId(2), NodeKind::File),
            source_offset: 1,
        });
        // Entity 1 again, this time as a File.
        b.push(Event {
            ts: Timestamp(2),
            kind: EdgeKind::Read,
            src: EntityRef::new(EntityId(1), NodeKind::File),
            dst: EntityRef::new(EntityId(3), NodeKind::Process),
            source_offset: 2,
        });

        assert_eq!(b.report().kind_collisions, 1);
        assert_eq!(
            b.nodes.iter().filter(|n| n.entity == EntityId(1)).count(),
            1,
            "the colliding id must still resolve to exactly one node"
        );
        assert_eq!(b.node_count(), 3, "no node was split and none was dropped");
        assert_eq!(b.nodes[0].kind, NodeKind::Process, "first kind still wins");
        assert_eq!(b.edge_count(), 2, "nothing was rejected");
    }

    #[test]
    fn a_consistent_id_never_counts_as_a_collision() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 1));
        b.push(wget_writes_file(20, 2));
        assert_eq!(b.report().kind_collisions, 0);
    }

    /// Every record offered to the builder lands in exactly one bucket.
    #[test]
    fn the_accounting_identity_holds_with_no_limit() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 1));
        b.push(wget_writes_file(20, 2));
        b.push(Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(9), NodeKind::File),
            dst: EntityRef::new(EntityId(8), NodeKind::Process),
            source_offset: 3,
        });
        b.record_malformed();
        b.record_unsupported();

        let r = b.report();
        assert_eq!((r.events_mapped, r.events_dropped), (2, 1));
        assert_eq!((r.events_malformed, r.events_unsupported), (1, 1));
        assert_eq!(
            r.events_seen,
            r.events_mapped + r.events_dropped + r.events_malformed + r.events_unsupported,
            "with no limit the four defect buckets must account for every record seen"
        );
    }

    /// Under a limit the identity needs its fifth term. An over-limit event is
    /// seen but is not a data defect, so it belongs to none of the four defect
    /// counters — documented on IngestReport and pinned here.
    #[test]
    fn the_accounting_identity_needs_the_over_limit_term() {
        let mut b = GraphBuilder::new("test", "0.1.0").with_limit(1);
        // Invalid first: the limit check precedes endpoint validation, so an
        // event that is both would be reported as over-limit.
        b.push(Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(9), NodeKind::File),
            dst: EntityRef::new(EntityId(8), NodeKind::Process),
            source_offset: 0,
        });
        let mut over_limit = 0u64;
        for (ts, offset) in [(10, 1), (20, 2), (30, 3)] {
            if b.push(wget_writes_file(ts, offset))
                == PushOutcome::Rejected(RejectReason::LimitReached)
            {
                over_limit += 1;
            }
        }
        b.record_malformed();
        b.record_unsupported();

        let r = b.report();
        assert_eq!(over_limit, 2);
        assert_eq!((r.events_mapped, r.events_dropped), (1, 1));
        assert_eq!((r.events_malformed, r.events_unsupported), (1, 1));
        assert_ne!(
            r.events_seen,
            r.events_mapped + r.events_dropped + r.events_malformed + r.events_unsupported,
            "the four defect buckets alone must NOT balance under a limit"
        );
        assert_eq!(
            r.events_seen,
            r.events_mapped
                + r.events_dropped
                + r.events_malformed
                + r.events_unsupported
                + over_limit
        );
    }

    #[test]
    fn limit_stops_ingestion_and_is_recorded() {
        let mut b = GraphBuilder::new("test", "0.1.0").with_limit(1);
        assert_eq!(b.push(wget_writes_file(10, 1)), PushOutcome::Accepted(0));
        assert_eq!(
            b.push(wget_writes_file(20, 2)),
            PushOutcome::Rejected(RejectReason::LimitReached)
        );
        assert_eq!(b.edge_count(), 1);
        assert_eq!(b.report().limit_applied, Some(1));
    }

    /// A drop naming a node already in the graph marks that node on the side
    /// it lost, and keeps the reason for an answer to quote later.
    #[test]
    fn a_drop_marks_a_known_node_on_the_side_it_lost() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        assert!(matches!(
            b.push(wget_writes_file(10, 0)),
            PushOutcome::Accepted(_)
        ));

        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Inbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );

        let n = &b.nodes[b.ids[&EntityId(2)].0 as usize];
        assert_eq!(n.severed, SEVERED_IN);
        assert_eq!(
            n.severance_reason.as_deref(),
            Some("EVENT_CREATE_OBJECT on Pipe")
        );
        assert_eq!(b.report().unattributable_drops, 0);
    }

    /// Nothing was dropped, so no figure that counts drops may move, and an
    /// entity no edge named has no answer to qualify.
    #[test]
    fn a_side_the_log_leaves_out_marks_a_node_and_counts_no_drop() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 0));
        for entity in [EntityId(2), EntityId(99)] {
            let severed = Severed::Outbound;
            b.note_severed(Attribution { entity, severed }, "the other side");
        }
        b.resolve_deferred();
        assert_eq!(b.report().unattributable_drops, 0);
        assert_eq!(b.drops_without_attribution(), 0);
        assert_eq!((b.node_count(), b.edge_count()), (2, 1));
        let n = &b.nodes[b.ids[&EntityId(2)].0 as usize];
        assert_eq!(n.severed, SEVERED_OUT);
        assert_eq!(n.severance_reason.as_deref(), Some("the other side"));
    }

    /// `Both` sets both bits from one attribution.
    #[test]
    fn an_undecidable_drop_marks_both_sides() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 0));
        b.note_drop(
            &[Attribution {
                entity: EntityId(1),
                severed: Severed::Both,
            }],
            "EVENT_OTHER from Process to Process",
        );
        let n = &b.nodes[b.ids[&EntityId(1)].0 as usize];
        assert_eq!(n.severed, SEVERED_IN | SEVERED_OUT);
    }

    /// An attribution naming an entity no record ever defined has no node to
    /// mark: the event that would have created it is the one that got
    /// dropped. It is counted, never discarded: a feature built to stop
    /// records vanishing must not itself leak records.
    #[test]
    fn an_attribution_for_an_unknown_entity_is_counted_not_discarded() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 0));
        b.note_drop(
            &[Attribution {
                entity: EntityId(99),
                severed: Severed::Inbound,
            }],
            "EVENT_READ whose object was never defined",
        );
        assert_eq!(b.report().unattributable_drops, 0, "deferred until freeze");
        b.resolve_deferred();
        assert_eq!(b.report().unattributable_drops, 1);
        assert!(!b.ids.contains_key(&EntityId(99)));
        assert!(b
            .nodes
            .iter()
            .all(|n| n.severed == 0 && n.severance_reason.is_none()));
    }

    /// They are held as one entry per entity, which must lose none of them.
    #[test]
    fn drops_naming_one_unknown_entity_are_held_once_and_counted_each() {
        let drop = |b: &mut GraphBuilder, entity, severed, reason| {
            let entity = EntityId(entity);
            b.note_drop(&[Attribution { entity, severed }], reason)
        };
        let mut b = GraphBuilder::new("test", "0.1.0");
        for _ in 0..1000 {
            drop(&mut b, 99, Severed::Inbound, "never defined");
        }
        drop(&mut b, 2, Severed::Inbound, "first");
        drop(&mut b, 2, Severed::Outbound, "second");
        assert_eq!(b.deferred.len(), 2);
        b.push(wget_writes_file(10, 0));
        b.resolve_deferred();
        assert_eq!(b.report().unattributable_drops, 1000);
        let n = &b.nodes[b.ids[&EntityId(2)].0 as usize];
        assert_eq!(n.severed, SEVERED_IN | SEVERED_OUT);
        assert_eq!(n.severance_reason.as_deref(), Some("first"));
    }

    /// An unknown entity must not stop the attributions after it from being
    /// applied: a `return` where a `continue` belongs would leak every later
    /// attribution in the list. Exactly one is counted, per attribution.
    #[test]
    fn an_unknown_entity_does_not_stop_later_attributions() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 0));
        b.note_drop(
            &[
                Attribution {
                    entity: EntityId(99),
                    severed: Severed::Inbound,
                },
                Attribution {
                    entity: EntityId(2),
                    severed: Severed::Outbound,
                },
            ],
            "mixed list",
        );
        b.resolve_deferred();
        assert_eq!(b.report().unattributable_drops, 1);
        let n = &b.nodes[b.ids[&EntityId(2)].0 as usize];
        assert_eq!(n.severed, SEVERED_OUT);
        assert!(!b.ids.contains_key(&EntityId(99)));
    }

    /// A drop that arrives before its node's first edge is deferred, then
    /// applied once the node exists: marking cannot depend on record order.
    #[test]
    fn a_drop_before_the_nodes_first_edge_still_marks_it() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Inbound,
            }],
            "early drop",
        );
        b.push(wget_writes_file(10, 0));
        let g = b.freeze(Fidelity::unqualified());
        assert_eq!(g.report().unattributable_drops, 0);
        let n = (0..g.counts().nodes as u32)
            .map(|i| g.node(NodeId(i)))
            .find(|n| n.entity() == EntityId(2))
            .expect("node");
        assert!(n.severed_inbound());
        assert_eq!(n.severance_reason(), Some("early drop"));
    }

    /// Deferral is a mechanism, not a reordering of the file: a reason an
    /// in-stream drop already recorded is not displaced by a deferred one that
    /// appeared earlier in the stream. The bits still accumulate.
    #[test]
    fn a_deferred_reason_does_not_displace_an_in_stream_one() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Inbound,
            }],
            "deferred",
        );
        b.push(wget_writes_file(10, 0));
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Outbound,
            }],
            "in stream",
        );
        b.resolve_deferred();
        let n = &b.nodes[b.ids[&EntityId(2)].0 as usize];
        assert_eq!(n.severance_reason.as_deref(), Some("in stream"));
        assert_eq!(n.severed, SEVERED_IN | SEVERED_OUT);
    }

    /// An attribution naming an entity no event ever mentions survives freeze
    /// in `unattributable_drops`; deferral must not swallow it.
    #[test]
    fn a_never_defined_entity_is_still_counted_after_freeze() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.note_drop(
            &[Attribution {
                entity: EntityId(99),
                severed: Severed::Both,
            }],
            "dangling",
        );
        b.push(wget_writes_file(10, 0));
        let g = b.freeze(Fidelity::unqualified());
        assert_eq!(g.report().unattributable_drops, 1);
    }

    /// First reason wins, matching how attribute merging already resolves a
    /// first-seen conflict. Both sides still accumulate: the reason is for
    /// explaining an answer, the bits are what the traversal reads.
    #[test]
    fn the_first_reason_recorded_for_a_node_is_the_one_kept() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(wget_writes_file(10, 0));
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Inbound,
            }],
            "first reason",
        );
        b.note_drop(
            &[Attribution {
                entity: EntityId(2),
                severed: Severed::Outbound,
            }],
            "second reason",
        );
        let n = &b.nodes[b.ids[&EntityId(2)].0 as usize];
        assert_eq!(n.severance_reason.as_deref(), Some("first reason"));
        assert_eq!(n.severed, SEVERED_IN | SEVERED_OUT);
    }

    #[test]
    fn a_fresh_report_is_not_truncated() {
        let b = GraphBuilder::new("t", "0");
        assert!(
            !b.report().truncated,
            "a build that was never told otherwise read its whole input"
        );
    }

    #[test]
    fn mark_truncated_records_a_partial_read() {
        let mut b = GraphBuilder::new("t", "0");
        b.mark_truncated();
        assert!(b.report().truncated);
    }

    #[test]
    fn a_fresh_report_is_not_deduped() {
        let b = GraphBuilder::new("t", "0");
        assert!(
            !b.report().deduped,
            "a build that was never asked to collapse edges kept every one of them"
        );
    }

    #[test]
    fn dedupe_edges_records_the_collapse_in_the_report() {
        let mut b = GraphBuilder::new("t", "0");
        b.dedupe_edges();
        assert!(
            b.report().deduped,
            "an opt-in collapse is a fact about how the build was run, so the report carries it"
        );
    }

    #[test]
    fn a_limit_is_not_a_truncation() {
        let b = GraphBuilder::new("t", "0").with_limit(10);
        assert!(
            !b.report().truncated,
            "a bound the operator asked for is not a decode error"
        );
        assert_eq!(b.report().limit_applied, Some(10));
    }

    /// A drop that names nothing is counted apart from one whose attribution
    /// could not be placed. The two are different failures and only the
    /// second is visible in the severance figures, so a snapshot whose drops
    /// are all of the first kind reports zero severance whatever was lost.
    #[test]
    fn a_drop_that_names_nothing_is_counted_apart_from_one_that_cannot_be_placed() {
        let mut b = GraphBuilder::new("test", "0");
        assert_eq!(b.drops_without_attribution(), 0, "nothing dropped yet");

        b.note_drop(&[], "an adapter that says nothing about what it lost");
        assert_eq!(b.drops_without_attribution(), 1);
        assert_eq!(
            b.report().unattributable_drops,
            0,
            "no attribution was given, so none failed to be placed"
        );

        // An attribution naming an entity that never becomes a node is the
        // other failure: it is deferred, then counted at freeze.
        b.note_drop(
            &[Attribution {
                entity: EntityId(99),
                severed: Severed::Inbound,
            }],
            "names an entity no edge ever named",
        );
        assert_eq!(
            b.drops_without_attribution(),
            1,
            "this drop named something, so it is not counted here"
        );
        let g = b.freeze(Fidelity::unqualified());
        assert_eq!(
            g.report().unattributable_drops,
            1,
            "and it is counted there instead"
        );
    }
}
