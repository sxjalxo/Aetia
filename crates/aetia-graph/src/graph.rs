use std::collections::HashMap;

use aetia_model::{EdgeId, EdgeKind, EntityId, IngestReport, NodeId, NodeKind, Timestamp};

use crate::builder::{SEVERED_IN, SEVERED_OUT};
use crate::snapshot::format::SectionId;
use crate::StringId;

/// The absent-value sentinel for the `u32` node attribute columns: pid,
/// ppid, uid and the two ports. A column holds one every time the source
/// did not supply the attribute.
///
/// It collides with a real value, and the collision is reachable. 4294967295
/// is `u32::MAX` and is also the number Linux uses for an unset login uid, so
/// a uid stored here as that value reads back as `None`, indistinguishable
/// from an attribute the source never gave.
///
/// The three adapters meet it and none loses anything that matters. auditd
/// never stores it: `aetia_auditd::identity::AUID_UNSET` is the same number
/// and `map_user` returns a gap rather than a node when an `auid` equals it.
/// CADETS parses `Principal.userId` without a guard, so the value does reach
/// this column and does come back as `None` — which is the defensible
/// reading, since the number means "unset" wherever it appears. What is NOT
/// defensible is a source that uses it as a genuine uid: that attribute
/// would be dropped here with no counter, which `docs/limitations.md` records
/// alongside the other uncounted attribute losses. Sysmon never reaches this
/// column at all: it carries a principal as the `User` string Sysmon writes
/// (`CORP\alice`), stored in `username`, and sets no numeric `uid` anywhere.
///
/// Any new adapter reading uids has to make the same decision, which is why
/// this is written at the sentinel rather than only at the adapters.
pub(crate) const NONE_U32: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub nodes: u64,
    pub edges: u64,
}

/// Owned columnar storage produced by `freeze()`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Columns {
    pub(crate) node_kind: Vec<u8>,
    pub(crate) node_severed: Vec<u8>,
    pub(crate) severed_node: Vec<u32>,
    pub(crate) severed_reason: Vec<u32>,
    pub(crate) node_first_ts: Vec<i64>,
    pub(crate) node_last_ts: Vec<i64>,
    pub(crate) node_entity: Vec<u128>,
    pub(crate) node_pid: Vec<u32>,
    pub(crate) node_ppid: Vec<u32>,
    pub(crate) node_uid: Vec<u32>,
    pub(crate) node_gid: Vec<u32>,
    pub(crate) node_local_port: Vec<u32>,
    pub(crate) node_remote_port: Vec<u32>,
    pub(crate) node_path: Vec<u32>,
    pub(crate) node_cmdline: Vec<u32>,
    pub(crate) node_exe: Vec<u32>,
    pub(crate) node_username: Vec<u32>,
    pub(crate) node_local_addr: Vec<u32>,
    pub(crate) node_remote_addr: Vec<u32>,

    pub(crate) edge_src: Vec<u32>,
    pub(crate) edge_dst: Vec<u32>,
    pub(crate) edge_kind: Vec<u8>,
    pub(crate) edge_ts: Vec<i64>,
    pub(crate) edge_offset: Vec<u64>,
    /// Start index into `edge_offset` for each edge, with a trailing total so
    /// edge `i` owns `edge_offset[edge_offset_start[i] .. edge_offset_start[i + 1]]`.
    /// The same shape the adjacency uses. An undeduplicated build fills it
    /// `[0, 1, 2, ..., edges]`, so there is one on-disk layout, not two.
    pub(crate) edge_offset_start: Vec<u32>,

    pub(crate) out_offsets: Vec<u32>,
    pub(crate) out_edges: Vec<u32>,
    pub(crate) in_offsets: Vec<u32>,
    pub(crate) in_edges: Vec<u32>,

    pub(crate) string_blob: String,
    pub(crate) string_offsets: Vec<u32>,

    pub(crate) path_index_key: Vec<u32>,
    pub(crate) path_index_node: Vec<u32>,
    pub(crate) pid_index_key: Vec<u32>,
    pub(crate) pid_index_node: Vec<u32>,
    pub(crate) entity_index_key: Vec<u128>,
    pub(crate) entity_index_node: Vec<u32>,
}

/// A snapshot mapped into the address space, plus its parsed section table.
#[derive(Debug)]
pub(crate) struct Mapped {
    pub(crate) mmap: memmap2::Mmap,
    /// Number of entries in the section table. Not the same as
    /// `sections.len()`, which dedupes by id.
    pub(crate) section_count: usize,
    /// section id -> (offset, len)
    pub(crate) sections: HashMap<u16, (usize, usize)>,
}

/// Where a graph's columns physically live. Every accessor reads through this,
/// so a freshly built graph and a mapped snapshot behave identically.
#[derive(Debug)]
pub(crate) enum Store {
    Owned(Box<Columns>),
    Mapped(Box<Mapped>),
}

/// Immutable provenance graph.
///
/// The physical layout is private. Consumers ask for meaningful operations;
/// they never receive offset arrays or raw bytes.
#[derive(Debug)]
pub struct Graph {
    pub(crate) store: Store,
    pub(crate) report: IngestReport,
}

impl Graph {
    pub(crate) fn raw(&self, id: SectionId) -> &[u8] {
        match &self.store {
            Store::Owned(_) => unreachable!("raw section access is mapped-only"),
            Store::Mapped(m) => {
                let (off, len) = m.sections[&(id as u16)];
                &m.mmap[off..off + len]
            }
        }
    }

    pub(crate) fn u8s(&self, id: SectionId, owned: fn(&Columns) -> &[u8]) -> &[u8] {
        match &self.store {
            Store::Owned(c) => owned(c),
            Store::Mapped(_) => self.raw(id),
        }
    }

    pub(crate) fn u32s(&self, id: SectionId, owned: fn(&Columns) -> &[u32]) -> &[u32] {
        match &self.store {
            Store::Owned(c) => owned(c),
            Store::Mapped(_) => bytemuck::cast_slice(self.raw(id)),
        }
    }

    pub(crate) fn i64s(&self, id: SectionId, owned: fn(&Columns) -> &[i64]) -> &[i64] {
        match &self.store {
            Store::Owned(c) => owned(c),
            Store::Mapped(_) => bytemuck::cast_slice(self.raw(id)),
        }
    }

    pub(crate) fn u64s(&self, id: SectionId, owned: fn(&Columns) -> &[u64]) -> &[u64] {
        match &self.store {
            Store::Owned(c) => owned(c),
            Store::Mapped(_) => bytemuck::cast_slice(self.raw(id)),
        }
    }

    pub(crate) fn u128s(&self, id: SectionId, owned: fn(&Columns) -> &[u128]) -> &[u128] {
        match &self.store {
            Store::Owned(c) => owned(c),
            Store::Mapped(_) => bytemuck::cast_slice(self.raw(id)),
        }
    }

    pub(crate) fn text(&self) -> &str {
        match &self.store {
            Store::Owned(c) => &c.string_blob,
            // SAFETY: `Store::Mapped` is constructed only by `Graph::open`,
            // which validates this section's UTF-8 once and returns
            // `CorruptSection` rather than a graph if it fails. The mapping is
            // read-only and lives as long as the graph, so the bytes cannot
            // change underneath this borrow. Any future constructor of
            // `Store::Mapped` must uphold that same validation.
            //
            // Checked conversion here would be correct but quadratic in
            // practice: `text()` is called per string access, including inside
            // both binary searches of `nodes_by_path`, so validating the whole
            // blob each time makes a path lookup O(blob * log n).
            Store::Mapped(_) => unsafe {
                std::str::from_utf8_unchecked(self.raw(SectionId::StringBlob))
            },
        }
    }
}

macro_rules! col {
    ($name:ident, $helper:ident, $elem:ty, $section:ident, $field:ident) => {
        impl Graph {
            pub(crate) fn $name(&self) -> &[$elem] {
                self.$helper(SectionId::$section, |c| &c.$field)
            }
        }
    };
}

col!(node_kind_col, u8s, u8, NodeKind, node_kind);
col!(node_severed_col, u8s, u8, NodeSevered, node_severed);
col!(severed_node_col, u32s, u32, SeveredNode, severed_node);
col!(severed_reason_col, u32s, u32, SeveredReason, severed_reason);
col!(node_first_ts_col, i64s, i64, NodeFirstTs, node_first_ts);
col!(node_last_ts_col, i64s, i64, NodeLastTs, node_last_ts);
col!(node_entity_col, u128s, u128, NodeEntity, node_entity);
col!(node_pid_col, u32s, u32, NodePid, node_pid);
col!(node_ppid_col, u32s, u32, NodePpid, node_ppid);
col!(node_uid_col, u32s, u32, NodeUid, node_uid);
col!(node_gid_col, u32s, u32, NodeGid, node_gid);
col!(
    node_local_port_col,
    u32s,
    u32,
    NodeLocalPort,
    node_local_port
);
col!(
    node_remote_port_col,
    u32s,
    u32,
    NodeRemotePort,
    node_remote_port
);
col!(node_path_col, u32s, u32, NodePath, node_path);
col!(node_cmdline_col, u32s, u32, NodeCmdline, node_cmdline);
col!(node_exe_col, u32s, u32, NodeExe, node_exe);
col!(node_username_col, u32s, u32, NodeUsername, node_username);
col!(
    node_local_addr_col,
    u32s,
    u32,
    NodeLocalAddr,
    node_local_addr
);
col!(
    node_remote_addr_col,
    u32s,
    u32,
    NodeRemoteAddr,
    node_remote_addr
);
col!(edge_src_col, u32s, u32, EdgeSrc, edge_src);
col!(edge_dst_col, u32s, u32, EdgeDst, edge_dst);
col!(edge_kind_col, u8s, u8, EdgeKind, edge_kind);
col!(edge_ts_col, i64s, i64, EdgeTs, edge_ts);
col!(edge_offset_col, u64s, u64, EdgeOffset, edge_offset);
col!(
    edge_offset_start_col,
    u32s,
    u32,
    EdgeOffsetStart,
    edge_offset_start
);
col!(out_offsets_col, u32s, u32, OutOffsets, out_offsets);
col!(out_edges_col, u32s, u32, OutEdges, out_edges);
col!(in_offsets_col, u32s, u32, InOffsets, in_offsets);
col!(in_edges_col, u32s, u32, InEdges, in_edges);
col!(string_offsets_col, u32s, u32, StringOffsets, string_offsets);
col!(path_index_key_col, u32s, u32, PathIndexKey, path_index_key);
col!(
    path_index_node_col,
    u32s,
    u32,
    PathIndexNode,
    path_index_node
);
col!(pid_index_key_col, u32s, u32, PidIndexKey, pid_index_key);
col!(pid_index_node_col, u32s, u32, PidIndexNode, pid_index_node);
col!(
    entity_index_key_col,
    u128s,
    u128,
    EntityIndexKey,
    entity_index_key
);
col!(
    entity_index_node_col,
    u32s,
    u32,
    EntityIndexNode,
    entity_index_node
);

impl Graph {
    /// Structural out-degree: every edge leaving this node, with no
    /// observation time involved. O(1) from the CSR offsets.
    ///
    /// This is deliberately not `outgoing(n, t).count()`: that is O(degree)
    /// and answers a different question, namely how many edges are admissible
    /// at time `t`.
    ///
    /// Goes through `csr_slice`, so an out-of-range id or a corrupt offsets
    /// array yields 0 rather than a panic or a wrapped value, matching
    /// `outgoing`.
    pub fn out_degree(&self, id: NodeId) -> u32 {
        self.out_slice(id).len() as u32
    }

    /// Structural in-degree. See `out_degree`.
    pub fn in_degree(&self, id: NodeId) -> u32 {
        self.in_slice(id).len() as u32
    }

    /// Body size in bytes of each section, keyed by section id, for a graph
    /// that was opened from a snapshot.
    ///
    /// `None` for a graph that was built in memory: it has no sections, and
    /// reporting zero would read as "measured, and empty" rather than "not
    /// applicable".
    pub fn section_bytes(&self) -> Option<std::collections::BTreeMap<u16, u64>> {
        match &self.store {
            Store::Owned(_) => None,
            Store::Mapped(m) => Some(
                m.sections
                    .iter()
                    .map(|(id, (_offset, len))| (*id, *len as u64))
                    .collect(),
            ),
        }
    }

    pub fn counts(&self) -> Counts {
        Counts {
            nodes: self.node_kind_col().len() as u64,
            edges: self.edge_kind_col().len() as u64,
        }
    }

    pub fn report(&self) -> &IngestReport {
        &self.report
    }

    pub fn node(&self, id: NodeId) -> NodeView<'_> {
        NodeView { graph: self, id }
    }

    pub fn edge(&self, id: EdgeId) -> EdgeView<'_> {
        EdgeView { graph: self, id }
    }

    /// Crate-private: `StringId` is a physical offset into the string blob,
    /// and the mapped layout is never public.
    pub(crate) fn string(&self, id: StringId) -> Option<&str> {
        let offsets = self.string_offsets_col();
        let i = id.0 as usize;
        if id.is_none() || i + 1 >= offsets.len() {
            return None;
        }
        // `get` rather than an index: a corrupt blob can leave these offsets
        // out of range or off a char boundary, and open does not hash bodies,
        // so this is reachable by ordinary corruption. Fail closed.
        let (start, end) = (offsets[i] as usize, offsets[i + 1] as usize);
        self.text().get(start..end)
    }

    /// One node's CSR slice, read defensively.
    ///
    /// `open` validates the sizes a snapshot *declares*; it deliberately does
    /// not hash section bodies, so the *values* inside an offsets array are
    /// only as trustworthy as the medium. Everything here is unreachable for a
    /// snapshot this crate wrote and did not rot, and returning an empty slice
    /// is the fail-closed answer if one of them did.
    fn csr_slice<'a>(offsets: &[u32], edges: &'a [u32], n: NodeId) -> &'a [u32] {
        let i = n.0 as usize;
        let (Some(&a), Some(&b)) = (offsets.get(i), offsets.get(i + 1)) else {
            return &[];
        };
        let (a, b) = (a as usize, b as usize);
        if a > b || b > edges.len() {
            return &[];
        }
        &edges[a..b]
    }

    fn out_slice(&self, n: NodeId) -> &[u32] {
        Self::csr_slice(self.out_offsets_col(), self.out_edges_col(), n)
    }

    fn in_slice(&self, n: NodeId) -> &[u32] {
        Self::csr_slice(self.in_offsets_col(), self.in_edges_col(), n)
    }

    /// Edges that influenced `id` at or before `at_or_before`, oldest first.
    ///
    /// The bound is a parameter of the accessor, not a filter applied
    /// afterwards: adjacency is timestamp-sorted, so this is a binary search.
    pub fn incoming(
        &self,
        id: NodeId,
        at_or_before: Timestamp,
    ) -> impl Iterator<Item = EdgeView<'_>> {
        let slice = self.in_slice(id);
        let ts = self.edge_ts_col();
        // `get` rather than an index throughout: a corrupt adjacency entry is
        // reachable by ordinary bit-rot, since section bodies are not hashed
        // on the open path. An out-of-range entry is dropped, never followed.
        let end =
            slice.partition_point(|&e| ts.get(e as usize).is_some_and(|&t| t <= at_or_before.0));
        slice[..end]
            .iter()
            .filter(move |&&e| (e as usize) < ts.len())
            .map(|&e| self.edge(EdgeId(e)))
    }

    /// Edges through which `id` influenced others at or after `at_or_after`,
    /// oldest first. Binary search, as above.
    pub fn outgoing(
        &self,
        id: NodeId,
        at_or_after: Timestamp,
    ) -> impl Iterator<Item = EdgeView<'_>> {
        let slice = self.out_slice(id);
        let ts = self.edge_ts_col();
        let start =
            slice.partition_point(|&e| ts.get(e as usize).is_some_and(|&t| t < at_or_after.0));
        slice[start..]
            .iter()
            .filter(move |&&e| (e as usize) < ts.len())
            .map(|&e| self.edge(EdgeId(e)))
    }

    fn opt_u32(v: u32) -> Option<u32> {
        (v != NONE_U32).then_some(v)
    }

    /// Every node that carried this filesystem path. A path may map to several
    /// nodes: node identity is the source's object id, and a re-created path
    /// gets a new one.
    pub fn nodes_by_path(&self, path: &str) -> &[NodeId] {
        let keys = self.path_index_key_col();
        let text = |sid: u32| self.string(StringId(sid)).unwrap_or_default();
        let start = keys.partition_point(|&sid| text(sid) < path);
        let end = keys.partition_point(|&sid| text(sid) <= path);
        // `open` pins the two arrays to the same length, so this range is in
        // bounds. Sliced through `get` anyway: a lookup answering "no match"
        // beats a panic in the middle of an investigation.
        match self.path_index_node_col().get(start..end) {
            Some(nodes) => bytemuck::cast_slice(nodes),
            None => &[],
        }
    }

    pub fn nodes_by_pid(&self, pid: u32) -> &[NodeId] {
        let keys = self.pid_index_key_col();
        let start = keys.partition_point(|&p| p < pid);
        let end = keys.partition_point(|&p| p <= pid);
        match self.pid_index_node_col().get(start..end) {
            Some(nodes) => bytemuck::cast_slice(nodes),
            None => &[],
        }
    }

    pub fn node_by_entity(&self, id: EntityId) -> Option<NodeId> {
        let keys = self.entity_index_key_col();
        let i = keys.partition_point(|&e| e < id.0);
        if keys.get(i) != Some(&id.0) {
            return None;
        }
        self.entity_index_node_col().get(i).copied().map(NodeId)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct NodeView<'g> {
    graph: &'g Graph,
    id: NodeId,
}

impl<'g> NodeView<'g> {
    fn i(&self) -> usize {
        self.id.0 as usize
    }

    fn s(&self, col: &[u32]) -> Option<&'g str> {
        self.graph.string(StringId(col[self.i()]))
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn kind(&self) -> NodeKind {
        NodeKind::from_u8(self.graph.node_kind_col()[self.i()]).expect("validated node kind")
    }

    pub fn entity(&self) -> EntityId {
        EntityId(self.graph.node_entity_col()[self.i()])
    }

    pub fn first_ts(&self) -> Timestamp {
        Timestamp(self.graph.node_first_ts_col()[self.i()])
    }

    pub fn last_ts(&self) -> Timestamp {
        Timestamp(self.graph.node_last_ts_col()[self.i()])
    }

    pub fn pid(&self) -> Option<u32> {
        Graph::opt_u32(self.graph.node_pid_col()[self.i()])
    }

    pub fn ppid(&self) -> Option<u32> {
        Graph::opt_u32(self.graph.node_ppid_col()[self.i()])
    }

    pub fn uid(&self) -> Option<u32> {
        Graph::opt_u32(self.graph.node_uid_col()[self.i()])
    }

    /// The gid a `Group` node stands for. `None` is absence; gid 0 is root
    /// and is a value like any other.
    pub fn gid(&self) -> Option<u32> {
        Graph::opt_u32(self.graph.node_gid_col()[self.i()])
    }

    pub fn local_port(&self) -> Option<u16> {
        Graph::opt_u32(self.graph.node_local_port_col()[self.i()]).map(|v| v as u16)
    }

    pub fn remote_port(&self) -> Option<u16> {
        Graph::opt_u32(self.graph.node_remote_port_col()[self.i()]).map(|v| v as u16)
    }

    pub fn path(&self) -> Option<&'g str> {
        self.s(self.graph.node_path_col())
    }

    /// This node lost an edge that would have pointed at it, so its ancestry
    /// is incomplete. A backward query that terminates here is not seeing the
    /// whole story.
    pub fn severed_inbound(&self) -> bool {
        self.graph.node_severed_col()[self.i()] & SEVERED_IN != 0
    }

    /// The mirror for descendants.
    pub fn severed_outbound(&self) -> bool {
        self.graph.node_severed_col()[self.i()] & SEVERED_OUT != 0
    }

    /// Why this node is severed, as the adapter reported it. `None` when the
    /// node is not severed. Only the first reason recorded for a node is kept;
    /// the ingest report's counts remain the complete record.
    pub fn severance_reason(&self) -> Option<&'g str> {
        let at = self
            .graph
            .severed_node_col()
            .binary_search(&(self.i() as u32))
            .ok()?;
        self.graph
            .string(StringId(self.graph.severed_reason_col()[at]))
    }

    pub fn cmdline(&self) -> Option<&'g str> {
        self.s(self.graph.node_cmdline_col())
    }

    pub fn exe_path(&self) -> Option<&'g str> {
        self.s(self.graph.node_exe_col())
    }

    pub fn username(&self) -> Option<&'g str> {
        self.s(self.graph.node_username_col())
    }

    pub fn local_addr(&self) -> Option<&'g str> {
        self.s(self.graph.node_local_addr_col())
    }

    pub fn remote_addr(&self) -> Option<&'g str> {
        self.s(self.graph.node_remote_addr_col())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EdgeView<'g> {
    graph: &'g Graph,
    id: EdgeId,
}

impl EdgeView<'_> {
    fn i(&self) -> usize {
        self.id.0 as usize
    }

    pub fn id(&self) -> EdgeId {
        self.id
    }

    pub fn src(&self) -> NodeId {
        NodeId(self.graph.edge_src_col()[self.i()])
    }

    pub fn dst(&self) -> NodeId {
        NodeId(self.graph.edge_dst_col()[self.i()])
    }

    pub fn kind(&self) -> EdgeKind {
        EdgeKind::from_u8(self.graph.edge_kind_col()[self.i()]).expect("validated edge kind")
    }

    pub fn ts(&self) -> Timestamp {
        Timestamp(self.graph.edge_ts_col()[self.i()])
    }

    /// A representative record for this edge: the first of `source_offsets()`.
    ///
    /// `None` only when `source_offsets()` failed closed on a rotted offset
    /// index, since every edge a sound snapshot holds carries at least one
    /// record. Deliberately NOT an `unwrap_or` of any value: a record ordinal
    /// is the evidence this crate exists to carry, and inventing one -- 0 or
    /// `u64::MAX` alike -- would point an operator at a record that did not
    /// produce this edge. A caller that cannot show the absence should say so
    /// rather than substitute.
    pub fn source_offset(&self) -> Option<u64> {
        self.source_offsets().first().copied()
    }

    /// Every record that produced this edge. Length one when the snapshot
    /// was built plainly (`--no-dedupe` on the command line, or `dedupe: false`
    /// for a library caller) and otherwise the offsets of all the identical
    /// edges this one stands for. Section 4 requires the whole
    /// list: an edge that named one of forty would break the evidence chain
    /// at the surface where it is actually consumed.
    ///
    /// Read defensively, for the reason `csr_slice` spells out: `open` checks
    /// only the LAST start entry against the flat array's element count, so an
    /// interior entry can rot with every declared size intact. Unreachable for
    /// a snapshot this crate wrote and did not rot; an empty slice is the
    /// fail-closed answer if one did.
    pub fn source_offsets(&self) -> &[u64] {
        let start = self.graph.edge_offset_start_col();
        let (Some(&a), Some(&b)) = (start.get(self.i()), start.get(self.i() + 1)) else {
            return &[];
        };
        let (a, b) = (a as usize, b as usize);
        let offs = self.graph.edge_offset_col();
        if a > b || b > offs.len() {
            return &[];
        }
        &offs[a..b]
    }
}
