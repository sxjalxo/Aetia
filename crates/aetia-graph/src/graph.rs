use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::OnceLock;

use aetia_model::{EdgeId, EdgeKind, EntityId, IngestReport, NodeId, NodeKind, Timestamp};

use crate::builder::{SEVERED_IN, SEVERED_OUT};
use crate::snapshot::format::{HostEntry, NameEntry, SectionId, SnapshotError};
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
    pub(crate) node_host: Vec<u32>,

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
    pub(crate) host_rows: Vec<HostEntry>,
    pub(crate) name_rows: Vec<NameEntry>,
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
    /// The section an accessor was reading when it first met a value no sound
    /// snapshot holds; 0, which is no section's id, until one does. Set by
    /// `note_inconsistent`, reported by `check_reads`.
    pub(crate) inconsistent: AtomicU16,
    /// Set by a `verify_all` that checked every section and found each sound.
    pub(crate) verified: AtomicBool,
    /// Whether `EdgeOffsetStart` never decreases, settled on the first
    /// `source_offsets` call. See `offset_starts_ascend`.
    pub(crate) offset_starts_ascend: OnceLock<bool>,
    /// Whether the rows of file names are in order, settled on the first use.
    pub(crate) names_in_order: OnceLock<bool>,
    /// Whether each key index is in the order its binary search needs, settled
    /// on that index's first lookup. In the order of `KeyIndex`.
    pub(crate) keys_in_order: [OnceLock<bool>; 3],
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
col!(node_host_col, u32s, u32, NodeHost, node_host);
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
    pub(crate) fn host_rows(&self) -> &[HostEntry] {
        match &self.store {
            Store::Owned(c) => &c.host_rows,
            Store::Mapped(_) => bytemuck::cast_slice(self.raw(SectionId::Host)),
        }
    }

    /// Every name of every file that had several, or none if the rows are out
    /// of order: a search in them would then give one file another's names.
    pub(crate) fn name_rows(&self) -> &[NameEntry] {
        let rows = match &self.store {
            Store::Owned(c) => &c.name_rows,
            Store::Mapped(_) => bytemuck::cast_slice(self.raw(SectionId::FileName)),
        };
        let in_order = || rows.is_sorted_by_key(|r| (r.node, r.ts));
        if !*self.names_in_order.get_or_init(in_order) {
            self.note_inconsistent(SectionId::FileName);
            return &[];
        }
        rows
    }

    /// How many files had more than one name, and how many names those had
    /// besides their first.
    pub fn file_name_counts(&self) -> (u64, u64) {
        let rows = self.name_rows();
        let files = rows.chunk_by(|a, b| a.node == b.node).count();
        (files as u64, (rows.len() - files) as u64)
    }
}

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

    /// Whether every value read from this graph so far was one a sound
    /// snapshot can hold.
    ///
    /// `open` hashes no section body, so a rotted or crafted value is first met
    /// by the accessor that reads it. That accessor fails closed -- it drops
    /// the entry rather than following it -- which keeps a query from
    /// panicking and also makes its answer short without saying so. A caller
    /// about to present an answer asks here first, and must not present it on
    /// an error.
    ///
    /// `Ok` is not a checksum: a rotted value that is still a legal one (another
    /// node's id, a different pid) cannot be told from a sound one here. Only
    /// `verify_all` finds those.
    pub fn check_reads(&self) -> Result<(), SnapshotError> {
        match self.inconsistent.load(Ordering::Relaxed) {
            0 => Ok(()),
            id => Err(SnapshotError::Inconsistent { id }),
        }
    }

    /// Whether `verify_all` has checked every section checksum of this snapshot
    /// and found each one sound.
    ///
    /// `false` means nothing was checked, never that a check failed: a caller
    /// learns that from `verify_all` itself. It is `false` for a graph that was
    /// built rather than opened, whose `verify_all` has nothing to check.
    pub fn verified(&self) -> bool {
        self.verified.load(Ordering::Relaxed)
    }

    /// Record that an accessor failed closed. The first one is kept: later ones
    /// are often its consequences.
    fn note_inconsistent(&self, id: SectionId) {
        let _ =
            self.inconsistent
                .compare_exchange(0, id as u16, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// `node`, for an id or a kind that came out of the snapshot rather than
    /// from a traversal: `None`, and noted for `check_reads`, when the kind is
    /// not one this version knows. `None` without a note when `id` is simply
    /// out of range, which is the caller's mistake and says nothing about the
    /// file.
    pub fn try_node(&self, id: NodeId) -> Option<NodeView<'_>> {
        let kind = *self.node_kind_col().get(id.0 as usize)?;
        if NodeKind::from_u8(kind).is_none() {
            self.note_inconsistent(SectionId::NodeKind);
            return None;
        }
        Some(self.node(id))
    }

    /// Whether a node id STORED in `section` can be followed. Out of range is
    /// corruption here, unlike in `try_node`: the file supplied the id.
    fn admits_stored_node(&self, id: u32, section: SectionId) -> bool {
        if id as usize >= self.node_kind_col().len() {
            self.note_inconsistent(section);
            return false;
        }
        self.try_node(NodeId(id)).is_some()
    }

    /// The test every adjacency entry filed under `owner` passes before it is
    /// followed: the edge exists, it really does have `owner` on the side it is
    /// filed under, its other end is a readable node, and its kind is known.
    ///
    /// Deliberately NOT whether the edge's kind permits its endpoints' kinds. A
    /// sound graph can hold one that does not: an entity id reused under a
    /// second kind keeps the first (`kind_collisions` counts them), and edges
    /// recorded under the second are still its edges.
    ///
    /// Built once per node rather than per edge: each column accessor of a
    /// mapped graph is a hash lookup, and taking four of them per edge cost a
    /// 104,110-edge closure 65% of its traversal time.
    fn edge_admission(&self, owner: NodeId, dir: Side) -> impl Fn(u32) -> bool + '_ {
        let (src, dst) = (self.edge_src_col(), self.edge_dst_col());
        let (edge_kind, node_kind) = (self.edge_kind_col(), self.node_kind_col());
        let (adjacency, near, near_col, far, far_col) = match dir {
            Side::Out => (
                SectionId::OutEdges,
                SectionId::EdgeSrc,
                src,
                SectionId::EdgeDst,
                dst,
            ),
            Side::In => (
                SectionId::InEdges,
                SectionId::EdgeDst,
                dst,
                SectionId::EdgeSrc,
                src,
            ),
        };
        move |e| {
            let i = e as usize;
            let fault = match (near_col.get(i), far_col.get(i), edge_kind.get(i)) {
                (Some(&n), Some(&f), Some(&k)) => {
                    if n != owner.0 {
                        near
                    } else if EdgeKind::from_u8(k).is_none() {
                        SectionId::EdgeKind
                    } else {
                        match node_kind.get(f as usize) {
                            None => far,
                            Some(&k) if NodeKind::from_u8(k).is_none() => SectionId::NodeKind,
                            Some(_) => return true,
                        }
                    }
                }
                _ => adjacency,
            };
            self.note_inconsistent(fault);
            false
        }
    }

    /// Crate-private: `StringId` is a physical offset into the string blob,
    /// and the mapped layout is never public.
    pub(crate) fn string(&self, id: StringId) -> Option<&str> {
        let offsets = self.string_offsets_col();
        let i = id.0 as usize;
        if id.is_none() {
            return None;
        }
        if i + 1 >= offsets.len() {
            self.note_inconsistent(SectionId::StringOffsets);
            return None;
        }
        // `get` rather than an index: a corrupt blob can leave these offsets
        // out of range or off a char boundary, and open does not hash bodies,
        // so this is reachable by ordinary corruption. Fail closed.
        let (start, end) = (offsets[i] as usize, offsets[i + 1] as usize);
        let text = self.text().get(start..end);
        if text.is_none() {
            self.note_inconsistent(SectionId::StringOffsets);
        }
        text
    }

    /// One node's CSR slice, read defensively.
    ///
    /// `open` validates the sizes a snapshot *declares*; it deliberately does
    /// not hash section bodies, so the *values* inside an offsets array are
    /// only as trustworthy as the medium. An empty slice is the fail-closed
    /// answer if one of them rotted, and it is noted for `check_reads`, because
    /// a node that silently lost its edges reads as a genuine root. An `n` out
    /// of range is the caller's mistake and is not noted: `open` pins the
    /// offsets array to the node count.
    ///
    /// Every slice is empty once anything has been noted. The answer is refused
    /// by then, so there is nothing left to be short of, and going on is what
    /// makes a crafted file expensive: offsets that give every node the whole
    /// array cost nodes x edges to walk, all of it rejected entry by entry.
    /// Ranges that overlap always reach that note, because an edge has one
    /// owner per side.
    fn csr_slice<'a>(
        &self,
        offsets: &[u32],
        edges: &'a [u32],
        n: NodeId,
        section: SectionId,
    ) -> &'a [u32] {
        if self.inconsistent.load(Ordering::Relaxed) != 0 {
            return &[];
        }
        let i = n.0 as usize;
        let (Some(&a), Some(&b)) = (offsets.get(i), offsets.get(i + 1)) else {
            return &[];
        };
        let (a, b) = (a as usize, b as usize);
        if a > b || b > edges.len() {
            self.note_inconsistent(section);
            return &[];
        }
        &edges[a..b]
    }

    /// Whether each edge's run of source offsets is its own.
    ///
    /// The runs partition one array, so the starts never decrease. Two runs that
    /// are each in range can still overlap, and nothing about either one shows
    /// it: a 1.2 MB file built that way was answered with 579 MB, every edge
    /// citing thousands of records that belong to others. Adjacency needs no
    /// such check, because an entry there names its owner and an offset does
    /// not.
    ///
    /// Linear in the edges, once, and only for a caller that reads evidence:
    /// `open` and `inspect` do not pay it.
    fn offset_starts_ascend(&self) -> bool {
        *self
            .offset_starts_ascend
            .get_or_init(|| self.edge_offset_start_col().is_sorted())
    }

    fn out_slice(&self, n: NodeId) -> &[u32] {
        self.csr_slice(
            self.out_offsets_col(),
            self.out_edges_col(),
            n,
            SectionId::OutOffsets,
        )
    }

    fn in_slice(&self, n: NodeId) -> &[u32] {
        self.csr_slice(
            self.in_offsets_col(),
            self.in_edges_col(),
            n,
            SectionId::InOffsets,
        )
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
        // on the open path. An entry that cannot be followed is dropped, and
        // noted so that `check_reads` can refuse the answer it is missing from.
        //
        // `is_none_or`, so an entry that cannot be followed counts as INSIDE
        // the bound and is examined rather than cut away with everything
        // behind it. Rot moves no entry: adjacency is ordered by the
        // timestamps a sound file wrote, so one that would have been admitted
        // still sits in the admitted prefix, where `admits` meets it and notes
        // it. Read as past the bound instead, it took the rest of the slice
        // with it and said nothing, and a backward query then called its
        // target a root -- the whole ancestry gone, `complete: true`.
        let end =
            slice.partition_point(|&e| ts.get(e as usize).is_none_or(|&t| t <= at_or_before.0));
        let admits = self.edge_admission(id, Side::In);
        slice[..end]
            .iter()
            .filter(move |&&e| admits(e))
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
        let admits = self.edge_admission(id, Side::Out);
        slice[start..]
            .iter()
            .filter(move |&&e| admits(e))
            .map(|&e| self.edge(EdgeId(e)))
    }

    fn opt_u32(v: u32) -> Option<u32> {
        (v != NONE_U32).then_some(v)
    }

    /// Ports are stored in `u32` columns so that absence has a sentinel. A
    /// value past `u16` was never written, and truncating it would report a
    /// port nobody recorded.
    fn opt_port(&self, v: u32, section: SectionId) -> Option<u16> {
        let port = u16::try_from(Self::opt_u32(v)?).ok();
        if port.is_none() {
            self.note_inconsistent(section);
        }
        port
    }

    /// A lookup's range of an index's node array, empty and noted if it holds
    /// an id that cannot be followed.
    fn index_hits<'a>(&self, nodes: Option<&'a [u32]>, section: SectionId) -> &'a [NodeId] {
        // `open` pins the two arrays to the same length, so the range is in
        // bounds unless the KEYS rotted out of order, which can invert it.
        let Some(nodes) = nodes else {
            self.note_inconsistent(section);
            return &[];
        };
        if !nodes.iter().all(|&n| self.admits_stored_node(n, section)) {
            return &[];
        }
        bytemuck::cast_slice(nodes)
    }

    /// Every node a person means by this path, ascending. A Windows path is
    /// one file in any case, and each node keeps the spelling its log gave
    /// first, so those are compared one by one. Any other is looked up as it
    /// stands.
    pub fn nodes_at_path(&self, path: &str) -> Vec<NodeId> {
        if !is_windows_path(path) {
            return self.nodes_by_path(path).to_vec();
        }
        let nodes = self.path_index_node_col();
        let mut hits = Vec::new();
        for (i, &sid) in self.path_index_key_col().iter().enumerate() {
            let text = self.string(StringId(sid)).unwrap_or_default();
            if text.eq_ignore_ascii_case(path) {
                hits.extend(self.index_hits(nodes.get(i..=i), SectionId::PathIndexNode));
            }
        }
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    /// Whether a key index is in the order its lookup's binary search needs.
    ///
    /// A search over keys out of order does not fail: it walks the wrong way
    /// and reports that no node carries the path, pid or entity it was given.
    /// For a provenance substrate that is the worst answer of all, and it was
    /// given with nothing said, so each index is checked the way `name_rows`
    /// has always checked the rows of file names.
    ///
    /// Linear in the index, once per process, and only for a process that looks
    /// something up: `open` and `inspect` do not pay it. The path index pays
    /// for a string lookup per key besides, which is what `nodes_at_path`
    /// already pays on every Windows path.
    fn keys_in_order(&self, which: KeyIndex, sorted: impl FnOnce() -> bool) -> bool {
        if *self.keys_in_order[which as usize].get_or_init(sorted) {
            return true;
        }
        self.note_inconsistent(which.section());
        false
    }

    /// Every node that carried this filesystem path, spelled so, at any time.
    /// A path may map to several nodes: node identity is the source's object
    /// id, and a re-created path gets a new one.
    pub fn nodes_by_path(&self, path: &str) -> &[NodeId] {
        let keys = self.path_index_key_col();
        let text = |sid: u32| self.string(StringId(sid)).unwrap_or_default();
        if !self.keys_in_order(KeyIndex::Path, || {
            keys.is_sorted_by(|&a, &b| text(a) <= text(b))
        }) {
            return &[];
        }
        let start = keys.partition_point(|&sid| text(sid) < path);
        let end = keys.partition_point(|&sid| text(sid) <= path);
        self.index_hits(
            self.path_index_node_col().get(start..end),
            SectionId::PathIndexNode,
        )
    }

    pub fn nodes_by_pid(&self, pid: u32) -> &[NodeId] {
        let keys = self.pid_index_key_col();
        if !self.keys_in_order(KeyIndex::Pid, || keys.is_sorted()) {
            return &[];
        }
        let start = keys.partition_point(|&p| p < pid);
        let end = keys.partition_point(|&p| p <= pid);
        self.index_hits(
            self.pid_index_node_col().get(start..end),
            SectionId::PidIndexNode,
        )
    }

    pub fn node_by_entity(&self, id: EntityId) -> Option<NodeId> {
        let keys = self.entity_index_key_col();
        if !self.keys_in_order(KeyIndex::Entity, || keys.is_sorted()) {
            return None;
        }
        let i = keys.partition_point(|&e| e < id.0);
        if keys.get(i) != Some(&id.0) {
            return None;
        }
        let node = *self.entity_index_node_col().get(i)?;
        self.admits_stored_node(node, SectionId::EntityIndexNode)
            .then_some(NodeId(node))
    }
}

/// The three indexes a lookup binary-searches, and the slot each keeps its
/// settled order in.
#[derive(Clone, Copy)]
enum KeyIndex {
    Path = 0,
    Pid = 1,
    Entity = 2,
}

impl KeyIndex {
    /// The section a lookup reports, which is the one holding the keys: the
    /// node array beside it may be sound.
    fn section(self) -> SectionId {
        match self {
            KeyIndex::Path => SectionId::PathIndexKey,
            KeyIndex::Pid => SectionId::PidIndexKey,
            KeyIndex::Entity => SectionId::EntityIndexKey,
        }
    }
}

/// Whether `path` starts as Windows paths do: with a drive, as in `C:\`, or with
/// a backslash, as a share and `\Device\` do.
fn is_windows_path(path: &str) -> bool {
    matches!(path.as_bytes(), [b'\\', ..] | [b'a'..=b'z' | b'A'..=b'Z', b':', b'\\', ..])
}

/// What the spellings that [`Graph::nodes_at_path`] takes for one path share.
/// Only ASCII letters are folded, as in the identity of a Windows file.
pub fn path_key(path: &str) -> String {
    match is_windows_path(path) {
        true => path.to_ascii_lowercase(),
        false => path.to_string(),
    }
}

/// Whether two names are spellings of one path.
pub(crate) fn same_path(a: &str, b: &str) -> bool {
    a == b || is_windows_path(a) && a.eq_ignore_ascii_case(b)
}

/// A name a file had, and the first time it was seen under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileName<'g> {
    pub path: &'g str,
    pub ts: Timestamp,
}

/// Which adjacency an edge entry was read from.
#[derive(Clone, Copy)]
enum Side {
    In,
    Out,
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

    /// Panics on a kind this version does not know, which `open` does not look
    /// for. Unreachable for a node that came from `incoming`, `outgoing`, a
    /// lookup or `try_node`: each refuses such a node first.
    pub fn kind(&self) -> NodeKind {
        NodeKind::from_u8(self.graph.node_kind_col()[self.i()])
            .expect("a node reached without try_node has an unknown kind")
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
        self.graph.opt_port(
            self.graph.node_local_port_col()[self.i()],
            SectionId::NodeLocalPort,
        )
    }

    pub fn remote_port(&self) -> Option<u16> {
        self.graph.opt_port(
            self.graph.node_remote_port_col()[self.i()],
            SectionId::NodeRemotePort,
        )
    }

    /// The first name the log gave, for a file that had several.
    pub fn path(&self) -> Option<&'g str> {
        self.s(self.graph.node_path_col())
    }

    /// Every name of a file that had several, by the time each was first seen.
    /// Empty for any other node: the one name of a file is its `path`.
    pub fn names(&self) -> Vec<FileName<'g>> {
        let rows = self.graph.name_rows();
        let start = rows.partition_point(|r| r.node < self.id.0);
        let own = rows[start..].iter().take_while(|r| r.node == self.id.0);
        own.filter_map(|r| {
            let path = self.graph.string(StringId(r.name))?;
            let ts = Timestamp(r.ts);
            Some(FileName { path, ts })
        })
        .collect()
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

    /// The machine this entity was recorded on. `None` when the log does not say.
    ///
    /// Also `None`, noted for `check_reads`, for a name the report does not
    /// list: `--host` goes by that list and would pass the node over.
    pub fn host(&self) -> Option<&'g str> {
        let name = self.s(self.graph.node_host_col())?;
        // By bytes, as `open` requires and `freeze` produces.
        let hosts = &self.graph.report().hosts;
        if hosts
            .binary_search_by(|h| h.name.as_str().cmp(name))
            .is_err()
        {
            self.graph.note_inconsistent(SectionId::NodeHost);
            return None;
        }
        Some(name)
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

    /// Panics on a kind this version does not know, as `NodeView::kind` does.
    /// Unreachable for an edge that came from `incoming` or `outgoing`.
    pub fn kind(&self) -> EdgeKind {
        EdgeKind::from_u8(self.graph.edge_kind_col()[self.i()])
            .expect("an edge reached without a traversal has an unknown kind")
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
    /// interior entry can rot with every declared size intact. If the starts do
    /// not ascend, no edge's run can be trusted to be its own: every edge
    /// yields an empty slice, noted for `check_reads`.
    pub fn source_offsets(&self) -> &[u64] {
        let start = self.graph.edge_offset_start_col();
        let (Some(&a), Some(&b)) = (start.get(self.i()), start.get(self.i() + 1)) else {
            return &[];
        };
        let offs = self.graph.edge_offset_col();
        match offs.get(a as usize..b as usize) {
            Some(run) if self.graph.offset_starts_ascend() => run,
            _ => {
                self.graph.note_inconsistent(SectionId::EdgeOffsetStart);
                &[]
            }
        }
    }
}
