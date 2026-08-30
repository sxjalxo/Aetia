use aetia_model::{EdgeId, EdgeKind, EntityId, IngestReport, NodeId, NodeKind, Timestamp};

use crate::StringId;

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
    pub(crate) node_first_ts: Vec<i64>,
    pub(crate) node_last_ts: Vec<i64>,
    pub(crate) node_entity: Vec<u128>,
    pub(crate) node_pid: Vec<u32>,
    pub(crate) node_ppid: Vec<u32>,
    pub(crate) node_uid: Vec<u32>,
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

/// Immutable provenance graph.
///
/// The physical layout is private. Consumers ask for meaningful operations;
/// they never receive offset arrays or raw bytes.
#[derive(Debug)]
pub struct Graph {
    pub(crate) cols: Columns,
    pub(crate) report: IngestReport,
}

impl Graph {
    pub fn counts(&self) -> Counts {
        Counts {
            nodes: self.cols.node_kind.len() as u64,
            edges: self.cols.edge_kind.len() as u64,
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

    pub fn string(&self, id: StringId) -> Option<&str> {
        let i = id.0 as usize;
        if id.is_none() || i + 1 >= self.cols.string_offsets.len() {
            return None;
        }
        let start = self.cols.string_offsets[i] as usize;
        let end = self.cols.string_offsets[i + 1] as usize;
        Some(&self.cols.string_blob[start..end])
    }

    fn out_slice(&self, n: NodeId) -> &[u32] {
        let i = n.0 as usize;
        let (a, b) = (self.cols.out_offsets[i] as usize, self.cols.out_offsets[i + 1] as usize);
        &self.cols.out_edges[a..b]
    }

    fn in_slice(&self, n: NodeId) -> &[u32] {
        let i = n.0 as usize;
        let (a, b) = (self.cols.in_offsets[i] as usize, self.cols.in_offsets[i + 1] as usize);
        &self.cols.in_edges[a..b]
    }

    /// Edges that influenced `id` at or before `at_or_before`, oldest first.
    ///
    /// The bound is a parameter of the accessor, not a filter applied
    /// afterwards: adjacency is timestamp-sorted, so this is a binary search.
    pub fn incoming(&self, id: NodeId, at_or_before: Timestamp) -> impl Iterator<Item = EdgeView<'_>> {
        let slice = self.in_slice(id);
        let end = slice.partition_point(|&e| self.cols.edge_ts[e as usize] <= at_or_before.0);
        slice[..end].iter().map(|&e| self.edge(EdgeId(e)))
    }

    /// Edges through which `id` influenced others at or after `at_or_after`,
    /// oldest first. Binary search, as above.
    pub fn outgoing(&self, id: NodeId, at_or_after: Timestamp) -> impl Iterator<Item = EdgeView<'_>> {
        let slice = self.out_slice(id);
        let start = slice.partition_point(|&e| self.cols.edge_ts[e as usize] < at_or_after.0);
        slice[start..].iter().map(|&e| self.edge(EdgeId(e)))
    }

    fn opt_u32(v: u32) -> Option<u32> {
        (v != NONE_U32).then_some(v)
    }

    /// Every node that carried this filesystem path. A path may map to several
    /// nodes: node identity is the source's object id, and a re-created path
    /// gets a new one.
    pub fn nodes_by_path(&self, path: &str) -> &[NodeId] {
        let keys = &self.cols.path_index_key;
        let start = keys.partition_point(|&sid| crate::index::string_at(&self.cols, sid) < path);
        let end = keys.partition_point(|&sid| crate::index::string_at(&self.cols, sid) <= path);
        bytemuck::cast_slice(&self.cols.path_index_node[start..end])
    }

    pub fn nodes_by_pid(&self, pid: u32) -> &[NodeId] {
        let keys = &self.cols.pid_index_key;
        let start = keys.partition_point(|&p| p < pid);
        let end = keys.partition_point(|&p| p <= pid);
        bytemuck::cast_slice(&self.cols.pid_index_node[start..end])
    }

    pub fn node_by_entity(&self, id: EntityId) -> Option<NodeId> {
        let keys = &self.cols.entity_index_key;
        let i = keys.partition_point(|&e| e < id.0);
        (keys.get(i) == Some(&id.0)).then(|| NodeId(self.cols.entity_index_node[i]))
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
        NodeKind::from_u8(self.graph.cols.node_kind[self.i()]).expect("validated node kind")
    }

    pub fn entity(&self) -> EntityId {
        EntityId(self.graph.cols.node_entity[self.i()])
    }

    pub fn first_ts(&self) -> Timestamp {
        Timestamp(self.graph.cols.node_first_ts[self.i()])
    }

    pub fn last_ts(&self) -> Timestamp {
        Timestamp(self.graph.cols.node_last_ts[self.i()])
    }

    pub fn pid(&self) -> Option<u32> {
        Graph::opt_u32(self.graph.cols.node_pid[self.i()])
    }

    pub fn ppid(&self) -> Option<u32> {
        Graph::opt_u32(self.graph.cols.node_ppid[self.i()])
    }

    pub fn uid(&self) -> Option<u32> {
        Graph::opt_u32(self.graph.cols.node_uid[self.i()])
    }

    pub fn local_port(&self) -> Option<u16> {
        Graph::opt_u32(self.graph.cols.node_local_port[self.i()]).map(|v| v as u16)
    }

    pub fn remote_port(&self) -> Option<u16> {
        Graph::opt_u32(self.graph.cols.node_remote_port[self.i()]).map(|v| v as u16)
    }

    pub fn path(&self) -> Option<&'g str> {
        self.s(&self.graph.cols.node_path)
    }

    pub fn cmdline(&self) -> Option<&'g str> {
        self.s(&self.graph.cols.node_cmdline)
    }

    pub fn exe_path(&self) -> Option<&'g str> {
        self.s(&self.graph.cols.node_exe)
    }

    pub fn username(&self) -> Option<&'g str> {
        self.s(&self.graph.cols.node_username)
    }

    pub fn local_addr(&self) -> Option<&'g str> {
        self.s(&self.graph.cols.node_local_addr)
    }

    pub fn remote_addr(&self) -> Option<&'g str> {
        self.s(&self.graph.cols.node_remote_addr)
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
        NodeId(self.graph.cols.edge_src[self.i()])
    }

    pub fn dst(&self) -> NodeId {
        NodeId(self.graph.cols.edge_dst[self.i()])
    }

    pub fn kind(&self) -> EdgeKind {
        EdgeKind::from_u8(self.graph.cols.edge_kind[self.i()]).expect("validated edge kind")
    }

    pub fn ts(&self) -> Timestamp {
        Timestamp(self.graph.cols.edge_ts[self.i()])
    }

    pub fn source_offset(&self) -> u64 {
        self.graph.cols.edge_offset[self.i()]
    }
}
