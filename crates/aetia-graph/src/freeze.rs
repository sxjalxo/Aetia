use aetia_model::{Fidelity, HostRecord, IngestReport};

use crate::builder::{BuilderEdge, GraphBuilder, SEVERED_IN, SEVERED_OUT};
use crate::graph::{Columns, Graph, Store, NONE_U32};
use crate::snapshot::format::{HostEntry, NameEntry};
use crate::StringInterner;

/// Deterministic ordering of edge indices. The trailing index makes the key
/// total, so `sort_unstable_by_key` cannot reorder otherwise-equal edges
/// differently between runs.
fn permutation(edges: &[BuilderEdge], by_source: bool) -> Vec<u32> {
    let mut perm: Vec<u32> = (0..edges.len() as u32).collect();
    perm.sort_unstable_by_key(|&i| {
        let e = &edges[i as usize];
        let (primary, secondary) = if by_source {
            (e.src.0, e.dst.0)
        } else {
            (e.dst.0, e.src.0)
        };
        (primary, e.ts.0, secondary, e.kind as u8, i)
    });
    perm
}

/// Counting-sort offsets: `offsets[n]..offsets[n + 1]` bounds node `n`'s slice.
fn offsets_from(edges: &[BuilderEdge], node_count: usize, by_source: bool) -> Vec<u32> {
    // Format ceiling: the offsets are u32, so both the per-node counting pass
    // below and the prefix sum that follows it wrap silently past 4.29G edges,
    // producing adjacency slices that overlap rather than partition.
    debug_assert!(
        edges.len() <= u32::MAX as usize,
        "edge count exceeds the u32 CSR offset ceiling ({})",
        edges.len()
    );
    let mut offsets = vec![0u32; node_count + 1];
    for e in edges {
        let n = if by_source { e.src.0 } else { e.dst.0 } as usize;
        offsets[n + 1] += 1;
    }
    for i in 0..node_count {
        offsets[i + 1] += offsets[i];
    }
    offsets
}

impl GraphBuilder {
    /// One-way transition from construction to query representation. After
    /// this returns, every identifier, index, and adjacency list is stable.
    pub fn freeze(mut self, fidelity: Fidelity) -> Graph {
        self.set_fidelity(fidelity);
        self.resolve_deferred();
        let GraphBuilder { nodes, edges, .. } = &self;
        let node_count = nodes.len();

        let mut strings = StringInterner::default();
        // Interned first, in a fixed order, so the report block can reference
        // them by id and the blob stays deterministic.
        strings.intern(&self.report().source_name);
        strings.intern(&self.report().adapter_version);
        // Then the input names, in the order given, for the manifest section.
        for input in &self.report().inputs {
            strings.intern(&input.name);
        }
        // And the discarded value of each sampled attribute conflict, in
        // sample order, for the AttrConflict section.
        for s in &self.report().attr_conflict_samples {
            strings.intern(&s.discarded);
        }
        let mut cols = Columns::default();

        // Counted here, where the nodes are walked anyway, so `inspect` can
        // report how much was lost without scanning the severance column.
        let mut severance = (0u64, 0u64, 0u64);
        // By name, so the rows come out sorted: the string id and the count.
        let mut hosts: std::collections::BTreeMap<&str, (u32, u64)> = Default::default();
        for n in nodes {
            severance.0 += u64::from(n.severed != 0);
            severance.1 += u64::from(n.severed & SEVERED_IN != 0);
            severance.2 += u64::from(n.severed & SEVERED_OUT != 0);
            cols.node_kind.push(n.kind as u8);
            cols.node_severed.push(n.severed);
            cols.node_first_ts.push(n.first_ts.0);
            cols.node_last_ts.push(n.last_ts.0);
            cols.node_entity.push(n.entity.0);
            cols.node_pid.push(n.attrs.pid.unwrap_or(NONE_U32));
            cols.node_ppid.push(n.attrs.ppid.unwrap_or(NONE_U32));
            cols.node_uid.push(n.attrs.uid.unwrap_or(NONE_U32));
            cols.node_gid.push(n.attrs.gid.unwrap_or(NONE_U32));
            cols.node_local_port
                .push(n.attrs.local_port.map_or(NONE_U32, u32::from));
            cols.node_remote_port
                .push(n.attrs.remote_port.map_or(NONE_U32, u32::from));
            cols.node_path
                .push(strings.intern_opt(n.attrs.path.as_deref()).0);
            cols.node_cmdline
                .push(strings.intern_opt(n.attrs.cmdline.as_deref()).0);
            cols.node_exe
                .push(strings.intern_opt(n.attrs.exe_path.as_deref()).0);
            cols.node_username
                .push(strings.intern_opt(n.attrs.username.as_deref()).0);
            cols.node_local_addr
                .push(strings.intern_opt(n.attrs.local_addr.as_deref()).0);
            cols.node_remote_addr
                .push(strings.intern_opt(n.attrs.remote_addr.as_deref()).0);
            let host = n.attrs.host.as_deref();
            let id = strings.intern_opt(host).0;
            cols.node_host.push(id);
            if let Some(name) = host {
                hosts.entry(name).or_insert((id, 0)).1 += 1;
            }
        }
        cols.host_rows = hosts
            .values()
            .map(|&(name, nodes)| HostEntry {
                name,
                _pad: 0,
                nodes,
            })
            .collect();

        // Sorted by node id because it is built in node order (a node's index
        // here is its NodeId), which is what lets the accessor binary-search it.
        for (i, n) in nodes.iter().enumerate() {
            if let Some(reason) = &n.severance_reason {
                debug_assert!(cols.severed_node.last().is_none_or(|&p| p < i as u32));
                cols.severed_node.push(i as u32);
                cols.severed_reason.push(strings.intern(reason).0);
            }
        }

        // By node, and by time within one, so a file's names are one run.
        for (&node, later) in &self.later_names {
            let of = &nodes[node as usize];
            let first = of.attrs.path.iter().map(|p| (p, of.path_ts));
            let mut names: Vec<_> = first
                .chain(later.list.iter().map(|(n, ts)| (n, *ts)))
                .collect();
            names.sort_by_key(|&(_, ts)| ts);
            cols.name_rows
                .extend(names.into_iter().map(|(name, ts)| NameEntry {
                    node,
                    name: strings.intern(name).0,
                    ts: ts.0,
                }));
        }

        cols.edge_offset_start.push(0);
        // One representative per emitted row, in column order, so edge id i in
        // the columns IS index i here. The adjacency below is built from this
        // list, never from the original edges, which under dedupe no longer
        // line up with the rows.
        let mut reps: Vec<BuilderEdge> = Vec::new();
        if self.dedupe {
            // Group by the four fields the traversal actually reads. Sorting by
            // that key makes identical edges adjacent and makes the output
            // order deterministic, which byte-identical reproducibility needs.
            let mut order: Vec<u32> = (0..edges.len() as u32).collect();
            order.sort_unstable_by_key(|&i| {
                let e = &edges[i as usize];
                (e.src.0, e.dst.0, e.kind as u8, e.ts.0, e.source_offset)
            });

            let mut i = 0usize;
            while i < order.len() {
                let group_start = i;
                let e = edges[order[group_start] as usize];
                let key = (e.src.0, e.dst.0, e.kind as u8, e.ts.0);

                cols.edge_src.push(e.src.0);
                cols.edge_dst.push(e.dst.0);
                cols.edge_kind.push(e.kind as u8);
                cols.edge_ts.push(e.ts.0);
                reps.push(e);

                while i < order.len() {
                    let d = &edges[order[i] as usize];
                    if (d.src.0, d.dst.0, d.kind as u8, d.ts.0) != key {
                        break;
                    }
                    cols.edge_offset.push(d.source_offset);
                    i += 1;
                }
                // `offsets_from`'s ceiling assertion watches the edge count it
                // is handed, which under dedupe is the POST-collapse count;
                // this array is the only one whose length is the pre-collapse
                // record count instead, so it needs its own. Not a live bug:
                // the real ceiling is 2^32 source records and the in-memory
                // builder dies long before it. This guards a future refactor.
                debug_assert!(
                    cols.edge_offset.len() <= u32::MAX as usize,
                    "source record count exceeds the u32 offset-start ceiling ({})",
                    cols.edge_offset.len()
                );
                cols.edge_offset_start.push(cols.edge_offset.len() as u32);
            }
        } else {
            for e in edges {
                cols.edge_src.push(e.src.0);
                cols.edge_dst.push(e.dst.0);
                cols.edge_kind.push(e.kind as u8);
                cols.edge_ts.push(e.ts.0);
                cols.edge_offset.push(e.source_offset);
                cols.edge_offset_start.push(cols.edge_offset.len() as u32);
            }
        }

        let adjacency_edges: &[BuilderEdge] = if self.dedupe { &reps } else { edges };
        cols.out_edges = permutation(adjacency_edges, true);
        cols.out_offsets = offsets_from(adjacency_edges, node_count, true);
        cols.in_edges = permutation(adjacency_edges, false);
        cols.in_offsets = offsets_from(adjacency_edges, node_count, false);

        cols.string_blob = strings.blob().to_string();
        cols.string_offsets = if strings.is_empty() {
            vec![0]
        } else {
            strings.offsets().to_vec()
        };

        crate::index::build_indexes(&mut cols);

        // out_edges is keyed (src, ts, dst, kind, i), so duplicate (src, dst,
        // kind) triples are not adjacent in it; count_duplicates re-sorts by
        // (src, dst, kind) internally to find them.
        let mut report: IngestReport = self.report().clone();
        report.duplicate_edges = count_duplicates(edges);
        (
            report.severed_nodes,
            report.severed_inbound,
            report.severed_outbound,
        ) = severance;
        report.hosts = hosts
            .iter()
            .map(|(name, (_, nodes))| HostRecord {
                name: name.to_string(),
                nodes: *nodes,
            })
            .collect();

        Graph {
            store: Store::Owned(Box::new(cols)),
            report,
            inconsistent: Default::default(),
            verified: Default::default(),
            offset_starts_ascend: Default::default(),
            names_in_order: Default::default(),
            keys_in_order: Default::default(),
        }
    }
}

fn count_duplicates(edges: &[BuilderEdge]) -> u64 {
    let mut seen: Vec<(u32, u32, u8)> = edges
        .iter()
        .map(|e| (e.src.0, e.dst.0, e.kind as u8))
        .collect();
    seen.sort_unstable();
    let total = seen.len();
    seen.dedup();
    (total - seen.len()) as u64
}

#[cfg(test)]
mod tests {
    use crate::{GraphBuilder, PushOutcome};
    use aetia_model::Fidelity;
    use aetia_model::{EdgeId, EdgeKind, EntityId, EntityRef, Event, NodeId, NodeKind, Timestamp};

    /// p1 -Write-> f2 at t=30, then t=10, then p1 -Spawn-> p3 at t=20.
    fn sample() -> GraphBuilder {
        let mut b = GraphBuilder::new("test", "0.1.0");
        let p1 = || EntityRef::new(EntityId(1), NodeKind::Process);
        let f2 = || EntityRef::new(EntityId(2), NodeKind::File);
        let p3 = || EntityRef::new(EntityId(3), NodeKind::Process);

        assert!(matches!(
            b.push(Event {
                ts: Timestamp(30),
                kind: EdgeKind::Write,
                src: p1(),
                dst: f2(),
                source_offset: 300
            }),
            PushOutcome::Accepted(_)
        ));
        assert!(matches!(
            b.push(Event {
                ts: Timestamp(10),
                kind: EdgeKind::Write,
                src: p1(),
                dst: f2(),
                source_offset: 100
            }),
            PushOutcome::Accepted(_)
        ));
        assert!(matches!(
            b.push(Event {
                ts: Timestamp(20),
                kind: EdgeKind::Spawn,
                src: p1(),
                dst: p3(),
                source_offset: 200
            }),
            PushOutcome::Accepted(_)
        ));
        b
    }

    #[test]
    fn counts_survive_the_freeze() {
        let g = sample().freeze(Fidelity::unqualified());
        assert_eq!(g.counts().nodes, 3);
        assert_eq!(g.counts().edges, 3);
    }

    #[test]
    fn node_views_expose_kind_entity_and_activity_window() {
        let g = sample().freeze(Fidelity::unqualified());
        let n = g.node(NodeId(0));
        assert_eq!(n.kind(), NodeKind::Process);
        assert_eq!(n.entity(), EntityId(1));
        assert_eq!(n.first_ts(), Timestamp(10));
        assert_eq!(n.last_ts(), Timestamp(30));
    }

    #[test]
    fn edge_table_keeps_source_offsets_intact() {
        let g = sample().freeze(Fidelity::unqualified());
        let offsets: Vec<u64> = (0..3)
            .map(|i| {
                g.edge(EdgeId(i))
                    .source_offset()
                    .expect("a freshly frozen edge has a record")
            })
            .collect();
        assert_eq!(
            offsets,
            vec![300, 100, 200],
            "edge table keeps insertion order"
        );
    }

    #[test]
    fn outgoing_adjacency_is_grouped_by_node_and_sorted_by_timestamp() {
        let g = sample().freeze(Fidelity::unqualified());
        let ts: Vec<i64> = g
            .outgoing(NodeId(0), Timestamp(i64::MIN))
            .map(|e| e.ts().0)
            .collect();
        assert_eq!(ts, vec![10, 20, 30]);
        assert_eq!(g.outgoing(NodeId(1), Timestamp(i64::MIN)).count(), 0);
    }

    #[test]
    fn incoming_adjacency_is_grouped_by_node_and_sorted_by_timestamp() {
        let g = sample().freeze(Fidelity::unqualified());
        let ts: Vec<i64> = g
            .incoming(NodeId(1), Timestamp(i64::MAX))
            .map(|e| e.ts().0)
            .collect();
        assert_eq!(ts, vec![10, 30]);
        assert_eq!(g.incoming(NodeId(0), Timestamp(i64::MAX)).count(), 0);
    }

    #[test]
    fn every_edge_appears_exactly_once_in_each_direction() {
        let g = sample().freeze(Fidelity::unqualified());
        let mut out: Vec<u32> = (0..3)
            .flat_map(|n| {
                g.outgoing(NodeId(n), Timestamp(i64::MIN))
                    .map(|e| e.id().0)
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut inc: Vec<u32> = (0..3)
            .flat_map(|n| {
                g.incoming(NodeId(n), Timestamp(i64::MAX))
                    .map(|e| e.id().0)
                    .collect::<Vec<_>>()
            })
            .collect();
        out.sort_unstable();
        inc.sort_unstable();
        assert_eq!(out, vec![0, 1, 2]);
        assert_eq!(inc, vec![0, 1, 2]);
    }

    #[test]
    fn duplicate_edges_are_counted_but_never_merged() {
        let g = sample().freeze(Fidelity::unqualified());
        // Two Write edges share (src, dst, kind); one of them is a duplicate.
        assert_eq!(g.report().duplicate_edges, 1);
        assert_eq!(g.counts().edges, 3, "duplicates are kept, not merged");
    }

    #[test]
    fn string_attributes_are_interned_and_readable() {
        let mut b = GraphBuilder::new("test", "0.1.0");
        let mut p = EntityRef::new(EntityId(1), NodeKind::Process);
        p.attrs.pid = Some(4991);
        p.attrs.cmdline = Some("wget http://host/x".into());
        let mut f = EntityRef::new(EntityId(2), NodeKind::File);
        f.attrs.path = Some("/tmp/vUgefal".into());
        b.push(Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: p,
            dst: f,
            source_offset: 0,
        });

        let g = b.freeze(Fidelity::unqualified());
        assert_eq!(g.node(NodeId(0)).pid(), Some(4991));
        assert_eq!(g.node(NodeId(0)).cmdline(), Some("wget http://host/x"));
        assert_eq!(g.node(NodeId(0)).path(), None);
        assert_eq!(g.node(NodeId(1)).path(), Some("/tmp/vUgefal"));
    }
}
