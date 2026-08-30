use std::io::Write;
use std::path::Path;

use bytemuck::{bytes_of, cast_slice, Pod};

use super::format::*;
use crate::graph::Graph;

struct Pending {
    id: SectionId,
    elem_size: u16,
    elem_count: u64,
    bytes: Vec<u8>,
}

fn section<T: Pod>(id: SectionId, data: &[T]) -> Pending {
    Pending {
        id,
        elem_size: std::mem::size_of::<T>() as u16,
        elem_count: data.len() as u64,
        bytes: cast_slice(data).to_vec(),
    }
}

impl Graph {
    /// Serialize into the Aetia snapshot format. Deterministic: identical
    /// graphs produce identical bytes.
    pub fn write_snapshot(&self, path: &Path) -> Result<(), SnapshotError> {
        let c = &self.cols;
        let report = self.report_block();

        let sections = vec![
            section(SectionId::NodeKind, &c.node_kind),
            section(SectionId::NodeFirstTs, &c.node_first_ts),
            section(SectionId::NodeLastTs, &c.node_last_ts),
            section(SectionId::NodeEntity, &c.node_entity),
            section(SectionId::NodePid, &c.node_pid),
            section(SectionId::NodePpid, &c.node_ppid),
            section(SectionId::NodeUid, &c.node_uid),
            section(SectionId::NodeLocalPort, &c.node_local_port),
            section(SectionId::NodeRemotePort, &c.node_remote_port),
            section(SectionId::NodePath, &c.node_path),
            section(SectionId::NodeCmdline, &c.node_cmdline),
            section(SectionId::NodeExe, &c.node_exe),
            section(SectionId::NodeUsername, &c.node_username),
            section(SectionId::NodeLocalAddr, &c.node_local_addr),
            section(SectionId::NodeRemoteAddr, &c.node_remote_addr),
            section(SectionId::EdgeSrc, &c.edge_src),
            section(SectionId::EdgeDst, &c.edge_dst),
            section(SectionId::EdgeKind, &c.edge_kind),
            section(SectionId::EdgeTs, &c.edge_ts),
            section(SectionId::EdgeOffset, &c.edge_offset),
            section(SectionId::OutOffsets, &c.out_offsets),
            section(SectionId::OutEdges, &c.out_edges),
            section(SectionId::InOffsets, &c.in_offsets),
            section(SectionId::InEdges, &c.in_edges),
            Pending {
                id: SectionId::StringBlob,
                elem_size: 1,
                elem_count: c.string_blob.len() as u64,
                bytes: c.string_blob.as_bytes().to_vec(),
            },
            section(SectionId::StringOffsets, &c.string_offsets),
            section(SectionId::PathIndexKey, &c.path_index_key),
            section(SectionId::PathIndexNode, &c.path_index_node),
            section(SectionId::PidIndexKey, &c.pid_index_key),
            section(SectionId::PidIndexNode, &c.pid_index_node),
            section(SectionId::EntityIndexKey, &c.entity_index_key),
            section(SectionId::EntityIndexNode, &c.entity_index_node),
            Pending {
                id: SectionId::Report,
                elem_size: std::mem::size_of::<ReportBlock>() as u16,
                elem_count: 1,
                bytes: bytes_of(&report).to_vec(),
            },
        ];

        let mut cursor = HEADER_LEN + sections.len() * ENTRY_LEN;
        let mut table = Vec::with_capacity(sections.len());
        for s in &sections {
            cursor = cursor.next_multiple_of(SECTION_ALIGN);
            table.push(SectionEntry {
                id: s.id as u16,
                elem_size: s.elem_size,
                _pad: 0,
                offset: cursor as u64,
                len: s.bytes.len() as u64,
                elem_count: s.elem_count,
                crc32: crc32fast::hash(&s.bytes),
                _pad2: 0,
            });
            cursor += s.bytes.len();
        }

        let table_bytes = cast_slice(&table).to_vec();
        let counts = self.counts();
        let header = Header {
            magic: MAGIC,
            format_version: FORMAT_VERSION,
            flags: FLAG_LITTLE_ENDIAN,
            node_count: counts.nodes,
            edge_count: counts.edges,
            section_count: table.len() as u32,
            table_crc32: crc32fast::hash(&table_bytes),
        };

        let mut out = Vec::with_capacity(cursor);
        out.extend_from_slice(bytes_of(&header));
        out.extend_from_slice(&table_bytes);
        for (s, entry) in sections.iter().zip(&table) {
            out.resize(entry.offset as usize, 0);
            out.extend_from_slice(&s.bytes);
        }

        let mut file =
            std::fs::File::create(path).map_err(|e| SnapshotError::Io(e.to_string()))?;
        file.write_all(&out).map_err(|e| SnapshotError::Io(e.to_string()))?;
        file.sync_all().map_err(|e| SnapshotError::Io(e.to_string()))?;
        Ok(())
    }

    pub(crate) fn report_block(&self) -> ReportBlock {
        let r = &self.report;
        // Source and adapter names are already interned in the string blob by
        // `freeze()`; look them up rather than appending, so the blob stays
        // identical between runs.
        let find = |needle: &str| -> u32 {
            let n = self.cols.string_offsets.len().saturating_sub(1);
            (0..n)
                .find(|&i| {
                    let start = self.cols.string_offsets[i] as usize;
                    let end = self.cols.string_offsets[i + 1] as usize;
                    &self.cols.string_blob[start..end] == needle
                })
                .map_or(u32::MAX, |i| i as u32)
        };
        ReportBlock {
            source_name: find(&r.source_name),
            adapter_version: find(&r.adapter_version),
            events_seen: r.events_seen,
            events_mapped: r.events_mapped,
            events_dropped: r.events_dropped,
            events_malformed: r.events_malformed,
            attr_conflicts: r.attr_conflicts,
            duplicate_edges: r.duplicate_edges,
            limit_applied: r.limit_applied.unwrap_or(0),
            limit_present: u64::from(r.limit_applied.is_some()),
            nodes_by_kind: r.nodes_by_kind,
            edges_by_kind: r.edges_by_kind,
        }
    }
}
