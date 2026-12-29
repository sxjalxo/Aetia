use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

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

/// Put `bytes` at `path` without ever changing the file already there: they go
/// to a new file beside it, which then takes its name.
///
/// A query reads a snapshot through a memory map. Emptying the file would take
/// the pages from under one that is running, which on Linux kills it with a
/// bus error and on Windows is refused. This way it keeps the snapshot it
/// opened, and a write that fails leaves the old one whole.
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let fill = |mut file: File| {
        file.write_all(bytes)?;
        file.sync_all()
    };
    // Through a link, to the file it names.
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    // Opened for the refusal: taking a file's name asks nothing about the file.
    let old = match OpenOptions::new().write(true).open(&target) {
        Ok(file) => Some(file.metadata()?),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if old.as_ref().is_some_and(|m| !m.is_file()) {
        return fill(File::create(path)?);
    }

    let (file, beside) = create_beside(&target)?;
    let done = match &old {
        Some(old) => {
            own_like(&file, old);
            file.set_permissions(old.permissions())
        }
        None => Ok(()),
    };
    let done = done
        .and_then(|()| fill(file))
        .and_then(|()| std::fs::rename(&beside, &target));
    if done.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    done
}

/// A new, empty file in the directory of `target`, where a rename can reach it.
fn create_beside(target: &Path) -> std::io::Result<(File, PathBuf)> {
    let mut n = 0u32;
    loop {
        // One left by a build that was killed may have the same process id.
        let name = format!(".aetia-{}-{n}.tmp", std::process::id());
        let beside = target.with_file_name(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&beside)
        {
            Ok(file) => return Ok((file, beside)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists && n < 1000 => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Give `file` the owner and group of the file it is to replace, where this
/// user may: a build run as root should not take a snapshot from its owner.
#[cfg(unix)]
fn own_like(file: &File, old: &Metadata) {
    use std::os::unix::fs::{fchown, MetadataExt};
    // Apart, because a user may often give a file to a group and never to
    // another user, and the two at once would then be refused together.
    let _ = fchown(file, None, Some(old.gid()));
    let _ = fchown(file, Some(old.uid()), None);
}

#[cfg(not(unix))]
fn own_like(_file: &File, _old: &Metadata) {}

impl Graph {
    /// Serialize into the Aetia snapshot format. Deterministic: identical
    /// graphs produce identical bytes.
    pub fn write_snapshot(&self, path: &Path) -> Result<(), SnapshotError> {
        let report = self.report_block();

        let sections = vec![
            section(SectionId::NodeKind, self.node_kind_col()),
            section(SectionId::NodeFirstTs, self.node_first_ts_col()),
            section(SectionId::NodeLastTs, self.node_last_ts_col()),
            section(SectionId::NodeEntity, self.node_entity_col()),
            section(SectionId::NodePid, self.node_pid_col()),
            section(SectionId::NodePpid, self.node_ppid_col()),
            section(SectionId::NodeUid, self.node_uid_col()),
            section(SectionId::NodeGid, self.node_gid_col()),
            section(SectionId::NodeLocalPort, self.node_local_port_col()),
            section(SectionId::NodeRemotePort, self.node_remote_port_col()),
            section(SectionId::NodePath, self.node_path_col()),
            section(SectionId::NodeCmdline, self.node_cmdline_col()),
            section(SectionId::NodeExe, self.node_exe_col()),
            section(SectionId::NodeUsername, self.node_username_col()),
            section(SectionId::NodeLocalAddr, self.node_local_addr_col()),
            section(SectionId::NodeRemoteAddr, self.node_remote_addr_col()),
            section(SectionId::NodeHost, self.node_host_col()),
            section(SectionId::EdgeSrc, self.edge_src_col()),
            section(SectionId::EdgeDst, self.edge_dst_col()),
            section(SectionId::EdgeKind, self.edge_kind_col()),
            section(SectionId::EdgeTs, self.edge_ts_col()),
            section(SectionId::EdgeOffset, self.edge_offset_col()),
            section(SectionId::EdgeOffsetStart, self.edge_offset_start_col()),
            section(SectionId::OutOffsets, self.out_offsets_col()),
            section(SectionId::OutEdges, self.out_edges_col()),
            section(SectionId::InOffsets, self.in_offsets_col()),
            section(SectionId::InEdges, self.in_edges_col()),
            Pending {
                id: SectionId::StringBlob,
                elem_size: 1,
                elem_count: self.text().len() as u64,
                bytes: self.text().as_bytes().to_vec(),
            },
            section(SectionId::StringOffsets, self.string_offsets_col()),
            section(SectionId::PathIndexKey, self.path_index_key_col()),
            section(SectionId::PathIndexNode, self.path_index_node_col()),
            section(SectionId::PidIndexKey, self.pid_index_key_col()),
            section(SectionId::PidIndexNode, self.pid_index_node_col()),
            section(SectionId::EntityIndexKey, self.entity_index_key_col()),
            section(SectionId::EntityIndexNode, self.entity_index_node_col()),
            Pending {
                id: SectionId::Report,
                elem_size: std::mem::size_of::<ReportBlock>() as u16,
                elem_count: 1,
                bytes: bytes_of(&report).to_vec(),
            },
            section(SectionId::NodeSevered, self.node_severed_col()),
            section(SectionId::SeveredNode, self.severed_node_col()),
            section(SectionId::SeveredReason, self.severed_reason_col()),
            section(SectionId::Manifest, &self.manifest_col()),
            section(SectionId::AttrConflict, &self.attr_conflict_col()),
            section(SectionId::Host, self.host_rows()),
            section(SectionId::FileName, self.name_rows()),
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
            // Set from the host rather than unconditionally, because
            // `bytes_of` below emits native-endian bytes. Stamped blindly,
            // a big-endian host would write a file CLAIMING little-endian,
            // and a little-endian reader would accept it and read every
            // column byte-swapped. Clearing the flag instead makes the
            // reader's existing `flags & FLAG_LITTLE_ENDIAN == 0` check
            // reject it, so the claim is true by construction rather than
            // by assertion. Unreachable on any target Rust ships as tier
            // one, which is why it was a claim nothing checked.
            flags: if cfg!(target_endian = "little") {
                FLAG_LITTLE_ENDIAN
            } else {
                0
            },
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

        replace(path, &out).map_err(|e| SnapshotError::Io(e.to_string()))
    }

    /// The id of an already-interned string, or `u32::MAX` if absent.
    fn find_string(&self, needle: &str) -> u32 {
        let offsets = self.string_offsets_col();
        let n = offsets.len().saturating_sub(1);
        (0..n)
            .find(|&i| {
                let start = offsets[i] as usize;
                let end = offsets[i + 1] as usize;
                &self.text()[start..end] == needle
            })
            .map_or(u32::MAX, |i| i as u32)
    }

    /// The input manifest as fixed-size rows. Names are already interned by
    /// `freeze()`, so they are looked up, not appended. Empty when no inputs
    /// were recorded.
    fn manifest_col(&self) -> Vec<ManifestEntry> {
        self.report
            .inputs
            .iter()
            .map(|i| ManifestEntry {
                name: self.find_string(&i.name),
                _pad: 0,
                records: i.records,
            })
            .collect()
    }

    /// The sampled attribute conflicts as fixed-size rows. The discarded values
    /// are already interned by `freeze()`, so they are looked up, not appended.
    /// Empty when nothing conflicted.
    fn attr_conflict_col(&self) -> Vec<AttrConflictEntry> {
        self.report
            .attr_conflict_samples
            .iter()
            .map(|s| AttrConflictEntry {
                node: s.node,
                attr: s.field.as_index() as u32,
                discarded: self.find_string(&s.discarded),
            })
            .collect()
    }

    pub(crate) fn report_block(&self) -> ReportBlock {
        let r = &self.report;
        // Source and adapter names are already interned in the string blob by
        // `freeze()`; look them up rather than appending, so the blob stays
        // identical between runs.
        let find = |needle: &str| self.find_string(needle);
        ReportBlock {
            source_name: find(&r.source_name),
            adapter_version: find(&r.adapter_version),
            events_seen: r.events_seen,
            events_mapped: r.events_mapped,
            events_dropped: r.events_dropped,
            events_malformed: r.events_malformed,
            events_unsupported: r.events_unsupported,
            attr_conflicts: r.attr_conflicts,
            kind_collisions: r.kind_collisions,
            duplicate_edges: r.duplicate_edges,
            unattributable_drops: r.unattributable_drops,
            severed_nodes: r.severed_nodes,
            severed_inbound: r.severed_inbound,
            severed_outbound: r.severed_outbound,
            limit_applied: r.limit_applied.unwrap_or(0),
            limit_present: u64::from(r.limit_applied.is_some()),
            truncated: u64::from(r.truncated),
            deduped: u64::from(r.deduped),
            values_dropped: r.values_dropped,
            assumed_records: r.assumed_records,
            weakly_keyed_entities: r.weakly_keyed_entities,
            nodes_by_kind: r.nodes_by_kind,
            edges_by_kind: r.edges_by_kind,
            conflicts_by_attr: r.conflicts_by_attr,
        }
    }
}
