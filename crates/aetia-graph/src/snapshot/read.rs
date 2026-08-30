use std::collections::HashMap;
use std::path::Path;

use aetia_model::{EdgeKind, IngestReport, NodeKind};
use bytemuck::{pod_read_unaligned, Pod};

use super::format::*;
use crate::graph::{Graph, Mapped, Store};

fn read_pod<T: Pod>(bytes: &[u8], at: usize) -> Option<T> {
    let end = at.checked_add(std::mem::size_of::<T>())?;
    if end > bytes.len() {
        return None;
    }
    Some(pod_read_unaligned(&bytes[at..end]))
}

impl Graph {
    /// Memory-map an existing snapshot. Opening is O(1): the header and the
    /// section table are validated, but section contents are not hashed.
    /// Use `verify_all` for that.
    pub fn open(path: &Path) -> Result<Graph, SnapshotError> {
        let file = std::fs::File::open(path).map_err(|e| SnapshotError::Io(e.to_string()))?;
        // SAFETY: the file is opened read-only; concurrent truncation by another
        // process would be observable, which is the documented limitation of
        // every mmap-based reader.
        let mmap = unsafe { memmap2::Mmap::map(&file) }
            .map_err(|e| SnapshotError::Io(e.to_string()))?;

        let header: Header = read_pod(&mmap, 0).ok_or(SnapshotError::Truncated)?;
        if header.magic != MAGIC {
            return Err(SnapshotError::BadMagic);
        }
        if header.format_version != FORMAT_VERSION {
            return Err(SnapshotError::UnsupportedVersion {
                found: header.format_version,
                expected: FORMAT_VERSION,
            });
        }
        if header.flags & FLAG_LITTLE_ENDIAN == 0 || cfg!(target_endian = "big") {
            return Err(SnapshotError::NotLittleEndian);
        }

        let table_len = header.section_count as usize * ENTRY_LEN;
        let table_end = HEADER_LEN + table_len;
        if mmap.len() < table_end {
            return Err(SnapshotError::Truncated);
        }
        let table_bytes = &mmap[HEADER_LEN..table_end];
        if crc32fast::hash(table_bytes) != header.table_crc32 {
            return Err(SnapshotError::CorruptTable);
        }

        let mut sections = HashMap::new();
        for i in 0..header.section_count as usize {
            let entry: SectionEntry =
                read_pod(&mmap, HEADER_LEN + i * ENTRY_LEN).ok_or(SnapshotError::Truncated)?;
            let (off, len) = (entry.offset as usize, entry.len as usize);
            if off % SECTION_ALIGN != 0 {
                return Err(SnapshotError::Misaligned { id: entry.id });
            }
            // A section whose byte length is not a whole number of elements is
            // structurally broken: casting it would fault rather than fail.
            if entry.elem_size == 0 || len % entry.elem_size as usize != 0 {
                return Err(SnapshotError::CorruptSection { id: entry.id });
            }
            if off.checked_add(len).is_none_or(|end| end > mmap.len()) {
                return Err(SnapshotError::Truncated);
            }
            sections.insert(entry.id, (off, len));
        }

        // Every accessor indexes `sections` directly, so a missing section has
        // to be caught once, here, rather than at each of the 31 call sites.
        for id in SectionId::ALL {
            if !sections.contains_key(&(id as u16)) {
                return Err(SnapshotError::CorruptSection { id: id as u16 });
            }
        }

        let mut graph = Graph {
            store: Store::Mapped(Box::new(Mapped { mmap, sections })),
            report: IngestReport::default(),
        };
        graph.report = graph.read_report()?;
        Ok(graph)
    }

    /// Full per-section checksum verification. Deliberately not on the open
    /// path: hashing gigabytes per query would destroy the fast-open property.
    pub fn verify_all(&self) -> Result<(), SnapshotError> {
        let Store::Mapped(m) = &self.store else {
            return Ok(());
        };
        for i in 0..(m.sections.len()) {
            let entry: SectionEntry = read_pod(&m.mmap, HEADER_LEN + i * ENTRY_LEN)
                .ok_or(SnapshotError::Truncated)?;
            let (off, len) = (entry.offset as usize, entry.len as usize);
            if crc32fast::hash(&m.mmap[off..off + len]) != entry.crc32 {
                return Err(SnapshotError::CorruptSection { id: entry.id });
            }
        }
        Ok(())
    }

    fn read_report(&self) -> Result<IngestReport, SnapshotError> {
        let bytes = self.raw(SectionId::Report);
        let b: ReportBlock = read_pod(bytes, 0).ok_or(SnapshotError::Truncated)?;
        let name = |sid: u32| {
            self.string(crate::StringId(sid)).unwrap_or_default().to_string()
        };
        let mut report = IngestReport {
            source_name: name(b.source_name),
            adapter_version: name(b.adapter_version),
            events_seen: b.events_seen,
            events_mapped: b.events_mapped,
            events_dropped: b.events_dropped,
            events_malformed: b.events_malformed,
            attr_conflicts: b.attr_conflicts,
            duplicate_edges: b.duplicate_edges,
            limit_applied: (b.limit_present != 0).then_some(b.limit_applied),
            ..IngestReport::default()
        };
        report.nodes_by_kind = b.nodes_by_kind;
        report.edges_by_kind = b.edges_by_kind;
        debug_assert_eq!(report.nodes_by_kind.len(), NodeKind::COUNT);
        debug_assert_eq!(report.edges_by_kind.len(), EdgeKind::COUNT);
        Ok(report)
    }
}
