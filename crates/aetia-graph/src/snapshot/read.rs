use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use aetia_model::{
    AttrConflictSample, AttrField, EdgeKind, HostRecord, IngestReport, InputRecord, NodeKind,
};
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
    /// Use `verify_all` for that, and `check_reads` before presenting anything
    /// read from a graph that was not verified.
    pub fn open(path: &Path) -> Result<Graph, SnapshotError> {
        let file = std::fs::File::open(path).map_err(|e| SnapshotError::Io(e.to_string()))?;
        // SAFETY: the file is opened read-only, and `write_snapshot` replaces a
        // snapshot without changing the file that is mapped. Another program
        // that truncates it in place would still be observable, which is the
        // documented limitation of every mmap-based reader.
        let mmap =
            unsafe { memmap2::Mmap::map(&file) }.map_err(|e| SnapshotError::Io(e.to_string()))?;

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
            // Divisibility alone only checks the file against itself. Pin the
            // declared width to the width the accessor will actually cast to;
            // an unknown id is left alone, since nothing ever reads it.
            let known = SectionId::ALL
                .iter()
                .copied()
                .find(|s| *s as u16 == entry.id);
            if let Some(known) = known {
                if entry.elem_size != known.elem_size() || len % known.elem_size() as usize != 0 {
                    return Err(SnapshotError::CorruptSection { id: entry.id });
                }
                // The header's node_count and edge_count are the only global
                // statement a snapshot makes about its own shape. Cross-check
                // every section whose length they determine, so a body that
                // lost or gained elements is rejected here rather than
                // surfacing as an out-of-range index inside a query. This is a
                // fixed number of integer comparisons; the fast-open property
                // is untouched.
                let elems = len as u64 / known.elem_size() as u64;
                if entry.elem_count != elems {
                    return Err(SnapshotError::CorruptSection { id: entry.id });
                }
                let want = known.expected_elem_count(header.node_count, header.edge_count);
                if want.is_some_and(|want| want != elems) {
                    return Err(SnapshotError::CorruptSection { id: entry.id });
                }
            }
            if off.checked_add(len).is_none_or(|end| end > mmap.len()) {
                return Err(SnapshotError::Truncated);
            }
            sections.insert(entry.id, (off, len));
        }

        // Every accessor reaches `sections` through `raw`, which indexes it
        // directly, so a missing section has to be caught once, here, rather
        // than at every accessor. Deliberately no count of them: the figure
        // was written as 31, was 38 a plan later, and nobody updates a
        // number a comment keeps.
        for id in SectionId::ALL {
            if !sections.contains_key(&(id as u16)) {
                return Err(SnapshotError::CorruptSection { id: id as u16 });
            }
        }

        // An edge owns edge_offset[start[i]..start[i+1]], so the last start
        // entry is the total and must equal the flat array's length. Constant
        // time; the entries in between are deliberately not scanned here,
        // matching out_offsets/in_offsets, which are likewise unchecked AT
        // OPEN and checked AT USE -- `graph.rs`'s `csr_slice` for the
        // adjacency, and `source_offsets` for this array. Scanning them here
        // would make `open` O(edges), which `inspect` is specified not to be.
        // The section's length was pinned to edge_count + 1 above, so the last
        // entry exists.
        {
            let (start_off, start_len) = sections[&(SectionId::EdgeOffsetStart as u16)];
            let (_, offs_len) = sections[&(SectionId::EdgeOffset as u16)];
            let total: Option<u32> = start_len
                .checked_sub(4)
                .and_then(|last| read_pod(&mmap, start_off + last));
            if total.map(u64::from) != Some(offs_len as u64 / 8) {
                return Err(SnapshotError::CorruptSection {
                    id: SectionId::EdgeOffsetStart as u16,
                });
            }
        }

        // The three index pairs are read as one array indexed by a range
        // computed on the other, so a disagreement between them is an
        // out-of-range slice inside a lookup. Two of the pairs filter on the
        // absent sentinel, so the header cannot pin their length — but it does
        // bound it: every entry names a node, and no node appears twice. In the
        // path index a node appears once more for each other name it had.
        // Reported against the node array, which is the one a lookup indexes.
        for (key, node) in [
            (SectionId::PathIndexKey, SectionId::PathIndexNode),
            (SectionId::PidIndexKey, SectionId::PidIndexNode),
            (SectionId::EntityIndexKey, SectionId::EntityIndexNode),
            (SectionId::SeveredNode, SectionId::SeveredReason),
        ] {
            let count = |id: SectionId| {
                let (_, len) = sections[&(id as u16)];
                len as u64 / id.elem_size() as u64
            };
            let (keys, nodes) = (count(key), count(node));
            let names = match key {
                SectionId::PathIndexKey => count(SectionId::FileName),
                _ => 0,
            };
            if keys != nodes || nodes > header.node_count.saturating_add(names) {
                return Err(SnapshotError::CorruptSection { id: node as u16 });
            }
        }

        // The one check on the open path that is linear rather than constant,
        // and it is bounded by the string blob, not by the file: everything
        // large lives in the columns. It earns that cost because the mapped
        // `text()` accessor has no other place to fail. Without it, a blob
        // that fails UTF-8 validation makes every string read as empty, so
        // `nodes_by_path("")` answers with every path-bearing node and every
        // other lookup answers with none — silently, which is worse than an
        // error on a substrate whose product is defensible provenance.
        let blob_id = SectionId::StringBlob as u16;
        let (off, len) = sections[&blob_id];
        if std::str::from_utf8(&mmap[off..off + len]).is_err() {
            return Err(SnapshotError::CorruptSection { id: blob_id });
        }

        let mut graph = Graph {
            store: Store::Mapped(Box::new(Mapped {
                mmap,
                section_count: header.section_count as usize,
                sections,
            })),
            report: IngestReport::default(),
            inconsistent: Default::default(),
            verified: Default::default(),
            offset_starts_ascend: Default::default(),
            names_in_order: Default::default(),
            keys_in_order: Default::default(),
        };
        graph.report = graph.read_report()?;
        Ok(graph)
    }

    /// Full checksum verification: the section table, then every section
    /// body. Deliberately not on the open path, since hashing gigabytes per
    /// query would destroy the fast-open property.
    ///
    /// Returns `Ok(())` for a graph that was built rather than opened. That is
    /// a deliberate no-op, not a passing check: an owned graph has never been
    /// serialized, so there are no checksums to verify, and `verified` stays
    /// false.
    pub fn verify_all(&self) -> Result<(), SnapshotError> {
        let Store::Mapped(m) = &self.store else {
            return Ok(());
        };

        let header: Header = read_pod(&m.mmap, 0).ok_or(SnapshotError::Truncated)?;
        let table_end = HEADER_LEN + m.section_count * ENTRY_LEN;
        let table_bytes = m
            .mmap
            .get(HEADER_LEN..table_end)
            .ok_or(SnapshotError::Truncated)?;
        if crc32fast::hash(table_bytes) != header.table_crc32 {
            return Err(SnapshotError::CorruptTable);
        }

        // Bounded by the table entry count, not by `sections.len()`: the map
        // dedupes by id, so a duplicate id would hide the trailing entries.
        for i in 0..m.section_count {
            let entry: SectionEntry =
                read_pod(&m.mmap, HEADER_LEN + i * ENTRY_LEN).ok_or(SnapshotError::Truncated)?;
            let (off, len) = (entry.offset as usize, entry.len as usize);
            let body = m.mmap.get(off..off + len).ok_or(SnapshotError::Truncated)?;
            if crc32fast::hash(body) != entry.crc32 {
                return Err(SnapshotError::CorruptSection { id: entry.id });
            }
        }
        self.verified
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn read_report(&self) -> Result<IngestReport, SnapshotError> {
        let bytes = self.raw(SectionId::Report);
        let b: ReportBlock = read_pod(bytes, 0).ok_or(SnapshotError::Truncated)?;
        // A stored id of NONE means the name was absent, which is legitimate
        // and yields an empty String. An id that is present but does not
        // resolve means the blob no longer matches its offsets.
        let name = |sid: u32| -> Result<String, SnapshotError> {
            let id = crate::StringId(sid);
            match self.string(id) {
                Some(s) => Ok(s.to_string()),
                None if id.is_none() => Ok(String::new()),
                None => Err(SnapshotError::CorruptSection {
                    id: SectionId::StringBlob as u16,
                }),
            }
        };
        let mut report = IngestReport {
            source_name: name(b.source_name)?,
            adapter_version: name(b.adapter_version)?,
            events_seen: b.events_seen,
            events_mapped: b.events_mapped,
            events_dropped: b.events_dropped,
            events_malformed: b.events_malformed,
            events_unsupported: b.events_unsupported,
            attr_conflicts: b.attr_conflicts,
            kind_collisions: b.kind_collisions,
            duplicate_edges: b.duplicate_edges,
            unattributable_drops: b.unattributable_drops,
            severed_nodes: b.severed_nodes,
            severed_inbound: b.severed_inbound,
            severed_outbound: b.severed_outbound,
            limit_applied: (b.limit_present != 0).then_some(b.limit_applied),
            truncated: b.truncated != 0,
            deduped: b.deduped != 0,
            values_dropped: b.values_dropped,
            assumed_records: b.assumed_records,
            weakly_keyed_entities: b.weakly_keyed_entities,
            ..IngestReport::default()
        };
        // Any number of rows may name one string, in a sound file too, so each
        // string is copied once and its rows share the copy. Different strings
        // may overlap in a file no build wrote, so the copies also share a
        // budget of the text's own length. Interned strings are distinct and
        // apart, and a sound file never reaches it.
        let mut copies: HashMap<u32, Arc<str>> = HashMap::new();
        let mut left = self.text().len();
        let mut share = |sid: u32, section: SectionId| -> Result<Arc<str>, SnapshotError> {
            if let Some(copy) = copies.get(&sid) {
                return Ok(copy.clone());
            }
            let corrupt = |id: SectionId| SnapshotError::CorruptSection { id: id as u16 };
            let text = match self.string(crate::StringId(sid)) {
                Some(s) => s,
                // A discarded value may be absent, and reads as empty. A
                // manifest row always names its input, so there an absent id is
                // as corrupt as one that does not resolve.
                None if section == SectionId::Manifest => return Err(corrupt(section)),
                None if crate::StringId(sid).is_none() => "",
                None => return Err(corrupt(SectionId::StringBlob)),
            };
            left = left
                .checked_sub(text.len())
                .ok_or_else(|| corrupt(section))?;
            let copy: Arc<str> = text.into();
            copies.insert(sid, copy.clone());
            Ok(copy)
        };
        let rows = self.raw(SectionId::Manifest);
        let step = std::mem::size_of::<ManifestEntry>();
        for at in (0..rows.len()).step_by(step) {
            let e: ManifestEntry = read_pod(rows, at).ok_or(SnapshotError::Truncated)?;
            report.inputs.push(InputRecord {
                name: share(e.name, SectionId::Manifest)?,
                records: e.records,
            });
        }
        // Every row names its host, and no node is on two. A row has a node and
        // a name after the one before it, so the node count bounds the rows and
        // no name is listed twice. String offsets may overlap, so the rows also
        // share a budget of the text's own length: interned names are distinct
        // and apart, and a sound list never reaches it.
        let corrupt = || SnapshotError::CorruptSection {
            id: SectionId::Host as u16,
        };
        let mut left = self.counts().nodes;
        let mut bytes = self.text().len();
        for row in self.host_rows() {
            left = left.checked_sub(row.nodes).ok_or_else(corrupt)?;
            let name = self.string(crate::StringId(row.name)).ok_or_else(corrupt)?;
            let previous = report.hosts.last().map(|h| h.name.as_str());
            if row.nodes == 0 || previous.is_some_and(|p| name.as_bytes() <= p.as_bytes()) {
                return Err(corrupt());
            }
            bytes = bytes.checked_sub(name.len()).ok_or_else(corrupt)?;
            report.hosts.push(HostRecord {
                name: name.to_string(),
                nodes: row.nodes,
            });
        }
        let rows = self.raw(SectionId::AttrConflict);
        let step = std::mem::size_of::<AttrConflictEntry>();
        for at in (0..rows.len()).step_by(step) {
            let e: AttrConflictEntry = read_pod(rows, at).ok_or(SnapshotError::Truncated)?;
            let Some(field) = AttrField::from_index(e.attr as usize) else {
                // A snapshot naming an attribute this build has no field for.
                // Skip the row rather than panic: the histogram and
                // attr_conflicts still describe it, and a reader must not
                // fault on a file a later version wrote.
                continue;
            };
            report.attr_conflict_samples.push(AttrConflictSample {
                node: e.node,
                field,
                discarded: share(e.discarded, SectionId::AttrConflict)?,
            });
        }
        report.conflicts_by_attr = b.conflicts_by_attr;
        report.nodes_by_kind = b.nodes_by_kind;
        report.edges_by_kind = b.edges_by_kind;
        debug_assert_eq!(report.nodes_by_kind.len(), NodeKind::COUNT);
        debug_assert_eq!(report.edges_by_kind.len(), EdgeKind::COUNT);
        Ok(report)
    }
}
