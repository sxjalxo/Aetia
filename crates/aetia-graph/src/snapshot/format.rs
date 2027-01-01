use bytemuck::{Pod, Zeroable};

pub const MAGIC: [u8; 8] = *b"AETIA\0\0\0";
/// Bumped to 16 for the last two acts CDM reports that nothing read: the
/// `Signal` and `ChangeAttributes` kinds, which take `edges_by_kind` to
/// twenty-four slots and the block from 504 to 520 bytes. What is left
/// unmapped after them carries no flow at all. Forward-only, as every bump
/// before it.
///
/// Bumped to 15 for a hard link: the `Link` edge kind, which takes
/// `edges_by_kind` to twenty-two slots and the block from 496 to 504 bytes. A
/// link gives a file another name and leaves the first in place, which §3 has
/// promised since the start and nothing read: E3 holds 2,986 of them and E5
/// 3,046. Forward-only, as every bump before it.
///
/// Bumped to 14 for a unix socket reported as a file: CDM calls one a
/// `FileObject` of type `FILE_OBJECT_UNIX_SOCKET`, and on E3 four in five
/// FileObject records are that -- 352,796 of the graph's 412,063 `File` nodes
/// were unix sockets. They take the `UnixSocket` kind now, and the
/// `SocketCreate` and `AcceptUnix` edge kinds carry what `Create` and `Accept`
/// carry for a file and a network endpoint, which takes `edges_by_kind` to
/// twenty-one slots and the block from 480 to 496 bytes. Forward-only, as
/// every bump before it.
///
/// Bumped to 13 for what goes through a unix socket: the `SocketWrite` and
/// `SocketRead` edge kinds, which take `edges_by_kind` to nineteen slots and
/// the block from 464 to 480 bytes. CDM20 reports a socket pair as an
/// `IpcObject` whose events are reads and writes, and with no edge for those
/// the adapter had to call the object a `Pipe`: 16,157 of E5's 421,107 channel
/// nodes are sockets, and each rendered as a pipe with its subtype nowhere.
/// The CADETS adapter now gives it the `UnixSocket` kind it has had since
/// format 10. Forward-only, as every bump before it.
///
/// Bumped to 12 for the names of a file: a `FileName` section holds every name
/// of each file that had several, and the path index finds a file by any. Only
/// the first was kept before. The `Rename` edge kind says what gave a file
/// another, and takes `edges_by_kind` to seventeen slots and the block from 456
/// to 464 bytes. Forward-only, as every bump before it.
///
/// Bumped to 11 for the host a node is from: a `NodeHost` column, and a `Host`
/// section with one row per host and its number of nodes. A trace can hold
/// several machines, and nothing in the file said which one a node belonged
/// to. `conflicts_by_attr` grew by one slot for the new attribute, taking the
/// block from 448 to 456 bytes. Forward-only, as every bump before it.
///
/// Bumped to 10 for the `UnixSocket` node kind and the `ConnectUnix` edge
/// kind: a unix-domain `connect` is a real IPC flow that reached the kernel,
/// and 195 of the 290 connects on the real auditd capture are unix-family.
/// Before this they were counted as damage, because the model had no node to
/// point at. Both per-kind arrays in `ReportBlock` grew by one slot, taking
/// the block from 432 to 448 bytes. The edge kind is not cosmetic: `endpoints`
/// gives each kind exactly one legal `(src, dst)` pair and `Event::validate`
/// enforces both ends, so a `Connect` landing on a `UnixSocket` would be
/// dropped as invalid rather than stored. No new section: the socket's name
/// lives in the existing `path` attribute. Forward-only, as every bump before
/// it.
///
/// Bumped to 9 for the located attribute conflicts: `conflicts_by_attr`
/// ([u64; 13], one slot per `AttrField`) records WHICH attribute two events
/// disagreed about, where before a conflict was only counted. The block went
/// from 328 to 432 bytes. This paragraph was written when 10 was added -- the
/// 9 bump landed without one, which is the omission the note below exists to
/// prevent. Forward-only, as every bump before it.
///
/// Bumped to 8 for the `Group` node kind and the `RunsAsGroup` edge kind: a
/// process that changes its group identity now has a node to point at, where
/// before the adapter could only count the call as damage. Both per-kind
/// arrays in `ReportBlock` grew by one slot, taking the block from 312 to 328
/// bytes. Format 8 also adds the `NodeGid` section, so a group node carries
/// the gid it stands for; a format 7 snapshot has neither the section nor the
/// wider arrays, and is rebuilt rather than converted. Forward-only, as every
/// bump before it.
///
/// Bumped to 7 for the three fidelity counters in `ReportBlock`:
/// `values_dropped`, `assumed_records` and `weakly_keyed_entities`. What a
/// build discarded, assumed, or keyed weakly qualifies the graph and was
/// previously lost with the build report. They are three facts in three
/// different units -- values, records and entities -- and are NEVER summable,
/// comparable, or a reliability score: one weakly keyed entity is not better
/// or worse than a thousand dropped attributes. Forward-only, as every bump
/// before it.
///
/// Bumped to 6 for the `deduped` slot in `ReportBlock`: whether the edge table
/// was collapsed is a property of the snapshot, not only of the build summary.
/// `duplicate_edges` is counted before the collapse and can exceed the edge
/// count, so without this slot that inversion cannot be told from a broken
/// counter. Forward-only, as every bump before it.
///
/// Bumped to 5 for the edge offset CSR: an edge carries a list of source
/// offsets rather than one, so `--dedupe` can collapse identical edges
/// without discarding the records they came from. Forward-only, as every
/// bump before it.
///
/// Bumped to 4 for the input manifest section: a trace may be several files,
/// so a `source_offset` ordinal is only resolvable alongside the ordered list
/// of inputs and their record counts. Forward-only, as 3 and 2 were.
///
/// Bumped to 3 for the `truncated` slot in `ReportBlock`: a read that stopped
/// at a decode error is now a property of the snapshot, not only of the build
/// summary. As with 2, the break is forward-only: this version reads no older
/// file, and an older binary refuses this one by magic-and-version check
/// rather than misreading a shorter report block.
///
/// Bumped to 2 for the `PipeWrite`/`PipeRead` edge discriminants, the wider
/// `edges_by_kind` block, and the severance sections.
///
/// Several of those bumps changed `ReportBlock`'s size, so that size is pinned
/// by a test beside the struct below. Widening the block without moving this
/// constant now fails in this crate rather than as a benchmark-baseline diff
/// in CI later.
pub const FORMAT_VERSION: u32 = 16;
pub const FLAG_LITTLE_ENDIAN: u32 = 1;
pub const SECTION_ALIGN: usize = 64;
pub const HEADER_LEN: usize = 40;
pub const ENTRY_LEN: usize = 40;

#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct Header {
    pub magic: [u8; 8],
    pub format_version: u32,
    pub flags: u32,
    pub node_count: u64,
    pub edge_count: u64,
    pub section_count: u32,
    pub table_crc32: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct SectionEntry {
    pub id: u16,
    pub elem_size: u16,
    pub _pad: u32,
    pub offset: u64,
    pub len: u64,
    pub elem_count: u64,
    pub crc32: u32,
    pub _pad2: u32,
}

const _: () = assert!(std::mem::size_of::<Header>() == HEADER_LEN);
const _: () = assert!(std::mem::size_of::<SectionEntry>() == ENTRY_LEN);

/// Numeric ingest-report fields, stored as a fixed binary block rather than
/// JSON: text serialization would put key ordering and escaping on the
/// critical path of byte-identical reproducibility.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct ReportBlock {
    pub source_name: u32,
    pub adapter_version: u32,
    pub events_seen: u64,
    pub events_mapped: u64,
    pub events_dropped: u64,
    pub events_malformed: u64,
    pub events_unsupported: u64,
    pub attr_conflicts: u64,
    pub kind_collisions: u64,
    pub duplicate_edges: u64,
    pub unattributable_drops: u64,
    pub severed_nodes: u64,
    pub severed_inbound: u64,
    pub severed_outbound: u64,
    pub limit_applied: u64,
    pub limit_present: u64,
    pub truncated: u64,
    /// Zero or one, like `limit_present`: the block holds no bools, so a flag
    /// is a `u64` here. Appended after `truncated` and before the arrays, the
    /// slot `truncated` took for the same reason.
    pub deduped: u64,
    /// The three fidelity counters, appended after `deduped` and before the
    /// arrays -- the same position `truncated` and `deduped` were each
    /// appended at, for the same reason. Separate facts in separate units;
    /// see `IngestReport` for what each counts.
    pub values_dropped: u64,
    pub assumed_records: u64,
    pub weakly_keyed_entities: u64,
    pub nodes_by_kind: [u64; 7],
    pub edges_by_kind: [u64; 24],
    /// `attr_conflicts` split by attribute, indexed by `AttrField::as_index()`.
    /// An array, so it follows the other arrays rather than taking a scalar's
    /// slot before them. Appending it took the block from 328 to 432 bytes for
    /// format 9.
    pub conflicts_by_attr: [u64; 14],
}

/// The report block's serialized size, pinned.
///
/// `ReportBlock` is `#[repr(C)]` and `Pod`, and the `Pod` derive refuses a type
/// with internal padding, so an accidental *hole* in this struct cannot compile.
/// The other direction had nothing watching it: appending a field silently
/// widens the block, which widens `section_bytes.60`, which invalidates the
/// benchmark baseline in `bench/baselines/quick.json`. No amount of `fmt`,
/// `clippy` or `cargo test` sees a stale baseline -- only the baseline
/// comparison does, and that is the check a local run most easily skips. It has
/// already happened here: `77e6615` took the block from 272 to 280 bytes for
/// format 3, the whole
/// branch merged at `ead9534` with the baseline still saying 272, and `b0dc974`
/// re-blessed it afterwards rather than alongside.
///
/// **When this test fails, the block grew (or shrank), and two things are now
/// owed:** bump `FORMAT_VERSION` above, with a paragraph saying what the new
/// slot is for, and re-bless the quick baseline so `section_bytes.60` matches.
/// Then update the number here. Changing the number alone turns a caught
/// mistake back into the uncaught one.
#[cfg(test)]
mod report_block_size {
    use super::{ReportBlock, FORMAT_VERSION};

    #[test]
    fn the_report_block_size_is_pinned_to_the_format_version() {
        // 520 = 504 plus two more u64 in edges_by_kind, for `Signal` and
        // `ChangeAttributes`.
        //
        // 504 = 496 plus one more u64 in edges_by_kind, for `Link`.
        //
        // 496 = 480 plus two more u64 in edges_by_kind, for `SocketCreate`
        // and `AcceptUnix`.
        //
        // 480 = 464 plus two more u64 in edges_by_kind, for `SocketWrite`
        // and `SocketRead`.
        //
        // 464 = 456 plus one more u64 in edges_by_kind, for `Rename`.
        //
        // 456 = 448 plus one more u64 in conflicts_by_attr, for the host.
        //
        // 448 = source_name (4) + adapter_version (4) + nineteen u64 counters
        // and flags (152) + nodes_by_kind [u64; 7] (56) + edges_by_kind
        // [u64; 16] (128) + conflicts_by_attr [u64; 13] (104). Alignment is 8
        // and 448 is a multiple of it, so the struct carries no trailing pad.
        // Format 9's 432 is the same sum over the six node kinds and fifteen
        // edge kinds it had.
        //
        // 432 = 328 plus conflicts_by_attr [u64; 13] (104). Alignment is 8 and
        // 432 is a multiple of it, so the struct carries no trailing pad.
        //
        // 328 = source_name (4) + adapter_version (4) + nineteen u64 counters
        // and flags (152) + nodes_by_kind [u64; 6] (48) + edges_by_kind
        // [u64; 15] (120). Alignment is 8 and 328 is a multiple of it, so the
        // struct carries no trailing pad either. Format 7's 312 is the same
        // sum over the five node kinds and fourteen edge kinds it had.
        //
        // 312 = source_name (4) + adapter_version (4) + nineteen u64 counters
        // and flags (152) + nodes_by_kind [u64; 5] (40) + edges_by_kind
        // [u64; 14] (112). Alignment is 8 and 312 is a multiple of it, so the
        // struct carries no trailing pad either. Format 6's 288 is the same
        // sum over the sixteen counters it had, before the three fidelity
        // slots were appended.
        //
        // The size is keyed by the version it belongs to, so the pair is what
        // is pinned: bumping `FORMAT_VERSION` without adding its row here
        // fails the `match`, and resizing the block without bumping fails the
        // `assert_eq!`. Add a row per bump; do not edit the old one.
        let expected = match FORMAT_VERSION {
            16 => 520,
            15 => 504,
            14 => 496,
            13 => 480,
            12 => 464,
            11 => 456,
            10 => 448,
            9 => 432,
            8 => 328,
            7 => 312,
            6 => 288,
            v => panic!(
                "FORMAT_VERSION is {v}, which this test has no ReportBlock size for: add `{v} => <size_of::<ReportBlock>()>` above"
            ),
        };
        assert_eq!(
            std::mem::size_of::<ReportBlock>(),
            expected,
            "ReportBlock changed size without FORMAT_VERSION {FORMAT_VERSION} moving: bump FORMAT_VERSION and re-bless bench/baselines/quick.json (section_bytes.60) before changing this number"
        );
    }
}

/// One manifest row: an interned input name and how many source records were
/// counted from it. Fixed-size and `Pod` like every other section's element,
/// with the name held in the string blob rather than inline. A count of zero
/// does not say why -- read and empty, stopped short of, or never reached all
/// look the same.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct ManifestEntry {
    pub name: u32,
    pub _pad: u32,
    pub records: u64,
}

const _: () = assert!(std::mem::size_of::<ManifestEntry>() == 16);

/// One located attribute conflict: a node index, which attribute, and the
/// string-blob id of the value the merge discarded. Three `u32`s, so there is
/// no interior padding for `Pod` to refuse.
///
/// Bounded by construction -- four rows per attribute, so at most 56 -- which is
/// why this is a section of rows and not a per-conflict column: it is O(1) in
/// trace size, not O(conflicts).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct AttrConflictEntry {
    pub node: u32,
    pub attr: u32,
    pub discarded: u32,
}

const _: () = assert!(std::mem::size_of::<AttrConflictEntry>() == 12);

/// One host: its interned name and how many nodes are on it. Ascending by the
/// name's bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct HostEntry {
    pub name: u32,
    pub _pad: u32,
    pub nodes: u64,
}

const _: () = assert!(std::mem::size_of::<HostEntry>() == 16);

/// One name of a file that had several: its node, the interned name and the
/// first time it was seen. Ascending by node, then time.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct NameEntry {
    pub node: u32,
    pub name: u32,
    pub ts: i64,
}

const _: () = assert!(std::mem::size_of::<NameEntry>() == 16);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum SectionId {
    NodeKind = 1,
    NodeFirstTs = 2,
    NodeLastTs = 3,
    NodeEntity = 4,
    NodePid = 5,
    NodePpid = 6,
    NodeUid = 7,
    NodeLocalPort = 8,
    NodeRemotePort = 9,
    NodePath = 10,
    NodeCmdline = 11,
    NodeExe = 12,
    NodeUsername = 13,
    NodeLocalAddr = 14,
    NodeRemoteAddr = 15,
    NodeGid = 16,
    NodeHost = 17,
    EdgeSrc = 20,
    EdgeDst = 21,
    EdgeKind = 22,
    EdgeTs = 23,
    EdgeOffset = 24,
    EdgeOffsetStart = 25,
    OutOffsets = 30,
    OutEdges = 31,
    InOffsets = 32,
    InEdges = 33,
    StringBlob = 40,
    StringOffsets = 41,
    PathIndexKey = 50,
    PathIndexNode = 51,
    PidIndexKey = 52,
    PidIndexNode = 53,
    EntityIndexKey = 54,
    EntityIndexNode = 55,
    Report = 60,
    NodeSevered = 70,
    SeveredNode = 71,
    SeveredReason = 72,
    Manifest = 80,
    AttrConflict = 90,
    Host = 91,
    FileName = 92,
}

impl SectionId {
    /// Every section a snapshot must contain, in the order the writer
    /// emits them. The loader uses this to reject a file that is missing
    /// a section, so no accessor can fault on a hole later.
    pub(crate) const ALL: [SectionId; 43] = [
        SectionId::NodeKind,
        SectionId::NodeFirstTs,
        SectionId::NodeLastTs,
        SectionId::NodeEntity,
        SectionId::NodePid,
        SectionId::NodePpid,
        SectionId::NodeUid,
        SectionId::NodeGid,
        SectionId::NodeLocalPort,
        SectionId::NodeRemotePort,
        SectionId::NodePath,
        SectionId::NodeCmdline,
        SectionId::NodeExe,
        SectionId::NodeUsername,
        SectionId::NodeLocalAddr,
        SectionId::NodeRemoteAddr,
        SectionId::NodeHost,
        SectionId::EdgeSrc,
        SectionId::EdgeDst,
        SectionId::EdgeKind,
        SectionId::EdgeTs,
        SectionId::EdgeOffset,
        SectionId::EdgeOffsetStart,
        SectionId::OutOffsets,
        SectionId::OutEdges,
        SectionId::InOffsets,
        SectionId::InEdges,
        SectionId::StringBlob,
        SectionId::StringOffsets,
        SectionId::PathIndexKey,
        SectionId::PathIndexNode,
        SectionId::PidIndexKey,
        SectionId::PidIndexNode,
        SectionId::EntityIndexKey,
        SectionId::EntityIndexNode,
        SectionId::Report,
        SectionId::NodeSevered,
        SectionId::SeveredNode,
        SectionId::SeveredReason,
        SectionId::Manifest,
        SectionId::AttrConflict,
        SectionId::Host,
        SectionId::FileName,
    ];

    /// The element width each section is cast to when it is read. The
    /// writer derives this from the column type; the loader compares it
    /// against what the file declares, so a forged `elem_size` cannot
    /// steer an accessor into a ragged cast later.
    pub(crate) fn elem_size(self) -> u16 {
        match self {
            SectionId::NodeKind
            | SectionId::NodeSevered
            | SectionId::EdgeKind
            | SectionId::StringBlob => 1,
            SectionId::NodePid
            | SectionId::NodePpid
            | SectionId::NodeUid
            | SectionId::NodeGid
            | SectionId::NodeLocalPort
            | SectionId::NodeRemotePort
            | SectionId::NodePath
            | SectionId::NodeCmdline
            | SectionId::NodeExe
            | SectionId::NodeUsername
            | SectionId::NodeLocalAddr
            | SectionId::NodeRemoteAddr
            | SectionId::NodeHost
            | SectionId::EdgeSrc
            | SectionId::EdgeDst
            | SectionId::EdgeOffsetStart
            | SectionId::OutOffsets
            | SectionId::OutEdges
            | SectionId::InOffsets
            | SectionId::InEdges
            | SectionId::StringOffsets
            | SectionId::PathIndexKey
            | SectionId::PathIndexNode
            | SectionId::PidIndexKey
            | SectionId::PidIndexNode
            | SectionId::EntityIndexNode
            | SectionId::SeveredNode
            | SectionId::SeveredReason => 4,
            SectionId::NodeFirstTs
            | SectionId::NodeLastTs
            | SectionId::EdgeTs
            | SectionId::EdgeOffset => 8,
            SectionId::NodeEntity | SectionId::EntityIndexKey => 16,
            SectionId::Report => std::mem::size_of::<ReportBlock>() as u16,
            SectionId::Manifest => std::mem::size_of::<ManifestEntry>() as u16,
            SectionId::AttrConflict => std::mem::size_of::<AttrConflictEntry>() as u16,
            SectionId::Host => std::mem::size_of::<HostEntry>() as u16,
            SectionId::FileName => std::mem::size_of::<NameEntry>() as u16,
        }
    }

    /// How many elements this section must hold, given the counts the header
    /// declares. `None` for the sections whose length the header does not
    /// determine: the string blob and its offsets (string count is not a
    /// header field) and the three lookup indexes (each filters out nodes
    /// that lack the indexed attribute).
    ///
    /// This is what ties a section body to the header. `open` deliberately
    /// does not hash bodies, so a declared length that disagrees with the
    /// header is the only cheap evidence of bit-rot available on the fast
    /// path — and an adjacency array shorter or longer than it claims is
    /// exactly what turns into an out-of-range edge index at query time.
    pub(crate) fn expected_elem_count(self, node_count: u64, edge_count: u64) -> Option<u64> {
        Some(match self {
            SectionId::NodeKind
            | SectionId::NodeSevered
            | SectionId::NodeFirstTs
            | SectionId::NodeLastTs
            | SectionId::NodeEntity
            | SectionId::NodePid
            | SectionId::NodePpid
            | SectionId::NodeUid
            | SectionId::NodeGid
            | SectionId::NodeLocalPort
            | SectionId::NodeRemotePort
            | SectionId::NodePath
            | SectionId::NodeCmdline
            | SectionId::NodeExe
            | SectionId::NodeUsername
            | SectionId::NodeLocalAddr
            | SectionId::NodeRemoteAddr
            | SectionId::NodeHost => node_count,
            SectionId::EdgeSrc
            | SectionId::EdgeDst
            | SectionId::EdgeKind
            | SectionId::EdgeTs
            | SectionId::OutEdges
            | SectionId::InEdges => edge_count,
            // saturating: a forged header may declare u64::MAX nodes, and the
            // comparison must reject it rather than wrap to zero.
            SectionId::OutOffsets | SectionId::InOffsets => node_count.saturating_add(1),
            // saturating for the same reason: a trailing total follows the edges.
            SectionId::EdgeOffsetStart => edge_count.saturating_add(1),
            // One entry per source record, and a deduplicated edge owns many:
            // the header cannot pin it. `open` checks it against the last
            // entry of `EdgeOffsetStart` instead.
            SectionId::EdgeOffset => return None,
            SectionId::Report => 1,
            // Every node enters the entity index, unfiltered, so the header
            // determines this pair exactly.
            SectionId::EntityIndexKey | SectionId::EntityIndexNode => node_count,
            // The path and pid indexes skip nodes carrying the absent
            // sentinel, so their length is a property of the data rather than
            // of the header. `open` bounds them pairwise instead.
            // The severance table holds one row per SEVERED node, so its
            // length is a property of the data rather than of the header.
            // `open` bounds the pair against each other instead.
            SectionId::SeveredNode | SectionId::SeveredReason => return None,
            // One row per input the build was given: the operator's argument
            // list, not a property of the graph, so the header cannot pin it.
            SectionId::Manifest => return None,
            // Up to four rows per attribute that conflicted, so its length is
            // a property of the data rather than of the header, as for the
            // manifest and the severance table. `open` bounds it instead.
            SectionId::AttrConflict => return None,
            // One row per host, which the header does not count. `open` checks
            // the rows against the node count instead.
            SectionId::Host => return None,
            // One row per name of a file that had several.
            SectionId::FileName => return None,
            SectionId::StringBlob
            | SectionId::StringOffsets
            | SectionId::PathIndexKey
            | SectionId::PathIndexNode
            | SectionId::PidIndexKey
            | SectionId::PidIndexNode => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    #[error("io error: {0}")]
    Io(String),
    #[error("not an Aetia snapshot: bad magic")]
    BadMagic,
    #[error("unsupported snapshot format version {found}, expected {expected}")]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("snapshot was written on a big-endian platform")]
    NotLittleEndian,
    #[error("section table failed its checksum")]
    CorruptTable,
    #[error("section {id} failed its checksum")]
    CorruptSection { id: u16 },
    /// Found by reading a value, not by hashing: the accessor that met it was
    /// in the named section, and the fault may lie in one that points there.
    #[error(
        "the snapshot is corrupt: a value read from section {id} is one no sound \
         snapshot holds; `aetia inspect --verify` checks every section"
    )]
    Inconsistent { id: u16 },
    #[error("section {id} is not 64-byte aligned")]
    Misaligned { id: u16 },
    #[error("snapshot file is truncated")]
    Truncated,
}

#[cfg(test)]
mod attr_conflict_section {
    use super::{AttrConflictEntry, SectionId};

    #[test]
    fn an_attr_conflict_row_is_twelve_bytes() {
        assert_eq!(std::mem::size_of::<AttrConflictEntry>(), 12);
    }

    #[test]
    fn attr_conflict_is_a_known_section_with_a_declared_width() {
        assert!(SectionId::ALL.contains(&SectionId::AttrConflict));
        assert_eq!(
            SectionId::AttrConflict.elem_size(),
            std::mem::size_of::<AttrConflictEntry>() as u16
        );
    }
}
