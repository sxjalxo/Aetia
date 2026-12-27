use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use aetia_model::{EntityId, EntityRef, SourceError};

use crate::entity::entity_from_record;
use crate::reader::{CdmVersion, RecordStream};
use crate::value::{as_i64, as_str, as_uuid, attr, branch_disagreement, field, variant, Acct};

/// How much a file may put in the graph, as a multiple of its own size.
///
/// A container may be compressed, and a run of one letter or of one record
/// compresses a thousandfold, so 300 KB could fill a gigabyte. A genuine log
/// comes nowhere near: E3 shrinks 7.7 times in large deflated blocks, which is
/// 30 bytes or more for an average record, and what it keeps is a small part
/// of what it holds.
const MAX_GROWTH: u64 = 16;

/// What each record counts for besides its text. An event leaves an edge
/// however little it says, and any record takes time to decode.
const RECORD: usize = 64;

/// A path no longer than this is not counted. A few bytes of record come with
/// each, so they cannot expand far, and remembering which objects already have
/// one is spared for all but the rare long path.
const SHORT_PATH: usize = 256;

/// What a `KindIndex::build` pass saw, field by field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexCounts {
    /// Items the stream yielded, including the one that failed to decode.
    /// Counts attempts, not successes: `Event` records count here too.
    pub records: u64,
    /// Distinct entities held in the index, one per UUID.
    pub entities: u64,
    /// Entity-shaped records this adapter does not map, or whose UUID does not
    /// decode. `Event` records are never counted here.
    pub unsupported: u64,
    /// Items that could not be used: a decode error, or a record whose envelope
    /// does not resolve to a datum branch. A decode error also sets `truncated`.
    pub malformed: u64,
    /// True when a decode error ended the read early. `RecordStream` fuses after
    /// an error, so records after it were never seen and the index is partial.
    pub truncated: bool,
    /// Attributes dropped because a PRESENT value could not be used. Not a
    /// record counter: the record itself was read and used (an entity kept its
    /// node, an event went on to pass two), so this is the one loss class that
    /// does not appear in `records`, `unsupported` or `malformed`. The record
    /// can still be in one of those for its own reason: an event whose path
    /// counted here may be rejected in pass two, so this and `malformed` are
    /// not counts of distinct records. See `AttrLoss`.
    pub attrs_lost: crate::entity::AttrLoss,
    /// Records whose UUID was already indexed. The first record for a UUID
    /// wins; each later one is dropped and counted here.
    pub duplicates: u64,
    /// The subset of `duplicates` whose kind differs from the stored entity's.
    pub kind_conflicts: u64,
    /// True when a `limit` stopped the read with records still unread. A
    /// bounded index holds only the entities defined in those first records.
    pub cut_short: bool,
    /// Indices of the earlier and the later input whose time spans overlap:
    /// the later one holds an event stamped before the earlier one's last.
    /// `None` when the inputs run in stream order. An input with no timestamped
    /// event has no span and is never flagged. Only the first overlap is kept.
    pub out_of_order: Option<(usize, usize)>,
}

/// What every entity in a trace is, built by reading the file once.
///
/// A CDM `Event` names its subject and object by bare UUID, and the same
/// `EventType` means different things depending on what the object turns out
/// to be — so events cannot be mapped until every entity's kind is known.
/// Holding one `EntityRef` per distinct entity is bounded by the number of
/// entities rather than the number of events, which is what makes a second
/// pass cheaper than buffering unresolved events.
#[derive(Debug, Default)]
pub struct KindIndex {
    entities: HashMap<EntityId, EntityRef>,
    counts: IndexCounts,
    /// `counts.unsupported`, broken down by CDM record type name. Bounded by
    /// the number of distinct type names, not by the number of records.
    unsupported_reasons: HashMap<String, u64>,
    /// `counts.malformed`, broken down by cause. Three causes reach it and the
    /// bare total tells them apart from none of each other: a decode error, a
    /// CDM20 record whose `RecordType` contradicts its own union index, and an
    /// envelope that resolves to no datum branch. Bounded: a decode error ends
    /// the read so it contributes one key, and a contradiction's text names a
    /// record type and a branch index, both from fixed tables.
    malformed_reasons: HashMap<String, u64>,
    /// Source records read from each input, in the order given. Zero for an
    /// input the read never reached, or reached with nothing left of a limit.
    pub(crate) input_records: Vec<u64>,
    /// The release of the first input opened, and that input, which every
    /// later one must match. `None` when there were no inputs.
    pub(crate) release: Option<(CdmVersion, PathBuf)>,
    /// Objects an event has already given a path longer than `SHORT_PATH`. The
    /// graph keeps an object's first path, so only that one is counted.
    long_paths: HashSet<EntityId>,
}

/// What one input may still put in the graph.
struct Room<'a> {
    path: &'a Path,
    left: u64,
}

impl Room<'_> {
    fn of(path: &Path) -> Result<Room<'_>, SourceError> {
        let len = std::fs::metadata(path)
            .map_err(|e| SourceError::Io(e.to_string()))?
            .len();
        Ok(Room {
            path,
            left: len.saturating_mul(MAX_GROWTH),
        })
    }

    /// Running out fails the build. No genuine log gets here, so there is no
    /// good part of the file to keep.
    fn take(&mut self, len: usize, offset: u64) -> Result<(), SourceError> {
        self.left = self
            .left
            .checked_sub(len as u64)
            .ok_or_else(|| SourceError::Malformed {
                offset,
                reason: format!(
                    "the records of {} up to here hold more than {MAX_GROWTH} times the size of the file, so it was built to expand and is refused",
                    self.path.display()
                ),
            })?;
        Ok(())
    }
}

impl KindIndex {
    #[cfg(test)]
    pub fn build(paths: &[PathBuf], schema: Option<&Path>) -> Result<KindIndex, SourceError> {
        KindIndex::build_limited(paths, schema, None)
    }

    /// Like `build`, but reads at most `limit` source records, malformed ones
    /// included, across the whole logical trace. Pass two must read the same
    /// prefix, or the two passes disagree.
    ///
    /// Several inputs are one stream: every file is indexed before any event is
    /// mapped, so an event in a later file resolves an entity defined in an
    /// earlier one.
    pub fn build_limited(
        paths: &[PathBuf],
        schema: Option<&Path>,
        limit: Option<u64>,
    ) -> Result<KindIndex, SourceError> {
        let mut index = KindIndex::default();
        // The last input that had a span, and where that span ended.
        let mut prev: Option<(usize, i64)> = None;
        for (i, path) in paths.iter().enumerate() {
            let before = index.counts.records;
            // The limit bounds the whole logical trace, so each file gets what
            // is left of it. The first file reached with nothing left is still
            // opened and recorded with zero records. After that, or after a
            // decode error, the loop breaks: later files are never opened and
            // are recorded with zero without being read.
            if let Some((first, last)) = index.build_one(path, schema, limit)? {
                if let Some((p, p_last)) = prev {
                    if first < p_last && index.counts.out_of_order.is_none() {
                        index.counts.out_of_order = Some((p, i));
                    }
                }
                prev = Some((i, last));
            }
            index.input_records.push(index.counts.records - before);
            if index.counts.truncated || index.counts.cut_short {
                // One stream: a decode error or an exhausted bound stops the
                // rest. Remaining inputs are recorded with zero records.
                for _ in index.input_records.len()..paths.len() {
                    index.input_records.push(0);
                }
                break;
            }
        }
        Ok(index)
    }

    /// Hold every input to the first one's release. A snapshot records one
    /// source name, so a mixed read would claim one release for a graph built
    /// from both. That is a wrong input rather than damage among good records,
    /// so it fails the build and is not counted.
    fn check_release(&mut self, path: &Path, found: CdmVersion) -> Result<(), SourceError> {
        let (expected, first) = self
            .release
            .get_or_insert_with(|| (found, path.to_path_buf()));
        if found == *expected {
            return Ok(());
        }
        Err(SourceError::Void(aetia_model::VoidRead {
            input: path.display().to_string(),
            reason: format!(
                "input {} is CDM {:?}, but input {} is CDM {:?}: one build reads one release, because the snapshot records a single source and would claim it for records of both, so the read stops here",
                path.display(),
                found.version_string(),
                first.display(),
                expected.version_string()
            ),
        }))
    }

    fn build_one(
        &mut self,
        path: &Path,
        schema: Option<&Path>,
        limit: Option<u64>,
    ) -> Result<Option<(i64, i64)>, SourceError> {
        let mut stream = RecordStream::open(path, schema)?;
        self.check_release(path, stream.version())?;
        let mut room = Room::of(path)?;
        // First and last positive event timestamp in this file. Pass two drops
        // a zero or negative one, so it is no part of the span.
        let mut span: Option<(i64, i64)> = None;

        loop {
            if limit.is_some_and(|n| self.counts.records >= n) {
                self.counts.cut_short = stream.next().is_some();
                break;
            }
            let Some(item) = stream.next() else { break };
            self.counts.records += 1;
            let (ordinal, value) = match item {
                Ok(pair) => pair,
                Err(e) => {
                    // The stream fuses after an error, so nothing after this
                    // record is read. The partial index is still returned.
                    self.counts.malformed += 1;
                    self.counts.truncated = true;
                    *self
                        .malformed_reasons
                        .entry(format!("a record could not be decoded: {e}"))
                        .or_default() += 1;
                    break;
                }
            };
            room.take(RECORD, ordinal)?;

            // A CDM20 record that contradicts itself is damage, and neither of
            // its two names is believed. Pass two's error carries the reason.
            if let Some(reason) = branch_disagreement(&value, stream.version()) {
                self.counts.malformed += 1;
                *self.malformed_reasons.entry(reason).or_default() += 1;
                continue;
            }

            let Some((name, record)) = variant(&value, stream.version()) else {
                self.counts.malformed += 1;
                // The same words pass two uses for this record, so the two
                // passes name one defect one way.
                *self
                    .malformed_reasons
                    .entry("datum is not a recognisable union branch".to_string())
                    .or_default() += 1;
                continue;
            };

            // Events are relationships, not entities; they are pass two's job
            // and are neither indexed nor counted as unsupported here.
            if name == "Event" {
                if let Some(ts) = field(record, "timestampNanos")
                    .and_then(as_i64)
                    .filter(|&t| t > 0)
                {
                    span = Some((span.map_or(ts, |(f, _)| f), ts));
                }
                // The one attribute this adapter reads on the event path. Pass
                // two reads it again, for use; this read exists only to account
                // for a value that is present and cannot convert, which pass two
                // cannot do because `AttrLoss` is pass one's. The value is
                // dropped here: events stay pass two's job and pass one keeps no
                // per-event state.
                let path = attr(record, "predicateObjectPath").read(
                    Acct::Count(
                        &mut self.counts.attrs_lost.event_path,
                        &mut self.counts.attrs_lost.overflowed,
                    ),
                    as_str,
                );
                if let Some(p) = path.filter(|p| p.len() > SHORT_PATH) {
                    let object = field(record, "predicateObject").and_then(as_uuid);
                    if object.is_some_and(|o| self.long_paths.insert(EntityId(o))) {
                        room.take(p.len(), ordinal)?;
                    }
                }
                continue;
            }

            match entity_from_record(name, record, &mut self.counts.attrs_lost) {
                // First record for a UUID wins, matching how the graph builder
                // merges attributes. A later record is dropped and counted.
                Some(entity) => match self.entities.entry(entity.id) {
                    Entry::Vacant(slot) => {
                        self.counts.entities += 1;
                        room.take(entity.attrs.text_len(), ordinal)?;
                        slot.insert(entity);
                    }
                    Entry::Occupied(slot) => {
                        self.counts.duplicates += 1;
                        if slot.get().kind != entity.kind {
                            self.counts.kind_conflicts += 1;
                        }
                    }
                },
                None => {
                    self.counts.unsupported += 1;
                    let reason = crate::entity::unsupported_reason(name, record);
                    *self.unsupported_reasons.entry(reason).or_default() += 1;
                }
            }
        }

        // After the loop, not inside it: this catches the void whichever
        // `break` ended iteration — limit reached, decode error, or the
        // stream running out.
        if let Some(v) = stream.void() {
            return Err(SourceError::Void(v.clone()));
        }

        Ok(span)
    }

    pub fn entity(&self, id: EntityId) -> Option<&EntityRef> {
        self.entities.get(&id)
    }

    pub fn counts(&self) -> IndexCounts {
        self.counts
    }

    /// Why `counts().unsupported` is what it is. The key is the CDM record
    /// type name or a more specific reason; see `entity::unsupported_reason`
    /// for the full list and which are gaps and which are damage.
    pub fn unsupported_reasons(&self) -> &HashMap<String, u64> {
        &self.unsupported_reasons
    }

    /// Why `counts().malformed` is what it is. Without this the count is three
    /// causes in one number: pass two returns each as a `SourceError::Malformed`
    /// carrying its reason, and pass one had nowhere to put it.
    pub fn malformed_reasons(&self) -> &HashMap<String, u64> {
        &self.malformed_reasons
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EntityId, NodeKind};
    use apache_avro::types::Value;

    fn kind_of(idx: &KindIndex, id: EntityId) -> Option<NodeKind> {
        idx.entity(id).map(|e| e.kind)
    }

    use aetia_fixtures::{cdm_uuid as uuid, datum, wrap};

    /// A permissive stand-in: the index only reads the datum branch, so the
    /// fixture schema needs to round-trip a record, not mirror all of CDM.
    const WRAPPER_SCHEMA_JSON: &str = r#"{"type":"map","values":{"type":"map","values":["null","string","long",
               {"type":"fixed","name":"UUID","size":16}]}}"#;

    fn wrapper_schema() -> apache_avro::Schema {
        apache_avro::Schema::parse_str(WRAPPER_SCHEMA_JSON).expect("fixture schema")
    }

    /// Each test writes under its own directory, named after the test, so
    /// parallel tests never share a fixture file.
    fn fixture_dir(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("aetia-cadets-index").join(test);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write(test: &str, name: &str, records: &[Value]) -> std::path::PathBuf {
        let path = fixture_dir(test).join(name);
        crate::write_ocf(&path, records, &wrapper_schema()).expect("write");
        path
    }

    /// A raw datum stream (no container header) plus the schema file it needs.
    /// Returns the data path and the schema path.
    fn write_raw(
        test: &str,
        name: &str,
        records: &[Value],
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = fixture_dir(test);
        let schema_path = dir.join("schema.avsc");
        std::fs::write(&schema_path, WRAPPER_SCHEMA_JSON).expect("schema file");
        let schema = wrapper_schema();
        let mut bytes = Vec::new();
        for r in records {
            bytes.extend(
                apache_avro::writer::datum::GenericDatumWriter::builder(&schema)
                    .build()
                    .and_then(|w| w.write_value_to_vec(r.clone()))
                    .expect("datum"),
            );
        }
        let data_path = dir.join(name);
        std::fs::write(&data_path, bytes).expect("raw data");
        (data_path, schema_path)
    }

    #[test]
    fn every_mapped_entity_is_indexed_with_its_kind() {
        let path = write(
            "every_mapped_entity_is_indexed_with_its_kind",
            "kinds.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(4991)),
                        ("startTimestampNanos", Value::Long(1000)),
                    ],
                ),
                datum("FileObject", vec![("uuid", uuid(2))]),
                datum(
                    "NetFlowObject",
                    vec![
                        ("uuid", uuid(3)),
                        ("localAddress", Value::String("10.0.0.5".into())),
                        ("localPort", Value::Long(1)),
                        ("remoteAddress", Value::String("81.49.200.166".into())),
                        ("remotePort", Value::Long(80)),
                    ],
                ),
            ],
        );

        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(kind_of(&idx, EntityId(1)), Some(NodeKind::Process));
        assert_eq!(kind_of(&idx, EntityId(2)), Some(NodeKind::File));
        assert_eq!(kind_of(&idx, EntityId(3)), Some(NodeKind::NetworkEndpoint));
        assert_eq!(kind_of(&idx, EntityId(99)), None);
        assert_eq!(idx.counts().entities, 3);
    }

    #[test]
    fn the_indexed_entity_keeps_the_attributes_from_its_record() {
        let path = write(
            "the_indexed_entity_keeps_the_attributes_from_its_record",
            "attrs.bin",
            &[datum(
                "Subject",
                vec![
                    ("uuid", uuid(1)),
                    ("type", Value::String("SUBJECT_PROCESS".into())),
                    ("cid", Value::Long(4991)),
                    ("startTimestampNanos", Value::Long(1000)),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        let e = idx.entity(EntityId(1)).expect("indexed");
        assert_eq!(e.attrs.pid, Some(4991));
    }

    #[test]
    fn events_are_not_entities_and_do_not_enter_the_index() {
        let path = write(
            "events_are_not_entities_and_do_not_enter_the_index",
            "withevent.bin",
            &[
                datum("FileObject", vec![("uuid", uuid(2))]),
                datum(
                    "Event",
                    vec![
                        ("uuid", uuid(50)),
                        ("type", Value::String("EVENT_WRITE".into())),
                        ("timestampNanos", Value::Long(10)),
                    ],
                ),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 1, "only the file is an entity");
        assert_eq!(kind_of(&idx, EntityId(50)), None);
        assert_eq!(idx.counts().records, 2);
        assert_eq!(
            idx.counts().unsupported,
            0,
            "an event is neither indexed nor unsupported"
        );
    }

    #[test]
    fn unmapped_record_types_are_counted_not_silently_skipped() {
        let path = write(
            "unmapped_record_types_are_counted_not_silently_skipped",
            "unmapped.bin",
            &[
                datum("MemoryObject", vec![("uuid", uuid(4))]),
                datum("SrcSinkObject", vec![("uuid", uuid(5))]),
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(6)),
                        ("type", Value::String("SUBJECT_THREAD".into())),
                        ("cid", Value::Long(7)),
                        ("startTimestampNanos", Value::Long(1)),
                    ],
                ),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 0);
        assert_eq!(
            idx.counts().unsupported,
            3,
            "two record types plus a thread subject"
        );
    }

    #[test]
    fn a_mapped_record_with_an_undecodable_uuid_is_unsupported() {
        let path = write(
            "a_mapped_record_with_an_undecodable_uuid_is_unsupported",
            "baduuid.bin",
            &[datum(
                "FileObject",
                vec![("uuid", Value::String("not-a-uuid".into()))],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 0);
        assert_eq!(idx.counts().unsupported, 1);
        assert_eq!(idx.counts().malformed, 0);
    }

    #[test]
    fn a_repeated_uuid_keeps_the_first_record_seen() {
        let path = write(
            "a_repeated_uuid_keeps_the_first_record_seen",
            "repeat.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(111)),
                        ("startTimestampNanos", Value::Long(1)),
                    ],
                ),
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(222)),
                        ("startTimestampNanos", Value::Long(2)),
                    ],
                ),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().entities, 1);
        assert_eq!(idx.entity(EntityId(1)).unwrap().attrs.pid, Some(111));
        let c = idx.counts();
        assert_eq!(c.records, 2);
        assert_eq!(c.entities, 1);
        assert_eq!(c.duplicates, 1);
        assert_eq!(c.kind_conflicts, 0);
    }

    #[test]
    fn a_repeated_uuid_with_a_different_kind_is_a_conflict() {
        let path = write(
            "a_repeated_uuid_with_a_different_kind_is_a_conflict",
            "conflict.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(111)),
                        ("startTimestampNanos", Value::Long(1)),
                    ],
                ),
                datum("FileObject", vec![("uuid", uuid(1))]),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(
            kind_of(&idx, EntityId(1)),
            Some(NodeKind::Process),
            "first wins"
        );
        let c = idx.counts();
        assert_eq!(c.duplicates, 1);
        assert_eq!(c.kind_conflicts, 1);
    }

    #[test]
    fn a_record_whose_envelope_is_rejected_is_skipped_and_the_stream_continues() {
        // Two branches in one datum: variant() rejects the envelope. This is a
        // skip, not a decode error, so the next record must still be read.
        let two_branches = Value::Map(std::collections::HashMap::from([
            (
                format!("{}.FileObject", crate::CDM18_NAMESPACE),
                Value::Map(std::collections::HashMap::from([(
                    "uuid".to_string(),
                    wrap(uuid(8)),
                )])),
            ),
            (
                "extra".to_string(),
                Value::Map(std::collections::HashMap::new()),
            ),
        ]));
        let path = write(
            "a_record_whose_envelope_is_rejected_is_skipped_and_the_stream_continues",
            "envelope.bin",
            &[two_branches, datum("FileObject", vec![("uuid", uuid(9))])],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        let c = idx.counts();
        assert_eq!(c.malformed, 1);
        assert!(!c.truncated, "a skipped envelope does not end the read");
        assert_eq!(kind_of(&idx, EntityId(9)), Some(NodeKind::File));
        assert_eq!(c.records, 2);
    }

    #[test]
    fn a_truncated_file_keeps_the_entities_read_before_the_error() {
        let (path, schema) = write_raw(
            "a_truncated_file_keeps_the_entities_read_before_the_error",
            "truncated.bin",
            &[
                datum("FileObject", vec![("uuid", uuid(1))]),
                datum("FileObject", vec![("uuid", uuid(2))]),
                datum("FileObject", vec![("uuid", uuid(3))]),
            ],
        );
        // Drop the final byte: the last record's map terminator is gone, so the
        // decoder hits end-of-file inside that record.
        let mut bytes = std::fs::read(&path).expect("read back");
        bytes.pop();
        std::fs::write(&path, bytes).expect("truncate");

        let idx = KindIndex::build(std::slice::from_ref(&path), Some(&schema))
            .expect("partial index is Ok");
        let c = idx.counts();
        assert!(c.truncated);
        assert_eq!(c.malformed, 1);
        assert_eq!(c.records, 3);
        assert_eq!(kind_of(&idx, EntityId(1)), Some(NodeKind::File));
        assert_eq!(kind_of(&idx, EntityId(2)), Some(NodeKind::File));
        assert_eq!(
            kind_of(&idx, EntityId(3)),
            None,
            "read after the error: never seen"
        );
    }

    #[test]
    fn a_void_found_by_the_limit_probe_still_fails_the_build() {
        // With a limit of zero the only read is the probe for `cut_short`, so
        // it is the probe that latches the void and gets `None` back.
        let dir = fixture_dir("a_void_found_by_the_limit_probe_still_fails_the_build");
        let p = aetia_fixtures::cdm20_trace_declaring_version(&dir, "18").expect("fixture");
        let got = KindIndex::build_limited(&[p], None, Some(0));
        assert!(
            matches!(got, Err(SourceError::Void(_))),
            "got {:?}",
            got.err()
        );
    }

    #[test]
    fn the_raw_stream_path_indexes_the_same_way() {
        let (path, schema) = write_raw(
            "the_raw_stream_path_indexes_the_same_way",
            "raw.bin",
            &[
                datum(
                    "Subject",
                    vec![
                        ("uuid", uuid(1)),
                        ("type", Value::String("SUBJECT_PROCESS".into())),
                        ("cid", Value::Long(4991)),
                        ("startTimestampNanos", Value::Long(1000)),
                    ],
                ),
                datum("FileObject", vec![("uuid", uuid(2))]),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), Some(&schema)).expect("index");
        assert_eq!(kind_of(&idx, EntityId(1)), Some(NodeKind::Process));
        assert_eq!(kind_of(&idx, EntityId(2)), Some(NodeKind::File));
        assert_eq!(idx.entity(EntityId(1)).unwrap().attrs.pid, Some(4991));
        let c = idx.counts();
        assert_eq!(c.records, 2);
        assert!(!c.truncated);
        assert_eq!(c.malformed, 0);
    }

    #[test]
    fn an_empty_file_indexes_nothing_without_erroring() {
        let path = write(
            "an_empty_file_indexes_nothing_without_erroring",
            "empty.bin",
            &[],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert!((idx.counts().entities == 0));
        assert_eq!(idx.counts().records, 0);
    }

    #[test]
    fn unsupported_records_are_tallied_by_reason_with_gaps_kept_apart_from_damage() {
        let thread = |n: u8, ty: &str| {
            datum(
                "Subject",
                vec![("uuid", uuid(n)), ("type", Value::String(ty.into()))],
            )
        };
        let path = write(
            "unsupported_records_are_tallied_by_reason_with_gaps_kept_apart_from_damage",
            "t.bin",
            &[
                datum("FileObject", vec![("uuid", uuid(1))]),
                // Gaps: no mapping for the type.
                datum("SrcSinkObject", vec![("uuid", uuid(2))]),
                datum("SrcSinkObject", vec![("uuid", uuid(3))]),
                // A gap even with no uuid at all: the type has none in its schema.
                datum("TimeMarker", vec![]),
                datum("MemoryObject", vec![]),
                // Gap: a subject that is not a process.
                thread(4, "SUBJECT_THREAD"),
                thread(5, "SUBJECT_THREAD"),
                thread(6, "SUBJECT_UNIT"),
                // Damage: mapped types that are not what CDM says.
                datum("FileObject", vec![]),
                datum("Subject", vec![("uuid", uuid(7))]),
            ],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        let reasons = idx.unsupported_reasons();
        let want: [(&str, u64); 7] = [
            ("SrcSinkObject", 2),
            ("TimeMarker", 1),
            ("MemoryObject", 1),
            ("Subject of type SUBJECT_THREAD", 2),
            ("Subject of type SUBJECT_UNIT", 1),
            ("FileObject with an undecodable uuid", 1),
            ("Subject with a missing or unreadable type", 1),
        ];
        for (reason, n) in want {
            assert_eq!(reasons.get(reason), Some(&n), "{reason}: {reasons:?}");
        }
        assert_eq!(reasons.len(), want.len(), "{reasons:?}");
        assert_eq!(idx.counts().unsupported, 9);
        assert_eq!(
            reasons.values().sum::<u64>(),
            idx.counts().unsupported,
            "the breakdown accounts for every unsupported record"
        );
    }

    #[test]
    fn a_clean_trace_has_no_unsupported_reasons() {
        let path = write(
            "a_clean_trace_has_no_unsupported_reasons",
            "t.bin",
            &[datum("FileObject", vec![("uuid", uuid(1))])],
        );
        assert!(KindIndex::build(std::slice::from_ref(&path), None)
            .unwrap()
            .unsupported_reasons()
            .is_empty());
    }

    /// A present `predicateObjectPath` that is not a string is a value the
    /// event path read and could not convert. Pass one is the only pass
    /// holding an `AttrLoss`, so it is counted here. Unreachable under CDM's
    /// own schema, where the field is a `["null","string"]` union; reachable
    /// through `build --schema`, which this permissive fixture stands in for.
    #[test]
    fn a_non_string_event_path_is_counted() {
        let path = write(
            "a_non_string_event_path_is_counted",
            "badpath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::Long(7)),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(
            idx.counts().attrs_lost.event_path,
            1,
            "the path was unusable"
        );
        assert_eq!(
            idx.counts().attrs_lost.total().value,
            1,
            "and it reaches the total the fidelity counter reads"
        );
        assert_eq!(
            idx.counts().unsupported,
            0,
            "an event is still neither indexed nor unsupported"
        );
    }

    /// An absent path loses nothing. The distinction the counter exists for:
    /// absence and an unusable value both reach the model as nothing.
    #[test]
    fn an_absent_event_path_is_not_counted() {
        let path = write(
            "an_absent_event_path_is_not_counted",
            "nopath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 0);
    }

    /// A null path is absence written down. `field` unwraps Avro unions, so a
    /// union-wrapped null arrives as `Some(&Value::Null)`; `Attr::read` filters
    /// it before the converter runs, which is what keeps it out of the count.
    #[test]
    fn a_null_event_path_is_not_counted() {
        let path = write(
            "a_null_event_path_is_not_counted",
            "nullpath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::Null),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 0);
    }

    /// A usable path converted. Whether pass two then has anywhere to put it
    /// depends on the target's kind, which is pass two's business and not a
    /// conversion failure either way.
    #[test]
    fn a_usable_event_path_is_not_counted() {
        let path = write(
            "a_usable_event_path_is_not_counted",
            "goodpath.bin",
            &[datum(
                "Event",
                vec![
                    ("uuid", uuid(50)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::String("/etc/passwd".into())),
                ],
            )],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 0);
    }

    /// Counted per VALUE, matching `values_dropped`'s documented rule: two
    /// records carrying the same unusable path count twice.
    #[test]
    fn each_unusable_event_path_counts_again() {
        let bad = |u: u8| {
            datum(
                "Event",
                vec![
                    ("uuid", uuid(u)),
                    ("type", Value::String("EVENT_WRITE".into())),
                    ("timestampNanos", Value::Long(10)),
                    ("predicateObjectPath", Value::Long(7)),
                ],
            )
        };
        let path = write(
            "each_unusable_event_path_counts_again",
            "twobad.bin",
            &[bad(50), bad(51)],
        );
        let idx = KindIndex::build(std::slice::from_ref(&path), None).expect("index");
        assert_eq!(idx.counts().attrs_lost.event_path, 2);
    }
}
