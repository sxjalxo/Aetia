use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use aetia_model::SourceError;

use crate::schema_cost;
use apache_avro::reader::datum::GenericDatumReader;
use apache_avro::types::Value;
use apache_avro::{Reader, Schema, Writer};

pub const CDM18_NAMESPACE: &str = "com.bbn.tc.schema.avro.cdm18";

/// The `CDMVersion` a CDM18 envelope declares. Spelt as the schema spells it:
/// a string, not a number.
pub const CDM18_VERSION: &str = "18";

pub const CDM20_NAMESPACE: &str = "com.bbn.tc.schema.avro.cdm20";

/// The `CDMVersion` a CDM20 envelope declares. Spelt as the schema spells it.
pub const CDM20_VERSION: &str = "20";

/// Which CDM release a stream is, resolved at open and fixed for the stream.
///
/// This is deliberately a closed enum rather than a version number: the
/// adapter does not read "some CDM", it reads exactly the two releases whose
/// branch order it has a table for. `CDM06`-`CDM19` exist and are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdmVersion {
    V18,
    V20,
}

impl CdmVersion {
    pub fn version_string(self) -> &'static str {
        match self {
            CdmVersion::V18 => CDM18_VERSION,
            CdmVersion::V20 => CDM20_VERSION,
        }
    }

    /// What a snapshot records as its source. CDM18 keeps the string it has
    /// always had, so no existing golden, snapshot or E3 figure moves.
    pub fn source_name(self) -> &'static str {
        match self {
            CdmVersion::V18 => "cadets",
            CdmVersion::V20 => "cadets20",
        }
    }

    pub fn from_namespace(ns: &str) -> Option<CdmVersion> {
        match ns {
            CDM18_NAMESPACE => Some(CdmVersion::V18),
            CDM20_NAMESPACE => Some(CdmVersion::V20),
            _ => None,
        }
    }

    pub fn from_version_string(s: &str) -> Option<CdmVersion> {
        match s {
            CDM18_VERSION => Some(CdmVersion::V18),
            CDM20_VERSION => Some(CdmVersion::V20),
            _ => None,
        }
    }
}

/// Avro Object Container Files begin with this magic.
const OCF_MAGIC: [u8; 4] = [b'O', b'b', b'j', 1];

fn io<E: std::fmt::Display>(e: E) -> SourceError {
    SourceError::Io(e.to_string())
}

/// Why a release this build has no table for must be refused and cannot be
/// read as a best effort.
///
/// A decoded `Value::Union` carries only its branch index, so naming the
/// branch takes a table, and a table is specific to its release.
/// `value::DATUM_BRANCHES` is CDM18's. CDM20 also has exactly sixteen branches,
/// so no length check can tell the two apart, but it inserts
/// `UnknownProvenanceNode` at index 3 and every later index names a different
/// record: index 11 is `Event` under CDM18 and `SrcSinkObject` under CDM20. A
/// lookup through the wrong release's table therefore cannot fail -- it
/// succeeds and lies, and raises nothing. Across those two releases entities
/// take the wrong kinds and every `Event` lands on another name, so no edge,
/// and therefore no node, reaches the graph. Refusing is the only honest
/// outcome, and it belongs here rather than in a counter, because no part of
/// such a read is salvageable.
const WRONG_VERSION: &str = "the TCCDMDatum union's branch order is version-specific and this build has a table for CDM18 and CDM20 only: another release's records would be misnamed rather than refused, so the read stops here";

/// Why a record that contradicts its stream's release ends the read.
///
/// This is not the absent-table failure above: both releases may well have a
/// table. The release was settled at open, and the data then claims another, so
/// either the schema or the records are wrong and nothing says which. The usual
/// cause is a `--schema` that declares no namespace, which is assumed to be
/// CDM18, paired with data that is not, so the message gives that remedy.
const VERSION_DISAGREEMENT: &str = "the release was settled when the stream was opened and the records disagree with it, so one of the two is wrong and neither can be trusted, and the read stops here; a schema that declares no namespace is assumed to be CDM18, so if yours declares none, supply one that declares its namespace";

/// The namespace the root record of a schema declares, when it declares one.
fn root_namespace(schema: &Schema) -> Option<&str> {
    match schema {
        Schema::Record(r) => r.name.namespace(),
        _ => None,
    }
}

/// Resolve the CDM release from a schema's namespace, refusing one this
/// adapter has no branch table for.
///
/// `Ok(None)` means the schema declared no namespace, which is allowed: the
/// reduced schemas written by hand for `--schema`, and this module's own test
/// schema, omit it. Those are NAMED V18 by the caller, and the first record
/// carrying a `CDMVersion` is checked against that. So a reduced schema that
/// has the field, paired with CDM20 data, makes the read void, which fails
/// the build. One without the field is never checked.
///
/// The error is only the reason: a refusal voids the whole read, and the caller
/// is the one that knows which input to name.
fn check_schema_namespace(schema: &Schema) -> Result<Option<CdmVersion>, String> {
    let Some(ns) = root_namespace(schema) else {
        return Ok(None);
    };
    match CdmVersion::from_namespace(ns) {
        Some(v) => Ok(Some(v)),
        None => Err(format!(
            "schema namespace is {ns:?}, but this adapter reads {CDM18_NAMESPACE:?} or {CDM20_NAMESPACE:?}: {WRONG_VERSION}"
        )),
    }
}

/// The most one block may decompress to, and one record allocate. The decoder's
/// own default is eight times this. A writer starts a new block every few
/// kilobytes to a few megabytes; the largest in the E3 files is 457 bytes.
const MAX_BLOCK: usize = 64 * 1024 * 1024;

/// Refuse a schema that asks for unbounded work, before any record is read
/// under it. See `schema_cost`.
fn check_schema_cost(schema: &Schema) -> Result<(), SourceError> {
    schema_cost::check(schema).map_err(|reason| SourceError::Malformed { offset: 0, reason })
}

/// The `CDMVersion` an envelope declares and where it sat, when the record is
/// an envelope that carries one. A bare datum, or a reduced fixture record, has
/// none.
///
/// `hint` is where the field sat last time. It is checked by name and only
/// used when the name matches, so a record whose fields are ordered otherwise
/// falls back to the scan and is read correctly.
fn envelope_version(v: &Value, hint: Option<usize>) -> Option<(&str, usize)> {
    let Value::Record(fields) = v else {
        return None;
    };
    let at = hint
        .filter(|&i| fields.get(i).is_some_and(|(k, _)| k == "CDMVersion"))
        .or_else(|| fields.iter().position(|(k, _)| k == "CDMVersion"))?;
    match &fields[at].1 {
        Value::String(s) => Some((s.as_str(), at)),
        _ => None,
    }
}

/// A stream of CDM records paired with their ordinal in the file.
///
/// The ordinal, "the Nth record in this file", is what becomes an edge's
/// `source_offset`. A byte offset would be preferable but Avro records are
/// variable-length and the container reader does not expose positions, so the
/// ordinal is the identifier that can actually be recovered later.
///
/// The stream ends after its first error, on both paths, and the `Malformed`
/// says so. The container reader (`apache-avro` sets `errored` and then
/// returns `None`) stops by itself, so a corrupt block would otherwise be a
/// silent gap. On the raw path framing is lost after a bad record: later
/// decodes would be misaligned and their ordinals would no longer identify real
/// records, a false `source_offset` claim. So an ordinal is trustworthy only for
/// records yielded before the first error; records after it were not read.
pub struct RecordStream {
    inner: Inner,
    next_ordinal: u64,
    done: bool,
    /// The release this stream is, resolved at open. A schema with no
    /// namespace yields V18, which the latch below then confirms or refuses
    /// if a record declares a version.
    version: CdmVersion,
    /// Where `CDMVersion` sat in the last envelope that carried one.
    ///
    /// Every record carrying one is compared, not only the first: a stream
    /// whose later records declare another release was read under a branch
    /// table those records call the wrong one, and the part already decoded is
    /// wrong rather than merely short. This used to latch after the first
    /// comparison, which left exactly that case unnoticed.
    ///
    /// The position is a hint, and only a hint: fields come back in schema
    /// order so the index found once holds for every later record of the same
    /// schema, but it is confirmed by NAME before the value is read and a scan
    /// takes over if it ever moves. Position is never the authority here --
    /// `value::field` documents why -- and without the hint the comparison is
    /// a scan of the envelope's fields once per record.
    version_field: Option<usize>,
    /// The input this stream reads, for a void read that must name a file.
    input: String,
    /// Set when this stream is found void. Iteration ends; nothing is yielded.
    void: Option<aetia_model::VoidRead>,
}

enum Inner {
    Container(Reader<'static, BufReader<File>>),
    Raw {
        reader: BufReader<File>,
        schema: Schema,
    },
}

impl std::fmt::Debug for RecordStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordStream")
            .field("next_ordinal", &self.next_ordinal)
            .finish_non_exhaustive()
    }
}

impl RecordStream {
    /// Open `path`, sniffing the container format.
    ///
    /// An Object Container File carries its own schema and needs no `schema`
    /// argument. A raw datum stream does not, and is rejected unless one is
    /// supplied. Yielded `u64`s are zero-based record ordinals, not byte offsets.
    pub fn open(path: &Path, schema: Option<&Path>) -> Result<RecordStream, SourceError> {
        // Process-wide, and the first caller decides: a program that has set or
        // used the decoder's limit already keeps the one it has.
        apache_avro::util::max_allocation_bytes(MAX_BLOCK);
        let mut file = File::open(path).map_err(io)?;
        let mut magic = [0u8; 4];
        let is_container = match file.read_exact(&mut magic) {
            Ok(()) => magic == OCF_MAGIC,
            Err(_) => false, // too short to be a container
        };
        file.seek(SeekFrom::Start(0)).map_err(io)?;
        let reader = BufReader::new(file);

        let (inner, declared) = if is_container {
            let r = Reader::new(reader).map_err(|e| SourceError::Malformed {
                offset: 0,
                reason: format!("not a readable Avro container: {e}"),
            })?;
            check_schema_cost(r.writer_schema())?;
            // A container carries its own schema, so the version is knowable
            // before any record is decoded.
            let declared = check_schema_namespace(r.writer_schema()).map_err(|reason| {
                SourceError::Void(aetia_model::VoidRead {
                    input: path.display().to_string(),
                    reason,
                })
            })?;
            (Inner::Container(r), declared)
        } else {
            let Some(schema_path) = schema else {
                return Err(SourceError::Malformed {
                    offset: 0,
                    reason: "file is not an Avro object container; pass --schema with \
                             TCCDMDatum.avsc to read a raw datum stream"
                        .to_string(),
                });
            };
            let text = std::fs::read_to_string(schema_path).map_err(io)?;
            let schema = Schema::parse_str(&text).map_err(|e| SourceError::Malformed {
                offset: 0,
                reason: format!("schema will not parse: {e}"),
            })?;
            check_schema_cost(&schema)?;
            let declared = check_schema_namespace(&schema).map_err(|reason| {
                SourceError::Void(aetia_model::VoidRead {
                    input: path.display().to_string(),
                    reason,
                })
            })?;
            (Inner::Raw { reader, schema }, declared)
        };

        Ok(RecordStream {
            inner,
            next_ordinal: 0,
            done: false,
            version: declared.unwrap_or(CdmVersion::V18),
            version_field: None,
            input: path.display().to_string(),
            void: None,
        })
    }

    pub fn version(&self) -> CdmVersion {
        self.version
    }

    /// Why this stream's records cannot be trusted, if they cannot.
    ///
    /// A caller that has finished iterating MUST check this: iteration ending
    /// does not distinguish a stream that ran out from one that was abandoned
    /// as untrustworthy.
    pub fn void(&self) -> Option<&aetia_model::VoidRead> {
        self.void.as_ref()
    }
}

impl Iterator for RecordStream {
    type Item = Result<(u64, Value), SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = self.next_inner();
        if !matches!(item, Some(Ok(_))) {
            self.done = true; // end, or first error: nothing after it is trustworthy
        }
        item
    }
}

impl RecordStream {
    fn next_inner(&mut self) -> Option<Result<(u64, Value), SourceError>> {
        let ordinal = self.next_ordinal;
        let value = match &mut self.inner {
            Inner::Container(r) => r.next()?,
            Inner::Raw { reader, schema } => {
                // End of input is "no bytes left at a record boundary", checked
                // up front. Inspecting the decoder's error instead cannot tell a
                // clean end from a record truncated in its first varint.
                match reader.fill_buf() {
                    Ok([]) => return None,
                    Ok(_) => GenericDatumReader::builder(schema)
                        .build()
                        .and_then(|r| r.read_value(reader)),
                    Err(e) => {
                        self.next_ordinal += 1;
                        return Some(Err(io(e)));
                    }
                }
            }
        };
        self.next_ordinal += 1;
        Some(match value {
            Ok(v) => {
                // Only a record that actually carries an envelope says
                // anything, so a stream that opens with bare datums keeps
                // looking, and one that carries them throughout is never
                // contradicted.
                if let Some((found, at)) = envelope_version(&v, self.version_field) {
                    self.version_field = Some(at);
                    if found != self.version.version_string() {
                        // A void read, not damage. The branch table is
                        // release-specific, so every record this stream has
                        // already decoded was named from a table this record
                        // says is the wrong one — the part already read is
                        // wrong, not merely short. Ending iteration rather than
                        // yielding an error is what keeps `SourceError::Void`
                        // out of the stream, where a consumer could count it as
                        // damage and carry on.
                        self.void = Some(aetia_model::VoidRead {
                            input: self.input.clone(),
                            reason: format!(
                                "record declares CDMVersion {found:?}, but this stream is {:?}: {VERSION_DISAGREEMENT}",
                                self.version.version_string()
                            ),
                        });
                        self.done = true;
                        return None;
                    }
                }
                Ok((ordinal, v))
            }
            Err(e) => Err(SourceError::Malformed {
                offset: ordinal,
                reason: format!(
                    "{e}; reading stops here, records after ordinal {ordinal} were not read"
                ),
            }),
        })
    }
}

/// Write records as an Object Container File. Test support: fixtures are OCF
/// so they are self-describing and need no `--schema`. The ordinal a reader
/// reports for a record is its zero-based position in `records`, valid only up
/// to the first read error (see `RecordStream`).
pub fn write_ocf(path: &Path, records: &[Value], schema: &Schema) -> Result<(), SourceError> {
    let file = File::create(path).map_err(io)?;
    let malformed = |e: apache_avro::Error| SourceError::Malformed {
        offset: 0,
        reason: e.to_string(),
    };
    let mut writer = Writer::new(schema, file).map_err(malformed)?;
    for r in records {
        writer.append_value_ref(r).map_err(malformed)?;
    }
    // into_inner writes the header even when no record was appended; flush()
    // alone would leave an empty container as a zero-byte file.
    writer.into_inner().map_err(io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::CadetsSource;
    use apache_avro::types::Value;
    use apache_avro::Schema;

    /// A deliberately tiny schema: this test is about the container, not CDM.
    fn toy_schema() -> Schema {
        Schema::parse_str(r#"{"type":"record","name":"Toy","fields":[{"name":"n","type":"long"}]}"#)
            .expect("toy schema")
    }

    fn toy(n: i64) -> Value {
        Value::Record(vec![("n".to_string(), Value::Long(n))])
    }

    fn raw_datum(schema: &Schema, n: i64) -> Vec<u8> {
        apache_avro::writer::datum::GenericDatumWriter::builder(schema)
            .build()
            .and_then(|w| w.write_value_to_vec(toy(n)))
            .expect("datum")
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("aetia-cadets-reader");
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join(name)
    }

    #[test]
    fn an_object_container_file_round_trips_without_an_external_schema() {
        let path = tmp("ocf.bin");
        let schema = toy_schema();
        write_ocf(&path, &[toy(1), toy(2), toy(3)], &schema).expect("write");

        let got: Vec<u64> = RecordStream::open(&path, None)
            .expect("open")
            .map(|r| r.expect("record").0)
            .collect();
        assert_eq!(got, vec![0, 1, 2], "ordinals count records from zero");
    }

    #[test]
    fn records_come_back_in_file_order() {
        let path = tmp("order.bin");
        let schema = toy_schema();
        write_ocf(&path, &[toy(10), toy(20)], &schema).expect("write");

        let values: Vec<i64> = RecordStream::open(&path, None)
            .expect("open")
            .map(|r| match r.expect("record").1 {
                Value::Record(fields) => match &fields[0].1 {
                    Value::Long(n) => *n,
                    other => panic!("expected long, got {other:?}"),
                },
                other => panic!("expected record, got {other:?}"),
            })
            .collect();
        assert_eq!(values, vec![10, 20]);
    }

    #[test]
    fn a_missing_file_is_an_io_error_not_a_panic() {
        let err = RecordStream::open(std::path::Path::new("no-such-file.bin"), None).unwrap_err();
        assert!(
            matches!(err, aetia_model::SourceError::Io(_)),
            "got {err:?}"
        );
    }

    /// Raw datum streams carry no schema, so one must be supplied.
    #[test]
    fn a_non_container_file_without_a_schema_is_rejected_with_a_reason() {
        let path = tmp("raw.bin");
        std::fs::write(&path, b"\x02\x04not an object container").expect("write");

        let err = RecordStream::open(&path, None).unwrap_err();
        match err {
            aetia_model::SourceError::Malformed { reason, .. } => {
                assert!(
                    reason.contains("--schema"),
                    "the error must tell the user how to fix it, got: {reason}"
                );
            }
            other => panic!("expected Malformed, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_container_yields_no_records() {
        let path = tmp("empty.bin");
        let schema = toy_schema();
        write_ocf(&path, &[], &schema).expect("write");
        assert_eq!(RecordStream::open(&path, None).expect("open").count(), 0);
    }

    #[test]
    fn a_raw_datum_stream_round_trips_and_ends_cleanly() {
        let schema = toy_schema();
        let mut bytes = Vec::new();
        for n in [7, 8, 9] {
            bytes.extend(raw_datum(&schema, n));
        }
        let path = tmp("raw-stream.bin");
        std::fs::write(&path, &bytes).expect("write");
        let avsc = tmp("toy.avsc");
        std::fs::write(&avsc, schema.canonical_form()).expect("avsc");

        let got: Vec<(u64, Value)> = RecordStream::open(&path, Some(&avsc))
            .expect("open")
            .map(|r| r.expect("no Malformed at end of stream"))
            .collect();
        let want: Vec<(u64, Value)> = [7, 8, 9]
            .iter()
            .enumerate()
            .map(|(i, n)| (i as u64, toy(*n)))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_truncated_raw_record_is_a_counted_malformed_and_the_stream_terminates() {
        let schema = toy_schema();
        let mut bytes = Vec::new();
        for n in [1, 1 << 40] {
            bytes.extend(raw_datum(&schema, n));
        }
        bytes.truncate(bytes.len() - 2); // cut the second record mid-varint
        let path = tmp("truncated.bin");
        std::fs::write(&path, &bytes).expect("write");
        let avsc = tmp("toy-trunc.avsc");
        std::fs::write(&avsc, schema.canonical_form()).expect("avsc");

        // take() so a regression that loops forever fails instead of hanging
        let items: Vec<_> = RecordStream::open(&path, Some(&avsc))
            .expect("open")
            .take(10)
            .collect();
        assert_eq!(items.len(), 2, "one record, one error, then end: {items:?}");
        assert!(items[0].is_ok());
        match &items[1] {
            Err(aetia_model::SourceError::Malformed { offset, .. }) => assert_eq!(*offset, 1),
            other => panic!("expected Malformed at ordinal 1, got {other:?}"),
        }
    }

    /// Pins the fuse: after a Malformed in the MIDDLE of a raw stream, well-formed
    /// bytes still follow. Without the `done` flag the stream would go on decoding
    /// them and attach ordinals to records whose framing can no longer be trusted.
    #[test]
    fn a_malformed_record_mid_stream_ends_the_stream_despite_decodable_bytes_after_it() {
        let schema = toy_schema();
        let datum = |n| raw_datum(&schema, n);
        let mut bytes = datum(1);
        bytes.extend([0xFF; 10]); // a varint that never terminates: undecodable
        bytes.extend(datum(3));
        bytes.extend(datum(4));
        let path = tmp("corrupt-middle.bin");
        std::fs::write(&path, &bytes).expect("write");
        let avsc = tmp("toy-corrupt.avsc");
        std::fs::write(&avsc, schema.canonical_form()).expect("avsc");

        let items: Vec<_> = RecordStream::open(&path, Some(&avsc))
            .expect("open")
            .take(10)
            .collect();
        assert_eq!(
            items.len(),
            2,
            "one record, one error, then nothing: {items:?}"
        );
        assert!(items[0].is_ok());
        assert!(
            matches!(
                &items[1],
                Err(aetia_model::SourceError::Malformed { offset: 1, .. })
            ),
            "got {:?}",
            items[1]
        );
    }

    /// An envelope schema in some namespace, with a `CDMVersion` string field,
    /// so a container can be written that declares a version.
    fn envelope_schema(namespace: Option<&str>) -> Schema {
        let ns = match namespace {
            Some(n) => format!(r#""namespace":"{n}","#),
            None => String::new(),
        };
        Schema::parse_str(&format!(
            r#"{{"type":"record","name":"TCCDMDatum",{ns}
                "fields":[{{"name":"CDMVersion","type":"string"}}]}}"#
        ))
        .expect("envelope schema")
    }

    fn envelope(version: &str) -> Value {
        Value::Record(vec![(
            "CDMVersion".to_string(),
            Value::String(version.to_string()),
        )])
    }

    /// A one-record envelope container declaring `namespace` and `version`.
    fn write_envelope_file(path: &Path, namespace: Option<&str>, version: &str) {
        write_ocf(path, &[envelope(version)], &envelope_schema(namespace)).expect("write");
    }

    #[test]
    fn a_schema_from_another_cdm_version_is_refused_before_a_record_is_read() {
        // A release with no branch table here cannot be told apart downstream:
        // the index lookup succeeds and names the wrong record. This must fail
        // at open, not decode into the wrong records.
        let p = tmp("ns-other-release.avro");
        let schema = envelope_schema(Some("com.bbn.tc.schema.avro.cdm19"));
        write_ocf(&p, &[envelope("19")], &schema).expect("write");
        let err = RecordStream::open(&p, None).expect_err("another version must be refused");
        let msg = err.to_string();
        assert!(msg.contains("cdm19"), "it must name what it found: {msg}");
        assert!(
            msg.contains(CDM18_NAMESPACE),
            "and what it reads instead: {msg}"
        );
    }

    #[test]
    fn the_cdm18_namespace_opens_and_reads() {
        let p = tmp("ns-cdm18.avro");
        let schema = envelope_schema(Some(CDM18_NAMESPACE));
        write_ocf(&p, &[envelope(CDM18_VERSION)], &schema).expect("write");
        let items: Vec<_> = RecordStream::open(&p, None).expect("open").collect();
        assert_eq!(items.len(), 1);
        assert!(items[0].is_ok(), "got {:?}", items[0]);
    }

    #[test]
    fn a_schema_with_no_namespace_still_opens() {
        // The reduced schemas written by hand for --schema, and this module's
        // own toy schema, declare none. Refusing those would break a
        // documented path, so the version falls to the record check instead.
        let p = tmp("ns-absent.avro");
        write_ocf(&p, &[toy(1)], &toy_schema()).expect("write");
        assert!(RecordStream::open(&p, None).is_ok());
    }

    #[test]
    fn a_record_declaring_another_cdm_version_ends_the_stream() {
        // The second net: the schema declared no namespace, so only the data
        // says which version it is.
        let p = tmp("version-20.avro");
        write_ocf(
            &p,
            &[envelope("20"), envelope("20")],
            &envelope_schema(None),
        )
        .expect("write");
        let mut s = RecordStream::open(&p, None).expect("open");
        let items: Vec<_> = s.by_ref().collect();
        assert!(
            items.is_empty(),
            "the stream must stop, not read on: {items:?}"
        );
        let msg = s.void().expect("must be void").reason.clone();
        assert!(msg.contains("\"20\""), "it must name what it found: {msg}");
        assert!(msg.contains("\"18\""), "and what it reads: {msg}");
        // The schema here declares no namespace, so the reader has to be told
        // that is the thing to fix, not that the release has no table.
        assert!(
            msg.contains("supply one that declares its namespace"),
            "and how to fix it: {msg}"
        );
        assert!(
            !msg.contains("would be misnamed"),
            "both releases have a table, so the message must not say otherwise: {msg}"
        );
    }

    #[test]
    fn a_record_declaring_cdm18_reads_normally() {
        let p = tmp("version-18.avro");
        let records = [envelope(CDM18_VERSION), envelope(CDM18_VERSION)];
        write_ocf(&p, &records, &envelope_schema(None)).expect("write");
        let items: Vec<_> = RecordStream::open(&p, None).expect("open").collect();
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(Result::is_ok), "got {items:?}");
    }

    /// Both refusals are read by a person holding the wrong input, and a lost
    /// `\` continuation leaves a run of spaces mid-sentence. That has happened
    /// six times on this project, every time invisibly, because nothing
    /// asserted the text. This asserts the text.
    #[test]
    fn neither_version_refusal_carries_a_lost_line_continuation() {
        let from_schema = check_schema_namespace(&envelope_schema(Some("x.y.cdm20")))
            .expect_err("must refuse")
            .to_string();

        let p = tmp("continuation.avro");
        write_ocf(&p, &[envelope("20")], &envelope_schema(None)).expect("write");
        let mut s = RecordStream::open(&p, None).expect("open");
        assert!(s.next().is_none(), "a void read yields nothing");
        let from_record = s.void().expect("must refuse").reason.clone();

        for msg in [from_schema, from_record] {
            assert!(
                !msg.contains("  "),
                "a doubled space means a lost continuation: {msg:?}"
            );
            assert!(
                !msg.contains('\n') && !msg.contains('\t'),
                "a control character in a one-line message: {msg:?}"
            );
        }
    }

    #[test]
    fn the_cdm20_namespace_is_accepted_and_names_itself() {
        assert_eq!(
            CdmVersion::from_namespace(CDM20_NAMESPACE),
            Some(CdmVersion::V20)
        );
        assert_eq!(
            CdmVersion::from_namespace(CDM18_NAMESPACE),
            Some(CdmVersion::V18)
        );
        assert_eq!(
            CdmVersion::from_namespace("com.bbn.tc.schema.avro.cdm19"),
            None
        );
        // The source name is what a snapshot records, so an E5 build can never be
        // mistaken for an E3 one. CDM18's string must not move: every existing
        // golden and snapshot depends on it.
        assert_eq!(CdmVersion::V18.source_name(), "cadets");
        assert_eq!(CdmVersion::V20.source_name(), "cadets20");
    }

    #[test]
    fn a_version_string_resolves_both_ways() {
        assert_eq!(CdmVersion::from_version_string("18"), Some(CdmVersion::V18));
        assert_eq!(CdmVersion::from_version_string("20"), Some(CdmVersion::V20));
        assert_eq!(CdmVersion::from_version_string("19"), None);
        assert_eq!(CdmVersion::V20.version_string(), "20");
    }

    #[test]
    fn a_cdm20_schema_opens_and_a_cdm18_one_still_does() {
        let p20 = tmp("ns-cdm20-opens.avro");
        write_envelope_file(&p20, Some(CDM20_NAMESPACE), "20");
        let mut s = RecordStream::open(&p20, None).expect("cdm20 opens");
        assert_eq!(s.version(), CdmVersion::V20);
        // Opening is only the schema gate. The record's own CDMVersion passes
        // through a second one, and only reading reaches it.
        let first = s.next();
        assert!(matches!(first, Some(Ok(_))), "got {first:?}");

        let p18 = tmp("ns-cdm18-still.avro");
        write_envelope_file(&p18, Some(CDM18_NAMESPACE), "18");
        let s = RecordStream::open(&p18, None).expect("cdm18 still opens");
        assert_eq!(s.version(), CdmVersion::V18);
    }

    #[test]
    fn a_schema_and_a_record_that_disagree_are_refused() {
        // A cdm18 schema whose records claim 20 is not a preference to resolve.
        // It is a contradiction, and nothing in such a read is salvageable.
        let p = tmp("ns18-rec20.avro");
        write_envelope_file(&p, Some(CDM18_NAMESPACE), "20");
        let mut s = RecordStream::open(&p, None).expect("opens: the schema is fine");
        assert!(s.next().is_none(), "a void read yields nothing");
        let msg = s.void().expect("the record disagrees").reason.clone();
        assert!(msg.contains("\"20\""), "names what it found: {msg}");
        assert!(msg.contains("\"18\""), "names what it expected: {msg}");
    }

    /// The comparison used to latch after the first record that carried a
    /// version, which left a stream changing release part-way through unnoticed
    /// -- the records after the change read through a table they say is the
    /// wrong one, which is the one failure mode this adapter treats as
    /// unacceptable.
    #[test]
    fn a_later_record_declaring_another_release_voids_the_read_too() {
        let p = tmp("ns18-rec18-then-20.avro");
        write_ocf(
            &p,
            &[envelope("18"), envelope("18"), envelope("20")],
            &envelope_schema(Some(CDM18_NAMESPACE)),
        )
        .expect("write");
        let mut s = RecordStream::open(&p, None).expect("opens: the schema is fine");
        let first = s.next();
        let second = s.next();
        assert!(
            matches!(first, Some(Ok(_))) && matches!(second, Some(Ok(_))),
            "the two agreeing records read: {first:?} {second:?}"
        );
        assert!(s.next().is_none(), "the third record voids the read");
        let msg = s.void().expect("the third record disagrees").reason.clone();
        assert!(msg.contains("\"20\""), "names what it found: {msg}");
        assert!(msg.contains("\"18\""), "names what it expected: {msg}");
    }

    /// The field's position is carried between records so the comparison costs
    /// an index rather than a scan. It is a hint and never the authority: the
    /// name is confirmed first, and a hint that is wrong or out of range falls
    /// back to the scan instead of reading the wrong field or panicking.
    #[test]
    fn a_field_position_is_a_hint_and_never_the_authority() {
        let at_one = Value::Record(vec![
            ("source".to_string(), Value::String("CADETS".to_string())),
            ("CDMVersion".to_string(), Value::String("18".to_string())),
        ]);
        assert_eq!(envelope_version(&at_one, Some(1)), Some(("18", 1)));
        assert_eq!(
            envelope_version(&at_one, Some(0)),
            Some(("18", 1)),
            "a hint naming another field is discarded"
        );
        assert_eq!(
            envelope_version(&at_one, Some(9)),
            Some(("18", 1)),
            "a hint past the end is discarded, not indexed"
        );
        assert_eq!(envelope_version(&at_one, None), Some(("18", 1)));
        let without = Value::Record(vec![("source".to_string(), Value::Null)]);
        assert_eq!(
            envelope_version(&without, Some(0)),
            None,
            "a record carrying no version still carries none"
        );
    }

    #[test]
    fn an_unknown_version_is_still_refused_unchanged() {
        let p = tmp("ns-cdm19.avro");
        write_envelope_file(&p, Some("com.bbn.tc.schema.avro.cdm19"), "19");
        let err = RecordStream::open(&p, None).expect_err("cdm19 is refused");
        assert!(
            format!("{err:?}").contains("cdm19"),
            "names the version it found"
        );
    }

    #[test]
    fn an_unreadable_namespace_voids_the_read_and_names_the_input() {
        let p = tmp("ns-cdm19-void.avro");
        write_envelope_file(&p, Some("com.bbn.tc.schema.avro.cdm19"), "19");
        let err = RecordStream::open(&p, None).expect_err("cdm19 is refused");
        let aetia_model::SourceError::Void(v) = err else {
            panic!("a whole-read refusal is a void read, got {err:?}");
        };
        assert!(
            v.reason.contains("cdm19"),
            "names what it found: {}",
            v.reason
        );
        assert_eq!(v.input, p.display().to_string());
    }

    #[test]
    fn a_build_mixing_two_releases_is_refused() {
        let file = |name: &str, namespace: &str, version: &str| {
            let p = tmp(name);
            write_envelope_file(&p, Some(namespace), version);
            p
        };
        let a18 = file("mix-18-a.avro", CDM18_NAMESPACE, "18");
        let b18 = file("mix-18-b.avro", CDM18_NAMESPACE, "18");
        let a20 = file("mix-20-a.avro", CDM20_NAMESPACE, "20");
        let b20 = file("mix-20-b.avro", CDM20_NAMESPACE, "20");

        // Several inputs of one release are one trace and still open.
        for paths in [[a18.clone(), b18], [a20.clone(), b20]] {
            assert!(CadetsSource::open(&paths, None).is_ok(), "{paths:?}");
        }

        let paths = [a18.clone(), a20.clone()];
        let Err(err) = CadetsSource::open(&paths, None) else {
            panic!("a mixed build must be refused");
        };
        assert!(matches!(err, SourceError::Void(_)), "got {err:?}");
        let msg = err.to_string();
        for want in [
            "\"18\"".to_string(),
            "\"20\"".to_string(),
            a18.display().to_string(),
            a20.display().to_string(),
        ] {
            assert!(msg.contains(&want), "missing {want}: {msg}");
        }
        assert!(
            !msg.contains("  "),
            "a doubled space means a lost continuation: {msg:?}"
        );
    }
}
