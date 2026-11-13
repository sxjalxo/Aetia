use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use aetia_model::SourceError;
use apache_avro::types::Value;
use apache_avro::{Reader, Schema, Writer};

pub const CDM18_NAMESPACE: &str = "com.bbn.tc.schema.avro.cdm18";

/// Avro Object Container Files begin with this magic.
const OCF_MAGIC: [u8; 4] = [b'O', b'b', b'j', 1];

fn io<E: std::fmt::Display>(e: E) -> SourceError {
    SourceError::Io(e.to_string())
}

/// A stream of CDM records paired with their ordinal in the file.
///
/// The ordinal, "the Nth record in this file", is what becomes an edge's
/// `source_offset`. A byte offset would be preferable but Avro records are
/// variable-length and the container reader does not expose positions, so the
/// ordinal is the identifier that can actually be recovered later.
///
/// The stream ends after its first error, on both paths, and the `Malformed`
/// says so. The container reader (apache-avro 0.17.0 sets `errored` and then
/// returns `None`) stops by itself, so a corrupt block would otherwise be a
/// silent gap. On the raw path framing is lost after a bad record: later
/// decodes would be misaligned and their ordinals would no longer identify real
/// records, a false `source_offset` claim. So an ordinal is trustworthy only for
/// records yielded before the first error; records after it were not read.
pub struct RecordStream {
    inner: Inner,
    next_ordinal: u64,
    done: bool,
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
        let mut file = File::open(path).map_err(io)?;
        let mut magic = [0u8; 4];
        let is_container = match file.read_exact(&mut magic) {
            Ok(()) => magic == OCF_MAGIC,
            Err(_) => false, // too short to be a container
        };
        file.seek(SeekFrom::Start(0)).map_err(io)?;
        let reader = BufReader::new(file);

        let inner = if is_container {
            Inner::Container(Reader::new(reader).map_err(|e| SourceError::Malformed {
                offset: 0,
                reason: format!("not a readable Avro container: {e}"),
            })?)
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
            Inner::Raw { reader, schema }
        };

        Ok(RecordStream {
            inner,
            next_ordinal: 0,
            done: false,
        })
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
                    Ok(_) => apache_avro::from_avro_datum(schema, reader, None),
                    Err(e) => {
                        self.next_ordinal += 1;
                        return Some(Err(io(e)));
                    }
                }
            }
        };
        self.next_ordinal += 1;
        Some(match value {
            Ok(v) => Ok((ordinal, v)),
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
    let mut writer = Writer::new(schema, file);
    for r in records {
        writer
            .append(r.clone())
            .map_err(|e| SourceError::Malformed {
                offset: 0,
                reason: e.to_string(),
            })?;
    }
    // into_inner writes the header even when no record was appended; flush()
    // alone would leave an empty container as a zero-byte file.
    writer.into_inner().map_err(io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
            bytes.extend(apache_avro::to_avro_datum(&schema, toy(n)).expect("datum"));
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
            bytes.extend(apache_avro::to_avro_datum(&schema, toy(n)).expect("datum"));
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
        let datum = |n| apache_avro::to_avro_datum(&schema, toy(n)).expect("datum");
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
}
