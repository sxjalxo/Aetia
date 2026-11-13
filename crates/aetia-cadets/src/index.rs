use std::collections::HashMap;
use std::path::Path;

use aetia_model::{EntityId, EntityRef, NodeKind, SourceError};

use crate::entity::entity_from_record;
use crate::reader::RecordStream;
use crate::value::variant;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexCounts {
    pub records: u64,
    pub entities: u64,
    pub unsupported: u64,
    pub malformed: u64,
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
}

impl KindIndex {
    pub fn build(path: &Path, schema: Option<&Path>) -> Result<KindIndex, SourceError> {
        let mut index = KindIndex::default();

        for item in RecordStream::open(path, schema)? {
            index.counts.records += 1;
            let (_, value) = match item {
                Ok(pair) => pair,
                Err(_) => {
                    index.counts.malformed += 1;
                    continue;
                }
            };

            let Some((name, record)) = variant(&value) else {
                index.counts.malformed += 1;
                continue;
            };

            // Events are relationships, not entities; they are pass two's job
            // and are neither indexed nor counted as unsupported here.
            if name == "Event" {
                continue;
            }

            match entity_from_record(name, record) {
                Some(entity) => {
                    // First record for a UUID wins, matching how the graph
                    // builder merges attributes.
                    if !index.entities.contains_key(&entity.id) {
                        index.counts.entities += 1;
                        index.entities.insert(entity.id, entity);
                    }
                }
                None => index.counts.unsupported += 1,
            }
        }

        Ok(index)
    }

    pub fn kind_of(&self, id: EntityId) -> Option<NodeKind> {
        self.entities.get(&id).map(|e| e.kind)
    }

    pub fn entity(&self, id: EntityId) -> Option<&EntityRef> {
        self.entities.get(&id)
    }

    pub fn len(&self) -> usize {
        self.entities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    pub fn counts(&self) -> IndexCounts {
        self.counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EntityId, NodeKind};
    use apache_avro::types::Value;

    /// The fixture schema types every field value as a union, and apache-avro
    /// requires a union value to be wrapped with its branch index at encode time.
    /// Indices follow the schema: null 0, string 1, long 2, fixed 3.
    fn wrap(v: Value) -> Value {
        match v {
            Value::Null => Value::Union(0, Box::new(Value::Null)),
            Value::String(_) => Value::Union(1, Box::new(v)),
            Value::Long(_) => Value::Union(2, Box::new(v)),
            Value::Fixed(..) => Value::Union(3, Box::new(v)),
            other => other,
        }
    }

    /// The datum union as the container reader renders it: a one-field record
    /// whose key is the fully qualified branch name.
    fn datum(type_name: &str, fields: Vec<(&str, Value)>) -> Value {
        let inner: std::collections::HashMap<String, Value> = fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), wrap(v)))
            .collect();
        Value::Map(std::collections::HashMap::from([(
            format!("{}.{}", crate::CDM18_NAMESPACE, type_name),
            Value::Map(inner),
        )]))
    }

    fn uuid(n: u8) -> Value {
        let mut b = vec![0u8; 16];
        b[15] = n;
        Value::Fixed(16, b)
    }

    fn wrapper_schema() -> apache_avro::Schema {
        // A permissive stand-in: the index only reads the datum branch, so the
        // fixture schema needs to round-trip a record, not mirror all of CDM.
        apache_avro::Schema::parse_str(
            r#"{"type":"map","values":{"type":"map","values":["null","string","long",
               {"type":"fixed","name":"UUID","size":16}]}}"#,
        )
        .expect("fixture schema")
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("aetia-cadets-index");
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join(name)
    }

    fn write(name: &str, records: &[Value]) -> std::path::PathBuf {
        let path = tmp(name);
        crate::write_ocf(&path, records, &wrapper_schema()).expect("write");
        path
    }

    #[test]
    fn every_mapped_entity_is_indexed_with_its_kind() {
        let path = write(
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

        let idx = KindIndex::build(&path, None).expect("index");
        assert_eq!(idx.kind_of(EntityId(1)), Some(NodeKind::Process));
        assert_eq!(idx.kind_of(EntityId(2)), Some(NodeKind::File));
        assert_eq!(idx.kind_of(EntityId(3)), Some(NodeKind::NetworkEndpoint));
        assert_eq!(idx.kind_of(EntityId(99)), None);
        assert_eq!(idx.len(), 3);
    }

    #[test]
    fn the_indexed_entity_keeps_the_attributes_from_its_record() {
        let path = write(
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
        let idx = KindIndex::build(&path, None).expect("index");
        let e = idx.entity(EntityId(1)).expect("indexed");
        assert_eq!(e.attrs.pid, Some(4991));
    }

    #[test]
    fn events_are_not_entities_and_do_not_enter_the_index() {
        let path = write(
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
        let idx = KindIndex::build(&path, None).expect("index");
        assert_eq!(idx.len(), 1, "only the file is an entity");
        assert_eq!(idx.kind_of(EntityId(50)), None);
        assert_eq!(idx.counts().records, 2);
    }

    #[test]
    fn unmapped_record_types_are_counted_not_silently_skipped() {
        let path = write(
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
        let idx = KindIndex::build(&path, None).expect("index");
        assert_eq!(idx.len(), 0);
        assert_eq!(
            idx.counts().unsupported,
            3,
            "two record types plus a thread subject"
        );
    }

    #[test]
    fn a_repeated_uuid_keeps_the_first_record_seen() {
        let path = write(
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
        let idx = KindIndex::build(&path, None).expect("index");
        assert_eq!(idx.len(), 1);
        assert_eq!(idx.entity(EntityId(1)).unwrap().attrs.pid, Some(111));
    }

    #[test]
    fn an_empty_file_indexes_nothing_without_erroring() {
        let path = write("empty.bin", &[]);
        let idx = KindIndex::build(&path, None).expect("index");
        assert!(idx.is_empty());
        assert_eq!(idx.counts().records, 0);
    }
}
