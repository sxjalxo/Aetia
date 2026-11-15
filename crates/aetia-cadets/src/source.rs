use std::path::{Path, PathBuf};

use aetia_model::{
    Attribution, EntityId, Event, NodeKind, Severed, Source, SourceError, Timestamp,
};

use crate::events::edge_for;
use crate::index::{IndexCounts, KindIndex};
use crate::reader::RecordStream;
use crate::value::{as_enum, as_i64, as_str, as_uuid, field, variant};

pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Reads DARPA TC CDM18 Avro and emits canonical events.
///
/// Two passes: `open` indexes every entity's kind, and `events` re-reads the
/// file emitting one canonical event per mappable CDM event. The second read
/// is what buys bounded memory — a CDM event names its endpoints by bare UUID,
/// so without the index the adapter would have to buffer every unresolved
/// event on a stream that can run to tens of gigabytes.
pub struct CadetsSource {
    path: PathBuf,
    schema: Option<PathBuf>,
    index: KindIndex,
    limit: Option<u64>,
}

impl CadetsSource {
    pub fn open(path: &Path, schema: Option<&Path>) -> Result<CadetsSource, SourceError> {
        CadetsSource::open_limited(path, schema, None)
    }

    /// Like `open`, but both passes read only the first `limit` source records
    /// (malformed ones counted). An event in that prefix whose entity is
    /// defined later in the file does not resolve, and is reported as
    /// "never defined".
    pub fn open_limited(
        path: &Path,
        schema: Option<&Path>,
        limit: Option<u64>,
    ) -> Result<CadetsSource, SourceError> {
        Ok(CadetsSource {
            index: KindIndex::build_limited(path, schema, limit)?,
            path: path.to_path_buf(),
            schema: schema.map(Path::to_path_buf),
            limit,
        })
    }

    pub fn index_counts(&self) -> IndexCounts {
        self.index.counts()
    }

    /// `index_counts().unsupported`, broken down by CDM record type name.
    pub fn index_unsupported_reasons(&self) -> &std::collections::HashMap<String, u64> {
        self.index.unsupported_reasons()
    }
}

impl Source for CadetsSource {
    type Events<'a>
        = EventIter<'a>
    where
        Self: 'a;

    fn name(&self) -> &'static str {
        "cadets"
    }

    /// One item per CDM `Event` record; entity records produce nothing.
    ///
    /// A decode error ends the stream with a final `Err` and nothing after it
    /// is read. That `Err` looks like a per-event `Malformed`;
    /// `index_counts().truncated` is how a caller tells them apart. The
    /// signal is sound because both passes read the same file from the start,
    /// so a decode error that fuses this pass fused pass one at the same
    /// record. That rests on the file being unchanged between the passes.
    fn events(&mut self) -> Self::Events<'_> {
        // A failure to re-open for pass two is surfaced as the iterator's
        // first item rather than swallowed: the file was readable moments ago,
        // so if it is not now the caller needs to hear why.
        match RecordStream::open(&self.path, self.schema.as_deref()) {
            Ok(stream) => EventIter {
                index: &self.index,
                stream: Some(
                    stream.take(
                        self.limit
                            .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX)),
                    ),
                ),
                opened: None,
            },
            Err(e) => EventIter {
                index: &self.index,
                stream: None,
                opened: Some(e),
            },
        }
    }
}

pub struct EventIter<'a> {
    index: &'a KindIndex,
    stream: Option<std::iter::Take<RecordStream>>,
    opened: Option<SourceError>,
}

impl Iterator for EventIter<'_> {
    type Item = Result<Event, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(e) = self.opened.take() {
            return Some(Err(e));
        }
        let stream = self.stream.as_mut()?;

        loop {
            let (ordinal, value) = match stream.next()? {
                Ok(pair) => pair,
                Err(e) => return Some(Err(e)),
            };
            let Some((name, record)) = variant(&value) else {
                return Some(Err(SourceError::Malformed {
                    offset: ordinal,
                    reason: "datum is not a recognisable union branch".to_string(),
                }));
            };
            // Entity records were consumed by pass one.
            if name != "Event" {
                continue;
            }
            return Some(self.map_event(ordinal, record));
        }
    }
}

/// Which way an edge of this event type would have run, as
/// `(subject_side, object_side)`. Derived from the event type alone, because
/// the direction an event implies does not depend on whether this model can
/// represent the edge it would have produced. Covers exactly the types
/// `edge_for` maps; anything else is `Both`.
pub(crate) fn sides(event_type: &str) -> (Severed, Severed) {
    match event_type {
        // Subject acts on object.
        "EVENT_WRITE"
        | "EVENT_TRUNCATE"
        | "EVENT_SENDTO"
        | "EVENT_SENDMSG"
        | "EVENT_CONNECT"
        | "EVENT_CREATE_OBJECT"
        | "EVENT_UNLINK"
        | "EVENT_FORK"
        | "EVENT_CLONE" => (Severed::Outbound, Severed::Inbound),
        // Object acts on subject.
        "EVENT_READ"
        | "EVENT_RECVFROM"
        | "EVENT_RECVMSG"
        | "EVENT_ACCEPT"
        | "EVENT_EXECUTE"
        | "EVENT_MMAP"
        | "EVENT_LOADLIBRARY"
        | "EVENT_CHANGE_PRINCIPAL" => (Severed::Inbound, Severed::Outbound),
        _ => (Severed::Both, Severed::Both),
    }
}

/// The attribution list for a dropped event between two known entities.
fn attribution_for(event_type: &str, subject: EntityId, object: EntityId) -> Vec<Attribution> {
    let (s, o) = sides(event_type);
    vec![
        Attribution {
            entity: subject,
            severed: s,
        },
        Attribution {
            entity: object,
            severed: o,
        },
    ]
}

impl EventIter<'_> {
    /// Why an event could not be mapped, as a tally key. Mirrors the entity-side
    /// taxonomy on `unsupported_reason` in `entity.rs`; together the two cover
    /// every reason a build reports, and each is either a GAP (this adapter has
    /// no mapping; expected in v0.1, ignore it) or DAMAGE (the input is not what
    /// CDM says it should be; investigate it):
    /// - `<Type> on <Kind>`: GAP, no edge for that event type against that kind
    ///   of object — bookkeeping events like `EVENT_OPEN`, and pipe *creation*
    ///   (`EVENT_CREATE_OBJECT` on a `Pipe`), since there is no `PipeCreate`
    ///   edge. Pipe reads and writes do map, to `PipeRead` and `PipeWrite`.
    /// - `<Type> from <Kind> to <Kind>`: GAP, the edge exists but neither
    ///   orientation of its endpoints accepts these two kinds.
    /// - `<Type> without a subject` / `without a predicate object`: GAP, the
    ///   event names no endpoint on that side. Both fields are `["null","UUID"]`
    ///   in CDM18, so a null is legal and common; an edge needs two endpoints,
    ///   so there is nothing here for this adapter to map.
    /// - `<Type> whose subject was never defined` / `whose object was never
    ///   defined`: DAMAGE, a dangling UUID — no record in the file defines it.
    ///   A truncated read also produces these, because pass one never reached the
    ///   defining records; `index_counts().truncated` tells the two apart.
    /// - `<Type> with a timestamp of zero or less`: DAMAGE, `timestampNanos` is
    ///   not a time. The graph's time model is what keeps a query from
    ///   manufacturing a dependency, and an edge at or below zero would be
    ///   admissible as an ancestor of everything, invisibly.
    fn map_event(
        &self,
        ordinal: u64,
        record: &apache_avro::types::Value,
    ) -> Result<Event, SourceError> {
        let unsupported =
            |what: String, touched: Vec<Attribution>| SourceError::UnsupportedRecord {
                kind: what,
                touched,
            };

        let ty = field(record, "type")
            .and_then(as_enum)
            .ok_or_else(|| SourceError::Malformed {
                offset: ordinal,
                reason: "event has no readable type".to_string(),
            })?;

        let subject_id = field(record, "subject").and_then(as_uuid).map(EntityId);
        let object_id = field(record, "predicateObject")
            .and_then(as_uuid)
            .map(EntityId);
        let Some(subject_id) = subject_id else {
            // Only the object is known.
            let touched = object_id
                .map(|entity| {
                    vec![Attribution {
                        entity,
                        severed: sides(ty).1,
                    }]
                })
                .unwrap_or_default();
            return Err(unsupported(format!("{ty} without a subject"), touched));
        };
        let Some(object_id) = object_id else {
            let touched = vec![Attribution {
                entity: subject_id,
                severed: sides(ty).0,
            }];
            return Err(unsupported(
                format!("{ty} without a predicate object"),
                touched,
            ));
        };
        let attributed = || attribution_for(ty, subject_id, object_id);

        let subject = self.index.entity(subject_id).ok_or_else(|| {
            unsupported(
                format!("{ty} whose subject was never defined"),
                attributed(),
            )
        })?;
        let object = self.index.entity(object_id).ok_or_else(|| {
            unsupported(format!("{ty} whose object was never defined"), attributed())
        })?;

        let kind = edge_for(ty, object.kind)
            .ok_or_else(|| unsupported(format!("{ty} on {:?}", object.kind), attributed()))?;

        let ts = Timestamp(
            field(record, "timestampNanos")
                .and_then(as_i64)
                .ok_or_else(|| SourceError::Malformed {
                    offset: ordinal,
                    reason: "event has no timestamp".into(),
                })?,
        );
        // Nothing upstream validates this. A zero or negative timestamp is not
        // a time, and the edge it would produce precedes every real event, so
        // it would be admissible as an ancestor of anything: a false dependency
        // manufactured from damaged input. Drop it where it can be counted.
        if ts.0 <= 0 {
            return Err(unsupported(
                format!("{ty} with a timestamp of zero or less"),
                attributed(),
            ));
        }

        // The edge kind already says which end is the subject, so direction
        // needs no second table.
        let (src_kind, dst_kind) = kind.endpoints();
        let subject_is_src = if src_kind == subject.kind && dst_kind == object.kind {
            true
        } else if src_kind == object.kind && dst_kind == subject.kind {
            false
        } else {
            return Err(unsupported(
                format!("{ty} from {:?} to {:?}", subject.kind, object.kind),
                attributed(),
            ));
        };

        let mut src = if subject_is_src {
            subject.clone()
        } else {
            object.clone()
        };
        let mut dst = if subject_is_src {
            object.clone()
        } else {
            subject.clone()
        };

        // The object's path is the only route by which a file gets a name:
        // CDM18's FileObject carries no path field at all.
        // Only a file's path is meaningful; other object kinds are left alone.
        if let Some(p) = field(record, "predicateObjectPath").and_then(as_str) {
            let target = if subject_is_src { &mut dst } else { &mut src };
            if target.kind == NodeKind::File && target.attrs.path.is_none() {
                target.attrs.path = Some(p.to_string());
            }
        }

        Ok(Event {
            ts,
            kind,
            src,
            dst,
            source_offset: ordinal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dropped event names the entities it would have joined, and which side
    /// each one lost. An event type implies a direction even when the model
    /// cannot represent the edge: a write is always subject-to-object, so the
    /// subject lost an outbound edge and the object lost an inbound one.
    #[test]
    fn a_drop_with_a_derivable_direction_attributes_each_end() {
        let touched = attribution_for("EVENT_WRITE", EntityId(1), EntityId(2));
        assert_eq!(
            touched,
            vec![
                Attribution {
                    entity: EntityId(1),
                    severed: Severed::Outbound
                },
                Attribution {
                    entity: EntityId(2),
                    severed: Severed::Inbound
                },
            ]
        );
    }

    /// A read runs object-to-subject, so the sides swap.
    #[test]
    fn a_read_drop_attributes_the_opposite_sides() {
        let touched = attribution_for("EVENT_READ", EntityId(1), EntityId(2));
        assert_eq!(
            touched,
            vec![
                Attribution {
                    entity: EntityId(1),
                    severed: Severed::Inbound
                },
                Attribution {
                    entity: EntityId(2),
                    severed: Severed::Outbound
                },
            ]
        );
    }

    /// An event type whose direction this adapter does not know gets `Both`:
    /// conservative, never silently wrong.
    #[test]
    fn a_drop_with_no_derivable_direction_attributes_both_sides() {
        let touched = attribution_for("EVENT_OTHER", EntityId(1), EntityId(2));
        assert_eq!(
            touched,
            vec![
                Attribution {
                    entity: EntityId(1),
                    severed: Severed::Both
                },
                Attribution {
                    entity: EntityId(2),
                    severed: Severed::Both
                },
            ]
        );
    }
}
