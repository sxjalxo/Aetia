use crate::{EntityId, Event, Fidelity, FidelityError};

/// Which side of an entity a dropped edge would have attached to.
///
/// `Inbound` means the entity lost an edge that would have pointed AT it, so
/// its ancestry is incomplete and a backward query terminating there is not
/// seeing the whole story. `Outbound` is the mirror for descendants. `Both` is
/// what an adapter reports when it cannot derive the direction — conservative
/// rather than silently wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severed {
    Inbound,
    Outbound,
    Both,
}

/// One entity a dropped record would have joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribution {
    pub entity: EntityId,
    pub severed: Severed,
}

/// A read whose results cannot be trusted, as distinct from damage inside a
/// trustworthy read.
///
/// Damage means some records were unusable and the rest mean what they say; a
/// partial graph from a damaged read is a usable result. A void read means the
/// records that decoded cannot be relied on at all — a CADETS stream read
/// under the wrong release's branch table decodes cleanly and yields wrongly
/// named records — so a graph built from one is not a usable result, and the
/// only honest outcome is to fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoidRead {
    /// The input that was found void, so a message can name a file.
    pub input: String,
    /// Why it cannot be trusted, in full. A consumer must not discard this.
    pub reason: String,
}

/// Source-agnostic ingestion failures. Adapter-specific error types
/// (`CadetsError` and friends) stay in their own crates.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("io error: {0}")]
    Io(String),
    #[error("malformed record at offset {offset}: {reason}")]
    Malformed { offset: u64, reason: String },
    #[error("unsupported record kind: {kind}")]
    UnsupportedRecord {
        kind: String,
        /// The entities this record would have joined. Empty means the adapter
        /// cannot say — a `Source` that knows nothing about its own drops
        /// degrades to reporting the count alone, which is what keeps this
        /// contract a reusable seam rather than a CADETS-shaped hole.
        touched: Vec<Attribution>,
    },
    /// Nothing in this read can be trusted. NOT per-record damage: a consumer
    /// that counts this and continues has built a graph it cannot stand
    /// behind.
    ///
    /// `Source::events` must NEVER yield this variant. A void read is reported
    /// by failing construction, so a consumer cannot reach a built source
    /// whose contents are void.
    #[error("void read of {}: {}", .0.input, .0.reason)]
    Void(VoidRead),
}

/// A telemetry adapter. The associated iterator type keeps dispatch static,
/// so no `Box<dyn Iterator>` appears in the model crate.
pub trait Source {
    type Events<'a>: Iterator<Item = Result<Event, SourceError>>
    where
        Self: 'a;

    fn name(&self) -> &'static str;

    /// The events this source yields, each either an event or a per-record
    /// failure.
    ///
    /// An adapter must NOT yield `SourceError::Void` from this iterator. A
    /// void read is a failure of construction, not an item in a stream.
    /// Yielding it invites a consumer to count it as damage and carry on,
    /// which is the one outcome that variant exists to prevent.
    ///
    /// `SourceError::Io` says the read itself failed. What the rest of the
    /// input holds is unknown, so it ends the events, and a consumer must
    /// refuse the read and not count it as damage.
    fn events(&mut self) -> Self::Events<'_>;

    /// The entities with a side this source's log never records, each with the
    /// reason as an operator should read it.
    ///
    /// Not a drop: every record was used, and what is missing was never in the
    /// log. A socket whose other side no record names is one. Asked for after
    /// `events`, and an entity no event named may be among them.
    ///
    /// It has no default body, for the reason `fidelity` has none: an adapter
    /// that never considered this would answer that nothing is missing.
    fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)>;

    /// What this source qualified about its own output.
    ///
    /// Deliberately has NO default body. A default returning
    /// `Fidelity::unqualified()` would let a new adapter inherit three zeros
    /// in silence, which is the failure this method exists to prevent: a zero
    /// here must mean the adapter established that nothing was qualified, not
    /// that nobody asked it.
    fn fidelity(&self) -> Result<Fidelity, FidelityError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EdgeKind, EntityId, EntityRef, Event, NodeKind, Timestamp};

    struct TwoEvents {
        events: Vec<Result<Event, SourceError>>,
    }

    impl Source for TwoEvents {
        type Events<'a>
            = std::vec::Drain<'a, Result<Event, SourceError>>
        where
            Self: 'a;

        fn name(&self) -> &'static str {
            "two-events"
        }

        fn events(&mut self) -> Self::Events<'_> {
            self.events.drain(..)
        }

        fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)> {
            std::iter::empty()
        }

        fn fidelity(&self) -> Result<Fidelity, FidelityError> {
            Ok(Fidelity::unqualified())
        }
    }

    #[test]
    fn a_source_yields_its_events_then_stops() {
        let ev = Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(1), NodeKind::Process),
            dst: EntityRef::new(EntityId(2), NodeKind::File),
            source_offset: 0,
        };
        let mut src = TwoEvents {
            events: vec![
                Ok(ev.clone()),
                Err(SourceError::Malformed {
                    offset: 7,
                    reason: "truncated".into(),
                }),
            ],
        };
        assert_eq!(src.name(), "two-events");
        let collected: Vec<_> = src.events().collect();
        assert_eq!(collected.len(), 2);
        assert!(collected[0].is_ok());
        assert!(matches!(
            collected[1],
            Err(SourceError::Malformed { offset: 7, .. })
        ));
    }

    #[test]
    fn a_void_read_says_it_is_void_and_names_its_input() {
        let e = SourceError::Void(VoidRead {
            input: "trace.avro".to_string(),
            reason: "record declares CDMVersion \"18\", but this stream is \"20\"".to_string(),
        });
        let s = e.to_string();
        assert!(s.contains("trace.avro"), "names the input: {s}");
        assert!(s.contains("CDMVersion"), "carries the whole reason: {s}");
        assert!(
            s.contains("void read"),
            "says the read is void rather than that a record is malformed, because \
             the two call for opposite responses: {s}"
        );
    }
}
