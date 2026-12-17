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
}

/// A telemetry adapter. The associated iterator type keeps dispatch static,
/// so no `Box<dyn Iterator>` appears in the model crate.
pub trait Source {
    type Events<'a>: Iterator<Item = Result<Event, SourceError>>
    where
        Self: 'a;

    fn name(&self) -> &'static str;
    fn events(&mut self) -> Self::Events<'_>;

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
}
