use crate::Event;

/// Source-agnostic ingestion failures. Adapter-specific error types
/// (`CadetsError` and friends) stay in their own crates.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("io error: {0}")]
    Io(String),
    #[error("malformed record at offset {offset}: {reason}")]
    Malformed { offset: u64, reason: String },
    #[error("unsupported record kind: {kind}")]
    UnsupportedRecord { kind: String },
}

/// A telemetry adapter. The associated iterator type keeps dispatch static,
/// so no `Box<dyn Iterator>` appears in the model crate.
pub trait Source {
    type Events<'a>: Iterator<Item = Result<Event, SourceError>>
    where
        Self: 'a;

    fn name(&self) -> &'static str;
    fn events(&mut self) -> Self::Events<'_>;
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
