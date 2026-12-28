//! Canonical provenance data contracts.
//!
//! This crate holds data contracts only. It must never accumulate adapter
//! errors, builder configuration, or CLI concerns.

mod event;
mod fidelity;
mod ids;
mod kinds;
mod report;
mod source;

pub use event::{AttrField, EntityRef, Event, EventInvalid, NodeAttrs};
pub use fidelity::{Counted, Fidelity, FidelityError};
pub use ids::{EdgeId, EntityId, NodeId, Timestamp};
pub use kinds::{EdgeKind, NodeKind};
pub use report::{AttrConflictSample, HostRecord, IngestReport, InputRecord};
pub use source::{Attribution, Severed, Source, SourceError, VoidRead};
