//! Linux auditd adapter.
//!
//! Reads an audit log in **`log_format = ENRICHED`**, the auditd 3.x default,
//! which writes an ASCII Group Separator (`0x1d`) between each record's raw
//! fields and its resolved ones. `RAW` is read too, and the two formats are
//! asserted to be *indistinguishable*: identical events, identical entity ids,
//! identical counts. The format is named here rather than left as "reads auditd
//! logs", because a suite can be green against a format the source does not
//! emit; see §12.5 of `docs/design.md`.
//!
//! Three things make this structurally unlike the CDM adapter, and they are
//! why this crate exists: a logical event spans several lines correlated by
//! audit serial; there is no schema, only string-keyed fields; and auditd
//! carries NO entity identifiers, so every `EntityId` is synthesised.
//!
//! `docs/design.md` Appendix C is the binding record: the mapping, the drop
//! classes with their measured counts, the manual capture gate, and the
//! adapter's known limits. Section 12 of the same document is what writing it
//! established about the substrate.

pub mod follow;
pub mod group;
mod handles;
pub mod identity;
pub mod map;
pub mod parse;
mod ranges;
pub mod source;
pub mod stream;

pub use follow::{FollowBounds, FollowEnd, FollowReader, MAX_UNFRAMED};
pub use source::{AuditdCounts, AuditdEvents, AuditdSource, ADAPTER_VERSION};
pub use stream::{StreamEnd, StreamReader};
