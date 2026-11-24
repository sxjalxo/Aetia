//! Linux auditd adapter.
//!
//! Three things make this structurally unlike the CDM adapter, and they are
//! why this crate exists: a logical event spans several lines correlated by
//! audit serial; there is no schema, only string-keyed fields; and auditd
//! carries NO entity identifiers, so every `EntityId` is synthesised.

pub mod group;
pub mod identity;
pub mod map;
pub mod parse;
pub mod source;

pub use source::{AuditdCounts, AuditdEvents, AuditdSource, ADAPTER_VERSION};
