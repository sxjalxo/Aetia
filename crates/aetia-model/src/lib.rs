//! Canonical provenance data contracts.
//!
//! This crate holds data contracts only. It must never accumulate adapter
//! errors, builder configuration, or CLI concerns.

mod ids;
mod kinds;

pub use ids::{EdgeId, EntityId, NodeId, Timestamp};
pub use kinds::{EdgeKind, NodeKind};
