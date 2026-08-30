//! Mutable construction, one-way freeze, immutable CSR graph, and snapshot.

mod builder;
mod strings;

pub use builder::{EdgeIndex, GraphBuilder, PushOutcome, RejectReason};
pub use strings::{StringId, StringInterner};
