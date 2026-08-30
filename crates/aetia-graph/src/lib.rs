//! Mutable construction, one-way freeze, immutable CSR graph, and snapshot.

mod builder;
mod freeze;
mod graph;
mod index;
mod strings;

pub use builder::{EdgeIndex, GraphBuilder, PushOutcome, RejectReason};
pub use graph::{Counts, EdgeView, Graph, NodeView};
pub use strings::{StringId, StringInterner};
