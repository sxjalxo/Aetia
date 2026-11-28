//! Causal queries over a frozen provenance graph.
//!
//! This crate uses `aetia-graph`'s public API only. That restriction is the
//! continuous check that the query API is sufficient and stable: if a query
//! needs something the graph does not expose, the graph gains a meaningful
//! accessor rather than the query reaching inside.

mod closure;
mod impact;
mod path;
mod result;
mod why;

pub use closure::{
    ancestors, default_forward_observation_time, default_observation_time, descendants,
};
pub use impact::impact;
pub use path::path;
pub use result::{Budgets, Path, PathAnswer, QueryStats, Subgraph, TruncationReason};
pub use why::why;
