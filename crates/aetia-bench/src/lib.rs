//! Measurement for Aetia: an instrumented ingest loop, graph statistics, a
//! query benchmark, and the results document CI gates on.

pub mod ingest;
pub mod results;
pub mod rss;
pub mod stats;

pub use results::{Config, Deterministic, Measured, Results, SCHEMA_VERSION};
