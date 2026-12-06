//! Measurement for Aetia: an instrumented ingest loop, graph statistics, a
//! query benchmark, and the results document CI gates on.

pub mod baseline;
pub mod graph_stats;
pub mod ingest;
pub mod query_bench;
pub mod results;
pub mod rss;
pub mod stats;

pub use aetia_fixtures::synthetic_trace;

pub use results::{
    contains_float, Config, Deterministic, InputMeasured, Measured, Results, Workload,
    SCHEMA_VERSION,
};
