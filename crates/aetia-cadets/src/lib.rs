//! DARPA Transparent Computing CDM18 adapter.
//!
//! Depends on `aetia-model` only. It cannot name `Graph` or `GraphBuilder`,
//! which is what guarantees a CADETS-specific concept can never reach the
//! graph layer.

mod reader;

pub use reader::{write_ocf, RecordStream, CDM18_NAMESPACE};
