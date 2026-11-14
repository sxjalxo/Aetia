//! DARPA Transparent Computing CDM18 adapter.
//!
//! Depends on `aetia-model` only. It cannot name `Graph` or `GraphBuilder`,
//! which is what guarantees a CADETS-specific concept can never reach the
//! graph layer.

mod entity;
mod events;
mod index;
mod reader;
mod source;
mod value;

pub use index::IndexCounts;
/// Public as fixture and test support: it writes an Avro container file.
pub use reader::write_ocf;
/// Public so the CLI and fixtures can stream records from a file.
pub use reader::RecordStream;
/// Public so a fixture can pin its schema against the adapter's namespace.
pub use reader::CDM18_NAMESPACE;
pub use source::{CadetsSource, EventIter, ADAPTER_VERSION};
/// Public because the CLI and fixtures pick the datum branch out of a record.
pub use value::variant;
/// Public so a fixture can pin its schema against the adapter's branch list.
pub use value::DATUM_BRANCHES;
