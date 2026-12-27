//! DARPA Transparent Computing CDM18 and CDM20 adapter.
//!
//! For its normal build this depends on `aetia-model` only, so it cannot name
//! `Graph` or `GraphBuilder` — that is what keeps a CADETS-specific concept
//! from ever reaching the graph layer, and it is a compile error rather than a
//! review habit. Its DEV-dependencies reach further: tests pull in
//! `aetia-fixtures`, which depends on this crate and on `aetia-graph`, so the
//! guarantee covers shipped code, not test code. `cargo tree -e normal` is
//! what checks it.

mod entity;
mod events;
mod index;
mod reader;
mod schema_cost;
mod source;
mod value;

/// Public because `CadetsSource::index_counts` returns it.
pub use entity::AttrLoss;

pub use index::IndexCounts;
/// Public as fixture and test support: it writes an Avro container file.
pub use reader::write_ocf;
/// Public so fixtures and tests can stream records from a file.
pub use reader::RecordStream;
/// Public so a fixture can pin its schema against the adapter's namespace.
pub use reader::CDM18_NAMESPACE;
/// Which CDM release a stream is, and what each release declares itself as.
pub use reader::{CdmVersion, CDM20_NAMESPACE, CDM20_VERSION};
/// `CadetsSource` is the adapter itself. `EventIter` is public only because it
/// is the `Source::Events<'_>` type that `events()` returns.
pub use source::{CadetsSource, EventIter, ADAPTER_VERSION};
/// Public because fixtures and tests pick the datum branch out of a record.
pub use value::variant;
/// Public so a fixture can pin its schema against the adapter's branch list.
pub use value::DATUM_BRANCHES;
/// CDM20's branch list and the `RecordType` symbols parallel to it, public for
/// the same reason.
pub use value::{DATUM_BRANCHES_V20, RECORD_TYPES_V20};
