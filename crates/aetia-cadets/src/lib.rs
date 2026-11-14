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

pub use entity::entity_from_record;
pub use events::edge_for;
pub use index::{IndexCounts, KindIndex};
pub use reader::{write_ocf, RecordStream, CDM18_NAMESPACE};
pub use source::{CadetsSource, EventIter, ADAPTER_VERSION};
pub use value::{as_enum, as_i32, as_i64, as_str, as_uuid, field, variant, DATUM_BRANCHES};
