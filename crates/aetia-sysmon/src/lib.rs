//! Windows Sysmon adapter, reading native `.evtx` files.
//!
//! Like the other adapters this depends on `aetia-model` and never on the
//! graph crate. `reader` is the only module that names `evtx`, so the parsing
//! dependency stays behind one seam.

mod entity;
mod events;
mod reader;
mod source;

pub use entity::Identities;
pub use events::{map_record, Mapped};
pub use reader::{write_damaged_evtx, write_empty_evtx, OpenError, RecordError};
pub use source::{EventIter, InputCount, SysmonError, SysmonSource, ADAPTER_VERSION};
