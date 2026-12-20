//! Mutable construction, one-way freeze, immutable CSR graph, and snapshot.

mod builder;
mod freeze;
mod graph;
mod index;
mod snapshot;
mod strings;

pub use builder::{EdgeIndex, GraphBuilder, PushOutcome, RejectReason, CONFLICT_SAMPLES_PER_ATTR};
pub use graph::{Counts, EdgeView, Graph, NodeView};
pub use snapshot::{SnapshotError, FORMAT_VERSION, MAGIC};
// Not public. `StringId` is an index into the physical string blob and
// `StringInterner` is construction machinery; the spec's layout-privacy rule
// excludes both. Strings reach consumers through NodeView::path, cmdline,
// exe_path, username, local_addr and remote_addr, which return Option<&str>.
pub(crate) use strings::{StringId, StringInterner};
