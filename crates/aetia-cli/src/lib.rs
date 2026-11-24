//! The `aetia` command-line interface, as a library so its parts are testable.

pub mod bench_cmd;
pub mod build;
pub mod cli;
pub mod inspect;
pub mod query_cmd;
pub mod render;
pub mod selector;
pub mod time;

pub use bench_cmd::{run_bench, BenchWhat};
pub use build::build;
pub use cli::{BudgetArgs, Cli, CliError, Command, ExitCode, Format, InspectFormat, SourceKind};
pub use inspect::inspect;
pub use query_cmd::{run_closure_query, run_path_query, QueryKind};
