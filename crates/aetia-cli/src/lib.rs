//! The `aetia` command-line interface, as a library so its parts are testable.

pub mod bench_cmd;
pub mod build;
pub mod cli;
pub mod eval_cmd;
pub mod inspect;
pub mod query_cmd;
pub mod render;
pub mod selector;
mod sorted_json;
pub mod time;

pub use bench_cmd::{run_bench, BenchWhat};
pub use build::{build, BuildOptions};
pub use cli::{BudgetArgs, Cli, CliError, Command, ExitCode, Format, InspectFormat, SourceKind};
pub use eval_cmd::run_eval;
pub use inspect::inspect;
pub use query_cmd::{run_closure_query, run_path_query, QueryKind};
