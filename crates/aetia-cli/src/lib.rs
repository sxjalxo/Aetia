//! The `aetia` command-line interface, as a library so its parts are testable.

pub mod cli;
pub mod inspect;
pub mod selector;
pub mod time;

pub use cli::{BudgetArgs, Cli, CliError, Command, ExitCode, Format, InspectFormat};
pub use inspect::inspect;
