use clap::Parser;

use aetia_cli::{inspect, Cli, Command, ExitCode};

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Inspect {
            snapshot,
            verify,
            format,
        } => inspect(&snapshot, verify, format),
    };
    match result {
        Ok(rendered) => {
            print!("{rendered}");
            std::process::ExitCode::from(ExitCode::Ok.code() as u8)
        }
        Err(e) => {
            eprintln!("aetia: {e}");
            std::process::ExitCode::from(e.exit_code().code() as u8)
        }
    }
}
