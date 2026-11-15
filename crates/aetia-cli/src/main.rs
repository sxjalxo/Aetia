use clap::Parser;

use aetia_cli::{
    build, inspect, run_bench, run_closure_query, run_path_query, Cli, CliError, Command, ExitCode,
    QueryKind,
};

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Inspect {
            snapshot,
            verify,
            format,
        } => inspect(&snapshot, verify, format).map(|rendered| (rendered, ExitCode::Ok)),
        Command::Why {
            snapshot,
            selector,
            node,
            at,
            budgets,
            format,
            fail_on_truncated,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Why,
            &selector,
            node,
            at.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            stats,
        ),
        Command::Ancestors {
            snapshot,
            selector,
            node,
            at,
            budgets,
            format,
            fail_on_truncated,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Ancestors,
            &selector,
            node,
            at.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            stats,
        ),
        Command::Descendants {
            snapshot,
            selector,
            node,
            after,
            budgets,
            format,
            fail_on_truncated,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Descendants,
            &selector,
            node,
            after.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            stats,
        ),
        Command::Impact {
            snapshot,
            selector,
            node,
            after,
            budgets,
            format,
            fail_on_truncated,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Impact,
            &selector,
            node,
            after.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            stats,
        ),
        Command::Path {
            snapshot,
            from,
            to,
            after,
            format,
        } => run_path_query(&snapshot, &from, &to, &after, format),
        Command::Bench {
            which,
            out,
            scale,
            seed,
            iterations,
            quick,
            baseline,
        } => run_bench(
            which,
            &out,
            scale,
            seed,
            iterations,
            quick,
            baseline.as_deref(),
        )
        .map(|rendered| (rendered, ExitCode::Ok)),
        Command::Build {
            input,
            out,
            source,
            strict,
            limit,
            schema,
        } => if source != "cadets" {
            Err(CliError::Ingest(format!(
                "unknown source {source:?}; this build supports: cadets"
            )))
        } else {
            build(&input, &out, strict, limit, schema.as_deref())
        }
        .map(|rendered| (rendered, ExitCode::Ok)),
    };
    match result {
        Ok((rendered, code)) => {
            print!("{rendered}");
            std::process::ExitCode::from(code.code() as u8)
        }
        Err(e) => {
            eprintln!("aetia: {e}");
            std::process::ExitCode::from(e.exit_code().code() as u8)
        }
    }
}
