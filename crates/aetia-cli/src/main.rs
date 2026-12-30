use std::io::Write;

use clap::Parser;

use aetia_cli::{
    build, inspect, run_bench, run_closure_query, run_eval, run_path_query, BuildOptions, Cli,
    Command, ExitCode, QueryKind,
};

/// §7's exit-code table is a public contract whose whole point is that a
/// script can tell "the query worked and found nothing" (2) from "it failed"
/// (1). `Cli::parse()` breaks that for every flag at once: clap handles a bad
/// flag value itself and exits **2**, so a typo in `--format` was
/// indistinguishable from an empty result. `try_parse` hands the error back so
/// the exit code is this binary's to decide.
///
/// `--help` and `--version` are requests, not errors: they exit 0 and clap
/// prints them to stdout. Everything else is a usage error and exits 1 —
/// including a missing subcommand, which is `DisplayHelpOnMissingArgumentOrSubcommand`
/// and is a usage error however it is rendered. `Error::print` picks the
/// stream clap would have used.
fn clap_exit(e: clap::Error) -> std::process::ExitCode {
    use clap::error::ErrorKind;
    let code = match e.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => ExitCode::Ok,
        _ => ExitCode::Error,
    };
    let _ = e.print();
    std::process::ExitCode::from(code.code() as u8)
}

/// Writes a command's whole output, and returns the code to exit with.
///
/// Not `print!`, which panics when it cannot write, and which leaves the last
/// line to a flush at exit whose failure nobody sees. A reader that has gone, as
/// `head` does once it has its lines, is no failure: the answer was reached, so it
/// keeps its own code. Anything else, such as a full disk, leaves an output that is
/// cut short with nothing in it to say so.
fn deliver(rendered: &str, code: ExitCode) -> ExitCode {
    let mut out = std::io::stdout().lock();
    let written = out
        .write_all(rendered.as_bytes())
        .and_then(|()| out.flush());
    match written {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            complain(&format!("the output could not be written: {e}"));
            ExitCode::Error
        }
        _ => code,
    }
}

/// Says what went wrong on stderr. If that is closed there is nobody to tell, and
/// the exit code still says it.
///
/// Through `visible`, because a message names what it was given: a file name, a
/// machine, the first damaged record's reason. Any of those is telemetry or a
/// crafted snapshot's own text, and one line of it may not become two. The
/// errors that carry such a value escape it themselves, for a library caller
/// reading their `Display`; this is the one place every message passes,
/// whatever built it, and escaping what is already escaped changes nothing.
fn complain(what: &str) {
    let _ = writeln!(
        std::io::stderr(),
        "aetia: {}",
        aetia_cli::render::visible(what)
    );
}

fn main() -> std::process::ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => return clap_exit(e),
    };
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
            host,
            at,
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Why,
            &selector,
            node,
            host.as_deref(),
            at.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        ),
        Command::Ancestors {
            snapshot,
            selector,
            node,
            host,
            at,
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Ancestors,
            &selector,
            node,
            host.as_deref(),
            at.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        ),
        Command::Descendants {
            snapshot,
            selector,
            node,
            host,
            after,
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Descendants,
            &selector,
            node,
            host.as_deref(),
            after.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        ),
        Command::Impact {
            snapshot,
            selector,
            node,
            host,
            after,
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        } => run_closure_query(
            &snapshot,
            QueryKind::Impact,
            &selector,
            node,
            host.as_deref(),
            after.as_deref(),
            budgets,
            format,
            fail_on_truncated,
            verify,
            stats,
        ),
        Command::Path {
            snapshot,
            from,
            to,
            host,
            after,
            format,
            fail_on_truncated,
            verify,
        } => run_path_query(
            &snapshot,
            &from,
            &to,
            host.as_deref(),
            &after,
            format,
            fail_on_truncated,
            verify,
        ),
        Command::Bench {
            which,
            out,
            input,
            target,
            scale,
            seed,
            iterations,
            quick,
            baseline,
        } => run_bench(
            which,
            &out,
            &input,
            &target,
            scale,
            seed,
            iterations,
            quick,
            baseline.as_deref(),
        )
        .map(|rendered| (rendered, ExitCode::Ok)),
        Command::Eval {
            snapshot,
            labels,
            out,
            format,
        } => run_eval(&snapshot, &labels, out.as_deref(), format),
        Command::Build {
            inputs,
            out,
            source,
            strict,
            limit,
            schema,
            follow,
            follow_idle,
            // Accepted and ignored: the default collapses. clap has already
            // rejected it alongside --no-dedupe.
            dedupe: _,
            no_dedupe,
        } => build(
            &inputs,
            &out,
            source,
            BuildOptions {
                strict,
                limit,
                schema: schema.as_deref(),
                dedupe: !no_dedupe,
                follow: follow.then_some(follow_idle),
            },
        )
        .map(|rendered| (rendered, ExitCode::Ok)),
    };
    let code = match result {
        Ok((rendered, code)) => deliver(&rendered, code),
        Err(e) => {
            complain(&e.to_string());
            e.exit_code()
        }
    };
    std::process::ExitCode::from(code.code() as u8)
}
