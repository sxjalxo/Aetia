use std::path::{Path, PathBuf};

use aetia_bench::baseline::{compare_or_bless, BaselineOutcome};
use aetia_bench::graph_stats::graph_stats;
use aetia_bench::query_bench::{query_bench, query_bench_named};
use aetia_bench::SCHEMA_VERSION;
use aetia_bench::{Config, Deterministic, InputMeasured, Measured, Results, Workload};

use crate::selector::{resolve, Selector};
use crate::CliError;

/// Two modes, because the pipeline has two separable pieces of work: ingest
/// plus graph statistics, and the query benchmark, which needs the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum BenchWhat {
    Build,
    All,
}

/// `--quick` is one word for "small enough that CI can run it every push".
const QUICK_SCALE: u64 = 5_000;
const QUICK_ITERATIONS: u32 = 5;

#[allow(clippy::too_many_arguments)] // signature fixed by the CLI contract: one parameter per flag
pub fn run_bench(
    which: BenchWhat,
    out: &Path,
    inputs: &[PathBuf],
    selectors: &[String],
    scale: u64,
    seed: u64,
    iterations: u32,
    quick: bool,
    baseline: Option<&Path>,
) -> Result<String, CliError> {
    // `--baseline` with `--input`, and `--target` without it, are refused by
    // clap at parse time (`conflicts_with` / `requires` in `cli.rs`), so
    // neither combination reaches here.
    let real = !inputs.is_empty();

    let (scale, iterations) = if quick {
        (QUICK_SCALE, QUICK_ITERATIONS)
    } else {
        (scale, iterations)
    };

    let work = out
        .parent()
        .map(|p| p.join("bench-work"))
        .unwrap_or_else(|| PathBuf::from("bench-work"));
    std::fs::create_dir_all(&work).map_err(|e| CliError::Io(e.to_string()))?;

    // A real input is measured where it lies; a generated one is written into
    // the work directory first, because generating it is not what is timed.
    let (ingest_inputs, targets) = if real {
        (inputs.to_vec(), None)
    } else {
        let (input, targets) = aetia_bench::synthetic_trace(&work, scale, seed)
            .map_err(|e| CliError::Io(e.to_string()))?;
        (vec![input], Some(targets))
    };
    let snapshot = work.join("bench.aetia");

    let ingested = aetia_bench::ingest::ingest(&ingest_inputs, &snapshot)?;
    let mapped = aetia_graph::Graph::open(&snapshot)?;

    let mut det = Deterministic::default();
    // Absent stays absent: these are Options and are copied as they are.
    let mut meas = Measured {
        stage_us: ingested.stage_us.clone(),
        events_per_sec: ingested.events_per_sec,
        mb_per_sec: ingested.mb_per_sec,
        peak_rss_bytes: ingested.peak_rss_bytes,
        ..Default::default()
    };

    // Every mode builds the graph, so every mode describes it: a zero here
    // would stand where a real measurement exists.
    graph_stats(&mapped, &mut det);
    if which == BenchWhat::All {
        match &targets {
            Some(t) => query_bench(&mapped, t, iterations, &mut det, &mut meas),
            // Resolved here, not in `aetia-bench`: the selector grammar is a
            // user-facing contract owned by this crate, and the benchmark has
            // no business holding one. A selector that matches nothing is an
            // error, as it is for every other command -- a query benchmark
            // over no target would otherwise report an empty case set as a
            // measurement.
            None => {
                let mut resolved = Vec::with_capacity(selectors.len());
                for s in selectors {
                    let sel = Selector::parse(s)?;
                    let nodes = resolve(&mapped, &sel, None, None)?;
                    // One case per selector, anchored on its first match. A
                    // selector matching several nodes would otherwise silently
                    // become several cases sharing one name.
                    resolved.push((s.clone(), nodes[0]));
                }
                query_bench_named(&mapped, &resolved, iterations, &mut det, &mut meas);
            }
        }
    }

    let results = Results {
        schema_version: SCHEMA_VERSION,
        config: Config {
            workload: if real {
                // The manifest read back from the snapshot that was just
                // written, not from the command line: it carries the record
                // count each input actually yielded.
                Workload::File {
                    inputs: mapped
                        .report()
                        .inputs
                        .iter()
                        .map(|i| InputMeasured {
                            name: i.name.to_string(),
                            records: i.records,
                        })
                        .collect(),
                }
            } else {
                Workload::Synthetic { scale, seed }
            },
            iterations,
            quick,
            // Measured, not assumed: read back from the snapshot the benchmark
            // actually wrote. The bench loop deliberately does not collapse
            // (it drives its own GraphBuilder and never calls dedupe_edges),
            // so this is false today -- but if that ever changed, this field
            // would say so instead of quietly lying.
            deduped: mapped.report().deduped,
        },
        deterministic: det,
        measured: meas,
    };
    let json = serde_json::to_string_pretty(&results).map_err(|e| CliError::Io(e.to_string()))?;
    std::fs::write(out, &json).map_err(|e| CliError::Io(e.to_string()))?;

    // Compared after the results are written, so a failing run still leaves
    // its document behind to inspect.
    let gate = match baseline {
        // Said rather than left silent. Without this line a run with no
        // baseline is textually indistinguishable from one that compared and
        // matched, so a workflow that loses `--baseline` reads as a passing
        // gate. An absent comparison is an absent measurement.
        None => "baseline: not compared (no --baseline given)\n".to_string(),
        Some(path) => match compare_or_bless(&results.deterministic, path)
            .map_err(|e| CliError::Io(e.to_string()))?
        {
            BaselineOutcome::Matched => format!(
                "baseline: matches {}
",
                path.display()
            ),
            BaselineOutcome::Blessed => format!(
                "baseline: blessed {}
",
                path.display()
            ),
            BaselineOutcome::Mismatched(diff) => return Err(CliError::Ingest(diff)),
        },
    };

    let m = &results.measured;
    let events = m
        .events_per_sec
        .map(|v| format!("{v:.0} events/sec"))
        .unwrap_or_else(|| "events/sec not measured".to_string());
    let mb = m
        .mb_per_sec
        .map(|v| format!("{v:.1} MB/sec"))
        .unwrap_or_else(|| "MB/sec not measured".to_string());
    let rss = m
        .peak_rss_bytes
        .map(|b| format!("{:.1} MB", b as f64 / 1_048_576.0))
        .unwrap_or_else(|| "not measured on this platform".to_string());

    // The workload names itself here too. `scale` and `seed` describe a
    // generated trace, and printing them over a real run would read as a
    // measurement of a 5,000-event workload.
    let workload = match &results.config.workload {
        Workload::Synthetic { scale, seed } => format!("scale: {scale}   seed: {seed}"),
        Workload::File { inputs } => {
            let records: u64 = inputs.iter().map(|i| i.records).sum();
            format!(
                "inputs: {} ({records} records, pre-collapse: not what a default build costs)",
                inputs.len()
            )
        }
    };
    let work_note = if real {
        "work directory (snapshot only, kept; the inputs were read where they lie)"
    } else {
        "work directory (generated trace and snapshot, kept)"
    };

    Ok(format!(
        "{workload}   iterations: {iterations}\n\
         nodes: {}   edges: {}\n\
         {events}   {mb}   peak rss: {rss}\n\
         wrote {}\n\
         {gate}\
         {work_note}: {}\n",
        results.deterministic.nodes,
        results.deterministic.edges,
        out.display(),
        work.display(),
    ))
}
