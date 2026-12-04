use std::path::{Path, PathBuf};

use aetia_bench::baseline::{compare_or_bless, BaselineOutcome};
use aetia_bench::{graph_stats::graph_stats, query_bench::query_bench};
use aetia_bench::{Config, Deterministic, Measured, Results, SCHEMA_VERSION};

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

pub fn run_bench(
    which: BenchWhat,
    out: &Path,
    scale: u64,
    seed: u64,
    iterations: u32,
    quick: bool,
    baseline: Option<&Path>,
) -> Result<String, CliError> {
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

    let (input, targets) = aetia_bench::synthetic_trace(&work, scale, seed)
        .map_err(|e| CliError::Io(e.to_string()))?;
    let snapshot = work.join("bench.aetia");

    let ingested = aetia_bench::ingest::ingest(&input, &snapshot)?;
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
        query_bench(&mapped, &targets, iterations, &mut det, &mut meas);
    }

    let results = Results {
        schema_version: SCHEMA_VERSION,
        config: Config {
            scale,
            seed,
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

    Ok(format!(
        "scale: {scale}   seed: {seed}   iterations: {iterations}\n\
         nodes: {}   edges: {}\n\
         {events}   {mb}   peak rss: {rss}\n\
         wrote {}\n\
         {gate}\
         work directory (generated trace and snapshot, kept): {}\n",
        results.deterministic.nodes,
        results.deterministic.edges,
        out.display(),
        work.display(),
    ))
}
