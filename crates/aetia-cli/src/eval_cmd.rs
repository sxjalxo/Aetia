use std::fmt::Write as _;
use std::path::Path;

use aetia_eval::{
    fingerprint_file, score, Aggregate, Counts, Evaluation, Inputs, ScenarioScore, ScoreOutcome,
};
use aetia_graph::Graph;

use crate::cli::{CliError, ExitCode, InspectFormat};

/// Score a snapshot against a label file.
///
/// Exit status: 0 when every scenario was evaluated; 1 when any scenario's
/// anchor did not resolve, or on any other error. An anchor that resolves to
/// nothing means the inputs were wrong (the wrong snapshot, a mistranscribed
/// anchor), and a broken input must not read as a result. The document is
/// still rendered and written in that case, so the partial results stay
/// inspectable.
pub fn run_eval(
    snapshot: &Path,
    labels: &Path,
    out: Option<&Path>,
    format: InspectFormat,
) -> Result<(String, ExitCode), CliError> {
    // Labels first: a missing or invalid label file must fail before anything
    // that could be mistaken for a result exists.
    let parsed = aetia_eval::load(labels)?;
    let g = Graph::open(snapshot)?;

    // Streamed, never read whole: a real snapshot is ~160 MB and the mmap
    // already holds it.
    let io = |p: &Path, e: std::io::Error| CliError::Io(format!("{}: {e}", p.display()));
    let snapshot_fp = fingerprint_file(snapshot).map_err(|e| io(snapshot, e))?;
    let labels_fp = fingerprint_file(labels).map_err(|e| io(labels, e))?;

    let inputs = Inputs::new(
        &snapshot.display().to_string(),
        snapshot_fp,
        &labels.display().to_string(),
        labels_fp,
        &g,
    );
    let evaluation = Evaluation::new(inputs, score(&g, &parsed));

    let json = serde_json::to_string_pretty(&evaluation)
        .map_err(|e| CliError::Io(format!("cannot serialize the evaluation: {e}")))?;
    if let Some(path) = out {
        std::fs::write(path, format!("{json}\n")).map_err(|e| io(path, e))?;
    }

    let code = if evaluation.aggregate.scenarios_anchor_failed > 0 {
        ExitCode::Error
    } else {
        ExitCode::Ok
    };
    let rendered = match format {
        InspectFormat::Json => format!("{json}\n"),
        InspectFormat::Text => text(&evaluation),
    };
    Ok((rendered, code))
}

fn names(out: &mut String, label: &str, list: &[String]) {
    if !list.is_empty() {
        let _ = writeln!(out, "  {label}:");
        for s in list {
            let _ = writeln!(out, "    {s}");
        }
    }
}

fn scenario_text(out: &mut String, s: &ScenarioScore) {
    match &s.outcome {
        // The error comes first and no figure appears at all: a scenario that
        // was never evaluated must be visibly unevaluated.
        ScoreOutcome::AnchorFailed { error } => {
            let _ = writeln!(out, "scenario {}: NOT EVALUATED: {error}", s.id);
            let _ = writeln!(out, "  anchor: {}", s.anchor);
        }
        ScoreOutcome::Evaluated(c) => {
            let _ = writeln!(out, "scenario {}", s.id);
            let _ = writeln!(out, "  anchor: {}", s.anchor);
            counts_text(out, c);
        }
    }
}

fn counts_text(out: &mut String, c: &Counts) {
    let _ = writeln!(out, "  result size: {} nodes", c.result_size);
    let _ = writeln!(
        out,
        "  labelled-entity recall: {} of {}",
        c.created_found, c.created_resolved
    );
    let _ = writeln!(
        out,
        "  created labels unresolved: {} (label-file defects, outside the recall denominator)",
        c.unresolved_created.len()
    );
    let _ = writeln!(
        out,
        "  attempted entities correctly absent: {} of {} (a well-formed selector matching \
         nothing is a successful absence)",
        c.attempted_correctly_absent, c.attempted_total
    );
    names(out, "created but not retrieved", &c.misses);
    names(
        out,
        "created labels that resolve to no node",
        &c.unresolved_created,
    );
    names(
        out,
        "attempted yet present (false presences)",
        &c.false_presences,
    );
    names(
        out,
        "attempted selectors that could not be read (label-file defects)",
        &c.unresolved_attempted,
    );
}

fn aggregate_text(out: &mut String, a: &Aggregate) {
    let _ = writeln!(out, "aggregate");
    let _ = writeln!(
        out,
        "  scenarios: {} ({} evaluated, {} NOT EVALUATED)",
        a.scenarios, a.scenarios_evaluated, a.scenarios_anchor_failed
    );
    if a.scenarios_anchor_failed > 0 {
        let _ = writeln!(
            out,
            "  the figures below cover the evaluated scenarios only; this run is not a result"
        );
    }
    let _ = writeln!(out, "  result size: {} nodes", a.result_size_total);
    let _ = writeln!(
        out,
        "  labelled-entity recall: {} of {}",
        a.created_found, a.created_resolved
    );
    let _ = writeln!(
        out,
        "  created labels unresolved: {} of {} created labels (label-file defects, outside the \
         recall denominator)",
        a.created_unresolved, a.created_total
    );
    let _ = writeln!(
        out,
        "  attempted entities correctly absent: {} of {}",
        a.attempted_correctly_absent, a.attempted_total
    );
    let _ = writeln!(out, "  false presences: {}", a.false_presences);
    let _ = writeln!(
        out,
        "  attempted selectors that could not be read: {}",
        a.unresolved_attempted
    );
}

fn text(e: &Evaluation) -> String {
    let i = &e.inputs;
    let mut out = String::new();
    let _ = writeln!(out, "metric: {}", e.methodology.metric);
    let _ = writeln!(
        out,
        "snapshot: {} ({}; {} nodes, {} edges; source {} {}; deduplicated: {})",
        i.snapshot_path,
        i.snapshot_fingerprint,
        i.snapshot_nodes,
        i.snapshot_edges,
        i.snapshot_source_name,
        i.snapshot_adapter_version,
        if i.snapshot_deduped { "yes" } else { "no" }
    );
    let _ = writeln!(out, "labels: {} ({})", i.labels_path, i.labels_fingerprint);
    let _ = writeln!(out);
    for s in &e.scenarios {
        scenario_text(&mut out, s);
    }
    let _ = writeln!(out);
    aggregate_text(&mut out, &e.aggregate);
    out
}
