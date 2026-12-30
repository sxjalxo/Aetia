use std::fmt::Write as _;
use std::path::Path;

use aetia_eval::{
    fingerprint_file, score, Aggregate, Counts, Evaluation, Inputs, LabelRef, ScenarioScore,
    ScoreOutcome,
};
use aetia_graph::Graph;
use aetia_model::Timestamp;

use crate::cli::{CliError, ExitCode, InspectFormat};
use crate::time::format_rfc3339;

/// Score a snapshot against a label file.
///
/// Exit status: see [`exit_code`] for the rule. Any broken input (an anchor
/// that does not resolve, a malformed selector) or a measurement with no
/// denominator must not read as a result. The document is still rendered and
/// written in those cases, so the partial results stay inspectable.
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
    // Always, where a query only offers it: the figure is the one that gets
    // published, and the fingerprint below reads the whole file anyway, so the
    // O(1) open a query protects is not something this command ever had.
    g.verify_all()?;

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
    let scored = score(&g, &parsed);
    // Checksums say the file is as it was written, not that what was written
    // was sound. Before the document is written, because a recall figure over a
    // graph that dropped entries on the way is not a measurement.
    g.check_reads()?;
    let evaluation = Evaluation::new(inputs, scored);

    let json = serde_json::to_string_pretty(&evaluation)
        .map_err(|e| CliError::Io(format!("cannot serialize the evaluation: {e}")))?;
    if let Some(path) = out {
        std::fs::write(path, format!("{json}\n")).map_err(|e| io(path, e))?;
    }

    let code = exit_code(&evaluation);
    let rendered = match format {
        InspectFormat::Json => format!("{json}\n"),
        InspectFormat::Text => text(&evaluation),
    };
    Ok((rendered, code))
}

/// Whether any absent label exists to be counted: with none, `0 of 0` would
/// be a fraction of nothing.
fn absent_line(absent: u64, total: u64) -> String {
    if total == 0 {
        "no absent entities labelled".to_string()
    } else {
        format!("{absent} of {total}")
    }
}

/// One statement: non-zero if any scenario is `AnchorFailed`, any scenario is
/// `CoverageContradicted`, any selector was `malformed`, or any evaluated
/// scenario has `present_resolved == 0`. Each means the inputs were wrong or
/// nothing was measured. Two things are NOT here. A well-formed `present`
/// selector that matched no node is a finding about the trace, reported and
/// exit 0. And a scenario declared outside the dataset's coverage whose
/// anchors indeed resolve to nothing is deliberately not here either: the
/// declaration held, which is an expected operational state and not a broken
/// input. A declaration the dataset contradicts is the opposite — a defect in
/// the label file — so it is.
fn exit_code(e: &Evaluation) -> ExitCode {
    let nothing_measured = e.scenarios.iter().any(|s| match &s.outcome {
        ScoreOutcome::Evaluated(c) => c.present_resolved == 0,
        ScoreOutcome::AnchorFailed { .. }
        | ScoreOutcome::NotCovered { .. }
        | ScoreOutcome::CoverageContradicted { .. } => false,
    });
    if e.aggregate.scenarios_anchor_failed > 0
        || e.aggregate.scenarios_coverage_contradicted > 0
        || e.aggregate.malformed > 0
        || nothing_measured
    {
        ExitCode::Error
    } else {
        ExitCode::Ok
    }
}

/// Both terms always; and with no denominator, no fraction at all. `0 of 0` is
/// a figure that reads as a measurement of zero when nothing was measured.
fn recall(found: u64, resolved: u64) -> String {
    if resolved == 0 {
        "not measurable (no present label resolved)".to_string()
    } else {
        format!("{found} of {resolved}")
    }
}

fn names(out: &mut String, label: &str, list: &[LabelRef]) {
    if !list.is_empty() {
        let _ = writeln!(out, "  {label}:");
        for s in list {
            let _ = writeln!(out, "    {s}");
        }
    }
}

/// The anchors in one joined line, then one line per resolved target naming
/// the entity it walked from and the bound it walked under.
///
/// Each target line repeats its own anchor rather than relying on position: a
/// scenario anchored both backward and forward has two targets that may be the
/// same entity at two different bounds, and a bare list would not say which
/// time belongs to which direction.
///
/// The time appears twice on purpose. RFC 3339 is for the person reading this,
/// and the nanosecond integer beside it is the literal argument that
/// reproduces the walk, shown as the flag that takes it. The document itself
/// carries only the integer, because `aetia-eval` cannot reach this formatter.
///
/// Only an evaluated scenario has targets. The other three outcomes published
/// no figure, so there is nothing to reproduce and this emits the anchor line
/// alone.
fn anchor_text(out: &mut String, s: &ScenarioScore) {
    let _ = writeln!(out, "  anchor: {}", s.anchor_line());
    for a in &s.anchors {
        for t in &a.targets {
            let _ = writeln!(
                out,
                "    {}: {} at {} (--at {})",
                a.one_line(),
                t.entity,
                format_rfc3339(Timestamp(t.observed_at_ns)),
                t.observed_at_ns
            );
        }
    }
}

fn scenario_text(out: &mut String, s: &ScenarioScore) {
    match &s.outcome {
        // The error comes first and no figure appears at all: a scenario that
        // was never evaluated must be visibly unevaluated.
        ScoreOutcome::AnchorFailed { error } => {
            let _ = writeln!(out, "scenario {}: NOT EVALUATED: {error}", s.id);
            anchor_text(out, s);
        }
        // Scored by nothing, so shaped like the arm above: the declaration
        // first and no figure at all. The scenario stays visible by id,
        // because the count it belongs to does not shrink.
        ScoreOutcome::NotCovered { note } => {
            let _ = writeln!(out, "scenario {}: NOT COVERED: {note}", s.id);
            anchor_text(out, s);
        }
        ScoreOutcome::CoverageContradicted {
            note,
            resolved_anchor,
        } => {
            let _ = writeln!(
                out,
                "scenario {}: COVERAGE DECLARATION CONTRADICTED: declared absent from this dataset, but the anchor {resolved_anchor} resolves",
                s.id
            );
            anchor_text(out, s);
            let _ = writeln!(out, "  declared: {note}");
        }
        ScoreOutcome::Evaluated(c) => {
            let _ = writeln!(out, "scenario {}", s.id);
            anchor_text(out, s);
            counts_text(out, c);
        }
    }
}

fn counts_text(out: &mut String, c: &Counts) {
    let _ = writeln!(out, "  result size: {} nodes", c.result_size);
    let _ = writeln!(
        out,
        "  labelled-entity recall: {}",
        recall(c.present_found, c.present_resolved)
    );
    let _ = writeln!(
        out,
        "  present labels unresolved: {} (well-formed, matched no node in this trace: a finding, outside the recall denominator)",
        c.present_unresolved_selectors.len()
    );
    let _ = writeln!(
        out,
        "  malformed selectors: {} (label-file defects)",
        c.malformed.len()
    );
    let _ = writeln!(
        out,
        "  absent entities confirmed absent: {} (a well-formed selector matching \
         nothing is a successful absence)",
        absent_line(c.absent_confirmed, c.absent_total)
    );
    names(out, "present but not retrieved", &c.misses);
    names(
        out,
        "present labels that matched no node",
        &c.present_unresolved_selectors,
    );
    names(
        out,
        "expected absent yet present (false presences)",
        &c.false_presences,
    );
    names(
        out,
        "malformed selectors (label-file defects)",
        &c.malformed,
    );
}

fn aggregate_text(out: &mut String, a: &Aggregate, scenarios: &[ScenarioScore]) {
    let _ = writeln!(out, "aggregate");
    // `scenarios` is always the file's total: a scenario that was scored by
    // nothing is still one of the scenarios the figures do not cover, and a
    // shrinking denominator is the overclaim this whole command exists to
    // prevent. The two coverage terms appear only when they are non-zero, so
    // a file that declares nothing reads exactly as it did before.
    let mut composition = format!(
        "{} evaluated, {} NOT EVALUATED",
        a.scenarios_evaluated, a.scenarios_anchor_failed
    );
    if a.scenarios_not_covered > 0 {
        let _ = write!(composition, ", {} NOT COVERED", a.scenarios_not_covered);
    }
    if a.scenarios_coverage_contradicted > 0 {
        let _ = write!(
            composition,
            ", {} COVERAGE CONTRADICTED",
            a.scenarios_coverage_contradicted
        );
    }
    let _ = writeln!(out, "  scenarios: {} ({composition})", a.scenarios);
    // Named by id, so a reader of the aggregate alone can see which scenarios
    // the figures below exclude.
    let not_covered: Vec<&str> = scenarios
        .iter()
        .filter(|s| matches!(s.outcome, ScoreOutcome::NotCovered { .. }))
        .map(|s| s.id.as_str())
        .collect();
    if !not_covered.is_empty() {
        let _ = writeln!(
            out,
            "  not covered (declared absent from this dataset): {}",
            not_covered.join(", ")
        );
    }
    // A declared gap is in this condition while it is absent from the exit
    // rule, and the difference is the point of the two. The exit rule asks
    // whether anything is broken, and a declaration that held is not; this
    // line asks what the figures cover, and a run that measured part of its
    // file is not a result however the rest came to be unscored.
    if a.scenarios_anchor_failed > 0
        || a.scenarios_not_covered > 0
        || a.scenarios_coverage_contradicted > 0
    {
        let _ = writeln!(
            out,
            "  the figures below cover the evaluated scenarios only; scenarios this label file lists were not evaluated, so this run is not a result"
        );
    }
    if a.scenarios_evaluated == 0 {
        // Not a single scenario was scored: every figure below would be a zero
        // standing where nothing was measured.
        let _ = writeln!(
            out,
            "  labelled-entity recall: not measurable (no scenario was evaluated)"
        );
        return;
    }
    let _ = writeln!(out, "  result size: {} nodes", a.result_size_total);
    let _ = writeln!(
        out,
        "  labelled-entity recall: {}",
        recall(a.present_found, a.present_resolved)
    );
    let _ = writeln!(
        out,
        "  present labels unresolved: {} of {} present labels (well-formed, matched no node: a finding, outside the recall denominator)",
        a.present_unresolved, a.present_total
    );
    let _ = writeln!(
        out,
        "  absent entities confirmed absent: {}",
        absent_line(a.absent_confirmed, a.absent_total)
    );
    let _ = writeln!(out, "  false presences: {}", a.false_presences);
    let _ = writeln!(
        out,
        "  malformed selectors: {} (label-file defects)",
        a.malformed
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
        // Out of the snapshot's string blob, so a crafted file chooses them,
        // and a recall figure is what gets published.
        crate::render::visible(&i.snapshot_source_name),
        crate::render::visible(&i.snapshot_adapter_version),
        if i.snapshot_deduped { "yes" } else { "no" }
    );
    let _ = writeln!(out, "labels: {} ({})", i.labels_path, i.labels_fingerprint);
    let _ = writeln!(out);
    for s in &e.scenarios {
        scenario_text(&mut out, s);
    }
    let _ = writeln!(out);
    aggregate_text(&mut out, &e.aggregate, &e.scenarios);
    out
}
