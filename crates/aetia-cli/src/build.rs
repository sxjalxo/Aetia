use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use aetia_cadets::{CadetsSource, ADAPTER_VERSION};
use aetia_graph::{GraphBuilder, PushOutcome, RejectReason};
use aetia_model::{Source, SourceError};

use crate::cli::CliError;

/// Ingest a telemetry file into a snapshot, returning the summary printed.
///
/// A record the adapter cannot use is counted and ingestion continues. With
/// `strict`, malformed records, kind conflicts and a truncated read abort the
/// build and no snapshot is written; unsupported records and duplicates never
/// do. A truncated read is written when lenient, but the summary says PARTIAL.
pub fn build(
    input: &Path,
    out: &Path,
    strict: bool,
    limit: Option<u64>,
    schema: Option<&Path>,
) -> Result<String, CliError> {
    let mut source = CadetsSource::open(input, schema)?;
    let index = source.index_counts();

    // Strict fails on what makes the graph wrong or partial: malformed
    // records, an entity whose kind the input contradicts itself about, and a
    // truncated read. Unsupported records and duplicates are counted and
    // printed, never fatal: real traces are full of both.
    //
    // A limit bounds emission only; pass one always reads the whole file. With
    // a limit these index-wide checks are skipped, because a defect beyond the
    // cut is not in the bounded run. The counts are still printed.
    if strict && limit.is_none() {
        let bad = [
            // First: a decode error also counts as malformed, and "truncated"
            // is the more useful name for it.
            (u64::from(index.truncated), "truncated"),
            (index.kind_conflicts, "kind_conflicts"),
            (index.malformed, "malformed"),
        ];
        if let Some((n, what)) = bad.iter().find(|(n, _)| *n > 0) {
            return Err(CliError::Ingest(format!(
                "strict: {what} = {n} while indexing the input"
            )));
        }
    }

    let mut builder = GraphBuilder::new(source.name(), ADAPTER_VERSION);
    if let Some(n) = limit {
        builder = builder.with_limit(n);
    }

    // Reasons are free-form; counted verbatim, never parsed into buckets.
    let mut cut_short = false;
    let mut reasons: BTreeMap<String, u64> = BTreeMap::new();
    for item in source.events() {
        match item {
            Ok(event) => match builder.push(event) {
                PushOutcome::Accepted(_) => {}
                // The user asked for this cut; it is recorded in the report.
                PushOutcome::Rejected(RejectReason::LimitReached) => {
                    cut_short = true;
                    break;
                }
                PushOutcome::Rejected(reason) => {
                    if strict {
                        return Err(CliError::Ingest(format!("rejected event: {reason:?}")));
                    }
                }
            },
            Err(SourceError::UnsupportedRecord { kind }) => {
                *reasons.entry(kind).or_default() += 1;
                builder.record_unsupported();
            }
            Err(e) => {
                if strict {
                    return Err(CliError::Ingest(format!("malformed record: {e}")));
                }
                builder.record_malformed();
            }
        }
    }

    let graph = builder.freeze();
    graph.write_snapshot(out)?;

    let c = graph.counts();
    let r = graph.report();
    let mut s = String::new();
    let _ = write!(
        s,
        "wrote {}\n\
         nodes: {}   edges: {}\n\
         pass one: records: {}   entities: {}   unsupported: {}   malformed: {}   \
         duplicates: {}   kind conflicts: {}\n\
         events seen: {}   mapped: {}   dropped: {}   malformed: {}   unsupported: {}\n\
         attribute conflicts: {}   kind collisions: {}   duplicate edges: {}\n",
        out.display(),
        c.nodes,
        c.edges,
        index.records,
        index.entities,
        index.unsupported,
        index.malformed,
        index.duplicates,
        index.kind_conflicts,
        r.events_seen,
        r.events_mapped,
        r.events_dropped,
        r.events_malformed,
        r.events_unsupported,
        r.attr_conflicts,
        r.kind_collisions,
        r.duplicate_edges,
    );
    for (reason, n) in &reasons {
        let _ = writeln!(s, "  unsupported: {n} x {reason}");
    }
    if let Some(n) = r.limit_applied {
        if cut_short {
            let _ = writeln!(
                s,
                "CUT SHORT BY LIMIT: stopped after {n} mapped events; event counts describe                  the bounded run, not the whole file (pass one still read all of it)."
            );
        } else {
            let _ = writeln!(s, "limit: {n} mapped events (not reached)");
        }
    }
    if index.truncated {
        s.push_str(
            "READ TRUNCATED: a decode error stopped the Avro stream; the rest of the file \
             was never read. This graph is PARTIAL, and its last malformed event is that \
             error, not a bad record.\n",
        );
    } else {
        s.push_str("read: complete\n");
    }
    Ok(s)
}
