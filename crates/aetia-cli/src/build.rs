use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use aetia_cadets::{CadetsSource, ADAPTER_VERSION};
use aetia_graph::{GraphBuilder, PushOutcome, RejectReason};
use aetia_model::{Source, SourceError};

use crate::cli::CliError;

/// Ingest a telemetry file into a snapshot, returning the summary printed.
///
/// Without `strict`, a record the adapter cannot use is counted and ingestion
/// continues: an unexplained gap must be accounted for, not die. With
/// `strict`, the first such record aborts and no snapshot is written.
///
/// A truncated read (a decode error that stopped the Avro stream) is the one
/// condition `strict` treats as fatal up front: the entity set is incomplete,
/// so every later result would be a partial graph presented as a whole. In
/// lenient mode it is still written, but the summary says so in capitals.
pub fn build(
    input: &Path,
    out: &Path,
    strict: bool,
    limit: Option<u64>,
    schema: Option<&Path>,
) -> Result<String, CliError> {
    let mut source = CadetsSource::open(input, schema)?;
    let index = source.index_counts();

    if strict {
        let bad = [
            (index.truncated as u64, "truncated read"),
            (index.malformed, "malformed records"),
            (index.unsupported, "unsupported entity records"),
            (index.duplicates, "duplicate entity records"),
            (index.kind_conflicts, "entity kind conflicts"),
        ];
        if let Some((n, what)) = bad.iter().find(|(n, _)| *n > 0) {
            return Err(CliError::Ingest(format!(
                "{what} while indexing ({n}); input is incomplete or unusable"
            )));
        }
    }

    let mut builder = GraphBuilder::new(source.name(), ADAPTER_VERSION);
    if let Some(n) = limit {
        builder = builder.with_limit(n);
    }

    // Reasons are free-form; counted verbatim, never parsed into buckets.
    let mut reasons: BTreeMap<String, u64> = BTreeMap::new();
    for item in source.events() {
        match item {
            Ok(event) => match builder.push(event) {
                PushOutcome::Accepted(_) => {}
                // The user asked for this cut; it is recorded in the report.
                PushOutcome::Rejected(RejectReason::LimitReached) => break,
                PushOutcome::Rejected(reason) => {
                    if strict {
                        return Err(CliError::Ingest(format!("rejected event: {reason:?}")));
                    }
                }
            },
            Err(SourceError::UnsupportedRecord { kind }) => {
                if strict {
                    return Err(CliError::Ingest(format!("unsupported record: {kind}")));
                }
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
        let _ = writeln!(s, "limit: {n} mapped events");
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
