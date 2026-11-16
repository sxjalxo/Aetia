use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use aetia_cadets::{CadetsSource, ADAPTER_VERSION};
use aetia_graph::{GraphBuilder, PushOutcome};
use aetia_model::{EdgeKind, Event, NodeKind, Source, SourceError};

use crate::cli::CliError;

/// `Kind n` for each kind that occurs, or `none`.
///
/// The per-kind counters travel inside every snapshot and were printed by
/// nothing, so there was no way to see how many `PipeWrite` edges a build
/// produced. Zero-count kinds are left out: fourteen zeroes would bury the
/// numbers that matter.
fn kind_breakdown<'a>(counts: impl Iterator<Item = (&'a str, u64)>) -> String {
    let parts: Vec<String> = counts
        .filter(|(_, n)| *n > 0)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join("   ")
    }
}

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
    let mut source = CadetsSource::open_limited(input, schema, limit)?;
    let index = source.index_counts();

    // Strict asserts "this input is clean": a truncated read, an entity whose
    // kind the input contradicts itself about, and malformed records all abort.
    // Unsupported records and duplicates are counted and printed, never fatal:
    // real traces are full of both. Under `--limit` this judges only the first
    // N records, the same prefix both passes read.
    if strict {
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
    // Records the limit, so a bounded build is never mistaken for a full one.
    // The adapter already stops at N records, so this can never reject an event.
    if let Some(n) = limit {
        builder = builder.with_limit(n);
    }

    let reasons = ingest(source.events(), &mut builder, strict)?;

    let graph = builder.freeze();
    graph.write_snapshot(out)?;

    let c = graph.counts();
    let r = graph.report();
    let mut s = String::new();
    let _ = write!(
        s,
        "wrote {}\n\
         nodes: {}   edges: {}\n\
         node kinds: {}\n\
         edge kinds: {}\n\
         pass one: records: {}   entities: {}   unsupported: {}   malformed: {}   \
         duplicates: {}   kind conflicts: {}\n\
         events seen: {}   mapped: {}   dropped: {}   malformed: {}   unsupported: {}\n\
         attribute conflicts: {}   kind collisions: {}   duplicate edges: {}\n\
         severed nodes: {} (inbound {}, outbound {}; a node both ways is counted once here \
         and in each direction)\n\
         unattributable drops: {} (attributions naming an entity no mapped edge ever named, \
         so the severance could not be placed on a node)\n",
        out.display(),
        c.nodes,
        c.edges,
        kind_breakdown(
            (1..=NodeKind::COUNT as u8)
                .filter_map(NodeKind::from_u8)
                .map(|k| (k.name(), r.node_count_of(k)))
        ),
        kind_breakdown(
            EdgeKind::ALL
                .into_iter()
                .map(|k| (k.name(), r.edge_count_of(k)))
        ),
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
        r.severed_nodes,
        r.severed_inbound,
        r.severed_outbound,
        r.unattributable_drops,
    );
    // The two count lines describe two passes over the same file, and a reader
    // takes them for independent totals. Rather than restructure the counters,
    // say what they are.
    s.push_str(
        "note: `pass one` and `events seen` are two passes over the same file, not \
         independent totals: a record whose envelope is damaged is counted malformed by \
         both, so one damaged record can appear as `malformed: 1` on each line. \
         `events seen` counts CDM `Event` records plus the records pass two could not \n         identify, not every record in the file.\n",
    );
    let mut entity_reasons: Vec<_> = source.index_unsupported_reasons().iter().collect();
    entity_reasons.sort();
    for (name, n) in entity_reasons {
        let _ = writeln!(s, "  unsupported entity records: {n} x {name}");
    }
    for (reason, n) in &reasons {
        let _ = writeln!(s, "  unsupported events: {n} x {reason}");
    }
    if let Some(n) = r.limit_applied {
        if index.cut_short {
            let _ = writeln!(
                s,
                "CUT SHORT BY LIMIT: stopped after {n} source records; both passes read only \
                 those, so counts describe the bounded run, not the whole file. The entity \
                 set is bounded too: an event whose subject or object is defined after record \
                 {n} counts as \"never defined\", which is expected here and is not evidence \
                 of a damaged file."
            );
        } else {
            let _ = writeln!(s, "limit: {n} source records (not reached)");
        }
    }
    if index.truncated {
        s.push_str(
            "READ TRUNCATED: a decode error stopped the Avro stream; the rest of the file \
             was never read. This graph is PARTIAL, and its last malformed event is that \
             error, not a bad record.\n",
        );
    } else if index.cut_short {
        // "complete" means no decode error; printed under the CUT SHORT line on
        // a bounded run it would read as "the whole file was read".
        s.push_str("read: no decode error (bounded by --limit, see above)\n");
    } else {
        s.push_str("read: complete\n");
    }
    Ok(s)
}

/// Drive events into the builder. Returns the unsupported-event reasons,
/// counted verbatim (never parsed). The source bounds itself under `--limit`.
///
/// Strict aborts on a malformed item and on an event the builder rejects;
/// the latter cannot come from this adapter today, which is why it is a
/// separate function: the rejection is the build's own safety net and is
/// pinned directly below.
fn ingest(
    events: impl Iterator<Item = Result<Event, SourceError>>,
    builder: &mut GraphBuilder,
    strict: bool,
) -> Result<BTreeMap<String, u64>, CliError> {
    let mut reasons: BTreeMap<String, u64> = BTreeMap::new();
    for item in events {
        match item {
            Ok(event) => {
                if let PushOutcome::Rejected(reason) = builder.push(event) {
                    if strict {
                        return Err(CliError::Ingest(format!("rejected event: {reason:?}")));
                    }
                }
            }
            Err(SourceError::UnsupportedRecord { kind, touched }) => {
                builder.note_drop(&touched, &kind);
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
    Ok(reasons)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EdgeKind, EntityId, EntityRef, NodeKind, Timestamp};

    /// A Write edge whose endpoints are the wrong way round.
    fn swapped() -> Event {
        Event {
            ts: Timestamp(1),
            kind: EdgeKind::Write,
            src: EntityRef::new(EntityId(2), NodeKind::File),
            dst: EntityRef::new(EntityId(1), NodeKind::Process),
            source_offset: 0,
        }
    }

    #[test]
    fn strict_aborts_on_a_rejected_event_and_lenient_counts_it() {
        let mut b = GraphBuilder::new("t", "0");
        let err = ingest([Ok(swapped())].into_iter(), &mut b, true).unwrap_err();
        assert!(err.to_string().contains("rejected event"), "{err}");

        let mut b = GraphBuilder::new("t", "0");
        ingest([Ok(swapped())].into_iter(), &mut b, false).expect("lenient continues");
        assert_eq!(b.report().events_dropped, 1);
        assert_eq!(b.report().events_mapped, 0);
    }
}
