use std::path::Path;

use aetia_graph::{Counts, Graph, FORMAT_VERSION};
use aetia_model::IngestReport;

use crate::cli::{CliError, InspectFormat};

/// Report a snapshot's shape and the record of how it was built.
pub fn inspect(path: &Path, verify: bool, format: InspectFormat) -> Result<String, CliError> {
    let g = Graph::open(path)?;
    if verify {
        g.verify_all()?;
    }
    Ok(match format {
        InspectFormat::Json => json(&g),
        InspectFormat::Text => text(&g, verify),
    })
}

fn text(g: &Graph, verified: bool) -> String {
    let c = g.counts();
    let r = g.report();
    let mut out = String::new();
    out.push_str(&format!("format version: {FORMAT_VERSION}\n"));
    out.push_str(&format!("nodes: {}\n", c.nodes));
    out.push_str(&format!("edges: {}\n", c.edges));
    out.push_str(&format!("source: {}\n", r.source_name));
    out.push_str(&format!("adapter version: {}\n", r.adapter_version));
    out.push_str(&format!("events seen: {}\n", r.events_seen));
    out.push_str(&format!("  mapped: {}\n", r.events_mapped));
    out.push_str(&format!("  dropped: {}\n", r.events_dropped));
    out.push_str(&format!("  malformed: {}\n", r.events_malformed));
    out.push_str(&format!("  unsupported: {}\n", r.events_unsupported));
    out.push_str(&format!("attribute conflicts: {}\n", r.attr_conflicts));
    out.push_str(&format!("kind collisions: {}\n", r.kind_collisions));
    out.push_str(&format!("duplicate edges: {}\n", r.duplicate_edges));
    // Printed on both outcomes, and here rather than beside `read:`, because
    // the line above is what it explains: `duplicate edges` is counted BEFORE
    // the collapse, so on a deduplicated snapshot it can exceed `edges` and
    // reads as a broken counter with nothing to say otherwise.
    if r.deduped {
        out.push_str(
            "deduplicated: YES (edges identical in src, dst, kind and ts were collapsed into \
             one keeping every source offset, so the count above was taken before the collapse \
             and may exceed the edge count)\n",
        );
    } else {
        out.push_str("deduplicated: no\n");
    }
    // Read from the report, never derived from the nodes: without `--verify`
    // this command is specified to be O(1), and counting the marks in the
    // severance column would make it O(nodes).
    out.push_str(&format!(
        "severed nodes: {} (inbound {}, outbound {}; a node both ways is counted once here and in each direction)\n",
        r.severed_nodes, r.severed_inbound, r.severed_outbound
    ));
    out.push_str(&format!(
        "unattributable drops: {}\n",
        r.unattributable_drops
    ));
    if let Some(limit) = r.limit_applied {
        out.push_str(&format!("limit applied: {limit} source records\n"));
    }
    // Wording taken from the build summary rather than invented, so one
    // vocabulary covers both commands. Placed before `verified:` so the
    // checksum line stays the last word when `--verify` is on.
    if r.truncated {
        out.push_str("read: TRUNCATED (this graph is PARTIAL)\n");
    } else if r.limit_applied.is_some() {
        // The snapshot records that a limit was applied, never whether it was
        // reached, so this cannot say "complete" the way an unbounded build can.
        // `no decode error` is build's own phrase for the bounded case and is
        // true either way.
        out.push_str("read: no decode error (a --limit was applied, see above)\n");
    } else {
        out.push_str("read: complete\n");
    }
    out.push_str(&fidelity_line(r));
    if !r.inputs.is_empty() {
        out.push_str(&format!("inputs: {}\n", r.inputs.len()));
        for (i, input) in r.inputs.iter().enumerate() {
            out.push_str(&format!(
                "  {}: {} ({} records)\n",
                i + 1,
                input.name,
                input.records
            ));
        }
    }
    if verified {
        out.push_str("verified: every section checksum matches\n");
    }
    out
}

fn json(g: &Graph) -> String {
    let v = json_value(g.counts(), g.report());
    format!("{}\n", serde_json::to_string_pretty(&v).expect("json"))
}

/// Three units, three nouns, one line, and never a total: values, records
/// and entities are not addable, and a reader given one number will read
/// it as a score.
fn fidelity_line(r: &IngestReport) -> String {
    if (r.values_dropped, r.assumed_records, r.weakly_keyed_entities) == (0, 0, 0) {
        // "this build declared", not "the adapter established": this line is
        // printed over every snapshot, and a fixture or test helper freezes
        // with `Fidelity::unqualified()`, where no adapter examined anything.
        // The distinction the line exists to draw is still drawn -- a declared
        // zero against no answer at all -- and it is now one the artifact
        // itself can support.
        "fidelity: nothing dropped, assumed or weakly keyed (this build \
         declared each of these; it did not decline to say)\n"
            .to_string()
    } else {
        format!(
            "fidelity: {} values dropped, {} records assumed, {} {} weakly keyed \
             (three separate facts in three units, not a score)\n",
            r.values_dropped,
            r.assumed_records,
            r.weakly_keyed_entities,
            if r.weakly_keyed_entities == 1 {
                "entity"
            } else {
                "entities"
            }
        )
    }
}

fn json_value(c: Counts, r: &IngestReport) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 5,
        "graph": {
            "format_version": FORMAT_VERSION,
            "node_count": c.nodes,
            "edge_count": c.edges,
        },
        "report": {
            "source_name": r.source_name,
            "adapter_version": r.adapter_version,
            "events_seen": r.events_seen,
            "events_mapped": r.events_mapped,
            "events_dropped": r.events_dropped,
            "events_malformed": r.events_malformed,
            "events_unsupported": r.events_unsupported,
            "attr_conflicts": r.attr_conflicts,
            "kind_collisions": r.kind_collisions,
            "duplicate_edges": r.duplicate_edges,
            // Beside `duplicate_edges`, which it qualifies, and beside
            // `limit_applied`, which is the other fact here about how the
            // build was run rather than about the telemetry. Not under
            // `read`: the collapse happens at freeze, not during the read.
            "deduped": r.deduped,
            "unattributable_drops": r.unattributable_drops,
            "limit_applied": r.limit_applied,
        },
        "severance": {
            "nodes": r.severed_nodes,
            "inbound": r.severed_inbound,
            "outbound": r.severed_outbound,
        },
        "read": {
            "truncated": r.truncated,
        },
        "fidelity": {
            "values_dropped": r.values_dropped,
            "assumed_records": r.assumed_records,
            "weakly_keyed_entities": r.weakly_keyed_entities,
        },
        "inputs": r.inputs.iter().map(|i| serde_json::json!({
            "name": i.name,
            "records": i.records,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_with(a: u64, b: u64, c: u64) -> IngestReport {
        IngestReport {
            values_dropped: a,
            assumed_records: b,
            weakly_keyed_entities: c,
            ..IngestReport::default()
        }
    }

    fn render_text(r: &IngestReport) -> String {
        fidelity_line(r)
    }

    fn render_json(r: &IngestReport) -> serde_json::Value {
        json_value(Counts { nodes: 0, edges: 0 }, r)
    }

    /// Printed even when every counter is zero, like the build report's
    /// attribute line: silence would leave "nothing was qualified" and "nobody
    /// asked" indistinguishable, and the measured zero is the useful answer.
    #[test]
    fn the_fidelity_line_states_three_zeros_rather_than_staying_silent() {
        let s = render_text(&report_with(0, 0, 0));
        assert!(
            s.contains("fidelity: nothing dropped, assumed or weakly keyed"),
            "{s}"
        );
    }

    /// Each unit gets its own noun, pinned as the whole line: three numbers
    /// cannot read as one quantity. This pins the fidelity line alone, not the
    /// output around it.
    /// Spelling the line out is what rules a total out -- the earlier
    /// `!contains("11")` ruled out the single sum 7+3+1 and would have broken
    /// on any build whose own counter happened to read 11.
    #[test]
    fn the_fidelity_line_names_each_unit_separately() {
        assert_eq!(
            render_text(&report_with(7, 3, 1)),
            "fidelity: 7 values dropped, 3 records assumed, 1 entity weakly keyed \
             (three separate facts in three units, not a score)\n"
        );
    }

    #[test]
    fn the_json_carries_the_three_counters_and_schema_five() {
        let v = render_json(&report_with(7, 3, 1));
        assert_eq!(v["schema_version"], 5);
        assert_eq!(v["fidelity"]["values_dropped"], 7);
        assert_eq!(v["fidelity"]["assumed_records"], 3);
        assert_eq!(v["fidelity"]["weakly_keyed_entities"], 1);
    }
}
