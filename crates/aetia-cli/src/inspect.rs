use std::path::Path;

use aetia_graph::{Graph, FORMAT_VERSION};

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
    let c = g.counts();
    let r = g.report();
    let v = serde_json::json!({
        "schema_version": 4,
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
        "inputs": r.inputs.iter().map(|i| serde_json::json!({
            "name": i.name,
            "records": i.records,
        })).collect::<Vec<_>>(),
    });
    format!("{}\n", serde_json::to_string_pretty(&v).expect("json"))
}
