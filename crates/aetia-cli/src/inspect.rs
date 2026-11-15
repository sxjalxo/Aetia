use std::path::Path;

use aetia_graph::{Graph, FORMAT_VERSION};
use aetia_model::NodeId;

use crate::cli::{CliError, InspectFormat};

/// Nodes marked severed, as `(total, inbound, outbound)`.
///
/// Counted from the snapshot's own column rather than read from a counter,
/// because there is no counter: the marks are the record. A snapshot outlives
/// the build summary that announced its drops, and `inspect` exists to answer
/// "what is in this file", so the file has to be able to say what it lost.
fn severance(g: &Graph) -> (u64, u64, u64) {
    let mut total = 0;
    let mut inbound = 0;
    let mut outbound = 0;
    for i in 0..g.counts().nodes as u32 {
        let n = g.node(NodeId(i));
        let (i_, o) = (n.severed_inbound(), n.severed_outbound());
        total += u64::from(i_ || o);
        inbound += u64::from(i_);
        outbound += u64::from(o);
    }
    (total, inbound, outbound)
}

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
    let (severed, inbound, outbound) = severance(g);
    out.push_str(&format!(
        "severed nodes: {severed} (inbound {inbound}, outbound {outbound})\n"
    ));
    out.push_str(&format!(
        "unattributable drops: {}\n",
        r.unattributable_drops
    ));
    if let Some(limit) = r.limit_applied {
        out.push_str(&format!("limit applied: {limit} source records\n"));
    }
    if verified {
        out.push_str("verified: every section checksum matches\n");
    }
    out
}

fn json(g: &Graph) -> String {
    let c = g.counts();
    let r = g.report();
    let (severed, severed_inbound, severed_outbound) = severance(g);
    let v = serde_json::json!({
        "schema_version": 1,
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
            "unattributable_drops": r.unattributable_drops,
            "limit_applied": r.limit_applied,
        },
        "severance": {
            "nodes": severed,
            "inbound": severed_inbound,
            "outbound": severed_outbound,
        }
    });
    format!("{}\n", serde_json::to_string_pretty(&v).expect("json"))
}
