use std::path::Path;

use aetia_graph::{Graph, FORMAT_VERSION};

use crate::cli::{CliError, Format};

/// Report a snapshot's shape and the record of how it was built.
pub fn inspect(path: &Path, verify: bool, format: Format) -> Result<String, CliError> {
    let g = Graph::open(path)?;
    if verify {
        g.verify_all()?;
    }
    Ok(match format {
        Format::Json => json(&g),
        // A graph is a picture; DOT of the whole graph is not what `inspect`
        // is for, so it renders the same summary as text.
        Format::Text | Format::Dot => text(&g, verify),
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
    if let Some(limit) = r.limit_applied {
        out.push_str(&format!("limit applied: {limit}\n"));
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
            "limit_applied": r.limit_applied,
        }
    });
    format!("{}\n", serde_json::to_string_pretty(&v).expect("json"))
}
