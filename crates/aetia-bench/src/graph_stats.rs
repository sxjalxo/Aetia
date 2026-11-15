use aetia_graph::Graph;
use aetia_model::{EdgeKind, NodeId, NodeKind};

use crate::Deterministic;

/// Fill the deterministic tier's structural figures.
///
/// `section_bytes` stays empty for a graph that was built rather than opened:
/// it has no sections, and an empty map is the honest answer where `None` has
/// nowhere to go in the results document.
pub fn graph_stats(g: &Graph, into: &mut Deterministic) {
    let counts = g.counts();
    into.nodes = counts.nodes;
    into.edges = counts.edges;

    let report = g.report();
    // `NodeKind` has no `ALL`, so it is iterated through `COUNT` and
    // `from_u8`, and the counts come from the report's own accessors, the
    // same pattern `aetia-cli`'s build summary uses. One place owns that
    // mapping and this agrees with it.
    for k in (1..=NodeKind::COUNT as u8).filter_map(NodeKind::from_u8) {
        into.nodes_by_kind
            .insert(k.name().to_string(), report.node_count_of(k));
    }
    for k in EdgeKind::ALL {
        into.edges_by_kind
            .insert(k.name().to_string(), report.edge_count_of(k));
    }

    let mut degrees: Vec<u32> = (0..counts.nodes as u32)
        .map(|i| g.out_degree(NodeId(i)) + g.in_degree(NodeId(i)))
        .collect();
    degrees.sort_unstable();
    into.degree_p50 = nth(&degrees, 0.50);
    into.degree_p99 = nth(&degrees, 0.99);

    // No edges means no duplicates to speak of; the gated tier is integer-only
    // and cannot hold an absent ratio, so an empty graph reads 0.
    into.duplicate_edge_ratio_millionths = report
        .duplicate_edges
        .saturating_mul(1_000_000)
        .checked_div(counts.edges)
        .unwrap_or(0);

    if let Some(bytes) = g.section_bytes() {
        into.section_bytes = bytes;
    }

    for (name, value) in [
        ("events_seen", report.events_seen),
        ("events_mapped", report.events_mapped),
        ("events_dropped", report.events_dropped),
        ("events_malformed", report.events_malformed),
        ("events_unsupported", report.events_unsupported),
        ("attr_conflicts", report.attr_conflicts),
        ("kind_collisions", report.kind_collisions),
        ("duplicate_edges", report.duplicate_edges),
        ("unattributable_drops", report.unattributable_drops),
        ("severed_nodes", report.severed_nodes),
        ("severed_inbound", report.severed_inbound),
        ("severed_outbound", report.severed_outbound),
    ] {
        into.report.insert(name.to_string(), value);
    }
}

fn nth(sorted: &[u32], p: f64) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (p * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_describe_the_graph_they_were_given() {
        let dir = std::env::temp_dir().join("aetia-bench-stats");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let g = aetia_fixtures::wget_drop();
        let path = dir.join("g.aetia");
        g.write_snapshot(&path).expect("write");
        let mapped = aetia_graph::Graph::open(&path).expect("open");

        let mut det = crate::Deterministic::default();
        graph_stats(&mapped, &mut det);

        assert_eq!(det.nodes, mapped.counts().nodes);
        assert_eq!(det.edges, mapped.counts().edges);
        assert_eq!(
            det.nodes_by_kind.values().sum::<u64>(),
            det.nodes,
            "every node is counted under exactly one kind"
        );
        assert_eq!(
            det.edges_by_kind.values().sum::<u64>(),
            det.edges,
            "every edge is counted under exactly one kind"
        );
        assert!(det.degree_p50 >= 1, "the sample graph is connected");
        assert!(det.degree_p99 >= det.degree_p50);
        assert!(
            !det.section_bytes.is_empty(),
            "a mapped graph reports its sections"
        );
        assert!(
            !det.report.is_empty(),
            "the ingest report travels with the snapshot"
        );
    }

    #[test]
    fn a_built_graph_reports_no_sections_rather_than_empty_ones() {
        let g = aetia_fixtures::wget_drop();
        let mut det = crate::Deterministic::default();
        graph_stats(&g, &mut det);
        assert!(
            det.section_bytes.is_empty(),
            "an unmapped graph has no sections to report"
        );
        assert_eq!(det.nodes, g.counts().nodes, "the rest is still measured");
    }
}
