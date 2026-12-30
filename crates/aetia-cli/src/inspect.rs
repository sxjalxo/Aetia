use std::path::Path;

use aetia_graph::{Counts, Graph, FORMAT_VERSION};
use aetia_model::{AttrConflictSample, AttrField, HostRecord, IngestReport};

use crate::cli::{CliError, InspectFormat};
use crate::render::visible;
use crate::selector::listed;

/// Report a snapshot's shape and the record of how it was built.
pub fn inspect(path: &Path, verify: bool, format: InspectFormat) -> Result<String, CliError> {
    let g = Graph::open(path)?;
    if verify {
        g.verify_all()?;
    }
    let names = g.file_name_counts();
    // The names are the one body read here without `--verify`.
    g.check_reads()?;
    Ok(match format {
        InspectFormat::Json => json(&g, names, verify),
        InspectFormat::Text => text(&g, names, verify),
    })
}

fn text(g: &Graph, (files, later): (u64, u64), verified: bool) -> String {
    let c = g.counts();
    let r = g.report();
    let mut out = String::new();
    out.push_str(&format!("format version: {FORMAT_VERSION}\n"));
    out.push_str(&format!("nodes: {}\n", c.nodes));
    out.push_str(&format!("edges: {}\n", c.edges));
    out.push_str(&host_line(c.nodes, &r.hosts));
    // Both come out of the snapshot's own string blob, so a crafted file
    // chooses them: an adapter version holding a line break printed a line of
    // its own under `adapter version:`, where a reader looks for what the file
    // says about itself.
    out.push_str(&format!("source: {}\n", visible(&r.source_name)));
    out.push_str(&format!(
        "adapter version: {}\n",
        visible(&r.adapter_version)
    ));
    out.push_str(&format!("events seen: {}\n", r.events_seen));
    out.push_str(&format!("  mapped: {}\n", r.events_mapped));
    out.push_str(&format!("  dropped: {}\n", r.events_dropped));
    out.push_str(&format!("  malformed: {}\n", r.events_malformed));
    out.push_str(&format!("  unsupported: {}\n", r.events_unsupported));
    out.push_str(&conflict_block(r));
    if files > 0 {
        out.push_str(&format!(
            "file names: {later} besides the first, of {files} files\n"
        ));
    }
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
    out.push_str(severance_note());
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
                visible(&input.name),
                input.records
            ));
        }
    }
    // Stated either way, for the reason `verification_statement` gives.
    // Measured on a 267,824-byte snapshot: 40 of 41 single-byte flips were read
    // here with exit 0, and one changed a reported fact.
    out.push_str(crate::render::verification_statement(verified));
    out.push('\n');
    out
}

/// Each host and how many nodes are on it, or nothing when none is known.
fn host_line(nodes: u64, hosts: &[HostRecord]) -> String {
    if hosts.is_empty() {
        return String::new();
    }
    let each: Vec<String> = hosts
        .iter()
        .map(|h| format!("{}: {} nodes", visible(&h.name), h.nodes))
        .collect();
    let none = match without_host(nodes, hosts) {
        0 => String::new(),
        n => format!(", no host: {n} nodes"),
    };
    format!("hosts: {} ({}{none})\n", hosts.len(), listed(&each))
}

/// `open` has checked that the counts sum to no more than `nodes`.
fn without_host(nodes: u64, hosts: &[HostRecord]) -> u64 {
    nodes.saturating_sub(hosts.iter().map(|h| h.nodes).sum())
}

/// The conflict line, then every sample row, then every elision note. Rows
/// come in the order the snapshot stores them, not grouped by attribute, and
/// the notes follow all of the rows.
fn conflict_block(r: &IngestReport) -> String {
    let mut out = conflict_line(r.attr_conflicts, &r.conflicts_by_attr);
    out.push('\n');
    // `s.node` is printed as the stored number and never used as an index: it
    // is not bounds-checked against the graph on read, so resolving it would
    // turn a forged snapshot into an out-of-bounds read.
    for s in &r.attr_conflict_samples {
        out.push_str(&format!(
            "  node {}  {}  discarded {:?}\n",
            s.node,
            s.field.name(),
            s.discarded
        ));
    }
    for note in elision_notes(&r.conflicts_by_attr, &r.attr_conflict_samples) {
        out.push_str(&format!("  {note}\n"));
    }
    out
}

/// The conflict line both the build report and `inspect` print. With no
/// conflicts it is exactly the line this project has always printed, so a
/// quiet build looks unchanged.
pub(crate) fn conflict_line(total: u64, by_attr: &[u64; AttrField::COUNT]) -> String {
    let mut named: Vec<(AttrField, u64)> = AttrField::ALL
        .into_iter()
        .map(|f| (f, by_attr[f.as_index()]))
        .filter(|&(_, n)| n > 0)
        .collect();
    // Descending by count; AttrField::ALL order already breaks ties, and
    // sort_by_key is stable, so declaration order survives.
    named.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
    if named.is_empty() {
        return format!("attribute conflicts: {total}");
    }
    let detail: Vec<String> = named
        .iter()
        .map(|(f, n)| format!("{} {n}", f.name()))
        .collect();
    format!("attribute conflicts: {total} ({})", detail.join(", "))
}

/// One note per attribute whose stored sample is shorter than its count.
/// `kept` is counted from the rows the snapshot actually holds, never derived
/// from the cap this build was compiled with: the cap may differ from the one
/// the snapshot was written under. Empty when nothing was elided, so the
/// output never implies a list is partial when it is complete.
pub(crate) fn elision_notes(
    by_attr: &[u64; AttrField::COUNT],
    samples: &[AttrConflictSample],
) -> Vec<String> {
    AttrField::ALL
        .into_iter()
        .filter_map(|f| {
            let total = by_attr[f.as_index()];
            let kept = samples.iter().filter(|s| s.field == f).count() as u64;
            (total > kept).then(|| format!("(showing {kept} of {total} for {})", f.name()))
        })
        .collect()
}

fn json(g: &Graph, names: (u64, u64), verified: bool) -> String {
    let v = json_value(g.counts(), g.report(), names, verified);
    format!("{}\n", aetia_json::to_string_pretty_sorted(&v))
}

/// Three units, three nouns, one line, and never a total: values, records
/// and entities are not addable, and a reader given one number will read
/// it as a score.
/// What the two severance figures above it do and do not cover.
///
/// They count the drops that arrived with an attribution, and `severed nodes`
/// also the entities with a side the log never gives. How many drops arrived
/// with none is read from the builder before the freeze and is NOT
/// persisted, so this command cannot give it at any value, zero included.
///
/// Said rather than left out, for the reason the fidelity line is printed at
/// three zeros: a reader who takes `severed nodes` for what the input lost
/// reads the adapter’s reticence as the input’s completeness. On real data the
/// gap is wide — over 20,000 CADETS records, 9,423 of 9,549 unsupported events
/// named nothing, so 35 severed nodes spoke for 126 drops. A build report
/// states the number; a snapshot cannot.
///
/// A free function, as `fidelity_line` and `conflict_line` are, so a test
/// reaches the wording without building a `Graph`.
fn severance_note() -> &'static str {
    "  the two figures above count drops that named what was severed, and the first also \
counts entities with a side the log never gives. How many drops named nothing is not \
stored in a snapshot, so a build report is the only place it is said, and neither figure \
above is evidence of how much the input lost.\n"
}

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

fn json_value(c: Counts, r: &IngestReport, names: (u64, u64), verified: bool) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 10,
        // Whether `--verify` checked every section checksum on THIS read. The
        // document carried no such key, so `--format json` and
        // `--verify --format json` were byte-identical and a machine consumer
        // could not tell a checked read from an unchecked one in either
        // direction -- worse than the text output, which at least said so when
        // the flag was on. It is a property of the read, not of the snapshot:
        // a false here means nothing was checked, never that a check failed,
        // because a failed check exits non-zero and prints no document.
        "verified": verified,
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
            "attr_conflicts_by_field": AttrField::ALL
                .into_iter()
                .filter(|f| r.conflicts_by_attr[f.as_index()] > 0)
                .map(|f| (f.name().to_string(), serde_json::json!(r.conflicts_by_attr[f.as_index()])))
                .collect::<serde_json::Map<_, _>>(),
            // `node` is the stored number, never resolved against the graph.
            "attr_conflict_samples": r
                .attr_conflict_samples
                .iter()
                .map(|s| serde_json::json!({
                    "node": s.node,
                    "field": s.field.name(),
                    "discarded": &*s.discarded,
                }))
                .collect::<Vec<_>>(),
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
        "file_names": { "files": names.0, "later_names": names.1 },
        "severance": {
            "nodes": r.severed_nodes,
            "inbound": r.severed_inbound,
            "outbound": r.severed_outbound,
            // Always null, and present so a consumer cannot read the three
            // figures above as a measure of what the input lost. The count of
            // drops that named nothing is read before the freeze and is not
            // persisted, so a snapshot cannot give it; null states "not
            // stored", which is a different fact from 0 and the one that is
            // true of every snapshot. A build report is where the number is
            // said.
            "drops_naming_nothing": serde_json::Value::Null,
        },
        "read": {
            "truncated": r.truncated,
        },
        "fidelity": {
            "values_dropped": r.values_dropped,
            "assumed_records": r.assumed_records,
            "weakly_keyed_entities": r.weakly_keyed_entities,
        },
        "hosts": r.hosts.iter().map(|h| serde_json::json!({
            "name": h.name,
            "nodes": h.nodes,
        })).collect::<Vec<_>>(),
        "nodes_without_host": without_host(c.nodes, &r.hosts),
        "inputs": r.inputs.iter().map(|i| serde_json::json!({
            "name": &*i.name,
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

    fn render_json(r: &IngestReport) -> serde_json::Value {
        json_value(Counts { nodes: 0, edges: 0 }, r, (0, 0), false)
    }

    /// `severed nodes` and `unattributable drops` count the drops that named
    /// what was severed, and the first also entities with a side the log never
    /// gives. The count of drops that named nothing is read
    /// from the builder before the freeze and is not persisted, so `inspect`
    /// cannot give it at any value, 0 included.
    ///
    /// Measured on 20,000 real CADETS records: the build reported 35 severed
    /// nodes, 54 unattributable drops and `drops naming nothing: 9423` of
    /// 9,549 unsupported events, so the severance figures spoke for 126 drops.
    /// `inspect` on that same snapshot printed the 35 and the 54 with nothing
    /// to qualify them, which is a reader taking the adapter’s reticence for
    /// the input’s completeness. It now says what it cannot say instead.
    #[test]
    fn inspect_says_the_severance_figures_cannot_measure_what_was_lost() {
        let note = severance_note();
        assert!(
            note.contains("count drops that named what was severed"),
            "{note}"
        );
        assert!(
            note.contains("the first also counts entities with a side the log never gives"),
            "{note}"
        );
        assert!(
            note.contains("not stored in a snapshot"),
            "it says the number is absent rather than zero: {note}"
        );
        // Not a hedge about the figures being wrong: they are right about what
        // they count, and the note says what that is.
        assert!(
            note.contains("neither figure above is evidence of how much the input lost"),
            "{note}"
        );

        // Null, never 0: a snapshot does not hold the number, and 0 would be a
        // measurement it never made.
        let v = render_json(&report_with(0, 0, 0));
        assert!(v["severance"]["drops_naming_nothing"].is_null(), "{v:#?}");
        // The three figures it qualifies are still stated positively.
        assert_eq!(v["severance"]["nodes"], 0);
    }

    /// Printed even when every counter is zero, like the build report's
    /// attribute line: silence would leave "nothing was qualified" and "nobody
    /// asked" indistinguishable, and the measured zero is the useful answer.
    #[test]
    fn the_fidelity_line_states_three_zeros_rather_than_staying_silent() {
        let s = fidelity_line(&report_with(0, 0, 0));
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
            fidelity_line(&report_with(7, 3, 1)),
            "fidelity: 7 values dropped, 3 records assumed, 1 entity weakly keyed \
             (three separate facts in three units, not a score)\n"
        );
    }

    #[test]
    fn the_json_carries_the_three_counters_and_its_schema_version() {
        let v = render_json(&report_with(7, 3, 1));
        assert_eq!(v["schema_version"], 10);
        assert_eq!(v["fidelity"]["values_dropped"], 7);
        assert_eq!(v["fidelity"]["assumed_records"], 3);
        assert_eq!(v["fidelity"]["weakly_keyed_entities"], 1);
    }

    fn counts_of(pairs: &[(AttrField, u64)]) -> [u64; AttrField::COUNT] {
        let mut a = [0u64; AttrField::COUNT];
        for &(f, n) in pairs {
            a[f.as_index()] = n;
        }
        a
    }

    #[test]
    fn the_conflict_line_names_attributes_by_count_then_field_order() {
        let mut by_attr = [0u64; AttrField::COUNT];
        by_attr[AttrField::Path.as_index()] = 1;
        by_attr[AttrField::ExePath.as_index()] = 3;
        by_attr[AttrField::Uid.as_index()] = 1;
        assert_eq!(
            conflict_line(5, &by_attr),
            "attribute conflicts: 5 (exe_path 3, path 1, uid 1)",
            "descending by count, then declaration order for the tie"
        );
    }

    #[test]
    fn no_conflicts_leaves_the_line_exactly_as_it_was() {
        assert_eq!(
            conflict_line(0, &[0u64; AttrField::COUNT]),
            "attribute conflicts: 0"
        );
    }

    fn rows(f: AttrField, n: usize) -> Vec<AttrConflictSample> {
        (0..n)
            .map(|i| AttrConflictSample {
                node: i as u32,
                field: f,
                discarded: format!("v{i}").into(),
            })
            .collect()
    }

    #[test]
    fn the_text_block_prints_all_rows_then_all_notes() {
        // Two attributes conflicted; only uid was elided. Rows are stored
        // interleaved, and the notes still come after every row.
        let sample = |node, field, v: &str| AttrConflictSample {
            node,
            field,
            discarded: v.into(),
        };
        let r = IngestReport {
            attr_conflicts: 7,
            conflicts_by_attr: counts_of(&[(AttrField::Uid, 5), (AttrField::Path, 2)]),
            attr_conflict_samples: vec![
                sample(1, AttrField::Uid, "u1"),
                sample(2, AttrField::Path, "p2"),
                sample(3, AttrField::Uid, "u3"),
                sample(4, AttrField::Path, "p4"),
            ],
            ..IngestReport::default()
        };
        assert_eq!(
            conflict_block(&r),
            "attribute conflicts: 7 (uid 5, path 2)\n\
             \x20 node 1  uid  discarded \"u1\"\n\
             \x20 node 2  path  discarded \"p2\"\n\
             \x20 node 3  uid  discarded \"u3\"\n\
             \x20 node 4  path  discarded \"p4\"\n\
             \x20 (showing 2 of 5 for uid)\n"
        );
    }

    #[test]
    fn the_elision_note_appears_only_when_the_cap_actually_elided() {
        // 3 conflicts, 3 rows stored: nothing elided, no note.
        assert!(elision_notes(
            &counts_of(&[(AttrField::Path, 3)]),
            &rows(AttrField::Path, 3)
        )
        .is_empty());
        // 180112 conflicts, 4 rows: elided, and the note says both numbers.
        let notes = elision_notes(
            &counts_of(&[(AttrField::ExePath, 180_112)]),
            &rows(AttrField::ExePath, 4),
        );
        assert_eq!(
            notes,
            vec!["(showing 4 of 180112 for exe_path)".to_string()]
        );
    }

    #[test]
    fn the_elision_boundary_is_exact() {
        assert!(elision_notes(
            &counts_of(&[(AttrField::Path, 4)]),
            &rows(AttrField::Path, 4)
        )
        .is_empty());
        assert_eq!(
            elision_notes(
                &counts_of(&[(AttrField::Path, 5)]),
                &rows(AttrField::Path, 4)
            ),
            vec!["(showing 4 of 5 for path)".to_string()]
        );
    }

    #[test]
    fn the_note_counts_stored_rows_not_the_compiled_cap() {
        // A snapshot written under a smaller cap: 10 conflicts, 2 rows held.
        let notes = elision_notes(
            &counts_of(&[(AttrField::Uid, 10)]),
            &rows(AttrField::Uid, 2),
        );
        assert_eq!(notes, vec!["(showing 2 of 10 for uid)".to_string()]);
    }

    #[test]
    fn the_inspect_document_states_its_version_and_keeps_attr_conflicts() {
        let r = IngestReport {
            attr_conflicts: 2,
            conflicts_by_attr: counts_of(&[(AttrField::ExePath, 1), (AttrField::Path, 1)]),
            attr_conflict_samples: vec![aetia_model::AttrConflictSample {
                node: 7,
                field: AttrField::ExePath,
                discarded: "/old".into(),
            }],
            ..IngestReport::default()
        };
        let v = render_json(&r);
        assert_eq!(v["schema_version"], 10);
        assert_eq!(
            v["report"]["attr_conflicts"], 2,
            "the published figure is unchanged"
        );
        assert_eq!(v["report"]["attr_conflicts_by_field"]["exe_path"], 1);
        assert_eq!(v["report"]["attr_conflicts_by_field"]["path"], 1);
        assert!(
            v["report"]["attr_conflicts_by_field"].get("pid").is_none(),
            "zero-valued fields are omitted, not written as 0"
        );
        assert_eq!(v["report"]["attr_conflict_samples"][0]["field"], "exe_path");
        assert_eq!(v["report"]["attr_conflict_samples"][0]["node"], 7);
    }

    #[test]
    fn a_long_list_of_hosts_is_cut_short_and_counts_what_has_none() {
        let hosts: Vec<HostRecord> = (0..12)
            .map(|n| HostRecord {
                name: format!("h{n:02}"),
                nodes: 2,
            })
            .collect();
        let line = host_line(30, &hosts);
        assert!(line.starts_with("hosts: 12 (h00: 2 nodes, "), "{line}");
        assert!(
            line.ends_with("h09: 2 nodes and 2 more, no host: 6 nodes)\n"),
            "{line}"
        );
        assert_eq!(host_line(30, &[]), "");
    }
}
