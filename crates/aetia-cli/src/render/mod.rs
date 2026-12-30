pub mod dot;
pub mod graphml;
pub mod json;
pub mod text;

use std::collections::HashSet;

use aetia_graph::{FileName, Graph};
use aetia_model::{EdgeId, EdgeKind, NodeId, NodeKind, Timestamp};
use aetia_query::{PathAnswer, Subgraph};

/// What `path` was asked, carried into every renderer.
///
/// All three formats answer the same question, including when the answer is
/// "no route": a consumer piping to `jq` must be able to tell an empty result
/// from a broken tool. The match counts are here because a selector that named
/// several entities was answered for exactly one of them, and the reader is
/// entitled to know that happened.
pub struct PathQuery<'a> {
    pub from: &'a str,
    pub to: &'a str,
    /// The --host given, if any. Both selectors were narrowed by it.
    pub host: Option<&'a str>,
    /// The `--after` anchor, resolved. Always echoed: an answer about a
    /// recorded past means nothing without the instant it describes.
    pub after: Timestamp,
    pub from_matches: usize,
    pub to_matches: usize,
}

impl PathQuery<'_> {
    /// `1 match` / `2 matches`.
    pub fn matches_phrase(n: usize) -> String {
        format!("{n} match{}", if n == 1 { "" } else { "es" })
    }

    /// ` on host alpha` when `--host` narrowed the question, else nothing. An
    /// answer of no route holds for that host only.
    fn narrowed(&self) -> String {
        self.host
            .map_or_else(String::new, |h| format!(" on host {}", visible(h)))
    }

    fn counts(&self) -> String {
        format!(
            "from: {}   to: {}",
            Self::matches_phrase(self.from_matches),
            Self::matches_phrase(self.to_matches)
        )
    }
}

/// One start of a program by a process.
pub(crate) struct ProgramStart<'g> {
    /// `None` when the log gives the program's file no name.
    pub path: Option<&'g str>,
    pub ts: Timestamp,
}

/// Every program process `id` started, oldest first, none later than `until`.
/// Empty for a node that is no process.
///
/// Read from the graph and not from the answer's own edges: a walk leaves out
/// what cannot have led to its target, or what came before its start, and the
/// process ran those programs all the same.
///
/// Reads every edge into a process, so a caller asks once per node. Nothing starts
/// a program in any other kind, so those are not read.
pub(crate) fn program_starts(
    g: &Graph,
    id: NodeId,
    until: Option<Timestamp>,
) -> Vec<ProgramStart<'_>> {
    if g.node(id).kind() != NodeKind::Process {
        return Vec::new();
    }
    let mut starts: Vec<_> = g
        .incoming(id, until.unwrap_or(Timestamp(i64::MAX)))
        .filter(|e| e.kind() == EdgeKind::Exec)
        .collect();
    // Edges of one time come in no order of their own. CADETS often gives two
    // starts one time, and its record order says which was second.
    starts.sort_by_key(|e| (e.ts(), e.source_offset()));
    starts
        .iter()
        .map(|e| ProgramStart {
            path: g.node(e.src()).path(),
            ts: e.ts(),
        })
        .collect()
}

/// The names of a file that had several, none first seen later than `until`.
pub(crate) fn file_names(g: &Graph, id: NodeId, until: Option<Timestamp>) -> Vec<FileName<'_>> {
    let mut names = g.node(id).names();
    names.retain(|n| until.is_none_or(|until| n.ts <= until));
    names
}

/// Input-derived text, safe to print on a line of its own.
///
/// A path, a command line, a machine name or a drop reason is whatever the
/// telemetry said, and telemetry comes from a host that may be the attacker's.
/// A file whose name holds a newline is legal on Linux, and printed as it
/// stands it forges as many lines of an answer as it likes: a node that is not
/// in the graph, a root that is not a root, or `verified: yes` under an answer
/// that verified nothing. An escape sequence does worse to a terminal, where it
/// can colour, overwrite or erase what is around it.
///
/// A character need not be a control to deceive. `U+202E` reverses what
/// follows it, so `/tmp/\u{202e}gnp.ne_txt_evil` is READ as `/tmp/live_txt_en.png`
/// -- the Trojan Source attack, against an analyst rather than a compiler --
/// and a zero-width space makes two names that differ look identical. Those
/// are escaped too, by the list in `SPOOFING`.
///
/// So every control character becomes `\xNN`, the rendering `display_bytes`
/// already gives a socket name in the auditd adapter, or `\u{NN}` above
/// U+007F, where no single byte is what was there: U+0085 is a line break to
/// some readers and belongs here with the rest. Nothing else is touched:
/// the text is still the value, one unescape away, where U+FFFD would lose it.
/// A literal backslash is left alone, so `\x0a` as a name is indistinguishable
/// from a newline that was escaped -- the same ambiguity that rendering has
/// always had, and the cost of not rewriting every Windows path.
///
/// `--format json` escapes its own strings and `graphml` replaces what XML
/// cannot hold, so this is for the two formats that quote nothing: `text` and
/// `dot`.
pub fn visible(s: &str) -> String {
    if !s.chars().any(hides_or_reorders) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            c if c.is_control() && (c as u32) < 0x80 => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if hides_or_reorders(c) => out.push_str(&format!("\\u{{{:02x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Whether printing `c` as it stands would hide or reorder what is around it.
///
/// The controls, and then the characters whose only effect is on how other
/// characters are shown: the bidirectional marks, overrides and isolates, the
/// zero-width and invisible ones, the two separators a viewer may break a line
/// at, the interlinear annotations, and the tag block, whose scalars are
/// invisible everywhere. Not the variation selectors, which an ordinary emoji
/// carries, and not anything merely non-ASCII: a name in any script is a name.
fn hides_or_reorders(c: char) -> bool {
    c.is_control()
        || matches!(c as u32,
            0x00ad | 0x061c | 0x180e
            | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 | 0x2066..=0x2069
            | 0x2028 | 0x2029 | 0xfeff | 0xfff9..=0xfffb | 0xe0000..=0xe007f)
}

/// ` on <host>`, or nothing for a snapshot of fewer than two hosts, where it
/// would say the same on every line.
pub fn on_host(g: &Graph, id: NodeId) -> String {
    // Read even when nothing is printed: a list cut short is noted this way.
    let host = g.node(id).host();
    if g.report().hosts.len() < 2 {
        return String::new();
    }
    format!(" on {}", visible(host.unwrap_or("unknown host")))
}

/// The same, but nothing for a node known to be on the host of `answer`, the node
/// the head of the answer names. An unknown host is never known to be the same.
pub fn on_other_host(g: &Graph, id: NodeId, answer: NodeId) -> String {
    let host = g.node(id).host();
    if host.is_some() && host == g.node(answer).host() {
        return String::new();
    }
    on_host(g, id)
}

/// One rendered line standing for every edge sharing `(src, dst, kind)`.
///
/// Display only: this collapse never propagates backward into query semantics.
/// The query result and every metric see whatever edges the snapshot holds, and
/// collapsing inside the query would corrupt the benchmark numbers this project
/// exists to produce. What the snapshot holds is a separate question from this
/// one -- a default build already stores one edge per `(src, dst, kind, ts)`
/// carrying many offsets -- which is why `count` sums offset-list lengths
/// rather than counting edges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollapsedEdge {
    pub src: NodeId,
    pub dst: NodeId,
    pub kind: EdgeKind,
    pub count: u64,
    pub first_ts: Timestamp,
    pub last_ts: Timestamp,
    pub representative: EdgeId,
}

/// Group edges by `(src, dst, kind)`, ascending, with the earliest edge of
/// each group as its representative.
///
/// `count` is the number of records behind the group: the sum of each edge's
/// offset-list length, not the number of edges. They differ only on a
/// deduplicated build, where one edge stands for several records.
pub fn collapse(g: &Graph, edges: &[EdgeId]) -> Vec<CollapsedEdge> {
    let mut rows: Vec<(NodeId, NodeId, u8, Timestamp, EdgeId, EdgeKind, u64)> = edges
        .iter()
        .map(|id| {
            let e = g.edge(*id);
            (
                e.src(),
                e.dst(),
                e.kind() as u8,
                e.ts(),
                *id,
                e.kind(),
                e.source_offsets().len() as u64,
            )
        })
        .collect();
    rows.sort_unstable_by_key(|r| (r.0, r.1, r.2, r.3, r.4));

    let mut out: Vec<CollapsedEdge> = Vec::new();
    for (src, dst, kind_u8, ts, id, kind, records) in rows {
        match out.last_mut() {
            Some(last) if last.src == src && last.dst == dst && last.kind as u8 == kind_u8 => {
                last.count += records;
                last.last_ts = ts;
            }
            _ => out.push(CollapsedEdge {
                src,
                dst,
                kind,
                count: records,
                first_ts: ts,
                last_ts: ts,
                representative: id,
            }),
        }
    }
    // Groups read in time order: kind must never outrank time in a causal tool.
    out.sort_by_key(|c| (c.first_ts, c.src, c.dst, c.kind as u8));
    out
}

/// The labelled nodes of an answer, as sets. The answer holds them as lists, and
/// asking a list about every node drawn costs nodes x labels.
pub(crate) struct Labelled {
    pub roots: HashSet<NodeId>,
    pub truncated: HashSet<NodeId>,
    pub severed: HashSet<NodeId>,
}

impl Labelled {
    pub fn of(sg: &Subgraph) -> Self {
        let set = |ids: &[NodeId]| ids.iter().copied().collect();
        Self {
            roots: set(&sg.roots),
            truncated: set(&sg.truncated_at),
            severed: set(&sg.severed_at),
        }
    }
}

/// Whether the snapshot's checksums were checked on this read, printed either
/// way by `inspect` and by every query: a line that appeared only when they
/// were would make its absence the signal, and a reader who does not know the
/// flag exists reads silence as assurance.
pub(crate) fn verification_statement(verified: bool) -> &'static str {
    if verified {
        "verified: every section checksum matches"
    } else {
        "verified: no (section checksums were NOT checked; pass --verify to check them)"
    }
}

/// The one-line completeness statement every `path` format carries, on BOTH
/// outcomes.
///
/// Printed when the answer is complete as well as when it is not, the way the
/// closure renderer's footer always prints `complete: {bool}`. An earlier
/// shape printed nothing at all on a complete answer, which left a reader to
/// conclude "no warning, therefore proven" — the exact inference `complete`
/// exists to abolish. A proven absence is this query's flagship result and it
/// says so out loud.
///
/// Three causes, not two. The third is the reconstruction-failure arm of the
/// one-directional invariant: `!complete` with `severed_at` empty, where the
/// severed-count wording printed `0 expanded nodes had outbound edges dropped
/// at ingest`, a sentence that contradicts itself, and then borrowed the
/// negative's word "absence" although that arm fires only AFTER a route was
/// found. It is reachable only through an internal bug, which is when a
/// message pointing at the wrong cause does the most damage.
///
/// Shared by `text.rs` and `dot.rs` because the count-and-plural wording
/// existed in both, written by different tasks: two copies of one sentence
/// drift, and a fix to one of them is half a fix.
///
/// `proven` and `unproven` are the consequence clauses for the outcome being
/// rendered — existence on a negative, minimality on a route — and never
/// reach the reconstruction arm, whose consequence is neither.
pub(crate) fn completeness_statement(a: &PathAnswer, proven: &str, unproven: &str) -> String {
    if a.complete {
        // The trailing clause is the bound, and it is not a hedge. It stands
        // as its own clause rather than qualifying `proven`, because the
        // consequence differs by query ("this absence is proven", "no shorter
        // route is hidden") and no appended phrase parses after both. A drop leaves a
        // severance mark only where it named the entity it severed; a drop that named nothing marks no node, so the
        // premise above is satisfied in part by the adapter's silence and not
        // only by the input's completeness. Measured on 20,000 CADETS records,
        // where the build reported `drops naming nothing: 9423` of 9,549
        // unsupported events and this line still read "this absence is
        // proven". The count is not stored in a snapshot, so no renderer can
        // make the claim conditional on it; the claim is scoped instead.
        //
        // The doc above records that an earlier shape printed nothing here and
        // left a reader to infer "no warning, therefore proven". Stating an
        // unscoped proof is the same inference with the renderer's name on it.
        return format!(
            "complete: true   no expanded node had outbound edges missing from this graph, so {proven}; \
a drop that named nothing marks no node and is not counted here"
        );
    }
    if a.severed_at.is_empty() {
        return "complete: false   the search found a route it could not reconstruct, so this \
                answer is incomplete for a reason unrelated to dropped records"
            .to_string();
    }
    let n = a.severed_at.len();
    format!(
        "complete: false   {n} expanded node{} had outbound edges missing from this graph, so {unproven}",
        if n == 1 { "" } else { "s" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_graph::GraphBuilder;
    use aetia_model::Fidelity;
    use aetia_model::{EntityId, EntityRef, Event, NodeAttrs, NodeKind};

    fn proc() -> EntityRef {
        EntityRef::new(EntityId(1), NodeKind::Process)
    }

    fn file() -> EntityRef {
        let mut r = EntityRef::new(EntityId(2), NodeKind::File);
        r.attrs = NodeAttrs {
            path: Some("/f".into()),
            ..NodeAttrs::default()
        };
        r
    }

    fn answer(complete: bool, severed: Vec<NodeId>) -> aetia_query::PathAnswer {
        aetia_query::PathAnswer {
            route: None,
            complete,
            severed_at: severed,
            stats: aetia_query::QueryStats::default(),
        }
    }

    /// The reconstruction-failure arm of the one-directional invariant:
    /// `!complete` with `severed_at` empty. It is reachable only through an
    /// internal bug, which is when a message naming the wrong cause does the
    /// most damage, and it is why this wording is not built from the severed
    /// count. The two clauses it must NOT contain are the self-contradicting
    /// `0 expanded nodes had ...` and the negative's word "absence", since the
    /// arm fires only after a route was found.
    #[test]
    fn the_reconstruction_arm_states_its_own_cause_not_a_zero_count() {
        let s = completeness_statement(&answer(false, Vec::new()), "proven", "unproven");
        assert_eq!(
            s,
            "complete: false   the search found a route it could not reconstruct, so this \
             answer is incomplete for a reason unrelated to dropped records"
        );
        assert!(!s.contains('0'), "{s}");
        assert!(!s.contains("absence"), "{s}");
        assert!(!s.contains("unproven"), "{s}");
    }

    /// Completeness is stated on BOTH outcomes, and the count phrase is the
    /// one piece of grammar in it.
    ///
    /// The proven arm carries its bound and the unproven arms do not: a claim
    /// of proof can be overstated and a claim of doubt cannot.
    #[test]
    fn completeness_is_stated_either_way_with_the_count_in_agreement() {
        assert_eq!(
            completeness_statement(&answer(true, Vec::new()), "it is proven", "it is not"),
            "complete: true   no expanded node had outbound edges missing from this graph, so it is \
             proven; a drop that named nothing marks no node and is not counted here"
        );
        assert_eq!(
            completeness_statement(&answer(false, vec![NodeId(0)]), "p", "u"),
            "complete: false   1 expanded node had outbound edges missing from this graph, so u"
        );
        assert_eq!(
            completeness_statement(&answer(false, vec![NodeId(0), NodeId(1)]), "p", "u"),
            "complete: false   2 expanded nodes had outbound edges missing from this graph, so u"
        );
    }

    #[test]
    fn collapse_groups_by_triple_and_keeps_the_time_bounds() {
        let mut b = GraphBuilder::new("t", "t");
        for (ts, kind) in [
            (300, EdgeKind::Write),
            (100, EdgeKind::Write),
            (200, EdgeKind::Write),
            (150, EdgeKind::Create),
        ] {
            b.push(Event {
                ts: Timestamp(ts),
                kind,
                src: proc(),
                dst: file(),
                source_offset: ts as u64,
            });
        }
        let g = b.freeze(Fidelity::unqualified());
        let ids: Vec<EdgeId> = (0..g.counts().edges as u32).map(EdgeId).collect();

        let out = collapse(&g, &ids);
        assert_eq!(out.len(), 2, "{out:?}");

        let writes = out.iter().find(|c| c.kind == EdgeKind::Write).unwrap();
        assert_eq!(writes.count, 3);
        assert_eq!(writes.first_ts, Timestamp(100));
        assert_eq!(writes.last_ts, Timestamp(300));
        let write_ids: Vec<EdgeId> = ids
            .iter()
            .copied()
            .filter(|id| g.edge(*id).kind() == EdgeKind::Write)
            .collect();
        assert!(write_ids.contains(&writes.representative));

        let create = out.iter().find(|c| c.kind == EdgeKind::Create).unwrap();
        assert_eq!(create.count, 1);
        assert_eq!(
            (create.first_ts, create.last_ts),
            (Timestamp(150), Timestamp(150))
        );
    }

    /// Three `Write` edges identical in `(src, dst, kind, ts)` collapse to one
    /// edge when deduplicating, carrying three offsets. `collapse` must report
    /// the records behind the edge, not the edges: `x3` in both builds.
    #[test]
    fn collapse_counts_records_not_edges_under_dedupe() {
        let build = |dedupe: bool| {
            let mut b = GraphBuilder::new("t", "t");
            for (ts, kind, off) in [
                (100, EdgeKind::Write, 1),
                (100, EdgeKind::Write, 2),
                (100, EdgeKind::Write, 3),
                (150, EdgeKind::Create, 4),
            ] {
                b.push(Event {
                    ts: Timestamp(ts),
                    kind,
                    src: proc(),
                    dst: file(),
                    source_offset: off,
                });
            }
            if dedupe {
                b.dedupe_edges();
            }
            b.freeze(Fidelity::unqualified())
        };
        let summarise = |g: &Graph| {
            let ids: Vec<EdgeId> = (0..g.counts().edges as u32).map(EdgeId).collect();
            collapse(g, &ids)
                .into_iter()
                .map(|c| (c.kind as u8, c.count, c.first_ts, c.last_ts))
                .collect::<Vec<_>>()
        };
        let plain = build(false);
        let deduped = build(true);
        assert_eq!(plain.counts().edges, 4);
        assert_eq!(deduped.counts().edges, 2, "dedupe must have collapsed");
        let (p, d) = (summarise(&plain), summarise(&deduped));
        assert_eq!(p, d, "plain {p:?} vs deduped {d:?}");
        let writes = d.iter().find(|r| r.0 == EdgeKind::Write as u8).unwrap();
        assert_eq!(writes.1, 3);
        let create = d.iter().find(|r| r.0 == EdgeKind::Create as u8).unwrap();
        assert_eq!(create.1, 1);
    }

    /// Spawn 1 -> 2 with an inbound drop recorded against node 1, asked `why`
    /// of node 2: the walk stops on node 1, which is severed, not a root.
    fn severed_scenario() -> (aetia_graph::Graph, aetia_query::Subgraph) {
        use aetia_model::{Attribution, Severed};
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(Event {
            ts: Timestamp(10),
            kind: EdgeKind::Spawn,
            src: EntityRef::new(EntityId(1), NodeKind::Process),
            dst: EntityRef::new(EntityId(2), NodeKind::Process),
            source_offset: 10,
        });
        b.note_drop(
            &[Attribution {
                entity: EntityId(1),
                severed: Severed::Inbound,
            }],
            "EVENT_CREATE_OBJECT on Pipe",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(2)).expect("node 2");
        let sg = aetia_query::why(&g, target, Timestamp(100), aetia_query::Budgets::default());
        (g, sg)
    }

    /// The visible fix: the node that read `[root]` and was a lie now says why
    /// the explanation stops there.
    #[test]
    fn a_severed_frontier_is_labelled_as_one_not_as_a_root() {
        let (g, sg) = severed_scenario();
        let out = text::render_text_subgraph(&g, &sg, crate::query_cmd::QueryKind::Why, "x", 1);
        assert!(out.contains("[severed frontier]"), "{out}");
        assert!(
            !out.contains("[root]"),
            "the severed node must not read as a root: {out}"
        );
    }

    /// The target can BE the severed frontier: a `why` on a node whose only
    /// ancestry was dropped. Roles are not exclusive, so both must show — a
    /// single-label chain printed `[target]` and the one marker explaining
    /// `complete: false` disappeared from the output entirely.
    #[test]
    fn a_target_that_is_also_the_severed_frontier_shows_both_roles() {
        use aetia_model::{Attribution, Severed};
        let mut b = GraphBuilder::new("test", "0.1.0");
        b.push(Event {
            ts: Timestamp(10),
            kind: EdgeKind::Spawn,
            src: EntityRef::new(EntityId(1), NodeKind::Process),
            dst: EntityRef::new(EntityId(2), NodeKind::Process),
            source_offset: 10,
        });
        b.note_drop(
            &[Attribution {
                entity: EntityId(1),
                severed: Severed::Inbound,
            }],
            "EVENT_WRITE whose subject was never defined",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(1)).expect("node 1");
        let sg = aetia_query::why(&g, target, Timestamp(100), aetia_query::Budgets::default());
        assert_eq!(sg.severed_at, vec![target]);

        let out = text::render_text_subgraph(&g, &sg, crate::query_cmd::QueryKind::Why, "x", 1);
        assert!(out.contains("[target + severed frontier]"), "{out}");
        assert!(
            out.contains("severance: EVENT_WRITE whose subject was never defined"),
            "the default format must say what was dropped: {out}"
        );
        assert!(out.contains("complete: false"), "{out}");
        assert!(out.contains("severed: 1"), "the footer counts it: {out}");
    }

    #[test]
    fn json_carries_the_severed_frontier_and_its_reason() {
        let (g, sg) = severed_scenario();
        let v = json::subgraph_json(&g, &sg, crate::query_cmd::QueryKind::Why, "x", None);
        assert_eq!(v["result"]["complete"], serde_json::json!(false));
        assert_eq!(v["severed_at"].as_array().expect("array").len(), 1);
        let s = &v["severed"][0];
        assert_eq!(s["node"], v["severed_at"][0], "the two arrays must agree");
        assert_eq!(s["direction"], serde_json::json!("inbound"));
        // The first reason recorded for the node, not a list of every one.
        assert_eq!(
            s["reason"],
            serde_json::json!("EVENT_CREATE_OBJECT on Pipe")
        );
    }

    /// Forward from node 1: node 2 is severed outbound, node 3 both ways.
    #[test]
    fn json_reports_outbound_and_both_directions() {
        use aetia_model::{Attribution, Severed};
        let mut b = GraphBuilder::new("test", "0.1.0");
        for dst in [2u128, 3] {
            b.push(Event {
                ts: Timestamp(10),
                kind: EdgeKind::Spawn,
                src: EntityRef::new(EntityId(1), NodeKind::Process),
                dst: EntityRef::new(EntityId(dst), NodeKind::Process),
                source_offset: dst as u64,
            });
        }
        for (e, severed) in [(2u128, Severed::Outbound), (3, Severed::Both)] {
            b.note_drop(
                &[Attribution {
                    entity: EntityId(e),
                    severed,
                }],
                "dropped",
            );
        }
        let g = b.freeze(Fidelity::unqualified());
        let start = g.node_by_entity(EntityId(1)).expect("node 1");
        let sg = aetia_query::impact(&g, start, Timestamp(0), aetia_query::Budgets::default());
        let v = json::subgraph_json(&g, &sg, crate::query_cmd::QueryKind::Impact, "x", None);
        let direction_of = |entity: u128| {
            let id = g.node_by_entity(EntityId(entity)).expect("node").0;
            v["severed"]
                .as_array()
                .expect("array")
                .iter()
                .find(|s| s["node"] == serde_json::json!(id))
                .map(|s| s["direction"].clone())
        };
        assert_eq!(direction_of(2), Some(serde_json::json!("outbound")));
        assert_eq!(direction_of(3), Some(serde_json::json!("both")));
    }

    /// A severed answer must not draw as a clean, complete graph.
    #[test]
    fn dot_marks_a_severed_answer_as_incomplete() {
        let (g, sg) = severed_scenario();
        let out = dot::render_dot_subgraph(&g, &sg, crate::query_cmd::QueryKind::Why);
        assert!(out.contains("INCOMPLETE: severed"), "{out}");
        assert!(out.contains("severed frontier"), "{out}");
    }

    /// Both causes at once: node 2 is cut by the depth budget, node 4 is a
    /// severed terminal, and the header must name each.
    #[test]
    fn dot_names_both_causes_when_truncated_and_severed() {
        use aetia_model::{Attribution, Severed};
        let mut b = GraphBuilder::new("test", "0.1.0");
        for (s, d) in [(1u128, 2u128), (2, 3), (4, 3)] {
            b.push(Event {
                ts: Timestamp(10),
                kind: EdgeKind::Spawn,
                src: EntityRef::new(EntityId(s), NodeKind::Process),
                dst: EntityRef::new(EntityId(d), NodeKind::Process),
                source_offset: (s * 10 + d) as u64,
            });
        }
        b.note_drop(
            &[Attribution {
                entity: EntityId(4),
                severed: Severed::Inbound,
            }],
            "dropped",
        );
        let g = b.freeze(Fidelity::unqualified());
        let target = g.node_by_entity(EntityId(3)).expect("node 3");
        let budgets = aetia_query::Budgets {
            max_depth: Some(1),
            ..aetia_query::Budgets::default()
        };
        let sg = aetia_query::why(&g, target, Timestamp(100), budgets);
        assert!(!sg.truncated_at.is_empty() && !sg.severed_at.is_empty());
        let out = dot::render_dot_subgraph(&g, &sg, crate::query_cmd::QueryKind::Why);
        assert!(
            out.contains("INCOMPLETE: truncated (max-depth), severed"),
            "{out}"
        );
    }
}

#[cfg(test)]
mod visible_tests {
    use super::visible;

    #[test]
    fn a_newline_cannot_forge_a_line() {
        assert_eq!(
            visible("/tmp/a\n  [0] Process 4242 (sshd)  [target]"),
            r"/tmp/a\x0a  [0] Process 4242 (sshd)  [target]"
        );
    }

    #[test]
    fn an_escape_sequence_cannot_reach_a_terminal() {
        assert_eq!(visible("\u{1b}[2Jwiped"), r"\x1b[2Jwiped");
    }

    #[test]
    fn a_control_character_above_ascii_is_named_by_its_scalar() {
        assert_eq!(visible("a\u{85}b"), r"a\u{85}b");
    }

    #[test]
    fn carriage_return_and_delete_and_tab_are_all_escaped() {
        assert_eq!(visible("a\r\u{7f}\tb"), r"a\x0d\x7f\x09b");
    }

    /// `U+202E` reverses what follows it when a terminal draws the line, so
    /// the name below is READ as `/tmp/live_txt_en.png`. Escaped, it is read as
    /// what it is.
    #[test]
    fn a_name_cannot_reorder_itself_on_the_screen() {
        assert_eq!(
            visible("/tmp/\u{202e}gnp.ne_txt_evil"),
            r"/tmp/\u{202e}gnp.ne_txt_evil"
        );
    }

    /// Two names that differ only by something invisible are two names, and
    /// must not read as one.
    #[test]
    fn an_invisible_character_is_shown() {
        for (s, want) in [
            ("a\u{200b}b", r"a\u{200b}b"),
            ("a\u{feff}b", r"a\u{feff}b"),
            ("a\u{ad}b", r"a\u{ad}b"),
            ("a\u{2069}b", r"a\u{2069}b"),
            ("a\u{e0041}b", r"a\u{e0041}b"),
            ("a\u{2028}b", r"a\u{2028}b"),
        ] {
            assert_eq!(visible(s), want, "{:?}", s.escape_unicode().to_string());
        }
    }

    /// The common case allocates nothing it does not have to and changes
    /// nothing: a Windows path keeps its backslashes, and so does a name that
    /// spells an escape itself.
    #[test]
    fn text_without_control_characters_is_untouched() {
        for s in [
            r"C:\Windows\System32\cmd.exe",
            r"/tmp/a\x0a",
            "héllo ✓",
            // Any script is a name, and an emoji carries a variation selector
            // of its own: neither hides nor reorders anything.
            "/tmp/БÜRO/文件/\u{1f600}\u{fe0f}.txt",
        ] {
            assert_eq!(visible(s), s);
        }
    }
}
