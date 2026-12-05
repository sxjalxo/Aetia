//! Resolving label selectors against a graph and scoring recall.
//!
//! Three outcomes look alike and must never be conflated:
//!
//! * a `present` label that resolves to a node inside the closure is **found**;
//! * one that resolves to a node outside the closure is a **miss**, a retrieval
//!   failure;
//! * one whose selector resolves to no node, or cannot be resolved at all, is
//!   **unresolved**: a defect in the label file, never blamed on retrieval.
//!
//! `absent` entities are the inverse: they are asserted absent. The outcome
//! is the entity's expected presence, not the operation's result: a failed
//! deletion leaves its file present.

use std::cell::{Cell, OnceCell};
use std::collections::{BTreeSet, HashMap};

use aetia_graph::Graph;
use aetia_model::{EntityId, NodeId};
use aetia_query::{
    ancestors, default_forward_observation_time, default_observation_time, descendants, impact,
    why, Budgets,
};
use serde::Serialize;

use crate::labels::{AnchorKind, Coverage, Labels, Outcome};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    #[error(
        "selector {selector:?} is not supported in a label file: use path:, pid:, addr: or uuid:. \
         A node: selector is refused deliberately, because node ids renumber on every rebuild \
         and a label keyed to one would silently rot"
    )]
    Unsupported { selector: String },
    #[error(
        "selector {selector:?} is malformed: expected path:<p>, pid:<n>, addr:<ip>[:<port>] or uuid:<32 hex digits>"
    )]
    Malformed { selector: String },
}

/// Nodes carrying an address, keyed both ways a selector can ask for one.
/// `Graph` has no address index and adding one would be a snapshot format
/// change, so this is built by one pass over the nodes.
struct AddrIndex {
    by_ip: HashMap<String, Vec<NodeId>>,
    by_ip_port: HashMap<(String, u16), Vec<NodeId>>,
}

impl AddrIndex {
    fn build(g: &Graph) -> Self {
        let mut by_ip: HashMap<String, Vec<NodeId>> = HashMap::new();
        let mut by_ip_port: HashMap<(String, u16), Vec<NodeId>> = HashMap::new();
        for i in 0..g.counts().nodes {
            let id = NodeId(i as u32);
            let n = g.node(id);
            // An address pairs with its OWN port: a local address with the
            // local port, a remote address with the remote port.
            for (addr, port) in [
                (n.local_addr(), n.local_port()),
                (n.remote_addr(), n.remote_port()),
            ] {
                let Some(addr) = addr else { continue };
                let ids = by_ip.entry(addr.to_string()).or_default();
                if ids.last() != Some(&id) {
                    ids.push(id);
                }
                if let Some(port) = port {
                    let ids = by_ip_port.entry((addr.to_string(), port)).or_default();
                    if ids.last() != Some(&id) {
                        ids.push(id);
                    }
                }
            }
        }
        AddrIndex { by_ip, by_ip_port }
    }
}

/// Splits the text after `addr:` into an IP and an optional port.
///
/// `<ip>` and `<ip>:<port>` for IPv4, `[<ip6>]` and `[<ip6>]:<port>` for
/// IPv6. A bare IPv6 address (several colons, no brackets) is an IP with no
/// port, because its last group cannot be told from a port.
fn parse_addr(rest: &str) -> Option<(String, Option<u16>)> {
    let (ip, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (ip, after) = inner.split_once(']')?;
        match after {
            "" => (ip, None),
            _ => (ip, Some(after.strip_prefix(':')?)),
        }
    } else if rest.matches(':').count() == 1 {
        let (ip, port) = rest.split_once(':')?;
        (ip, Some(port))
    } else {
        (rest, None)
    };
    ip.parse::<std::net::IpAddr>().ok()?;
    let port = match port {
        None => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    Some((ip.to_string(), port))
}

/// Resolves selectors against one graph. The address map is built the first
/// time an `addr:` selector needs it and reused after that, so a run with 45
/// of them scans a 500,000-node graph once.
pub(crate) struct Resolver<'g> {
    g: &'g Graph,
    addrs: OnceCell<AddrIndex>,
    addr_builds: Cell<u32>,
}

impl<'g> Resolver<'g> {
    pub(crate) fn new(g: &'g Graph) -> Self {
        Resolver {
            g,
            addrs: OnceCell::new(),
            addr_builds: Cell::new(0),
        }
    }

    /// How many times the node scan ran. Exposed so a test can pin it.
    #[cfg(test)]
    pub(crate) fn addr_builds(&self) -> u32 {
        self.addr_builds.get()
    }

    fn addr_index(&self) -> &AddrIndex {
        self.addrs.get_or_init(|| {
            self.addr_builds.set(self.addr_builds.get() + 1);
            AddrIndex::build(self.g)
        })
    }

    pub(crate) fn resolve(&self, selector: &str) -> Result<Vec<NodeId>, SelectorError> {
        let g = self.g;
        let malformed = || SelectorError::Malformed {
            selector: selector.to_string(),
        };
        let Some((scheme, rest)) = selector.split_once(':') else {
            return Err(malformed());
        };
        match scheme {
            "path" => Ok(g.nodes_by_path(rest).to_vec()),
            "pid" => {
                let pid: u32 = rest.parse().map_err(|_| malformed())?;
                Ok(g.nodes_by_pid(pid).to_vec())
            }
            // `addr:<ip>` matches a node whose local OR remote address is the
            // IP, at any port. `addr:<ip>:<port>` matches only when the
            // address and the port paired with it both match.
            "addr" => {
                let (ip, port) = parse_addr(rest).ok_or_else(malformed)?;
                let idx = self.addr_index();
                let found = match port {
                    None => idx.by_ip.get(&ip),
                    Some(port) => idx.by_ip_port.get(&(ip, port)),
                };
                Ok(found.cloned().unwrap_or_default())
            }
            "uuid" => {
                let hex: String = rest.chars().filter(|c| *c != '-').collect();
                if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(malformed());
                }
                let id = u128::from_str_radix(&hex, 16).map_err(|_| malformed())?;
                Ok(g.node_by_entity(EntityId(id)).into_iter().collect())
            }
            _ => Err(SelectorError::Unsupported {
                selector: selector.to_string(),
            }),
        }
    }
}

/// Resolve a label selector. An empty `Ok` means well-formed but matching
/// nothing, which is a different fact from `Err`.
///
/// One call builds its own `Resolver`, so an `addr:` selector scans the nodes
/// here. `score` shares one across the whole run instead.
// The uuid arm mirrors the CLI's `parse_uuid`. It is copied, not shared: sharing
// would invert the dependency direction design.md section 1 forbids.
pub fn resolve_selector(g: &Graph, selector: &str) -> Result<Vec<NodeId>, SelectorError> {
    Resolver::new(g).resolve(selector)
}

/// One scenario's result. The counts live inside `ScoreOutcome::Evaluated`, so
/// they cannot be read without first deciding what to do about a scenario that
/// was never scored: an anchor failure carries no counts to misread as `0 of 0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScenarioScore {
    pub id: String,
    pub anchor: String,
    pub outcome: ScoreOutcome,
}

/// Serialized with an explicit `status` tag, so a reader sees at once whether a
/// scenario was scored, and an anchor failure has no count fields to misread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScoreOutcome {
    Evaluated(Counts),
    /// An anchor did not resolve. The scenario was not evaluated at all.
    AnchorFailed {
        error: String,
    },
    /// Declared outside the dataset's coverage, and every anchor indeed
    /// resolves to no node. Scored by nothing: neither evaluated nor failed,
    /// and it does not affect the exit code. It is still reported, by id,
    /// because the scenario count it belongs to must not shrink.
    NotCovered {
        note: String,
    },
    /// Declared outside the dataset's coverage, yet an anchor resolved. The
    /// declaration is wrong about this dataset — a label-file defect, not a
    /// retrieval finding — so nothing is scored and the run exits non-zero.
    CoverageContradicted {
        note: String,
        resolved_anchor: String,
    },
}

impl ScenarioScore {
    /// True when the scenario's anchor failed, and that alone. A scenario
    /// declared outside the dataset's coverage was also not evaluated and is
    /// deliberately not here: the exit rule lives in `eval_cmd.rs` and treats
    /// the two differently.
    pub fn failed(&self) -> bool {
        matches!(self.outcome, ScoreOutcome::AnchorFailed { .. })
    }
}

// The four selector lists are published on purpose: the spec (section 4)
// requires unresolved selectors reported by name and false presences never
// ignored. They carry label-file selectors, not host filesystem paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Nodes the anchor query returned.
    pub result_size: u64,
    /// Every `present` label, resolved or not.
    pub present_total: u64,
    /// `present` labels that resolved to at least one node: the recall
    /// denominator. Label quality must not be folded into retrieval quality.
    pub present_resolved: u64,
    pub present_found: u64,
    pub absent_total: u64,
    pub absent_confirmed: u64,
    /// Well-formed `present` selectors that matched no node. A finding, not a
    /// defect: the trace may genuinely not contain an entity the ground truth
    /// records, which is the kind of coverage gap this evaluation exists to
    /// surface. Kept out of the recall denominator.
    ///
    /// Named for the aggregate's `present_unresolved`, which is the **count**
    /// of what this list holds. The `_selectors` suffix is the whole point: a
    /// list and a count of one concept must not differ only by word order.
    pub present_unresolved_selectors: Vec<String>,
    /// Selectors, `present` or `absent`, that could not be parsed. A
    /// label-file defect. (A well-formed `absent` selector matching nothing
    /// is not here: it is confirmed absent.)
    pub malformed: Vec<String>,
    /// Present, resolved, absent from the closure.
    pub misses: Vec<String>,
    /// Expected absent, yet present.
    pub false_presences: Vec<String>,
}

/// The nodes one anchor reaches. Every direction takes the observation time
/// that admits the whole walk in that direction: a backward walk is bounded by
/// when the target was last active, a forward walk by when the source was
/// first active. The wrong one does not error; it returns an empty closure
/// that reads as a retrieval failure.
fn reach(g: &Graph, kind: AnchorKind, t: NodeId) -> Vec<NodeId> {
    let b = Budgets::unlimited();
    match kind {
        AnchorKind::Why => why(g, t, default_observation_time(g, t), b).nodes,
        AnchorKind::Ancestors => ancestors(g, t, default_observation_time(g, t), b).nodes,
        AnchorKind::Descendants => {
            descendants(g, t, default_forward_observation_time(g, t), b).nodes
        }
        AnchorKind::Impact => impact(g, t, default_forward_observation_time(g, t), b).nodes,
    }
}

pub fn score(g: &Graph, labels: &Labels) -> Vec<ScenarioScore> {
    score_with(&Resolver::new(g), labels)
}

fn score_with(resolver: &Resolver<'_>, labels: &Labels) -> Vec<ScenarioScore> {
    let g = resolver.g;
    labels
        .scenarios
        .iter()
        .map(|sc| {
            // Kind first, then selector. A scenario may now be anchored
            // backward or forward, and the recall figure means nothing
            // without the direction the closure was taken in: `why:path:/x`
            // and `descendants:path:/x` measure two different sets. Showing
            // the selector alone would leave a reader unable to tell them
            // apart.
            let anchor = sc
                .anchors
                .iter()
                .map(|a| format!("{}:{}", a.kind, a.selector))
                .collect::<Vec<_>>()
                .join("; ");
            let failed = |error: String| ScenarioScore {
                id: sc.id.clone(),
                anchor: anchor.clone(),
                outcome: ScoreOutcome::AnchorFailed { error },
            };

            // A coverage declaration is an assertion, not an exemption: the
            // anchors are still resolved, before any closure is taken, so a
            // dataset that has since gained the scenario contradicts the
            // declaration instead of quietly going on being skipped. A
            // declaration excuses a dataset gap and never a broken selector,
            // so the resolver's `Err` is `AnchorFailed` exactly as it is below.
            if sc.coverage == Coverage::AbsentFromDataset {
                let note = sc.coverage_note.clone().expect(
                    "the loader refuses a coverage declaration with no note (CoverageNoteMissing)",
                );
                // Any one resolving anchor contradicts the declaration, where
                // every absent entity must hold for its own: the closure is a
                // UNION over the anchors, so one resolvable anchor means there
                // is a closure to take.
                let mut resolved_anchor = None;
                for a in &sc.anchors {
                    match resolver.resolve(&a.selector) {
                        Err(e) => return failed(e.to_string()),
                        Ok(targets) if targets.is_empty() => {}
                        Ok(_) => {
                            resolved_anchor = Some(format!("{}:{}", a.kind, a.selector));
                            break;
                        }
                    }
                }
                return ScenarioScore {
                    id: sc.id.clone(),
                    anchor,
                    outcome: match resolved_anchor {
                        Some(resolved_anchor) => ScoreOutcome::CoverageContradicted {
                            note,
                            resolved_anchor,
                        },
                        None => ScoreOutcome::NotCovered { note },
                    },
                };
            }

            // Closure: the union over every anchor. Unlimited budgets, because
            // a budgeted anchor would truncate the closure and silently
            // depress recall.
            let mut closure: BTreeSet<NodeId> = BTreeSet::new();
            for a in &sc.anchors {
                match resolver.resolve(&a.selector) {
                    Err(e) => return failed(e.to_string()),
                    Ok(targets) if targets.is_empty() => {
                        return failed(format!(
                            "anchor {:?} matches no node in this graph",
                            a.selector
                        ))
                    }
                    Ok(targets) => {
                        for t in targets {
                            closure.extend(reach(g, a.kind, t));
                        }
                    }
                }
            }
            let mut c = Counts {
                result_size: closure.len() as u64,
                ..Counts::default()
            };

            // `any` is chosen on both arms. A `present` selector may match
            // several nodes (a re-created path has one per identity); reaching
            // one of them is a retrieval of an entity the analyst cares about.
            // Multiplicity of a partial match is deliberately not recorded.
            // An `absent` selector asserts absence from THIS scenario's
            // closure, so any one matching node inside the closure defeats
            // it, and a matching node outside the closure confirms it. Total
            // absence from the trace is not what this expresses and is
            // deferred (design.md section 11).
            for e in &sc.entities {
                let resolved = resolver.resolve(&e.selector);
                match e.outcome {
                    Outcome::Present => {
                        c.present_total += 1;
                        match resolved {
                            Err(_) => c.malformed.push(e.selector.clone()),
                            Ok(nodes) if nodes.is_empty() => {
                                c.present_unresolved_selectors.push(e.selector.clone())
                            }
                            Ok(nodes) => {
                                c.present_resolved += 1;
                                if nodes.iter().any(|n| closure.contains(n)) {
                                    c.present_found += 1;
                                } else {
                                    c.misses.push(e.selector.clone());
                                }
                            }
                        }
                    }
                    Outcome::Absent => {
                        c.absent_total += 1;
                        match resolved {
                            // A selector that cannot be read cannot assert an absence.
                            Err(_) => c.malformed.push(e.selector.clone()),
                            // No node: confirmed absent.
                            Ok(nodes) if nodes.is_empty() => c.absent_confirmed += 1,
                            Ok(nodes) if nodes.iter().any(|n| closure.contains(n)) => {
                                c.false_presences.push(e.selector.clone())
                            }
                            Ok(_) => c.absent_confirmed += 1,
                        }
                    }
                }
            }
            ScenarioScore {
                id: sc.id.clone(),
                anchor,
                outcome: ScoreOutcome::Evaluated(c),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::{Anchor, AnchorKind, Dataset, Entity, Role, Scenario};

    fn labels_of(entities: Vec<Entity>) -> Labels {
        Labels {
            schema_version: crate::labels::LABEL_SCHEMA_VERSION,
            dataset: Dataset {
                name: "in-memory".into(),
                source: "score.rs tests".into(),
                sections: vec![],
            },
            scenarios: vec![Scenario {
                id: "s".into(),
                date: "2018-04-06".into(),
                name: "in-memory".into(),
                entities,
                anchors: vec![Anchor {
                    kind: AnchorKind::Why,
                    selector: "path:/tmp/vUgefal".into(),
                }],
                coverage: Coverage::Expected,
                coverage_note: None,
            }],
        }
    }

    /// The same label set with its one scenario declared outside the dataset's
    /// coverage, note and all, exactly as the loader would have admitted it.
    fn declared_uncovered(mut labels: Labels, note: &str) -> Labels {
        labels.scenarios[0].coverage = Coverage::AbsentFromDataset;
        labels.scenarios[0].coverage_note = Some(note.into());
        labels
    }

    fn entity(selector: &str, outcome: Outcome) -> Entity {
        Entity {
            selector: selector.into(),
            as_written: selector.into(),
            role: Role::Artifact,
            outcome,
            note: None,
            from_figure: false,
        }
    }

    fn with_anchors(mut labels: Labels, anchors: &[&str]) -> Labels {
        labels.scenarios[0].anchors = anchors
            .iter()
            .map(|a| Anchor {
                kind: AnchorKind::Why,
                selector: (*a).into(),
            })
            .collect();
        labels
    }

    fn counts(s: &ScenarioScore) -> &Counts {
        match &s.outcome {
            ScoreOutcome::Evaluated(c) => c,
            ScoreOutcome::AnchorFailed { error } => panic!("anchor failed: {error}"),
            ScoreOutcome::NotCovered { note } => panic!("declared not covered: {note}"),
            ScoreOutcome::CoverageContradicted {
                resolved_anchor, ..
            } => panic!("coverage declaration contradicted by {resolved_anchor}"),
        }
    }

    fn uuid(id: u128) -> String {
        format!("uuid:{id:032x}")
    }

    #[test]
    fn recall_counts_present_entities_and_ignores_absent_ones() {
        let g = aetia_fixtures::wget_drop();
        let labels = crate::labels::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../eval/fixture-wget-drop.json"),
        )
        .expect("fixture labels");

        let scores = score(&g, &labels);
        assert_eq!(scores.len(), 1);
        assert!(!scores[0].failed());
        let c = counts(&scores[0]);

        assert_eq!(c.present_total, 2, "present entities only");
        assert_eq!(c.present_resolved, 2, "the recall denominator");
        assert_eq!(
            c.present_found, 2,
            "both are in the why closure of /tmp/vUgefal"
        );
        assert_eq!(c.absent_total, 1);
        assert_eq!(c.absent_confirmed, 1);
        assert!(c.false_presences.is_empty(), "{:?}", c.false_presences);
        assert!(c.result_size > 0, "the closure must reach something");
        assert!(c.misses.is_empty(), "{:?}", c.misses);
        assert!(c.present_unresolved_selectors.is_empty() && c.malformed.is_empty());
    }

    #[test]
    fn an_absent_entity_that_is_present_is_reported_not_ignored() {
        // `path:/tmp/vUgefal` exists in the fixture. Labelling it `absent`
        // must surface as a false presence rather than passing quietly.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("path:/tmp/vUgefal", Outcome::Absent),
            entity("pid:4721", Outcome::Present),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.false_presences, vec!["path:/tmp/vUgefal".to_string()]);
        assert_eq!(c.absent_confirmed, 0);
        assert_eq!(c.present_found, 1, "the present pid is in the closure");
        assert!(c.misses.is_empty());
    }

    #[test]
    fn a_selector_matching_no_node_is_reported_as_unresolved_not_as_a_miss() {
        // A `present` label that resolves to nothing is a defect in the LABEL
        // FILE, not a retrieval miss.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("path:/tmp/not-in-this-graph", Outcome::Present),
            entity("pid:4721", Outcome::Present),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(
            c.present_unresolved_selectors,
            vec!["path:/tmp/not-in-this-graph".to_string()]
        );
        assert_eq!(c.present_total, 2, "all labels stay visible");
        assert_eq!(
            c.present_resolved, 1,
            "but only the resolved one is the denominator"
        );
        assert_eq!(c.present_found, 1);
        assert!(c.misses.is_empty(), "unresolved is not a miss");
    }

    #[test]
    fn an_unsupported_selector_form_is_rejected_by_name() {
        // `node:` is deliberately unsupported: ids renumber every rebuild.
        let g = aetia_fixtures::wget_drop();
        let err = resolve_selector(&g, "node:3").unwrap_err();
        assert!(matches!(err, SelectorError::Unsupported { .. }));
        assert!(err.to_string().contains("renumber"), "{err}");
    }

    #[test]
    fn a_malformed_selector_is_a_label_defect_never_a_miss() {
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("pid:not-a-number", Outcome::Present),
            entity("node:3", Outcome::Present),
            entity("pid:also-bad", Outcome::Absent),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(
            c.malformed,
            vec![
                "pid:not-a-number".to_string(),
                "node:3".to_string(),
                "pid:also-bad".to_string()
            ],
            "present and absent alike"
        );
        assert!(
            c.present_unresolved_selectors.is_empty(),
            "malformed is not unmatched"
        );
        assert!(c.misses.is_empty());
        assert_eq!(c.present_resolved, 0);
        assert_eq!(c.present_found, 0);
        assert_eq!(
            c.absent_confirmed, 0,
            "a malformed selector asserts nothing"
        );
    }

    #[test]
    fn a_present_node_outside_the_closure_is_a_miss() {
        // `why` walks backward: anchored on nginx, the dropped file is a
        // descendant and not reachable.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]),
            &["pid:4721"],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.misses, vec!["path:/tmp/vUgefal".to_string()]);
        assert!(c.present_unresolved_selectors.is_empty());
        assert_eq!(c.present_resolved, 1, "a miss is in the denominator");
        assert_eq!(c.present_found, 0);
    }

    #[test]
    fn an_unresolvable_anchor_is_an_error_not_a_zero_score() {
        // Fails if the empty-anchor arm stops returning AnchorFailed.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("pid:4721", Outcome::Present)]),
            &["path:/tmp/nope"],
        );
        let scores = score(&g, &labels);
        assert!(scores[0].failed());
        assert!(matches!(
            &scores[0].outcome,
            ScoreOutcome::AnchorFailed { error } if error.contains("matches no node")
        ));
    }

    #[test]
    fn an_unreadable_anchor_is_an_error_carrying_the_selector_error() {
        // Fails if the anchor `Err` arm is dropped, swallowed, or treated as empty.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("pid:4721", Outcome::Present)]),
            &["node:3"],
        );
        let scores = score(&g, &labels);
        assert!(matches!(
            &scores[0].outcome,
            ScoreOutcome::AnchorFailed { error } if error.contains("renumber")
        ));
    }

    #[test]
    fn an_absent_entity_that_resolves_but_is_outside_the_closure_is_confirmed_absent() {
        // Fails if the final absent arm stops counting as absent (for
        // example if it became a false presence or an unresolved).
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Absent)]),
            &["pid:4721"],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.absent_confirmed, 1);
        assert!(c.false_presences.is_empty() && c.malformed.is_empty());
    }

    #[test]
    fn a_uuid_selector_resolves_to_the_node_with_that_entity_id() {
        // Fails if the uuid arm returns nothing, parses the wrong radix, or
        // rejects the dashed form.
        let g = aetia_fixtures::wget_drop();
        let by_path = g.nodes_by_path("/tmp/vUgefal").to_vec();
        assert_eq!(by_path.len(), 1);
        assert_eq!(
            resolve_selector(&g, &uuid(aetia_fixtures::DROPPED)).unwrap(),
            by_path
        );
        assert_eq!(
            resolve_selector(&g, "uuid:00000000-0000-0000-0000-000000000005").unwrap(),
            by_path
        );
        assert_eq!(resolve_selector(&g, &uuid(0xdead)).unwrap(), vec![]);
        assert!(matches!(
            resolve_selector(&g, "uuid:xyz"),
            Err(SelectorError::Malformed { .. })
        ));
    }

    #[test]
    fn a_present_selector_matching_several_nodes_is_found_if_any_is_in_the_closure() {
        // recreated-path: one path, two identities. Anchored on the second,
        // only the second is in the closure. Fails under `all`.
        let g = aetia_fixtures::recreated_path();
        assert_eq!(g.nodes_by_path("/tmp/vUgefal").len(), 2, "precondition");
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]),
            &[&uuid(aetia_fixtures::SECOND_DROPPED)],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.present_found, 1);
        assert!(c.misses.is_empty());
    }

    #[test]
    fn an_absent_selector_is_a_false_presence_if_any_matching_node_is_present() {
        // Same graph and anchor. Absence must be total, so one present
        // identity defeats it. Fails under `all`.
        let g = aetia_fixtures::recreated_path();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Absent)]),
            &[&uuid(aetia_fixtures::SECOND_DROPPED)],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.false_presences, vec!["path:/tmp/vUgefal".to_string()]);
        assert_eq!(c.absent_confirmed, 0);
    }

    #[test]
    fn several_anchors_are_unioned() {
        // Each anchor reaches one identity the other does not. Fails if only
        // the first, or only the last, anchor is used.
        let g = aetia_fixtures::recreated_path();
        let first = uuid(aetia_fixtures::DROPPED);
        let second = uuid(aetia_fixtures::SECOND_DROPPED);
        let labels = with_anchors(
            labels_of(vec![
                entity(&first, Outcome::Present),
                entity(&second, Outcome::Present),
            ]),
            &[&first, &second],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.present_found, 2, "{:?}", c.misses);
        assert_eq!(c.result_size, 3, "both files and the shared writer");
        assert_eq!(scores[0].anchor, format!("why:{first}; why:{second}"));
    }

    #[test]
    fn the_anchor_string_names_the_kind_not_just_the_selector() {
        // The one thing needed to interpret a recall figure is the direction
        // the closure was taken in. Fails if the kind is dropped from the
        // display string, or if two anchors of different kinds render alike.
        let g = aetia_fixtures::wget_drop();
        let mut l = labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Present)]);
        l.scenarios[0].anchors = vec![
            Anchor {
                kind: AnchorKind::Descendants,
                selector: "path:/tmp/vUgefal".into(),
            },
            Anchor {
                kind: AnchorKind::Why,
                selector: "path:/tmp/vUgefal".into(),
            },
        ];
        let scores = score(&g, &l);
        assert_eq!(
            scores[0].anchor,
            "descendants:path:/tmp/vUgefal; why:path:/tmp/vUgefal"
        );
    }

    // ---- coverage declarations ---------------------------------------

    const GAP: &str = "zero occurrences of /tmp/absent-day in the published trace";

    #[test]
    fn a_declared_uncovered_scenario_whose_anchors_match_nothing_is_scored_by_nothing() {
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            with_anchors(
                labels_of(vec![entity("pid:4721", Outcome::Present)]),
                &["path:/tmp/absent-day"],
            ),
            GAP,
        );
        let scores = score(&g, &labels);
        assert!(
            !scores[0].failed(),
            "a dataset gap is not an anchor failure"
        );
        assert!(
            matches!(&scores[0].outcome, ScoreOutcome::NotCovered { note } if note == GAP),
            "{:?}",
            scores[0].outcome
        );
    }

    #[test]
    fn a_declared_uncovered_scenario_whose_anchor_resolves_contradicts_its_declaration() {
        // The declaration is an assertion about the dataset, so a dataset that
        // does contain the scenario makes the declaration wrong. Fails if the
        // declaration is treated as an exemption that skips the scenario.
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            labels_of(vec![entity("pid:4721", Outcome::Present)]),
            "claimed absent from this dataset",
        );
        assert!(
            matches!(
                &score(&g, &labels)[0].outcome,
                ScoreOutcome::CoverageContradicted { note, resolved_anchor }
                    if note == "claimed absent from this dataset"
                        && resolved_anchor == "why:path:/tmp/vUgefal"
            ),
            "the resolving anchor must be named with its kind: {:?}",
            score(&g, &labels)[0].outcome
        );
    }

    #[test]
    fn a_declared_uncovered_scenario_with_a_broken_anchor_selector_still_fails_its_anchor() {
        // A declaration excuses a dataset gap and nothing else. Fails if the
        // declaration swallows a selector the resolver could not read.
        let g = aetia_fixtures::wget_drop();
        for (bad, in_message) in [("node:3", "renumber"), ("pid:not-a-number", "malformed")] {
            let labels = declared_uncovered(
                with_anchors(
                    labels_of(vec![entity("pid:4721", Outcome::Present)]),
                    &[bad],
                ),
                GAP,
            );
            let scores = score(&g, &labels);
            assert!(scores[0].failed(), "{bad}: {:?}", scores[0].outcome);
            assert!(
                matches!(&scores[0].outcome, ScoreOutcome::AnchorFailed { error } if error.contains(in_message)),
                "{bad}: {:?}",
                scores[0].outcome
            );
        }
    }

    #[test]
    fn one_resolving_anchor_of_two_contradicts_the_declaration() {
        // Any, not all: the closure is a union over the anchors, so one
        // resolvable anchor means there is a closure to take. Fails if the
        // check requires every anchor to resolve.
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            with_anchors(
                labels_of(vec![entity("pid:4721", Outcome::Present)]),
                &["path:/tmp/absent-day", "path:/tmp/vUgefal"],
            ),
            GAP,
        );
        assert!(
            matches!(
                &score(&g, &labels)[0].outcome,
                ScoreOutcome::CoverageContradicted { resolved_anchor, .. }
                    if resolved_anchor == "why:path:/tmp/vUgefal"
            ),
            "{:?}",
            score(&g, &labels)[0].outcome
        );
    }

    #[test]
    fn entities_in_an_uncovered_scenario_contribute_to_no_aggregate_field() {
        // Labels chosen to move every figure in the aggregate if they were
        // ever folded in: one found, one matching no node, one malformed and
        // one falsely present. The loader would refuse a file whose every
        // scenario is uncovered; this set is built in memory to put the
        // scoring of one such scenario under test on its own.
        let g = aetia_fixtures::wget_drop();
        let labels = declared_uncovered(
            with_anchors(
                labels_of(vec![
                    entity("path:/tmp/vUgefal", Outcome::Present),
                    entity("path:/tmp/ghost", Outcome::Present),
                    entity("pid:not-a-number", Outcome::Present),
                    entity("pid:4721", Outcome::Absent),
                ]),
                &["path:/tmp/absent-day"],
            ),
            GAP,
        );
        let a = crate::report::Aggregate::fold(&score(&g, &labels));
        assert_eq!(
            (a.scenarios, a.scenarios_not_covered, a.scenarios_evaluated),
            (1, 1, 0),
            "the scenario is counted, by id, and never as evaluated"
        );
        assert_eq!(
            (
                a.present_total,
                a.present_resolved,
                a.present_unresolved,
                a.present_found
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(
            (
                a.absent_total,
                a.absent_confirmed,
                a.false_presences,
                a.malformed,
                a.result_size_total
            ),
            (0, 0, 0, 0, 0)
        );
    }

    // ---- anchors in every direction ----------------------------------

    use aetia_graph::GraphBuilder;
    use aetia_model::{EdgeKind, EntityRef, Event, NodeAttrs, NodeKind, Timestamp};

    fn proc_ref(id: u128, pid: u32) -> EntityRef {
        let mut r = EntityRef::new(EntityId(id), NodeKind::Process);
        r.attrs = NodeAttrs {
            pid: Some(pid),
            ..NodeAttrs::default()
        };
        r
    }

    fn file_ref(id: u128, path: &str) -> EntityRef {
        let mut r = EntityRef::new(EntityId(id), NodeKind::File);
        r.attrs = NodeAttrs {
            path: Some(path.to_string()),
            ..NodeAttrs::default()
        };
        r
    }

    fn push(b: &mut GraphBuilder, ts: i64, kind: EdgeKind, src: EntityRef, dst: EntityRef) {
        b.push(Event {
            ts: Timestamp(ts),
            kind,
            src,
            dst,
            source_offset: ts as u64,
        });
    }

    /// pid 100 spawns 101 (t=1000) and 102 (t=2000); 101 writes /tmp/f (3000).
    /// pid 104 writes /tmp/g at 1000 and pid 105 writes it again at 4000.
    ///
    /// `why(/tmp/f)` reaches 101 and 100 but never 102, a sibling branch.
    /// The two observation times are told apart by the second tree: a
    /// forward walk from 100 begins at 1000, not at 2000, and a backward walk
    /// from /tmp/g ends at 4000, not at 1000.
    fn fan() -> Graph {
        let mut b = GraphBuilder::new("test", "fan");
        let r = || proc_ref(1, 100);
        push(&mut b, 1_000, EdgeKind::Spawn, r(), proc_ref(2, 101));
        push(&mut b, 2_000, EdgeKind::Spawn, r(), proc_ref(3, 102));
        push(
            &mut b,
            3_000,
            EdgeKind::Write,
            proc_ref(2, 101),
            file_ref(4, "/tmp/f"),
        );
        push(
            &mut b,
            1_000,
            EdgeKind::Write,
            proc_ref(5, 104),
            file_ref(6, "/tmp/g"),
        );
        push(
            &mut b,
            4_000,
            EdgeKind::Write,
            proc_ref(7, 105),
            file_ref(6, "/tmp/g"),
        );
        b.freeze()
    }

    fn anchored(kind: AnchorKind, anchor: &str, entities: Vec<Entity>) -> Labels {
        let mut l = labels_of(entities);
        l.scenarios[0].anchors = vec![Anchor {
            kind,
            selector: anchor.into(),
        }];
        l
    }

    fn found_of(g: &Graph, labels: &Labels) -> (u64, u64) {
        let scores = score(g, labels);
        let c = counts(&scores[0]);
        (c.present_found, c.present_resolved)
    }

    #[test]
    fn a_descendants_anchor_reaches_a_sibling_that_why_cannot() {
        let g = fan();
        let sibling = || vec![entity("pid:102", Outcome::Present)];
        // Backward from /tmp/f: one ancestry chain, which never contains 102.
        let why_labels = anchored(AnchorKind::Why, "path:/tmp/f", sibling());
        assert_eq!(found_of(&g, &why_labels), (0, 1));
        // Forward from the common parent: 102 is a descendant.
        let fwd = anchored(AnchorKind::Descendants, "pid:100", sibling());
        assert_eq!(found_of(&g, &fwd), (1, 1));
    }

    #[test]
    fn every_anchor_kind_uses_the_observation_time_of_its_own_direction() {
        // A wrong time does not error: it yields a closure that is silently
        // too small, which reads as a retrieval failure.
        let g = fan();
        let cases = [
            // Backward: bounded by last activity, so the later write counts.
            (AnchorKind::Why, "path:/tmp/g", "pid:105"),
            (AnchorKind::Ancestors, "path:/tmp/g", "pid:105"),
            // Forward: bounded by first activity, so the earlier spawn counts.
            (AnchorKind::Descendants, "pid:100", "pid:101"),
            (AnchorKind::Impact, "pid:100", "pid:101"),
        ];
        for (kind, anchor, label) in cases {
            let l = anchored(kind, anchor, vec![entity(label, Outcome::Present)]);
            assert_eq!(found_of(&g, &l), (1, 1), "{kind:?} from {anchor}");
        }
    }

    // ---- address selectors -------------------------------------------

    fn endpoint_ref(
        id: u128,
        local: Option<(&str, u16)>,
        remote: Option<(&str, u16)>,
    ) -> EntityRef {
        let mut r = EntityRef::new(EntityId(id), NodeKind::NetworkEndpoint);
        r.attrs = NodeAttrs {
            local_addr: local.map(|(a, _)| a.to_string()),
            local_port: local.map(|(_, p)| p),
            remote_addr: remote.map(|(a, _)| a.to_string()),
            remote_port: remote.map(|(_, p)| p),
            ..NodeAttrs::default()
        };
        r
    }

    /// Four endpoints, ids 0x21..=0x24:
    /// 21 remote 10.0.0.1:80, 22 remote 10.0.0.1:443, 23 local 10.0.0.2:22,
    /// 24 local 10.0.0.1:1000 with remote 10.0.0.9:80.
    fn addresses() -> Graph {
        let mut b = GraphBuilder::new("test", "addresses");
        let sink = || proc_ref(0x30, 7);
        let ends = [
            endpoint_ref(0x21, None, Some(("10.0.0.1", 80))),
            endpoint_ref(0x22, None, Some(("10.0.0.1", 443))),
            endpoint_ref(0x23, Some(("10.0.0.2", 22)), None),
            endpoint_ref(0x24, Some(("10.0.0.1", 1000)), Some(("10.0.0.9", 80))),
        ];
        for (i, e) in ends.into_iter().enumerate() {
            push(&mut b, 1_000 + i as i64, EdgeKind::Recv, e, sink());
        }
        b.freeze()
    }

    fn entities_of(g: &Graph, selector: &str) -> Vec<u128> {
        let mut v: Vec<u128> = resolve_selector(g, selector)
            .expect("well-formed")
            .into_iter()
            .map(|n| g.node(n).entity().0)
            .collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn addr_without_a_port_matches_a_node_by_local_and_by_remote_address() {
        let g = addresses();
        // 10.0.0.1 is the remote address of 21 and 22 and the LOCAL address of 24.
        assert_eq!(entities_of(&g, "addr:10.0.0.1"), vec![0x21, 0x22, 0x24]);
        // 10.0.0.2 only as a local address, 10.0.0.9 only as a remote one.
        assert_eq!(entities_of(&g, "addr:10.0.0.2"), vec![0x23]);
        assert_eq!(entities_of(&g, "addr:10.0.0.9"), vec![0x24]);
        // Well-formed, matching nothing: empty, not an error.
        assert_eq!(entities_of(&g, "addr:10.9.9.9"), Vec::<u128>::new());
    }

    #[test]
    fn addr_with_a_port_does_not_match_the_same_ip_at_another_port() {
        let g = addresses();
        // 21 only: not 22 (same IP, port 443), and not 24, whose 10.0.0.1 is
        // its LOCAL address with port 1000; port 80 belongs to its remote side.
        assert_eq!(entities_of(&g, "addr:10.0.0.1:80"), vec![0x21]);
        assert_eq!(entities_of(&g, "addr:10.0.0.1:443"), vec![0x22]);
        assert_eq!(entities_of(&g, "addr:10.0.0.1:1000"), vec![0x24]);
        assert_eq!(entities_of(&g, "addr:10.0.0.9:80"), vec![0x24]);
        assert_eq!(entities_of(&g, "addr:10.0.0.2:80"), Vec::<u128>::new());
    }

    #[test]
    fn a_malformed_addr_selector_is_malformed_not_unmatched() {
        let g = addresses();
        for bad in [
            "addr:",
            "addr:not-an-ip",
            "addr:10.0.0.1:http",
            "addr:10.0.0.1:99999",
            "addr:10.0.0.1:",
        ] {
            assert!(
                matches!(
                    resolve_selector(&g, bad),
                    Err(SelectorError::Malformed { .. })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn addr_selectors_can_name_ipv6_with_brackets() {
        assert_eq!(parse_addr("::1"), Some(("::1".into(), None)));
        assert_eq!(parse_addr("[::1]"), Some(("::1".into(), None)));
        assert_eq!(parse_addr("[::1]:80"), Some(("::1".into(), Some(80))));
        assert_eq!(parse_addr("[::1]80"), None);
        assert_eq!(parse_addr("1.2.3.4:80"), Some(("1.2.3.4".into(), Some(80))));
    }

    #[test]
    fn the_address_map_is_built_once_for_a_run_with_several_addr_selectors() {
        let g = addresses();
        let mut labels = anchored(
            AnchorKind::Why,
            "addr:10.0.0.1:80",
            vec![
                entity("addr:10.0.0.1", Outcome::Present),
                entity("addr:10.0.0.2", Outcome::Present),
                entity("addr:10.0.0.9:80", Outcome::Present),
                entity("addr:10.9.9.9", Outcome::Absent),
            ],
        );
        // A second scenario in the same run, with its own addr selectors.
        let mut second = labels.scenarios[0].clone();
        second.id = "t".into();
        second.anchors[0].selector = "addr:10.0.0.9".into();
        labels.scenarios.push(second);

        let resolver = Resolver::new(&g);
        assert_eq!(
            resolver.addr_builds(),
            0,
            "nothing scanned before it is needed"
        );
        let scores = score_with(&resolver, &labels);
        // 2 anchors + 8 entity selectors, and one scan between them.
        assert_eq!(resolver.addr_builds(), 1);
        // And the shared map still answers correctly in both scenarios.
        for s in &scores {
            let c = counts(s);
            assert_eq!(c.present_resolved, 3, "{}", s.id);
            assert_eq!(c.absent_confirmed, 1, "{}", s.id);
        }
    }

    #[test]
    fn a_run_with_no_addr_selector_never_scans_for_addresses() {
        let g = fan();
        let resolver = Resolver::new(&g);
        let l = anchored(
            AnchorKind::Why,
            "path:/tmp/f",
            vec![entity("pid:101", Outcome::Present)],
        );
        let _ = score_with(&resolver, &l);
        assert_eq!(resolver.addr_builds(), 0);
    }
}
