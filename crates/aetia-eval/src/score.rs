//! Resolving label selectors against a graph and scoring recall.
//!
//! Three outcomes look alike and must never be conflated:
//!
//! * a `created` label that resolves to a node inside the closure is **found**;
//! * one that resolves to a node outside the closure is a **miss**, a retrieval
//!   failure;
//! * one whose selector resolves to no node, or cannot be resolved at all, is
//!   **unresolved**: a defect in the label file, never blamed on retrieval.
//!
//! `attempted` entities are the inverse: they are asserted absent.

use std::collections::BTreeSet;

use aetia_graph::Graph;
use aetia_model::{EntityId, NodeId};
use aetia_query::{default_observation_time, why, Budgets};
use serde::Serialize;

use crate::labels::{Labels, Outcome};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    #[error(
        "selector {selector:?} is not supported in a label file: use path:, pid: or uuid:. \
         A node: selector is refused deliberately, because node ids renumber on every rebuild \
         and a label keyed to one would silently rot"
    )]
    Unsupported { selector: String },
    #[error(
        "selector {selector:?} is malformed: expected path:<p>, pid:<n> or uuid:<32 hex digits>"
    )]
    Malformed { selector: String },
}

/// Resolve a label selector. An empty `Ok` means well-formed but matching
/// nothing, which is a different fact from `Err`.
// The uuid arm mirrors the CLI's `parse_uuid`. It is copied, not shared: sharing
// would invert the dependency direction design.md section 1 forbids.
pub fn resolve_selector(g: &Graph, selector: &str) -> Result<Vec<NodeId>, SelectorError> {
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
}

impl ScenarioScore {
    /// True when the scenario was not evaluated. This is what drives the exit code.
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
    /// Every `created` label, resolved or not.
    pub created_total: u64,
    /// `created` labels that resolved to at least one node: the recall
    /// denominator. Label quality must not be folded into retrieval quality.
    pub created_resolved: u64,
    pub created_found: u64,
    pub attempted_total: u64,
    pub attempted_correctly_absent: u64,
    /// Well-formed `created` selectors that matched no node. A finding, not a
    /// defect: the trace may genuinely not contain an entity the ground truth
    /// records, which is the kind of coverage gap this evaluation exists to
    /// surface. Kept out of the recall denominator.
    pub unresolved_created: Vec<String>,
    /// Selectors, `created` or `attempted`, that could not be parsed. A
    /// label-file defect. (A well-formed `attempted` selector matching nothing
    /// is not here: it is correctly absent.)
    pub malformed: Vec<String>,
    /// Created, resolved, absent from the closure.
    pub misses: Vec<String>,
    /// Attempted, yet present.
    pub false_presences: Vec<String>,
}

pub fn score(g: &Graph, labels: &Labels) -> Vec<ScenarioScore> {
    labels
        .scenarios
        .iter()
        .map(|sc| {
            let anchor = sc
                .anchors
                .iter()
                .map(|a| a.selector.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            let failed = |error: String| ScenarioScore {
                id: sc.id.clone(),
                anchor: anchor.clone(),
                outcome: ScoreOutcome::AnchorFailed { error },
            };

            // Closure: the union over every anchor. Unlimited budgets, because
            // a budgeted anchor would truncate the closure and silently
            // depress recall.
            let mut closure: BTreeSet<NodeId> = BTreeSet::new();
            for a in &sc.anchors {
                match resolve_selector(g, &a.selector) {
                    Err(e) => return failed(e.to_string()),
                    Ok(targets) if targets.is_empty() => {
                        return failed(format!(
                            "anchor {:?} matches no node in this graph",
                            a.selector
                        ))
                    }
                    Ok(targets) => {
                        for t in targets {
                            let at = default_observation_time(g, t);
                            closure.extend(why(g, t, at, Budgets::unlimited()).nodes);
                        }
                    }
                }
            }
            let mut c = Counts {
                result_size: closure.len() as u64,
                ..Counts::default()
            };

            // `any` is chosen on both arms. A `created` selector may match
            // several nodes (a re-created path has one per identity); reaching
            // one of them is a retrieval of an entity the analyst cares about.
            // Multiplicity of a partial match is deliberately not recorded.
            // An `attempted` selector asserts TOTAL absence, so any one
            // present node defeats it.
            for e in &sc.entities {
                let resolved = resolve_selector(g, &e.selector);
                match e.outcome {
                    Outcome::Created => {
                        c.created_total += 1;
                        match resolved {
                            Err(_) => c.malformed.push(e.selector.clone()),
                            Ok(nodes) if nodes.is_empty() => {
                                c.unresolved_created.push(e.selector.clone())
                            }
                            Ok(nodes) => {
                                c.created_resolved += 1;
                                if nodes.iter().any(|n| closure.contains(n)) {
                                    c.created_found += 1;
                                } else {
                                    c.misses.push(e.selector.clone());
                                }
                            }
                        }
                    }
                    Outcome::Attempted => {
                        c.attempted_total += 1;
                        match resolved {
                            // A selector that cannot be read cannot assert an absence.
                            Err(_) => c.malformed.push(e.selector.clone()),
                            // Never created, so no node: correctly absent.
                            Ok(nodes) if nodes.is_empty() => c.attempted_correctly_absent += 1,
                            Ok(nodes) if nodes.iter().any(|n| closure.contains(n)) => {
                                c.false_presences.push(e.selector.clone())
                            }
                            Ok(_) => c.attempted_correctly_absent += 1,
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
            }],
        }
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
        }
    }

    fn uuid(id: u128) -> String {
        format!("uuid:{id:032x}")
    }

    #[test]
    fn recall_counts_created_entities_and_ignores_attempted_ones() {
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

        assert_eq!(c.created_total, 2, "created entities only");
        assert_eq!(c.created_resolved, 2, "the recall denominator");
        assert_eq!(
            c.created_found, 2,
            "both are in the why closure of /tmp/vUgefal"
        );
        assert_eq!(c.attempted_total, 1);
        assert_eq!(c.attempted_correctly_absent, 1);
        assert!(c.false_presences.is_empty(), "{:?}", c.false_presences);
        assert!(c.result_size > 0, "the closure must reach something");
        assert!(c.misses.is_empty(), "{:?}", c.misses);
        assert!(c.unresolved_created.is_empty() && c.malformed.is_empty());
    }

    #[test]
    fn an_attempted_entity_that_is_present_is_reported_not_ignored() {
        // `path:/tmp/vUgefal` exists in the fixture. Labelling it `attempted`
        // must surface as a false presence rather than passing quietly.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("path:/tmp/vUgefal", Outcome::Attempted),
            entity("pid:4721", Outcome::Created),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.false_presences, vec!["path:/tmp/vUgefal".to_string()]);
        assert_eq!(c.attempted_correctly_absent, 0);
        assert_eq!(c.created_found, 1, "the created pid is in the closure");
        assert!(c.misses.is_empty());
    }

    #[test]
    fn a_selector_matching_no_node_is_reported_as_unresolved_not_as_a_miss() {
        // A `created` label that resolves to nothing is a defect in the LABEL
        // FILE, not a retrieval miss.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("path:/tmp/not-in-this-graph", Outcome::Created),
            entity("pid:4721", Outcome::Created),
        ]);
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(
            c.unresolved_created,
            vec!["path:/tmp/not-in-this-graph".to_string()]
        );
        assert_eq!(c.created_total, 2, "all labels stay visible");
        assert_eq!(
            c.created_resolved, 1,
            "but only the resolved one is the denominator"
        );
        assert_eq!(c.created_found, 1);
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
            entity("pid:not-a-number", Outcome::Created),
            entity("node:3", Outcome::Created),
            entity("pid:also-bad", Outcome::Attempted),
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
            "created and attempted alike"
        );
        assert!(
            c.unresolved_created.is_empty(),
            "malformed is not unmatched"
        );
        assert!(c.misses.is_empty());
        assert_eq!(c.created_resolved, 0);
        assert_eq!(c.created_found, 0);
        assert_eq!(
            c.attempted_correctly_absent, 0,
            "a malformed selector asserts nothing"
        );
    }

    #[test]
    fn a_created_node_outside_the_closure_is_a_miss() {
        // `why` walks backward: anchored on nginx, the dropped file is a
        // descendant and not reachable.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Created)]),
            &["pid:4721"],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.misses, vec!["path:/tmp/vUgefal".to_string()]);
        assert!(c.unresolved_created.is_empty());
        assert_eq!(c.created_resolved, 1, "a miss is in the denominator");
        assert_eq!(c.created_found, 0);
    }

    #[test]
    fn an_unresolvable_anchor_is_an_error_not_a_zero_score() {
        // Fails if the empty-anchor arm stops returning AnchorFailed.
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("pid:4721", Outcome::Created)]),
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
            labels_of(vec![entity("pid:4721", Outcome::Created)]),
            &["node:3"],
        );
        let scores = score(&g, &labels);
        assert!(matches!(
            &scores[0].outcome,
            ScoreOutcome::AnchorFailed { error } if error.contains("renumber")
        ));
    }

    #[test]
    fn an_attempted_entity_that_resolves_but_is_outside_the_closure_is_correctly_absent() {
        // Fails if the final attempted arm stops counting as absent (for
        // example if it became a false presence or an unresolved).
        let g = aetia_fixtures::wget_drop();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Attempted)]),
            &["pid:4721"],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.attempted_correctly_absent, 1);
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
    fn a_created_selector_matching_several_nodes_is_found_if_any_is_in_the_closure() {
        // recreated-path: one path, two identities. Anchored on the second,
        // only the second is in the closure. Fails under `all`.
        let g = aetia_fixtures::recreated_path();
        assert_eq!(g.nodes_by_path("/tmp/vUgefal").len(), 2, "precondition");
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Created)]),
            &[&uuid(aetia_fixtures::SECOND_DROPPED)],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.created_found, 1);
        assert!(c.misses.is_empty());
    }

    #[test]
    fn an_attempted_selector_is_a_false_presence_if_any_matching_node_is_present() {
        // Same graph and anchor. Absence must be total, so one present
        // identity defeats it. Fails under `all`.
        let g = aetia_fixtures::recreated_path();
        let labels = with_anchors(
            labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Attempted)]),
            &[&uuid(aetia_fixtures::SECOND_DROPPED)],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.false_presences, vec!["path:/tmp/vUgefal".to_string()]);
        assert_eq!(c.attempted_correctly_absent, 0);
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
                entity(&first, Outcome::Created),
                entity(&second, Outcome::Created),
            ]),
            &[&first, &second],
        );
        let scores = score(&g, &labels);
        let c = counts(&scores[0]);
        assert_eq!(c.created_found, 2, "{:?}", c.misses);
        assert_eq!(c.result_size, 3, "both files and the shared writer");
        assert_eq!(scores[0].anchor, format!("{first}; {second}"));
    }
}
