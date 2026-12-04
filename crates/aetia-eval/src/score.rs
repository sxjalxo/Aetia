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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioScore {
    pub id: String,
    pub anchor: String,
    /// Nodes the anchor query returned.
    pub result_size: u64,
    /// The recall denominator, always shown.
    pub created_total: u64,
    pub created_found: u64,
    pub attempted_total: u64,
    pub attempted_correctly_absent: u64,
    /// Selectors matching no node, or not resolvable at all: label-file defects.
    pub unresolved: Vec<String>,
    /// Created, resolved, absent from the closure.
    pub misses: Vec<String>,
    /// Attempted, yet present.
    pub false_presences: Vec<String>,
    /// Set when an anchor did not resolve. The scenario is then not scored at
    /// all: every count is zero and means "not evaluated", not "found nothing".
    pub anchor_error: Option<String>,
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
            let mut out = ScenarioScore {
                id: sc.id.clone(),
                anchor,
                result_size: 0,
                created_total: 0,
                created_found: 0,
                attempted_total: 0,
                attempted_correctly_absent: 0,
                unresolved: Vec::new(),
                misses: Vec::new(),
                false_presences: Vec::new(),
                anchor_error: None,
            };

            // Closure: the union over every anchor. Unlimited budgets, because
            // a budgeted anchor would truncate the closure and silently
            // depress recall.
            let mut closure: BTreeSet<NodeId> = BTreeSet::new();
            for a in &sc.anchors {
                match resolve_selector(g, &a.selector) {
                    Err(e) => {
                        out.anchor_error = Some(e.to_string());
                        return out;
                    }
                    Ok(targets) if targets.is_empty() => {
                        out.anchor_error = Some(format!(
                            "anchor {:?} matches no node in this graph",
                            a.selector
                        ));
                        return out;
                    }
                    Ok(targets) => {
                        for t in targets {
                            let at = default_observation_time(g, t);
                            closure.extend(why(g, t, at, Budgets::unlimited()).nodes);
                        }
                    }
                }
            }
            out.result_size = closure.len() as u64;

            for e in &sc.entities {
                let resolved = resolve_selector(g, &e.selector);
                match e.outcome {
                    Outcome::Created => {
                        out.created_total += 1;
                        match resolved {
                            Err(_) => out.unresolved.push(e.selector.clone()),
                            Ok(nodes) if nodes.is_empty() => {
                                out.unresolved.push(e.selector.clone())
                            }
                            Ok(nodes) if nodes.iter().any(|n| closure.contains(n)) => {
                                out.created_found += 1
                            }
                            Ok(_) => out.misses.push(e.selector.clone()),
                        }
                    }
                    Outcome::Attempted => {
                        out.attempted_total += 1;
                        match resolved {
                            // A selector that cannot be read cannot assert an absence.
                            Err(_) => out.unresolved.push(e.selector.clone()),
                            // Never created, so no node: correctly absent.
                            Ok(nodes) if nodes.is_empty() => out.attempted_correctly_absent += 1,
                            Ok(nodes) if nodes.iter().any(|n| closure.contains(n)) => {
                                out.false_presences.push(e.selector.clone())
                            }
                            Ok(_) => out.attempted_correctly_absent += 1,
                        }
                    }
                }
            }
            out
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
        let s = &scores[0];

        // Two `created` labels, both resolvable in this fixture.
        assert_eq!(
            s.created_total, 2,
            "the denominator is the created entities only"
        );
        assert_eq!(
            s.created_found, 2,
            "both are in the why closure of /tmp/vUgefal"
        );
        // One `attempted` label, which must be correctly absent.
        assert_eq!(s.attempted_total, 1);
        assert_eq!(s.attempted_correctly_absent, 1);
        assert!(s.false_presences.is_empty(), "{:?}", s.false_presences);
        assert!(s.result_size > 0, "the closure must reach something");
        assert!(s.misses.is_empty(), "{:?}", s.misses);
        assert!(s.unresolved.is_empty(), "{:?}", s.unresolved);
        assert_eq!(s.anchor_error, None);
    }

    #[test]
    fn an_attempted_entity_that_is_present_is_reported_not_ignored() {
        // `path:/tmp/vUgefal` exists in the fixture. Labelling it `attempted`
        // must surface as a false presence rather than passing quietly: that is
        // the assertion that makes the absence check mean anything.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("path:/tmp/vUgefal", Outcome::Attempted),
            entity("pid:4721", Outcome::Created),
        ]);
        let scores = score(&g, &labels);
        assert_eq!(
            scores[0].false_presences,
            vec!["path:/tmp/vUgefal".to_string()]
        );
        assert_eq!(scores[0].attempted_correctly_absent, 0);
    }

    #[test]
    fn a_selector_matching_no_node_is_reported_as_unresolved_not_as_a_miss() {
        // A `created` label that resolves to nothing is a defect in the LABEL
        // FILE, not a retrieval miss, and conflating them would blame Aetia for
        // a transcription error.
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![entity(
            "path:/tmp/not-in-this-graph",
            Outcome::Created,
        )]);
        let scores = score(&g, &labels);
        assert_eq!(
            scores[0].unresolved,
            vec!["path:/tmp/not-in-this-graph".to_string()]
        );
        assert_eq!(scores[0].created_found, 0);
        assert_eq!(
            scores[0].created_total, 1,
            "still in the visible denominator"
        );
        assert!(scores[0].misses.is_empty(), "unresolved is not a miss");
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
    fn a_malformed_selector_is_unresolved_never_a_miss() {
        let g = aetia_fixtures::wget_drop();
        let labels = labels_of(vec![
            entity("pid:not-a-number", Outcome::Created),
            entity("node:3", Outcome::Created),
            entity("pid:also-bad", Outcome::Attempted),
        ]);
        let s = &score(&g, &labels)[0];
        assert_eq!(s.unresolved.len(), 3);
        assert!(s.misses.is_empty());
        assert_eq!(s.created_found, 0);
        assert_eq!(
            s.attempted_correctly_absent, 0,
            "a malformed selector asserts nothing"
        );
    }

    #[test]
    fn a_created_node_outside_the_closure_is_a_miss() {
        // The fixture's wget process is in the closure of the dropped file, but
        // the anchor's own descendants are not: anchor on nginx and ask for the
        // dropped file, which `why` (backward) cannot reach.
        let g = aetia_fixtures::wget_drop();
        let mut labels = labels_of(vec![entity("path:/tmp/vUgefal", Outcome::Created)]);
        labels.scenarios[0].anchors[0].selector = "pid:4721".into();
        let s = &score(&g, &labels)[0];
        assert_eq!(s.misses, vec!["path:/tmp/vUgefal".to_string()]);
        assert!(s.unresolved.is_empty());
        assert_eq!(s.created_found, 0);
    }

    #[test]
    fn an_unresolvable_anchor_is_an_error_not_a_zero_score() {
        let g = aetia_fixtures::wget_drop();
        let mut labels = labels_of(vec![entity("pid:4721", Outcome::Created)]);
        labels.scenarios[0].anchors[0].selector = "path:/tmp/nope".into();
        let s = &score(&g, &labels)[0];
        assert!(s.anchor_error.is_some());
        assert_eq!(s.created_found, 0);
        assert!(s.misses.is_empty());
    }
}
