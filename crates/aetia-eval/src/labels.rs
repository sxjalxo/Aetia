//! The label schema and its loader.
//!
//! A broken or missing label set must fail clearly. It must never produce an
//! evaluation that reports zero recall: `0 of 0` is indistinguishable from a
//! tool that found nothing.

use std::path::Path;

use aetia_graph::path_key;
use serde::{Deserialize, Serialize};

pub const LABEL_SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    pub schema_version: u32,
    pub dataset: Dataset,
    pub scenarios: Vec<Scenario>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dataset {
    pub name: String,
    pub source: String,
    pub sections: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    pub date: String,
    pub name: String,
    pub entities: Vec<Entity>,
    pub anchors: Vec<Anchor>,
    #[serde(default)]
    pub coverage: Coverage,
    /// Required when `coverage` is `absent_from_dataset`, forbidden otherwise: a
    /// claim that a dataset omits a scenario must carry the evidence for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub selector: String,
    /// The one host the selector is looked for on. Without it, every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub as_written: String,
    pub role: Role,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub from_figure: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Entry,
    Payload,
    C2,
    Artifact,
    Target,
}

/// The entity's expected PRESENCE in the trace, not the result of the
/// operation that touched it: a deletion that failed leaves the file where it
/// was, so its entity is `present`. An unknown value (including the old
/// `created` and `attempted`) is refused by serde, so an old label file fails
/// loudly rather than being mis-scored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Present,
    Absent,
}

/// Whether the dataset this label file describes is expected to CONTAIN the
/// scenario at all. Distinct from `Outcome`, which is about one entity inside
/// a scenario that the dataset does contain.
///
/// The claim is scoped to the dataset the file's own `dataset` block names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// The dataset is expected to contain this scenario. The default, so an
    /// undeclared scenario means exactly what it meant before version 2.
    #[default]
    Expected,
    /// The scenario's anchors are expected NOT to resolve in this dataset.
    /// Scored by nothing. NOT an exemption: the scorer still resolves the
    /// anchors, and a resolving anchor contradicts the declaration.
    AbsentFromDataset,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub kind: AnchorKind,
    pub selector: String,
    /// The one host the selector is looked for on. Without it, every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// The one form of the selectors that find the same nodes: a Windows path does
/// in any case.
fn one_form(selector: &str) -> String {
    match selector.strip_prefix("path:") {
        Some(path) => format!("path:{}", path_key(path)),
        None => selector.to_string(),
    }
}

/// `selector` as `shown`, and the other spelling where `earlier` has one.
/// Neither would be found twice in the file.
fn both(shown: String, selector: &str, earlier: &str) -> String {
    match selector == earlier {
        true => shown,
        false => format!("{shown}, also spelled {earlier}"),
    }
}

/// A selector as a reader sees it, with the host it is confined to.
pub(crate) fn on_host(selector: &str, host: Option<&str>) -> String {
    match host {
        Some(host) => format!("{selector} on {host}"),
        None => selector.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorKind {
    /// Backward only, and it classifies roots. One ancestry chain.
    Why,
    /// Backward, without root classification.
    Ancestors,
    /// Forward from the anchor: everything it went on to influence.
    Descendants,
    /// Forward with classification.
    Impact,
}

impl AnchorKind {
    /// The name a reader sees, spelt exactly as the JSON value. A recall
    /// figure cannot be interpreted without it: the same selector anchored
    /// backward and forward measures two different closures.
    pub fn as_str(self) -> &'static str {
        match self {
            AnchorKind::Why => "why",
            AnchorKind::Ancestors => "ancestors",
            AnchorKind::Descendants => "descendants",
            AnchorKind::Impact => "impact",
        }
    }
}

impl std::fmt::Display for AnchorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("cannot read label file {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("label file {path} is not a valid label set: {detail}")]
    Json { path: String, detail: String },
    #[error(
        "label file {path} has schema_version {found}, but this build reads version {expected}"
    )]
    Version {
        path: String,
        found: u32,
        expected: u32,
    },
    #[error("label file {path} has no scenarios; an empty label set would score 0 of 0")]
    Empty { path: String },
    #[error("label file {path}: scenario {scenario:?} has no anchor")]
    NoAnchor { path: String, scenario: String },
    #[error(
        "label file {path} has no entities in any covered scenario; recall would have a zero denominator"
    )]
    NoEntities { path: String },
    #[error(
        "label file {path}: scenario {scenario:?} lists the selector {selector:?} more than once; a repeated label would be counted twice"
    )]
    DuplicateSelector {
        path: String,
        scenario: String,
        selector: String,
    },
    #[error(
        "label file {path}: scenario {scenario:?} labels the selector {selector:?} as both present and absent; an entity cannot be both present and absent"
    )]
    ContradictorySelector {
        path: String,
        scenario: String,
        selector: String,
    },
    #[error(
        "label file {path}: scenario {scenario:?} lists the selector {selector:?} both with a host and without one; without one it matches on every host, so the label would be counted twice"
    )]
    OverlappingHosts {
        path: String,
        scenario: String,
        selector: String,
    },
    #[error(
        "label file {path}: scenario {scenario:?} declares coverage absent_from_dataset with no coverage_note; the claim that a dataset omits a scenario must carry the evidence for it"
    )]
    CoverageNoteMissing { path: String, scenario: String },
    #[error(
        "label file {path}: scenario {scenario:?} carries a coverage_note while its coverage is expected; a note explaining nothing is either a leftover from a reverted declaration or a declaration someone forgot to make"
    )]
    CoverageNoteWithoutDeclaration { path: String, scenario: String },
    // This refusal is what makes "exit 0 with nothing measured" unreachable.
    // Zero evaluated scenarios can now arise only alongside at least one
    // `AnchorFailed` or `CoverageContradicted` scenario, and both of those
    // exit non-zero. Without it, a file declaring its every scenario uncovered
    // would print "not measurable" and exit 0: a successful-looking document
    // over no measurement at all.
    #[error(
        "label file {path} declares every scenario absent_from_dataset; the file would assert that this dataset measures nothing, and the run would read as a success over no measurement"
    )]
    AllScenariosUncovered { path: String },
}

/// Load and validate a label file.
///
/// Order is part of the contract: read, parse, version, non-empty, anchors,
/// entities, duplicate and contradictory selectors, then coverage.
/// The version is judged on the raw JSON before the typed structure is, so a
/// file from a future schema is refused as a version rather than misdiagnosed
/// as malformed.
pub fn load(path: &Path) -> Result<Labels, LoadError> {
    let shown = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|source| LoadError::Io {
        path: shown.clone(),
        source,
    })?;
    let json_err = |e: serde_json::Error| LoadError::Json {
        path: shown.clone(),
        detail: e.to_string(),
    };
    let raw: serde_json::Value = serde_json::from_str(&text).map_err(json_err)?;

    let found = raw
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| LoadError::Json {
            path: shown.clone(),
            detail: "missing or non-integer \"schema_version\"".to_string(),
        })?;
    if found != LABEL_SCHEMA_VERSION {
        return Err(LoadError::Version {
            path: shown,
            found,
            expected: LABEL_SCHEMA_VERSION,
        });
    }

    // Structural errors from `from_value` carry no line/column. That is the
    // chosen cost of judging the version first; syntax errors, the common
    // case, still carry a position.
    let labels: Labels = serde_json::from_value(raw).map_err(json_err)?;
    if labels.scenarios.is_empty() {
        return Err(LoadError::Empty { path: shown });
    }
    if let Some(s) = labels.scenarios.iter().find(|s| s.anchors.is_empty()) {
        return Err(LoadError::NoAnchor {
            path: shown,
            scenario: s.id.clone(),
        });
    }
    // Only a covered scenario can be scored, so only its entities can be a
    // recall denominator: a file whose sole `expected` scenario is empty
    // measures nothing however many entities its uncovered scenarios carry.
    // A file with no covered scenario at all is refused by name below instead,
    // as `AllScenariosUncovered`, because there the defect is the declaration.
    let mut covered = labels
        .scenarios
        .iter()
        .filter(|s| s.coverage == Coverage::Expected)
        .peekable();
    if covered.peek().is_some() && covered.all(|s| s.entities.is_empty()) {
        return Err(LoadError::NoEntities { path: shown });
    }
    // Scoring cannot tell a typo from intent, so a label set that cannot mean
    // one thing is refused here rather than double-counted there.
    for sc in &labels.scenarios {
        let mut seen: std::collections::HashMap<_, Vec<&Entity>> = Default::default();
        for e in &sc.entities {
            let earlier = seen.entry(one_form(&e.selector)).or_default();
            let (path, scenario) = (shown.clone(), sc.id.clone());
            let apart = |p: &&&Entity| p.host.is_some() != e.host.is_some();
            if let Some(prev) = earlier.iter().find(apart) {
                return Err(LoadError::OverlappingHosts {
                    path,
                    scenario,
                    selector: both(e.selector.clone(), &e.selector, &prev.selector),
                });
            }
            // Host names are compared as `--host` compares them.
            let host = |e: &Entity| e.host.as_deref().map(str::to_ascii_lowercase);
            if let Some(prev) = earlier.iter().find(|p| host(p) == host(e)) {
                let on = on_host(&e.selector, e.host.as_deref());
                let selector = both(on, &e.selector, &prev.selector);
                return Err(if prev.outcome == e.outcome {
                    LoadError::DuplicateSelector {
                        path,
                        scenario,
                        selector,
                    }
                } else {
                    LoadError::ContradictorySelector {
                        path,
                        scenario,
                        selector,
                    }
                });
            }
            earlier.push(e);
        }
    }
    // A coverage declaration is an assertion about the dataset, so it is held
    // to the same standard as the rest of the file: it must carry its evidence,
    // and evidence must not sit beside no declaration.
    for sc in &labels.scenarios {
        let note = sc.coverage_note.as_deref();
        match sc.coverage {
            Coverage::AbsentFromDataset if note.is_none_or(|n| n.trim().is_empty()) => {
                return Err(LoadError::CoverageNoteMissing {
                    path: shown,
                    scenario: sc.id.clone(),
                })
            }
            Coverage::Expected if note.is_some() => {
                return Err(LoadError::CoverageNoteWithoutDeclaration {
                    path: shown,
                    scenario: sc.id.clone(),
                })
            }
            Coverage::AbsentFromDataset | Coverage::Expected => {}
        }
    }
    if labels
        .scenarios
        .iter()
        .all(|s| s.coverage == Coverage::AbsentFromDataset)
    {
        return Err(LoadError::AllScenariosUncovered { path: shown });
    }
    Ok(labels)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let p = dir.join(name);
        std::fs::write(&p, body).expect("write");
        p
    }

    fn tmp(test: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("aetia-eval-labels").join(test);
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_missing_file_names_the_path() {
        let err = load(&tmp("missing").join("nope.json")).expect_err("must fail");
        assert!(matches!(err, LoadError::Io { .. }), "{err:?}");
        assert!(err.to_string().contains("nope.json"), "{err}");
    }

    #[test]
    fn malformed_json_names_the_file_and_the_defect() {
        let p = write(&tmp("malformed"), "labels.json", "{ not json");
        let err = load(&p).expect_err("must fail");
        assert!(matches!(err, LoadError::Json { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("labels.json"), "{msg}");
        assert!(
            msg.contains("line") || msg.contains("column"),
            "the defect, not just the file: {msg}"
        );
    }

    #[test]
    fn a_future_schema_version_is_refused_rather_than_misread() {
        let p = write(
            &tmp("version"),
            "labels.json",
            r#"{"schema_version":99,"dataset":{"name":"d","source":"s","sections":[]},"scenarios":[]}"#,
        );
        let err = load(&p).expect_err("must fail");
        assert!(
            matches!(err, LoadError::Version { found: 99, .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("labels.json"), "{err}");
    }

    #[test]
    fn a_future_file_of_a_different_shape_is_still_a_version_error() {
        // Version must be judged before structure: a v4 file whose layout
        // this build cannot parse is a version refusal, not "malformed".
        let p = write(
            &tmp("version-shape"),
            "labels.json",
            r#"{"schema_version":4,"datasets":[{"id":1}],"scenarios":"restructured"}"#,
        );
        let err = load(&p).expect_err("must fail");
        assert!(
            matches!(
                err,
                LoadError::Version {
                    found: 4,
                    expected: 3,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_version_1_file_is_refused_rather_than_migrated_forward() {
        // This project does not migrate schemas forward. Version 1 knew no
        // `coverage`, so a v1 file read as v3 would silently mean `expected`
        // on every scenario — which is what it did mean, and exactly why the
        // refusal must be the loader's own strict `!=` rather than a default.
        let p = write(
            &tmp("version-1"),
            "labels.json",
            r#"{"schema_version":1,"dataset":{"name":"d","source":"s","sections":[]},
                "scenarios":[{"id":"3.1","date":"d","name":"n",
                  "entities":[{"selector":"pid:1","as_written":"w","role":"entry","outcome":"present"}],
                  "anchors":[{"kind":"why","selector":"pid:1"}]}]}"#,
        );
        let err = load(&p).expect_err("a version-1 file must not load");
        assert!(
            matches!(
                err,
                LoadError::Version {
                    found: 1,
                    expected: 3,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_file_with_no_schema_version_is_malformed_not_defaulted() {
        let p = write(&tmp("noversion"), "labels.json", r#"{"scenarios":[]}"#);
        let err = load(&p).expect_err("must fail");
        assert!(matches!(err, LoadError::Json { .. }), "{err:?}");
    }

    #[test]
    fn a_label_set_with_no_scenarios_is_an_error_not_an_empty_success() {
        let p = write(
            &tmp("empty"),
            "labels.json",
            r#"{"schema_version":3,"dataset":{"name":"d","source":"s","sections":[]},"scenarios":[]}"#,
        );
        let err = load(&p).expect_err("an empty label set would score 0 of 0 and read as success");
        assert!(matches!(err, LoadError::Empty { .. }), "{err:?}");
        assert!(err.to_string().contains("labels.json"), "{err}");
    }

    #[test]
    fn a_scenario_with_no_anchor_is_an_error() {
        let p = write(
            &tmp("anchorless"),
            "labels.json",
            r#"{"schema_version":3,"dataset":{"name":"d","source":"s","sections":["3.1"]},
                "scenarios":[{"id":"3.1","date":"2018-04-06","name":"n","entities":[],"anchors":[]}]}"#,
        );
        let err = load(&p).expect_err("must fail");
        assert!(matches!(err, LoadError::NoAnchor { .. }), "{err:?}");
        assert!(err.to_string().contains("labels.json"), "{err}");
    }

    /// Every `LoadError` message is read by a person fixing a label file, and a
    /// lost `\` continuation leaves a run of spaces mid-sentence. That has
    /// happened six times on this project — in operator strings, a panic
    /// message, a published design sentence, and twice here — and every time it
    /// was invisible because nothing asserted the text. This asserts the text,
    /// over all eleven variants.
    #[test]
    fn no_load_error_message_carries_a_lost_line_continuation() {
        let every = [
            LoadError::Io {
                path: "p".into(),
                source: std::io::Error::other("e"),
            },
            LoadError::Json {
                path: "p".into(),
                detail: "d".into(),
            },
            LoadError::Version {
                path: "p".into(),
                found: 9,
                expected: LABEL_SCHEMA_VERSION,
            },
            LoadError::Empty { path: "p".into() },
            LoadError::NoAnchor {
                path: "p".into(),
                scenario: "s".into(),
            },
            LoadError::NoEntities { path: "p".into() },
            LoadError::DuplicateSelector {
                path: "p".into(),
                scenario: "s".into(),
                selector: "path:/x".into(),
            },
            LoadError::ContradictorySelector {
                path: "p".into(),
                scenario: "s".into(),
                selector: "path:/x".into(),
            },
            LoadError::OverlappingHosts {
                path: "p".into(),
                scenario: "s".into(),
                selector: "path:/x".into(),
            },
            LoadError::CoverageNoteMissing {
                path: "p".into(),
                scenario: "s".into(),
            },
            LoadError::CoverageNoteWithoutDeclaration {
                path: "p".into(),
                scenario: "s".into(),
            },
            LoadError::AllScenariosUncovered { path: "p".into() },
        ];
        let mut seen = std::collections::BTreeSet::new();
        for e in &every {
            // No wildcard, so a new variant stops this compiling and the
            // array above cannot quietly fall behind the enum.
            seen.insert(match e {
                LoadError::Io { .. } => "io",
                LoadError::Json { .. } => "json",
                LoadError::Version { .. } => "version",
                LoadError::Empty { .. } => "empty",
                LoadError::NoAnchor { .. } => "no_anchor",
                LoadError::OverlappingHosts { .. } => "overlapping_hosts",
                LoadError::NoEntities { .. } => "no_entities",
                LoadError::DuplicateSelector { .. } => "duplicate",
                LoadError::ContradictorySelector { .. } => "contradictory",
                LoadError::CoverageNoteMissing { .. } => "note_missing",
                LoadError::CoverageNoteWithoutDeclaration { .. } => "note_without",
                LoadError::AllScenariosUncovered { .. } => "all_uncovered",
            });
        }
        assert_eq!(seen.len(), 12, "every variant, once each: {seen:?}");
        for e in every {
            let msg = e.to_string();
            assert!(
                !msg.contains("  "),
                "a doubled space means a lost continuation: {msg:?}"
            );
            assert!(
                !msg.contains('\n') && !msg.contains('\t'),
                "a control character in a one-line message: {msg:?}"
            );
        }
    }

    #[test]
    fn a_label_set_with_no_entities_anywhere_is_an_error_not_a_zero_denominator() {
        let p = write(
            &tmp("no_entities"),
            "labels.json",
            r#"{"schema_version":3,"dataset":{"name":"d","source":"s","sections":["3.1"]},
                "scenarios":[{"id":"3.1","date":"2018-04-06","name":"n","entities":[],
                              "anchors":[{"kind":"why","selector":"path:/tmp/x"}]}]}"#,
        );
        let err = load(&p).expect_err("a label set with no entities would score 0 of 0");
        assert!(matches!(err, LoadError::NoEntities { .. }), "{err:?}");
        assert!(err.to_string().contains("labels.json"), "{err}");
    }

    fn one_scenario(entities: &str) -> String {
        format!(
            r#"{{"schema_version":3,"dataset":{{"name":"d","source":"s","sections":[]}},"scenarios":[{{"id":"sc1","date":"d","name":"n","entities":[{entities}],"anchors":[{{"kind":"why","selector":"path:/a"}}]}}]}}"#
        )
    }

    fn ent(selector: &str, outcome: &str) -> String {
        format!(
            r#"{{"selector":"{selector}","as_written":"w","role":"artifact","outcome":"{outcome}"}}"#
        )
    }

    #[test]
    fn a_selector_listed_twice_in_a_scenario_is_refused_by_name() {
        let body = one_scenario(&format!(
            "{},{}",
            ent("path:/x", "present"),
            ent("path:/x", "present")
        ));
        let p = write(&tmp("dup"), "labels.json", &body);
        let err = load(&p).expect_err("must fail");
        assert!(
            matches!(err, LoadError::DuplicateSelector { .. }),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("path:/x") && msg.contains("sc1"), "{msg}");
    }

    #[test]
    fn a_selector_both_present_and_absent_is_a_contradiction() {
        let body = one_scenario(&format!(
            "{},{}",
            ent("path:/x", "present"),
            ent("path:/x", "absent")
        ));
        let p = write(&tmp("contradiction"), "labels.json", &body);
        let err = load(&p).expect_err("must fail");
        assert!(
            matches!(err, LoadError::ContradictorySelector { .. }),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("path:/x") && msg.contains("sc1"), "{msg}");
    }

    #[test]
    fn an_unknown_field_is_refused_rather_than_silently_dropped() {
        let p = write(
            &tmp("unknown_field"),
            "labels.json",
            r#"{"schema_version":3,"dataset":{"name":"d","source":"s","sections":["3.1"]},
                "scenarios":[{"id":"3.1","date":"2018-04-06","name":"n",
                  "entities":[{"selector":"pid:1","as_written":"w","role":"entry","outcome":"present","from_figur":true}],
                  "anchors":[{"kind":"why","selector":"pid:1"}]}]}"#,
        );
        let err = load(&p).expect_err("a misspelt from_figure must not become false");
        assert!(matches!(err, LoadError::Json { .. }), "{err:?}");
        assert!(err.to_string().contains("from_figur"), "{err}");
    }

    #[test]
    fn the_committed_fixture_label_file_loads() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../eval/fixture-wget-drop.json");
        let l = load(&p).expect("the committed fixture must load");
        assert_eq!(l.schema_version, LABEL_SCHEMA_VERSION);
        assert!(!l.scenarios.is_empty());
        assert!(l.scenarios.iter().all(|s| !s.anchors.is_empty()));
    }

    #[test]
    fn present_and_absent_load() {
        let body = one_scenario(&format!(
            "{},{}",
            ent("path:/x", "present"),
            ent("path:/y", "absent")
        ));
        let l = load(&write(&tmp("outcomes"), "labels.json", &body)).expect("loads");
        let o: Vec<Outcome> = l.scenarios[0].entities.iter().map(|e| e.outcome).collect();
        assert_eq!(o, vec![Outcome::Present, Outcome::Absent]);
    }

    #[test]
    fn the_old_outcome_values_are_refused_not_defaulted() {
        // `deny_unknown_fields` covers fields, not enum VALUES. An old file
        // that says `created` must fail loudly rather than score as something.
        for old in ["created", "attempted"] {
            let body = one_scenario(&ent("path:/x", old));
            let err = load(&write(&tmp(old), "labels.json", &body))
                .expect_err("an old label file must not load");
            assert!(matches!(err, LoadError::Json { .. }), "{err:?}");
            assert!(err.to_string().contains(old), "{err}");
        }
    }

    #[test]
    fn every_anchor_kind_loads_and_an_unknown_one_is_refused() {
        for kind in ["why", "ancestors", "descendants", "impact"] {
            let body =
                one_scenario(&ent("path:/x", "present")).replace("\"why\"", &format!("\"{kind}\""));
            load(&write(&tmp(kind), "labels.json", &body))
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
        }
        let body = one_scenario(&ent("path:/x", "present")).replace("\"why\"", "\"forward\"");
        let err = load(&write(&tmp("badkind"), "labels.json", &body)).expect_err("unknown kind");
        assert!(err.to_string().contains("forward"), "{err}");
    }

    #[test]
    fn the_displayed_kind_is_spelt_as_the_json_value() {
        // The display string is what a reader of a recall figure sees. If it
        // drifted from the JSON spelling, a reader could not look the anchor
        // back up in the label file. Fails on either half changing alone.
        for kind in [
            AnchorKind::Why,
            AnchorKind::Ancestors,
            AnchorKind::Descendants,
            AnchorKind::Impact,
        ] {
            let json = serde_json::to_string(&kind).expect("serialize");
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
            assert_eq!(kind.to_string(), kind.as_str());
        }
    }

    // ---- coverage declarations ---------------------------------------

    /// A two-scenario file: 3.1, covered and carrying one entity, then
    /// whatever `second` says verbatim.
    fn with_second(second: &str) -> String {
        let e = r#"{"selector":"path:/a","as_written":"w","role":"artifact","outcome":"present"}"#;
        format!(
            r#"{{"schema_version":3,"dataset":{{"name":"d","source":"s","sections":[]}},
                "scenarios":[{{"id":"3.1","date":"d","name":"n","entities":[{e}],
                               "anchors":[{{"kind":"why","selector":"path:/a"}}]}},{second}]}}"#
        )
    }

    /// One scenario with the given entities and the given coverage keys,
    /// both verbatim, so a test can write a malformed declaration.
    fn scenario_with(id: &str, entities: &str, coverage: &str) -> String {
        let coverage = match coverage {
            "" => String::new(),
            keys => format!(",{keys}"),
        };
        format!(
            r#"{{"id":"{id}","date":"d","name":"n","entities":[{entities}],
                 "anchors":[{{"kind":"why","selector":"path:/b"}}]{coverage}}}"#
        )
    }

    const DECLARED: &str = r#""coverage":"absent_from_dataset","coverage_note":"zero occurrences of /tmp/grain in the published trace""#;

    #[test]
    fn a_coverage_declaration_with_no_note_is_refused_by_scenario_name() {
        let body = with_second(&scenario_with(
            "3.8",
            "",
            r#""coverage":"absent_from_dataset""#,
        ));
        let err = load(&write(&tmp("note_missing"), "labels.json", &body))
            .expect_err("a claim about a dataset must carry its evidence");
        assert!(
            matches!(err, LoadError::CoverageNoteMissing { .. }),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("3.8") && msg.contains("evidence"), "{msg}");
    }

    #[test]
    fn a_coverage_note_of_only_whitespace_is_no_note_at_all() {
        let body = with_second(&scenario_with(
            "3.8",
            "",
            r#""coverage":"absent_from_dataset","coverage_note":"  \t ""#,
        ));
        let err = load(&write(&tmp("note_blank"), "labels.json", &body))
            .expect_err("whitespace is not evidence");
        assert!(
            matches!(err, LoadError::CoverageNoteMissing { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("3.8"), "{err}");
    }

    #[test]
    fn a_coverage_note_without_a_declaration_is_refused_by_scenario_name() {
        // Either a leftover from a reverted declaration or a declaration
        // someone forgot to make. Both must be visible.
        let body = with_second(&scenario_with(
            "3.8",
            "",
            r#""coverage_note":"left over from a reverted declaration""#,
        ));
        let err = load(&write(&tmp("note_only"), "labels.json", &body))
            .expect_err("a note explaining nothing must not sit in the file unnoticed");
        assert!(
            matches!(err, LoadError::CoverageNoteWithoutDeclaration { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("3.8"), "{err}");
    }

    #[test]
    fn a_file_that_declares_every_scenario_uncovered_is_refused() {
        // The file would assert that the dataset measures nothing, and the run
        // would print "not measurable" and exit 0: a successful-looking
        // document over no measurement. This refusal is what makes that
        // unreachable.
        let body = format!(
            r#"{{"schema_version":3,"dataset":{{"name":"d","source":"s","sections":[]}},
                "scenarios":[{},{}]}}"#,
            scenario_with("3.8", "", DECLARED),
            scenario_with("3.13", "", DECLARED)
        );
        let err = load(&write(&tmp("all_uncovered"), "labels.json", &body))
            .expect_err("a file that measures nothing must not load");
        assert!(
            matches!(err, LoadError::AllScenariosUncovered { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("labels.json"), "{err}");
    }

    #[test]
    fn a_covered_scenario_with_no_entities_is_refused_however_many_an_uncovered_one_carries() {
        // Entities in an uncovered scenario are never scored, so a file whose
        // only covered scenario is empty measures nothing — seven labels next
        // door notwithstanding.
        let seven = (0..7)
            .map(|i| ent(&format!("path:/x{i}"), "present"))
            .collect::<Vec<_>>()
            .join(",");
        let body = format!(
            r#"{{"schema_version":3,"dataset":{{"name":"d","source":"s","sections":[]}},
                "scenarios":[{},{}]}}"#,
            scenario_with("3.1", "", ""),
            scenario_with("3.8", &seven, DECLARED)
        );
        let err = load(&write(&tmp("empty_covered"), "labels.json", &body))
            .expect_err("no covered scenario has an entity, so nothing can be scored");
        assert!(matches!(err, LoadError::NoEntities { .. }), "{err:?}");
        assert!(
            err.to_string().contains("in any covered scenario"),
            "the message must name what it checks: {err}"
        );
    }

    #[test]
    fn a_scenario_with_no_coverage_field_is_expected() {
        // The default, so an undeclared scenario means exactly what it meant
        // before version 2.
        let l = load(&write(
            &tmp("coverage_default"),
            "labels.json",
            &one_scenario(&ent("path:/x", "present")),
        ))
        .expect("loads");
        assert_eq!(l.scenarios[0].coverage, Coverage::Expected);
        assert_eq!(l.scenarios[0].coverage_note, None);
    }

    #[test]
    fn a_declared_uncovered_scenario_loads_carrying_its_note() {
        let body = with_second(&scenario_with("3.8", "", DECLARED));
        let l = load(&write(&tmp("declared"), "labels.json", &body)).expect("loads");
        assert_eq!(l.scenarios[0].coverage, Coverage::Expected);
        assert_eq!(l.scenarios[1].coverage, Coverage::AbsentFromDataset);
        assert_eq!(
            l.scenarios[1].coverage_note.as_deref(),
            Some("zero occurrences of /tmp/grain in the published trace")
        );
    }

    #[test]
    fn an_unknown_coverage_value_is_refused_not_defaulted() {
        // `deny_unknown_fields` covers fields, not enum VALUES. A misspelt
        // declaration must not become `expected` and score a scenario the
        // transcriber declared outside the dataset.
        let body = with_second(&scenario_with(
            "3.8",
            "",
            r#""coverage":"not_in_dataset","coverage_note":"n""#,
        ));
        let err = load(&write(&tmp("coverage_unknown"), "labels.json", &body))
            .expect_err("an unknown coverage value must not load");
        assert!(matches!(err, LoadError::Json { .. }), "{err:?}");
        assert!(err.to_string().contains("not_in_dataset"), "{err}");
    }

    #[test]
    fn the_committed_cadets_label_file_loads() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/cadets-e3.json");
        let l = load(&p).expect("the committed ground truth must load under the current schema");
        assert_eq!(l.schema_version, LABEL_SCHEMA_VERSION);
        assert!(l.scenarios.iter().map(|s| s.entities.len()).sum::<usize>() > 0);
    }

    /// The E5 file holds both CADETS attacks and leaves neither out. The one
    /// absence it asserts is the address the implants were not built to reach.
    #[test]
    fn the_committed_e5_label_file_covers_both_attacks() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/cadets-e5.json");
        let l = load(&p).expect("the committed ground truth must load under the current schema");
        assert_eq!(l.schema_version, LABEL_SCHEMA_VERSION);
        let ids: Vec<&str> = l.scenarios.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["9.3", "10.4"]);
        assert!(l.scenarios.iter().all(|s| s.coverage == Coverage::Expected));
        let absent: Vec<&str> = l
            .scenarios
            .iter()
            .flat_map(|s| &s.entities)
            .filter(|e| e.outcome == Outcome::Absent)
            .map(|e| e.selector.as_str())
            .collect();
        assert_eq!(absent, ["addr:108.192.100.31"]);
    }

    /// Which scenarios the committed ground truth declares uncovered is an
    /// editorial claim about the DARPA E3 trace, evidenced per scenario in
    /// section 9 and resolved anchor by anchor before it was made. The loader's
    /// own invariants catch the dangerous edits — declaring every scenario is
    /// refused, and undeclaring one whose anchors are absent turns the run red
    /// — but neither notices a quiet change to WHICH three are claimed. This
    /// does.
    #[test]
    fn the_committed_cadets_label_file_declares_exactly_the_three_uncovered_scenarios() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/cadets-e3.json");
        let l = load(&p).expect("the committed ground truth must load");

        let declared: Vec<&str> = l
            .scenarios
            .iter()
            .filter(|s| s.coverage == Coverage::AbsentFromDataset)
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(
            declared,
            vec!["3.8", "3.13", "3.14"],
            "the uncovered scenarios are 3.8, 3.13 and 3.14; 3.1 is the one this \
             dataset evaluates and must stay covered"
        );

        // The note is the evidence, and the loader only checks that one exists.
        // Each of these names the path it verified, so a note replaced by a
        // placeholder fails here rather than shipping as a bare assertion.
        for (id, path) in [
            ("3.8", "/tmp/grain"),
            ("3.13", "/tmp/XIM"),
            ("3.14", "/tmp/pEja72mA"),
        ] {
            let sc = l
                .scenarios
                .iter()
                .find(|s| s.id == id)
                .unwrap_or_else(|| panic!("scenario {id}"));
            let note = sc
                .coverage_note
                .as_deref()
                .unwrap_or_else(|| panic!("scenario {id} declares coverage with no note"));
            assert!(
                note.contains(path),
                "scenario {id}'s note must name the anchor path it verified ({path}): {note:?}"
            );
            assert!(
                note.contains("zero times at full path"),
                "scenario {id}'s note must carry the count that evidences it: {note:?}"
            );
        }
    }

    /// `ent`, on a host.
    fn ent_on(selector: &str, outcome: &str, host: &str) -> String {
        let e = ent(selector, outcome);
        format!(r#"{},"host":"{host}"}}"#, &e[..e.len() - 1])
    }

    fn load_entities(name: &str, entities: [String; 2]) -> Result<Labels, LoadError> {
        let body = one_scenario(&entities.join(","));
        load(&write(&tmp(name), "labels.json", &body))
    }

    #[test]
    fn a_selector_on_two_hosts_is_two_labels() {
        let (x, a) = ("path:/x", "present");
        let l = load_entities("two-hosts", [ent_on(x, a, "h1"), ent_on(x, "absent", "h2")]);
        let hosts: Vec<_> = l.expect("loads").scenarios[0]
            .entities
            .iter()
            .map(|e| e.host.clone().expect("a host"))
            .collect();
        assert_eq!(hosts, ["h1", "h2"]);
    }

    #[test]
    fn a_selector_twice_on_one_host_is_refused_whatever_its_case() {
        let (x, a) = ("path:/x", "present");
        let err = load_entities("same-host", [ent_on(x, a, "web1"), ent_on(x, a, "WEB1")]);
        let err = err.expect_err("must fail");
        assert!(matches!(err, LoadError::DuplicateSelector { .. }), "{err}");
        assert!(err.to_string().contains("path:/x on WEB1"), "{err}");
        let err = load_entities("contrary", [ent_on(x, a, "h"), ent_on(x, "absent", "h")]);
        let err = err.expect_err("must fail");
        assert!(
            matches!(err, LoadError::ContradictorySelector { .. }),
            "{err}"
        );
    }

    #[test]
    fn a_windows_path_twice_is_refused_whatever_its_case() {
        let (x, y) = (r"path:C:\\Temp\\a.exe", r"path:c:\\temp\\A.EXE");
        let err = load_entities("windows-twice", [ent(x, "present"), ent(y, "present")]);
        let err = err.expect_err("must fail");
        assert!(matches!(err, LoadError::DuplicateSelector { .. }), "{err}");
        // Neither spelling is there twice, so the message has to show both.
        let msg = err.to_string();
        assert!(msg.contains("A.EXE") && msg.contains("a.exe"), "{msg}");
        let err = load_entities("windows-contrary", [ent(x, "present"), ent(y, "absent")]);
        let err = err.expect_err("must fail");
        assert!(
            matches!(err, LoadError::ContradictorySelector { .. }),
            "{err}"
        );
        let err = load_entities(
            "windows-hosts",
            [ent(x, "present"), ent_on(y, "present", "h")],
        );
        let err = err.expect_err("must fail");
        assert!(matches!(err, LoadError::OverlappingHosts { .. }), "{err}");

        // Two files where case tells names apart.
        for (i, (x, y)) in [("path:/tmp/a", "path:/tmp/A"), ("path:sys", "path:SYS")]
            .into_iter()
            .enumerate()
        {
            load_entities(
                &format!("linux-{i}"),
                [ent(x, "present"), ent(y, "present")],
            )
            .expect("two files");
        }
    }

    /// Without a host it matches on every one, that one included.
    #[test]
    fn a_selector_with_and_without_a_host_is_refused() {
        let (x, a) = ("path:/x", "present");
        for (i, pair) in [
            [ent(x, a), ent_on(x, a, "h")],
            [ent_on(x, a, "h"), ent(x, "absent")],
        ]
        .into_iter()
        .enumerate()
        {
            let err = load_entities(&format!("overlap-{i}"), pair).expect_err("must fail");
            assert!(matches!(err, LoadError::OverlappingHosts { .. }), "{err}");
            let msg = err.to_string();
            assert!(msg.contains("path:/x") && msg.contains("sc1"), "{msg}");
        }
    }
}
