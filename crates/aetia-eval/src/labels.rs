//! The label schema and its loader.
//!
//! A broken or missing label set must fail clearly. It must never produce an
//! evaluation that reports zero recall: `0 of 0` is indistinguishable from a
//! tool that found nothing.

use std::path::Path;

use serde::{Deserialize, Serialize};

pub const LABEL_SCHEMA_VERSION: u32 = 1;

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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub selector: String,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Created,
    Attempted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub kind: AnchorKind,
    pub selector: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorKind {
    Why,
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
        "label file {path} has no entities in any scenario; recall would have a zero denominator"
    )]
    NoEntities { path: String },
    #[error(
        "label file {path}: scenario {scenario:?} lists the selector {selector:?} more than once;          a repeated label would be counted twice"
    )]
    DuplicateSelector {
        path: String,
        scenario: String,
        selector: String,
    },
    #[error(
        "label file {path}: scenario {scenario:?} labels the selector {selector:?} as both          created and attempted; an entity cannot be both present and absent"
    )]
    ContradictorySelector {
        path: String,
        scenario: String,
        selector: String,
    },
}

/// Load and validate a label file.
///
/// Order is part of the contract: read, parse, version, non-empty, anchors,
/// entities, then duplicate and contradictory selectors.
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
    if labels.scenarios.iter().all(|s| s.entities.is_empty()) {
        return Err(LoadError::NoEntities { path: shown });
    }
    // Scoring cannot tell a typo from intent, so a label set that cannot mean
    // one thing is refused here rather than double-counted there.
    for sc in &labels.scenarios {
        let mut seen: std::collections::HashMap<&str, Outcome> = std::collections::HashMap::new();
        for e in &sc.entities {
            match seen.insert(e.selector.as_str(), e.outcome) {
                None => {}
                Some(prev) if prev != e.outcome => {
                    return Err(LoadError::ContradictorySelector {
                        path: shown,
                        scenario: sc.id.clone(),
                        selector: e.selector.clone(),
                    })
                }
                Some(_) => {
                    return Err(LoadError::DuplicateSelector {
                        path: shown,
                        scenario: sc.id.clone(),
                        selector: e.selector.clone(),
                    })
                }
            }
        }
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
        // Version must be judged before structure: a v2 file whose layout
        // this build cannot parse is a version refusal, not "malformed".
        let p = write(
            &tmp("version-shape"),
            "labels.json",
            r#"{"schema_version":2,"datasets":[{"id":1}],"scenarios":"restructured"}"#,
        );
        let err = load(&p).expect_err("must fail");
        assert!(
            matches!(
                err,
                LoadError::Version {
                    found: 2,
                    expected: 1,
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
            r#"{"schema_version":1,"dataset":{"name":"d","source":"s","sections":[]},"scenarios":[]}"#,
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
            r#"{"schema_version":1,"dataset":{"name":"d","source":"s","sections":["3.1"]},
                "scenarios":[{"id":"3.1","date":"2018-04-06","name":"n","entities":[],"anchors":[]}]}"#,
        );
        let err = load(&p).expect_err("must fail");
        assert!(matches!(err, LoadError::NoAnchor { .. }), "{err:?}");
        assert!(err.to_string().contains("labels.json"), "{err}");
    }

    #[test]
    fn a_label_set_with_no_entities_anywhere_is_an_error_not_a_zero_denominator() {
        let p = write(
            &tmp("no_entities"),
            "labels.json",
            r#"{"schema_version":1,"dataset":{"name":"d","source":"s","sections":["3.1"]},
                "scenarios":[{"id":"3.1","date":"2018-04-06","name":"n","entities":[],
                              "anchors":[{"kind":"why","selector":"path:/tmp/x"}]}]}"#,
        );
        let err = load(&p).expect_err("a label set with no entities would score 0 of 0");
        assert!(matches!(err, LoadError::NoEntities { .. }), "{err:?}");
        assert!(err.to_string().contains("labels.json"), "{err}");
    }

    fn one_scenario(entities: &str) -> String {
        format!(
            r#"{{"schema_version":1,"dataset":{{"name":"d","source":"s","sections":[]}},"scenarios":[{{"id":"sc1","date":"d","name":"n","entities":[{entities}],"anchors":[{{"kind":"why","selector":"path:/a"}}]}}]}}"#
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
            ent("path:/x", "created"),
            ent("path:/x", "created")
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
    fn a_selector_both_created_and_attempted_is_a_contradiction() {
        let body = one_scenario(&format!(
            "{},{}",
            ent("path:/x", "created"),
            ent("path:/x", "attempted")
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
            r#"{"schema_version":1,"dataset":{"name":"d","source":"s","sections":["3.1"]},
                "scenarios":[{"id":"3.1","date":"2018-04-06","name":"n",
                  "entities":[{"selector":"pid:1","as_written":"w","role":"entry","outcome":"created","from_figur":true}],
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
}
