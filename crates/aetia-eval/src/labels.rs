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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub kind: AnchorKind,
    pub selector: String,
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
        "label file {path} has no entities in any scenario; recall would have a zero denominator"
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

    /// Every `LoadError` message is read by a person fixing a label file, and a
    /// lost `\` continuation leaves a run of spaces mid-sentence. That has
    /// happened six times on this project — in operator strings, a panic
    /// message, a published design sentence, and twice here — and every time it
    /// was invisible because nothing asserted the text. This asserts the text.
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
        ];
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
            r#"{"schema_version":1,"dataset":{"name":"d","source":"s","sections":["3.1"]},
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

    #[test]
    fn the_committed_cadets_label_file_loads() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/cadets-e3.json");
        let l = load(&p).expect("the committed ground truth must load under the current schema");
        assert!(l.scenarios.iter().map(|s| s.entities.len()).sum::<usize>() > 0);
    }
}
