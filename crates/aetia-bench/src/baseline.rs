use std::io::{Error, ErrorKind};
use std::path::Path;

use serde_json::Value;

use crate::Deterministic;

/// `UPDATE_BASELINE` grants consent only as `1` or `true`, case-insensitively.
///
/// Testing for the variable's mere presence made `UPDATE_BASELINE=0` and
/// `UPDATE_BASELINE=` bless, which is the opposite of what either spelling
/// means. Blessing rewrites the gate's own reference and still exits zero, so
/// consent for it has to be explicit rather than incidental.
fn bless_from(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true")
    )
}

#[derive(Debug)]
pub enum BaselineOutcome {
    Matched,
    Blessed,
    Mismatched(String),
}

/// Compare the deterministic tier against a committed baseline, or bless it.
///
/// The comparison is of the WHOLE serialized tree, never of a list of fields.
/// That is deliberate: a list beside the thing it mirrors is the shape of every
/// drift bug this project has had. Comparing wholesale means a new
/// deterministic metric is gated the moment it is added and a machine-dependent
/// one never is, with nothing to remember. The baseline is read as untyped
/// JSON rather than deserialized into `Deterministic`, so a key missing from
/// it is a difference to report, not a default to fill in.
///
/// Blesses only when `UPDATE_BASELINE` is set in the environment, the same
/// mechanism as `UPDATE_GOLDEN` for the golden files. An absent baseline is an
/// error, not a bless: a gate that passes when its own reference is missing
/// reports green for the one failure it most needs to catch. A baseline that
/// exists but cannot be read or parsed is likewise an error and is never
/// silently replaced.
pub fn compare_or_bless(actual: &Deterministic, path: &Path) -> std::io::Result<BaselineOutcome> {
    let requested = bless_from(std::env::var("UPDATE_BASELINE").ok().as_deref());
    // Blessing in CI would overwrite the gate instead of running it, and exit
    // zero having asserted nothing. Refuse loudly rather than quietly ignoring
    // the request: an operator who set the variable deserves to know it was
    // the wrong place to set it.
    if requested && std::env::var_os("CI").is_some() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "UPDATE_BASELINE is set in a CI environment; blessing there would overwrite the \
             gate instead of running it. Bless locally and commit the new baseline.",
        ));
    }
    compare_or_bless_with(actual, path, requested)
}

fn compare_or_bless_with(
    actual: &Deterministic,
    path: &Path,
    bless: bool,
) -> std::io::Result<BaselineOutcome> {
    let actual_tree = serde_json::to_value(actual).map_err(Error::other)?;

    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    let text = match existing {
        None if !bless => {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!(
                    "no baseline exists at {}; run with UPDATE_BASELINE=1 to create it",
                    path.display()
                ),
            ));
        }
        Some(text) if !bless => text,
        _ => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut pretty = aetia_json::to_string_pretty_sorted(&actual_tree);
            pretty.push('\n');
            std::fs::write(path, pretty)?;
            return Ok(BaselineOutcome::Blessed);
        }
    };

    let expected: Value = serde_json::from_str(&text).map_err(|e| {
        Error::new(
            ErrorKind::InvalidData,
            format!("baseline {} is not valid JSON: {e}", path.display()),
        )
    })?;

    let mut lines = Vec::new();
    diff("", &expected, &actual_tree, &mut lines);
    if lines.is_empty() {
        return Ok(BaselineOutcome::Matched);
    }
    Ok(BaselineOutcome::Mismatched(format!(
        "deterministic metrics moved:\n{}\nIf this change is intended, re-run with \
         UPDATE_BASELINE=1 and commit the new baseline.",
        lines.join("\n")
    )))
}

/// Walk both trees together, reporting every leaf that differs. A key present
/// on one side only is reported as absent on the other.
fn diff(path: &str, expected: &Value, actual: &Value, out: &mut Vec<String>) {
    if let (Value::Object(e), Value::Object(a)) = (expected, actual) {
        let keys: std::collections::BTreeSet<&String> = e.keys().chain(a.keys()).collect();
        for key in keys {
            let child = if path.is_empty() {
                key.to_string()
            } else {
                format!("{path}.{key}")
            };
            match (e.get(key), a.get(key)) {
                (Some(x), Some(y)) => diff(&child, x, y, out),
                (x, y) => out.push(line(&child, x, y)),
            }
        }
    } else if expected != actual {
        out.push(line(path, Some(expected), Some(actual)));
    }
}

fn line(path: &str, expected: Option<&Value>, actual: Option<&Value>) -> String {
    let show = |v: Option<&Value>| v.map_or("<absent>".to_string(), |v| v.to_string());
    format!(
        "  {path}: baseline {} != actual {}",
        show(expected),
        show(actual)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Deterministic;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("aetia-baseline").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    /// Presence is not consent. `UPDATE_BASELINE=0` blessing a differing
    /// baseline, exiting zero and rewriting the gate's reference was a real
    /// reproduction, not a hypothetical.
    #[test]
    fn only_an_explicit_yes_blesses() {
        for yes in ["1", "true", "TRUE", " true "] {
            assert!(bless_from(Some(yes)), "{yes:?} means yes");
        }
        for no in ["0", "", "false", "no", "yes", "2", "null"] {
            assert!(!bless_from(Some(no)), "{no:?} does not mean yes");
        }
        assert!(!bless_from(None), "an unset variable does not mean yes");
    }

    fn sample() -> Deterministic {
        let mut d = Deterministic {
            nodes: 10,
            edges: 20,
            ..Default::default()
        };
        d.report.insert("events_seen".into(), 100);
        d
    }

    #[test]
    fn a_matching_baseline_matches() {
        let p = dir("a_matching_baseline_matches").join("b.json");
        std::fs::write(&p, serde_json::to_string(&sample()).unwrap()).unwrap();
        assert!(matches!(
            compare_or_bless(&sample(), &p).unwrap(),
            BaselineOutcome::Matched
        ));
    }

    #[test]
    fn a_mismatch_names_the_metric_that_moved() {
        let p = dir("a_mismatch_names_the_metric_that_moved").join("b.json");
        std::fs::write(&p, serde_json::to_string(&sample()).unwrap()).unwrap();
        let mut changed = sample();
        changed.edges = 21;
        match compare_or_bless(&changed, &p).unwrap() {
            BaselineOutcome::Mismatched(diff) => {
                assert!(diff.contains("edges"), "the diff names the field: {diff}");
                assert!(diff.contains("20"), "and the expected value: {diff}");
                assert!(diff.contains("21"), "and the actual: {diff}");
            }
            other => panic!("expected a mismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_mismatch_inside_a_map_names_the_path() {
        let p = dir("a_mismatch_inside_a_map_names_the_path").join("b.json");
        std::fs::write(&p, serde_json::to_string(&sample()).unwrap()).unwrap();
        let mut changed = sample();
        changed.report.insert("events_seen".into(), 101);
        changed.report.insert("brand_new_counter".into(), 1);
        match compare_or_bless(&changed, &p).unwrap() {
            BaselineOutcome::Mismatched(diff) => {
                assert!(diff.contains("report.events_seen"), "{diff}");
                assert!(diff.contains("report.brand_new_counter"), "{diff}");
            }
            other => panic!("expected a mismatch, got {other:?}"),
        }
    }

    /// A new deterministic metric must be gated the moment it is added, with
    /// no list to update. A baseline written before the field existed is a
    /// mismatch, and the mismatch names the key.
    #[test]
    fn a_baseline_missing_a_new_field_is_a_mismatch_not_a_pass() {
        let p = dir("a_baseline_missing_a_new_field_is_a_mismatch_not_a_pass").join("b.json");
        // A baseline from before `degree_p99` existed.
        let mut old = serde_json::to_value(sample()).unwrap();
        assert!(old.as_object_mut().unwrap().remove("degree_p99").is_some());
        std::fs::write(&p, old.to_string()).unwrap();
        match compare_or_bless(&sample(), &p).unwrap() {
            BaselineOutcome::Mismatched(diff) => {
                assert!(diff.contains("degree_p99"), "names the missing key: {diff}");
            }
            other => panic!("expected a mismatch, got {other:?}"),
        }
    }

    /// The converse: a baseline carrying a key the code no longer emits.
    #[test]
    fn a_baseline_with_a_retired_field_is_a_mismatch() {
        let p = dir("a_baseline_with_a_retired_field_is_a_mismatch").join("b.json");
        let mut old = serde_json::to_value(sample()).unwrap();
        old.as_object_mut()
            .unwrap()
            .insert("retired_metric".into(), 7.into());
        std::fs::write(&p, old.to_string()).unwrap();
        match compare_or_bless(&sample(), &p).unwrap() {
            BaselineOutcome::Mismatched(diff) => assert!(diff.contains("retired_metric")),
            other => panic!("expected a mismatch, got {other:?}"),
        }
    }

    #[test]
    fn an_absent_baseline_is_an_error_not_a_bless() {
        let p = dir("an_absent_baseline_is_an_error_not_a_bless").join("b.json");
        let err = compare_or_bless_with(&sample(), &p, false).expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("b.json"), "names the path: {msg}");
        assert!(
            msg.contains("UPDATE_BASELINE=1"),
            "says how to create it: {msg}"
        );
        assert!(!p.exists(), "nothing was written");
    }

    #[test]
    fn an_absent_baseline_is_blessed_when_asked() {
        let p = dir("an_absent_baseline_is_blessed_when_asked").join("b.json");
        assert!(matches!(
            compare_or_bless_with(&sample(), &p, true).unwrap(),
            BaselineOutcome::Blessed
        ));
        assert!(p.exists(), "the baseline was written");
        assert!(matches!(
            compare_or_bless_with(&sample(), &p, false).unwrap(),
            BaselineOutcome::Matched
        ));
    }

    #[test]
    fn blessing_on_request_overwrites_a_differing_baseline() {
        let p = dir("blessing_on_request_overwrites_a_differing_baseline").join("b.json");
        std::fs::write(&p, r#"{"nodes":1}"#).unwrap();
        assert!(matches!(
            compare_or_bless_with(&sample(), &p, true).unwrap(),
            BaselineOutcome::Blessed
        ));
        assert!(matches!(
            compare_or_bless_with(&sample(), &p, false).unwrap(),
            BaselineOutcome::Matched
        ));
    }

    #[test]
    fn an_unparseable_baseline_is_an_error_not_a_bless() {
        let p = dir("an_unparseable_baseline_is_an_error_not_a_bless").join("b.json");
        std::fs::write(&p, "not json").unwrap();
        assert!(compare_or_bless_with(&sample(), &p, false).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "not json");
    }

    /// The baseline is committed in sorted key order, and `section_bytes` keys
    /// are strings, so they sort as strings ("1" < "10" < "2"). Blessing must
    /// reproduce that, not follow struct declaration order (`nodes`, `edges`,
    /// ...), or a bless from any binary that enables serde_json's
    /// `preserve_order` would move the committed file with identical values.
    /// Writes to a temp path; never touches the real baseline.
    #[test]
    fn a_blessed_baseline_has_sorted_keys_not_declaration_order() {
        let p = dir("a_blessed_baseline_has_sorted_keys_not_declaration_order").join("b.json");
        let mut d = sample();
        for k in [2u16, 10, 1] {
            d.section_bytes.insert(k, 5);
        }
        compare_or_bless_with(&d, &p, true).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let at = |k: &str| {
            text.find(&format!("\"{k}\""))
                .unwrap_or_else(|| panic!("{k}"))
        };
        assert!(
            at("degree_p50") < at("edges") && at("edges") < at("nodes"),
            "{text}"
        );
        assert!(at("1") < at("10") && at("10") < at("2"), "{text}");
    }
}
