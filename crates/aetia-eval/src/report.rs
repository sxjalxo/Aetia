//! The evaluation document: what `aetia eval` emits.
//!
//! Deterministic by construction: integers, strings and booleans only. Nothing
//! here is a float, a wall-clock reading or any other figure that depends on
//! the machine or the moment the run happened.
//!
//! An anchor's observation time is a timestamp and is recorded anyway, because
//! it is none of those things: it is read out of the graph's own records
//! (`default_observation_time`, `default_forward_observation_time`), so the
//! same snapshot and the same label file yield the same value on every machine
//! and every run. The ban was always on wall-clock and run-duration figures;
//! it is spelt that way here because the earlier wording read as a ban on the
//! type and would have blocked what section 11 required. The query document
//! records the same value, derived the same way, for the same reason.

use aetia_graph::Graph;
use serde::Serialize;

use crate::score::{ScenarioScore, ScoreOutcome};

pub const SCHEMA_VERSION: u32 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evaluation {
    pub schema_version: u32,
    pub inputs: Inputs,
    pub methodology: Methodology,
    pub scenarios: Vec<ScenarioScore>,
    pub aggregate: Aggregate,
}

impl Evaluation {
    pub fn new(inputs: Inputs, scenarios: Vec<ScenarioScore>) -> Self {
        let aggregate = Aggregate::fold(&scenarios);
        Evaluation {
            schema_version: SCHEMA_VERSION,
            inputs,
            methodology: Methodology::recall(),
            scenarios,
            aggregate,
        }
    }
}

/// What was evaluated. The fingerprints identify the exact bytes; they are
/// 64-bit FNV-1a, a change detector and not a cryptographic digest. The
/// snapshot's own identity (source, adapter version, counts, `deduped`) is the
/// semantic half and comes from its report block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
// Paths are recorded verbatim, as the caller passed them, and so differ by OS
// separator. That is chosen: determinism here means identical inputs on the
// same machine give an identical document, and normalising would misreport them.
pub struct Inputs {
    pub snapshot_path: String,
    pub snapshot_fingerprint: String,
    pub labels_path: String,
    pub labels_fingerprint: String,
    pub snapshot_source_name: String,
    pub snapshot_adapter_version: String,
    pub snapshot_nodes: u64,
    pub snapshot_edges: u64,
    pub snapshot_deduped: bool,
}

impl Inputs {
    pub fn describe(
        snapshot_path: &str,
        snapshot_bytes: &[u8],
        labels_path: &str,
        labels_bytes: &[u8],
        g: &Graph,
    ) -> Self {
        Self::new(
            snapshot_path,
            fingerprint(snapshot_bytes),
            labels_path,
            fingerprint(labels_bytes),
            g,
        )
    }

    /// The same record from fingerprints computed elsewhere, so a caller can
    /// stream a large file through [`fingerprint_file`] instead of holding it.
    pub fn new(
        snapshot_path: &str,
        snapshot_fingerprint: String,
        labels_path: &str,
        labels_fingerprint: String,
        g: &Graph,
    ) -> Self {
        let r = g.report();
        let c = g.counts();
        Inputs {
            snapshot_path: snapshot_path.to_string(),
            snapshot_fingerprint,
            labels_path: labels_path.to_string(),
            labels_fingerprint,
            snapshot_source_name: r.source_name.clone(),
            snapshot_adapter_version: r.adapter_version.clone(),
            snapshot_nodes: c.nodes,
            snapshot_edges: c.edges,
            snapshot_deduped: r.deduped,
        }
    }
}

/// 64-bit FNV-1a over raw bytes, exactly as read from disk: no decoding, no
/// newline normalisation. Start from the offset basis `0xcbf29ce484222325`; for
/// each byte, XOR it into the state, then multiply (wrapping) by the prime
/// `0x100000001b3`. Written out here because `std`'s `DefaultHasher` is not
/// stable across Rust releases, and this project adds no hashing dependency.
/// The state is incremental, so feeding a file in chunks gives the same value
/// as feeding it whole.
#[derive(Debug, Clone, Copy)]
pub struct Fnv1a(u64);

impl Fnv1a {
    pub fn new() -> Self {
        Fnv1a(0xcbf2_9ce4_8422_2325)
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= u64::from(*b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    pub fn finish(self) -> u64 {
        self.0
    }
}

impl Default for Fnv1a {
    fn default() -> Self {
        Self::new()
    }
}

pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = Fnv1a::new();
    h.update(bytes);
    h.finish()
}

fn format_fingerprint(h: u64) -> String {
    format!("fnv1a64:{h:016x}")
}

/// `fnv1a64:` followed by the 16 lowercase hex digits.
pub fn fingerprint(bytes: &[u8]) -> String {
    format_fingerprint(fnv1a64(bytes))
}

/// The read buffer for streaming fingerprints: 64 KiB, so a snapshot of any
/// size costs this much and no more.
pub const FINGERPRINT_CHUNK: usize = 64 * 1024;

/// The fingerprint of everything a reader yields, read in
/// [`FINGERPRINT_CHUNK`]-sized pieces. Equal to [`fingerprint`] of the whole.
pub fn fingerprint_reader<R: std::io::Read>(mut r: R) -> std::io::Result<String> {
    let mut h = Fnv1a::new();
    let mut buf = vec![0u8; FINGERPRINT_CHUNK];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(format_fingerprint(h.finish()))
}

/// Stream a file through [`fingerprint_reader`] without holding it in memory.
pub fn fingerprint_file(path: &std::path::Path) -> std::io::Result<String> {
    fingerprint_reader(std::fs::File::open(path)?)
}

/// The document states what it measures, how it measured it, and what it
/// refuses to. A fixed shape of two strings, one flag and one sentence: the
/// flag is `false`, and the sole free-text field explains why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Methodology {
    pub metric: String,
    pub precision_reported: bool,
    /// The budget every anchor closure ran under.
    ///
    /// Constant by construction — `score`'s `reach` always takes
    /// `Budgets::unlimited()`, and nothing can ask it for anything else —
    /// so it is stated once here rather than repeated on every anchor. A
    /// budgeted anchor would truncate the closure and silently depress
    /// recall. That it cannot happen was previously true but unreadable from
    /// the document; now the document says it.
    pub budgets: String,
    pub note: String,
}

/// One sentence, on one line: a string continuation here once collapsed into a
/// run of spaces, and this is the only place a reader of the document alone
/// learns why precision is refused. A test pins its shape.
const NOTE: &str = "No precision is reported: the labels name only the entities the ground truth records, so an entity that is returned but not labelled is unlabelled rather than wrong, and there is no denominator for false positives.";

impl Methodology {
    pub fn recall() -> Self {
        Methodology {
            metric: "labelled-entity recall".into(),
            precision_reported: false,
            budgets: "unlimited".into(),
            note: NOTE.into(),
        }
    }
}

/// Sums over evaluated scenarios only. The three unscored states — an anchor
/// that failed, a scenario declared outside the dataset's coverage, and one
/// whose declaration a resolving anchor contradicted — were never scored and
/// contribute nothing, so unscored labels cannot depress recall. `scenarios`
/// stays the count of every scenario in the file, so the denominator a reader
/// sees never shrinks.
/// `present_resolved` is the recall denominator; `present_total` and
/// `present_unresolved` (well-formed, matched nothing) sit beside it so label quality stays visible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Aggregate {
    pub scenarios: u64,
    pub scenarios_evaluated: u64,
    pub scenarios_anchor_failed: u64,
    /// Declared outside the dataset's coverage and confirmed so. In no other
    /// denominator here, and deliberately not merged into
    /// `scenarios_anchor_failed`: a dataset that omits a scenario and a label
    /// file that names an unresolvable anchor are different findings.
    pub scenarios_not_covered: u64,
    /// Declared outside the dataset's coverage, yet an anchor resolved: a
    /// label-file defect.
    pub scenarios_coverage_contradicted: u64,
    pub present_total: u64,
    pub present_resolved: u64,
    pub present_unresolved: u64,
    pub present_found: u64,
    pub absent_total: u64,
    pub absent_confirmed: u64,
    /// Expected absent, yet present in the closure: a retrieval finding.
    pub false_presences: u64,
    /// Selectors that could not be parsed, present or absent: label-file
    /// defects, kept apart from `false_presences` and from `present_unresolved`.
    pub malformed: u64,
    pub result_size_total: u64,
}

impl Aggregate {
    pub fn fold(scenarios: &[ScenarioScore]) -> Self {
        let mut a = Aggregate {
            scenarios: scenarios.len() as u64,
            ..Aggregate::default()
        };
        for s in scenarios {
            match &s.outcome {
                ScoreOutcome::Evaluated(c) => {
                    a.scenarios_evaluated += 1;
                    a.present_total += c.present_total;
                    a.present_resolved += c.present_resolved;
                    a.present_found += c.present_found;
                    a.absent_total += c.absent_total;
                    a.absent_confirmed += c.absent_confirmed;
                    // Counted from the lists they describe, never by
                    // subtraction, so a figure cannot disagree with its list.
                    a.present_unresolved += c.present_unresolved_selectors.len() as u64;
                    a.false_presences += c.false_presences.len() as u64;
                    a.malformed += c.malformed.len() as u64;
                    a.result_size_total += c.result_size;
                }
                ScoreOutcome::AnchorFailed { .. } => a.scenarios_anchor_failed += 1,
                // Both coverage states are scored by nothing, so neither
                // touches any other field here.
                ScoreOutcome::NotCovered { .. } => a.scenarios_not_covered += 1,
                ScoreOutcome::CoverageContradicted { .. } => a.scenarios_coverage_contradicted += 1,
            }
        }
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::AnchorKind;
    use crate::score::{AnchorRecord, Counts, LabelRef, ScenarioScore, ScoreOutcome};

    /// One anchor, no targets. These cases exercise the aggregate, which
    /// reads the outcome and never the anchors.
    fn anchors(selector: &str) -> Vec<AnchorRecord> {
        vec![AnchorRecord {
            kind: AnchorKind::Why,
            selector: selector.into(),
            host: None,
            targets: vec![],
        }]
    }

    fn label(selector: &str) -> LabelRef {
        LabelRef {
            selector: selector.into(),
            host: None,
        }
    }

    fn evaluated(id: &str, c: Counts) -> ScenarioScore {
        ScenarioScore {
            id: id.into(),
            anchors: anchors("path:/tmp/x"),
            outcome: ScoreOutcome::Evaluated(c),
        }
    }

    fn sample_evaluation() -> Evaluation {
        let g = aetia_fixtures::wget_drop();
        let inputs = Inputs::describe("snap.aetia", b"snapshot bytes", "labels.json", b"{}", &g);
        let scenarios = vec![
            evaluated(
                "a",
                Counts {
                    result_size: 7,
                    present_total: 5,
                    present_resolved: 4,
                    present_found: 3,
                    absent_total: 3,
                    absent_confirmed: 1,
                    present_unresolved_selectors: vec![label("pid:1")],
                    false_presences: vec![label("path:/a")],
                    malformed: vec![label("pid:x")],
                    ..Counts::default()
                },
            ),
            ScenarioScore {
                id: "b".into(),
                anchors: anchors("path:/nope"),
                outcome: ScoreOutcome::AnchorFailed {
                    error: "anchor matches no node".into(),
                },
            },
        ];
        Evaluation::new(inputs, scenarios)
    }

    #[test]
    fn the_document_names_its_metric_and_reports_no_precision() {
        let e = sample_evaluation();
        let v = serde_json::to_value(&e).expect("serialize");
        assert_eq!(v["schema_version"], SCHEMA_VERSION);
        assert_eq!(v["methodology"]["metric"], "labelled-entity recall");
        assert_eq!(v["methodology"]["precision_reported"], false);
        // The word may appear only in the methodology block, where the flag
        // and the note refuse it. Everywhere else, under any key or value, it
        // is a precision figure in waiting.
        let mut rest = v.clone();
        let methodology = rest.as_object_mut().unwrap().remove("methodology").unwrap();
        let text = serde_json::to_string(&rest).expect("string");
        assert!(
            !text.to_lowercase().contains("precision"),
            "no precision figure may be emitted: {text}"
        );
        let mut keys: Vec<&str> = methodology
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(keys, ["budgets", "metric", "note", "precision_reported"]);
        // Both spellings, because the caption design.md forbids is the
        // hyphenated one and a guard on the spaced form alone can never fire.
        let text = serde_json::to_string(&v).expect("string").to_lowercase();
        for forbidden in ["attack reconstruction", "attack-reconstruction"] {
            assert!(
                !text.contains(forbidden),
                "the document must not claim reconstruction completeness: {forbidden:?}"
            );
        }
    }

    #[test]
    fn the_document_carries_both_fingerprints_and_the_snapshot_identity() {
        let v = serde_json::to_value(sample_evaluation()).expect("serialize");
        for k in [
            "snapshot_path",
            "snapshot_fingerprint",
            "labels_path",
            "labels_fingerprint",
            "snapshot_source_name",
            "snapshot_adapter_version",
            "snapshot_nodes",
            "snapshot_edges",
            "snapshot_deduped",
        ] {
            assert!(!v["inputs"][k].is_null(), "inputs.{k} must be present");
        }
    }

    #[test]
    fn the_document_is_free_of_floats() {
        let v = serde_json::to_value(sample_evaluation()).expect("serialize");
        assert!(
            !aetia_bench::results::contains_float(&v),
            "no float may appear: {v}"
        );
    }

    #[test]
    fn the_same_inputs_serialize_identically_twice() {
        let a = serde_json::to_string_pretty(&sample_evaluation()).expect("a");
        let b = serde_json::to_string_pretty(&sample_evaluation()).expect("b");
        assert_eq!(a, b, "requirement 6: identical inputs, identical document");
    }

    #[test]
    fn an_unevaluated_scenario_contributes_nothing_to_the_aggregate() {
        // The failed scenario is given labels that would move every figure if
        // it were folded in; it carries no counts at all, so it cannot be.
        let e = sample_evaluation();
        let a = &e.aggregate;
        assert_eq!(a.scenarios, 2);
        assert_eq!(a.scenarios_evaluated, 1);
        assert_eq!(a.scenarios_anchor_failed, 1);
        assert_eq!(a.present_total, 5);
        assert_eq!(a.present_resolved, 4, "the recall denominator");
        assert_eq!(a.present_unresolved, 1, "label quality sits beside recall");
        assert_eq!(a.present_found, 3);
        assert_eq!(a.absent_total, 3);
        assert_eq!(a.absent_confirmed, 1);
        assert_eq!(a.false_presences, 1, "a retrieval finding");
        assert_eq!(a.malformed, 1, "a label-file defect, apart");
        assert_eq!(a.result_size_total, 7);
    }

    #[test]
    fn every_scenario_in_the_file_is_in_exactly_one_of_the_four_states() {
        // The identity that stops the scenario denominator from shrinking: a
        // scenario declared outside the dataset's coverage is scored by
        // nothing, and it is still counted. Fails if any state is dropped from
        // the fold, or if two of them are folded into one field.
        let g = aetia_fixtures::wget_drop();
        let scenarios = vec![
            evaluated(
                "3.1",
                Counts {
                    present_total: 1,
                    present_resolved: 1,
                    present_found: 1,
                    ..Counts::default()
                },
            ),
            ScenarioScore {
                id: "3.8".into(),
                anchors: anchors("path:/tmp/grain"),
                outcome: ScoreOutcome::AnchorFailed {
                    error: "anchor matches no node".into(),
                },
            },
            ScenarioScore {
                id: "3.13".into(),
                anchors: anchors("path:/tmp/XIM"),
                outcome: ScoreOutcome::NotCovered {
                    note: "zero occurrences in the published trace".into(),
                },
            },
            ScenarioScore {
                id: "3.14".into(),
                anchors: anchors("path:/tmp/done.so"),
                outcome: ScoreOutcome::CoverageContradicted {
                    note: "declared absent from this dataset".into(),
                    resolved_anchor: "why:path:/tmp/done.so".into(),
                },
            },
        ];
        let a =
            Evaluation::new(Inputs::describe("s", b"", "l", b"", &g), scenarios.clone()).aggregate;
        assert_eq!(a.scenarios, scenarios.len() as u64);
        assert_eq!(
            a.scenarios_evaluated
                + a.scenarios_anchor_failed
                + a.scenarios_not_covered
                + a.scenarios_coverage_contradicted,
            a.scenarios,
            "{a:?}"
        );
        assert_eq!(
            (
                a.scenarios_evaluated,
                a.scenarios_anchor_failed,
                a.scenarios_not_covered,
                a.scenarios_coverage_contradicted
            ),
            (1, 1, 1, 1),
            "one of each, each counted as itself: {a:?}"
        );
        // And only the evaluated scenario carries a figure.
        assert_eq!((a.present_resolved, a.present_found), (1, 1));
    }

    #[test]
    fn a_failed_scenario_is_visible_in_the_document_with_its_error() {
        let v = serde_json::to_value(sample_evaluation()).expect("serialize");
        assert_eq!(v["scenarios"][0]["outcome"]["status"], "evaluated");
        assert_eq!(v["scenarios"][1]["outcome"]["status"], "anchor_failed");
        assert_eq!(
            v["scenarios"][1]["outcome"]["error"],
            "anchor matches no node"
        );
        assert!(v["scenarios"][1]["outcome"]["present_found"].is_null());
    }

    #[test]
    fn fnv1a64_matches_the_published_test_vectors() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
        assert_eq!(fingerprint(b"a"), "fnv1a64:af63dc4c8601ec8c");
    }

    #[test]
    fn a_chunked_read_gives_the_same_fingerprint_as_a_whole_read() {
        // Longer than one chunk and not a multiple of it, so the boundary and
        // the short final read are both exercised.
        let data: Vec<u8> = (0..(FINGERPRINT_CHUNK * 2 + 123))
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        assert_eq!(
            fingerprint_reader(&data[..]).expect("read"),
            fingerprint(&data)
        );
        assert_eq!(
            fingerprint_reader(&b""[..]).expect("read"),
            fingerprint(b"")
        );
    }

    #[test]
    fn the_published_note_is_one_clean_sentence() {
        let note = Methodology::recall().note;
        assert!(!note.contains("  "), "a run of spaces: {note:?}");
        assert!(!note.chars().any(|c| c.is_control()), "{note:?}");
        assert_eq!(note, note.trim());
        assert_eq!(note.matches(". ").count(), 0, "more than one sentence");
        assert!(
            note.ends_with('.') && note.matches('.').count() == 1,
            "{note:?}"
        );
        assert!(note.starts_with("No precision is reported: "), "{note:?}");
        assert!(note.contains("and there is no denominator for false positives"));
    }

    #[test]
    fn the_unresolved_figure_comes_from_the_list_not_from_subtraction() {
        // resolved > total is impossible from score() but constructible: it
        // must neither panic nor wrap.
        let e = Evaluation::new(
            Inputs::describe("s", b"", "l", b"", &aetia_fixtures::wget_drop()),
            vec![evaluated(
                "x",
                Counts {
                    present_total: 1,
                    present_resolved: 2,
                    ..Counts::default()
                },
            )],
        );
        assert_eq!(e.aggregate.present_unresolved, 0);
    }
}
