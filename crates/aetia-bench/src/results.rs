use serde::{Deserialize, Serialize};

/// The results document. The two tiers are separated STRUCTURALLY, which is
/// what lets the baseline comparator diff `deterministic` wholesale instead of
/// holding a list of fields to check. A new deterministic metric is therefore
/// gated the moment it is added, and a machine-dependent one never is, with no
/// list that can drift out of step with the code.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Results {
    pub schema_version: u32,
    pub config: Config,
    pub deterministic: Deterministic,
    pub measured: Measured,
}

pub const SCHEMA_VERSION: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// What was measured. Tagged, because the parameters of a generated trace
    /// and the identity of a file on disk are different facts and only one of
    /// them applies to any run.
    pub workload: Workload,
    pub iterations: u32,
    pub quick: bool,
    /// Whether the measured build collapsed exact-duplicate edges. Always
    /// false: the benchmark measures the pre-collapse path, while `aetia
    /// build` collapses by default. Stated so a reader of this document never
    /// has to infer which workload produced the figures -- after the default
    /// changed, those are different workloads. It is false for a real input
    /// too, so a real-trace figure is a pre-collapse figure and not what a
    /// default build of the same trace costs.
    pub deduped: bool,
}

/// What the run measured.
///
/// `scale` and `seed` describe a generated trace and nothing else. Left as
/// plain fields on a run that read a file, they would sit at zero and read as
/// a measurement of an empty workload, so the two cases are separate variants
/// and a reader cannot mistake one for the other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Workload {
    /// The generated trace. `scale` is the event count; entity counts derive
    /// from it at fixed ratios, so the graph's shape is constant as scale
    /// grows and figures at different scales stay comparable.
    Synthetic { scale: u64, seed: u64 },
    /// Telemetry already on disk, measured as it is.
    ///
    /// The inputs are the identity of what was read. They are not
    /// fingerprinted: `fingerprint_file` lives in `aetia-eval`, which already
    /// depends on this crate, so depending back would invert it — and the
    /// manifest is the same identity `aetia build` records in the snapshot.
    File { inputs: Vec<InputMeasured> },
}

/// One input a run read, named as it was passed and with the records it
/// yielded.
///
/// `aetia_model::InputRecord` is the same pair and is deliberately not reused:
/// `aetia-model` carries no serde derives, holding data contracts only, and
/// adding them there to serialize a benchmark document would be the wrong
/// direction for that crate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputMeasured {
    pub name: String,
    pub records: u64,
}

/// Is there a float anywhere in this tree? Recurses through arrays and object
/// values, so a float inside a map is caught, not only a top-level field.
///
/// Public because the unit guard further down cannot see the document the
/// binary actually writes. A field typed `Option<f64>` satisfies the
/// exhaustive literal with `None`, serializes as `null`, and passes that guard
/// while shipping a float the moment production populates it — demonstrated,
/// with a green workspace suite and `33.66` sitting in the gated tier. So the
/// gated tier is also walked at the integration boundary, against the real
/// file.
pub fn contains_float(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Number(n) => n.is_f64(),
        serde_json::Value::Array(a) => a.iter().any(contains_float),
        serde_json::Value::Object(o) => o.values().any(contains_float),
        _ => false,
    }
}

/// Functions of content and read order, both fixed by the seed. Asserted
/// exactly against a committed baseline.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Deterministic {
    pub nodes: u64,
    pub edges: u64,
    pub nodes_by_kind: std::collections::BTreeMap<String, u64>,
    pub edges_by_kind: std::collections::BTreeMap<String, u64>,
    pub degree_p50: u64,
    pub degree_p99: u64,
    pub duplicate_edge_ratio_millionths: u64,
    pub section_bytes: std::collections::BTreeMap<u16, u64>,
    pub report: std::collections::BTreeMap<String, u64>,
    pub query_frontier_pops: std::collections::BTreeMap<String, u64>,
    pub query_edges_examined: std::collections::BTreeMap<String, u64>,
    pub query_nodes_in_result: std::collections::BTreeMap<String, u64>,
}

/// Machine-dependent. Recorded, never gating.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Measured {
    pub stage_us: std::collections::BTreeMap<String, u64>,
    pub events_per_sec: Option<f64>,
    pub mb_per_sec: Option<f64>,
    pub query_p50_us: std::collections::BTreeMap<String, u64>,
    pub query_p95_us: std::collections::BTreeMap<String, u64>,
    pub query_p99_us: std::collections::BTreeMap<String, u64>,
    pub peak_rss_bytes: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_tiers_round_trip_and_stay_separate() {
        let r = Results {
            schema_version: SCHEMA_VERSION,
            config: Config {
                workload: Workload::Synthetic { scale: 10, seed: 1 },
                iterations: 2,
                quick: true,
                deduped: false,
            },
            deterministic: Deterministic {
                nodes: 3,
                edges: 4,
                ..Default::default()
            },
            measured: Measured {
                events_per_sec: Some(1.5),
                ..Default::default()
            },
        };
        let json = serde_json::to_string(&r).expect("serialize");
        let back: Results = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.deterministic, r.deterministic);
        assert_eq!(back.schema_version, SCHEMA_VERSION);

        // The tiers are separate subtrees, which is what makes the wholesale
        // comparison in `baseline` possible.
        let v: serde_json::Value = serde_json::from_str(&json).expect("value");
        assert!(v["deterministic"]["nodes"].is_u64());
        assert!(v["measured"]["events_per_sec"].is_f64());
    }

    /// The document says which configuration it measured, so a reader does not
    /// infer it from the binary's defaults. It is `false` by design: the
    /// benchmark measures the pre-collapse path while the CLI's default
    /// collapses, and that divergence is deliberate.
    #[test]
    fn the_document_names_the_configuration_it_measured() {
        let r = Results {
            schema_version: SCHEMA_VERSION,
            config: Config {
                workload: Workload::Synthetic { scale: 10, seed: 1 },
                iterations: 2,
                quick: true,
                deduped: false,
            },
            deterministic: Deterministic::default(),
            measured: Measured::default(),
        };
        let v = serde_json::to_value(&r).expect("serialize");
        assert_eq!(v["schema_version"], 3);
        assert!(
            v["config"]["deduped"].is_boolean(),
            "the configuration must be stated, not implied: {v}"
        );
        assert_eq!(
            v["config"]["deduped"], false,
            "the benchmark measures the plain path"
        );
    }

    /// The struct literal below is exhaustive ON PURPOSE, with no
    /// `..Default::default()`: it is the compile-time half of this guard, so a
    /// new `Deterministic` field cannot be added without being populated here.
    /// Do not simplify it to spread syntax.
    /// The gated tier must be integers only. Every field is populated, with
    /// at least one entry per map, so the walk has something to inspect: the
    /// default has empty maps and would prove nothing.
    #[test]
    fn the_gated_tier_holds_no_float() {
        let m = |k: &str| std::collections::BTreeMap::from([(k.to_string(), 7u64)]);
        let d = Deterministic {
            nodes: 1,
            edges: 2,
            nodes_by_kind: m("a"),
            edges_by_kind: m("b"),
            degree_p50: 3,
            degree_p99: 4,
            duplicate_edge_ratio_millionths: 5,
            section_bytes: std::collections::BTreeMap::from([(1u16, 8u64)]),
            report: m("c"),
            query_frontier_pops: m("d"),
            query_edges_examined: m("e"),
            query_nodes_in_result: m("f"),
        };
        let v = serde_json::to_value(&d).expect("value");
        assert!(!contains_float(&v), "a float entered the gated tier: {v}");
        assert!(
            contains_float(&serde_json::json!({"x": {"y": 1.5}})),
            "the walker must be able to see a float"
        );
    }

    #[test]
    fn a_missing_rss_measurement_serialises_as_null_not_zero() {
        let m = Measured {
            peak_rss_bytes: None,
            ..Default::default()
        };
        let v = serde_json::to_value(m).expect("value");
        for key in ["peak_rss_bytes", "events_per_sec", "mb_per_sec"] {
            // Indexing a missing key also yields Null, so presence is checked
            // separately: a rename must fail this test.
            let o = v.as_object().expect("object");
            assert!(o.contains_key(key), "{key} must be present");
            assert!(o[key].is_null(), "{key} must be null when unmeasured");
        }
    }
}
