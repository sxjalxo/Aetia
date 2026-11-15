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

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub scale: u64,
    pub seed: u64,
    pub iterations: u32,
    pub quick: bool,
}

/// Functions of content and read order, both fixed by the seed. Asserted
/// exactly against a committed baseline.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Deterministic {
    pub nodes: u64,
    pub edges: u64,
    pub nodes_by_kind: std::collections::BTreeMap<String, u64>,
    pub edges_by_kind: std::collections::BTreeMap<String, u64>,
    pub degree_p50: u32,
    pub degree_p99: u32,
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
    pub stage_ms: std::collections::BTreeMap<String, u64>,
    pub events_per_sec: f64,
    pub mb_per_sec: f64,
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
                scale: 10,
                seed: 1,
                iterations: 2,
                quick: true,
            },
            deterministic: Deterministic {
                nodes: 3,
                edges: 4,
                ..Default::default()
            },
            measured: Measured {
                events_per_sec: 1.5,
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
        assert!(
            v["deterministic"]["events_per_sec"].is_null(),
            "a machine-dependent figure must never appear in the gated tier"
        );
    }

    #[test]
    fn a_missing_rss_measurement_serialises_as_null_not_zero() {
        let m = Measured {
            peak_rss_bytes: None,
            ..Default::default()
        };
        let v = serde_json::to_value(m).expect("value");
        assert!(v["peak_rss_bytes"].is_null());
    }
}
