//! Labelled-entity recall against ground truth.

pub mod labels;
pub mod report;
pub mod score;

pub use labels::{
    load, Anchor, AnchorKind, Coverage, Dataset, Entity, Labels, LoadError, Outcome, Role,
    Scenario, LABEL_SCHEMA_VERSION,
};
pub use report::{fingerprint_file, Aggregate, Evaluation, Inputs, Methodology, SCHEMA_VERSION};
pub use score::{
    resolve_selector, score, AnchorRecord, AnchorTarget, Counts, LabelRef, ScenarioScore,
    ScoreOutcome, SelectorError,
};
