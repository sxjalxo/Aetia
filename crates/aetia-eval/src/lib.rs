//! Labelled-entity recall against ground truth.

pub mod labels;

pub use labels::{
    load, Anchor, AnchorKind, Dataset, Entity, Labels, LoadError, Outcome, Role, Scenario,
    LABEL_SCHEMA_VERSION,
};
