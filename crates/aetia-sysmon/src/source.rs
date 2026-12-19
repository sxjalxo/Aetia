use std::path::{Path, PathBuf};

use aetia_model::{Event, Fidelity, FidelityError, Source, SourceError};

use crate::reader::{self, OpenError};

pub const ADAPTER_VERSION: &str = "sysmon-0.1";

#[derive(Debug, thiserror::Error)]
pub enum SysmonError {
    #[error("{}: {source}", path.display())]
    Open {
        path: PathBuf,
        #[source]
        source: OpenError,
    },
}

/// What one input file held, counted by reading every record once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputCount {
    /// Records the parser turned into JSON.
    pub records: u64,
    /// Records or chunks it could not. Each one is a hole in the evidence.
    pub unreadable: u64,
}

/// The `Source::Events` type. Public because `events()` returns it; empty
/// until event mapping lands.
pub type EventIter = std::iter::Empty<Result<Event, SourceError>>;

pub struct SysmonSource {
    counts: Vec<InputCount>,
}

impl SysmonSource {
    /// Opens every path and counts its records. A file that is not an evtx
    /// file is an error here, not an empty input.
    pub fn new(paths: &[PathBuf]) -> Result<Self, SysmonError> {
        let mut counts = Vec::with_capacity(paths.len());
        for path in paths {
            counts.push(count(path)?);
        }
        Ok(SysmonSource { counts })
    }

    /// Per-input counts, in the order the paths were given.
    pub fn input_counts(&self) -> &[InputCount] {
        &self.counts
    }

    #[cfg(test)]
    fn empty_for_test() -> Self {
        SysmonSource { counts: Vec::new() }
    }
}

fn count(path: &Path) -> Result<InputCount, SysmonError> {
    let records = reader::records(path).map_err(|source| SysmonError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    let mut c = InputCount::default();
    for r in records {
        match r {
            Ok(_) => c.records += 1,
            Err(_) => c.unreadable += 1,
        }
    }
    Ok(c)
}

impl Source for SysmonSource {
    type Events<'a> = EventIter;

    fn name(&self) -> &'static str {
        "sysmon"
    }

    fn events(&mut self) -> Self::Events<'_> {
        std::iter::empty()
    }

    fn fidelity(&self) -> Result<Fidelity, FidelityError> {
        // No event is mapped yet, so there is nothing that could have been
        // dropped, assumed or weakly keyed: three zeros is the established
        // answer, not an inherited one. Event mapping replaces this with
        // counters derived from state.
        Ok(Fidelity::unqualified())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_with_nothing_to_qualify_declares_three_zeros_rather_than_inheriting_them() {
        let s = SysmonSource::empty_for_test();
        let f = s.fidelity().expect("fidelity must be declarable");
        assert_eq!(f.values_dropped, 0);
        assert_eq!(f.assumed_records, 0);
        assert_eq!(f.weakly_keyed_entities, 0);
    }

    #[test]
    fn an_input_that_is_not_evtx_fails_to_open_and_names_the_path() {
        let d = std::env::temp_dir().join(format!("aetia-sysmon-src-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("bad.evtx");
        std::fs::write(&p, b"nope").unwrap();
        let e = SysmonSource::new(std::slice::from_ref(&p))
            .err()
            .expect("must fail");
        assert!(format!("{e}").contains("bad.evtx"), "{e}");
    }

    #[test]
    fn an_empty_evtx_counts_zero_records_and_zero_unreadable() {
        let d = std::env::temp_dir().join(format!("aetia-sysmon-src-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("empty.evtx");
        crate::write_empty_evtx(&p).unwrap();
        let mut s = SysmonSource::new(&[p]).expect("opens");
        assert_eq!(s.input_counts(), &[InputCount::default()]);
        assert_eq!(s.events().count(), 0);
    }

    #[test]
    fn a_damaged_record_is_counted_as_unreadable_not_read_as_empty() {
        let d = std::env::temp_dir().join(format!("aetia-sysmon-src-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("damaged.evtx");
        crate::write_damaged_evtx(&p).unwrap();
        let s = SysmonSource::new(&[p]).expect("the file header is fine");
        let c = s.input_counts()[0];
        assert_eq!(c.records, 0);
        assert_eq!(c.unreadable, 2, "the damage must be counted, got {c:?}");
    }
}
