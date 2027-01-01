use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use aetia_model::{Attribution, Event, Fidelity, FidelityError, Severed, Source, SourceError};

use crate::entity::Identities;
use crate::events::{map_record, other_program, printable, record_id, Mapped};
use crate::reader::{self, OpenError, RecordError};

pub const ADAPTER_VERSION: &str = "sysmon-0.5";

#[derive(Debug, thiserror::Error)]
pub enum SysmonError {
    #[error("{}: {source}", path.display())]
    Open {
        path: PathBuf,
        #[source]
        source: OpenError,
    },
    #[error("{} holds no Sysmon event. Events in it: {records}, from: {programs}", path.display())]
    NotSysmon {
        path: PathBuf,
        records: u64,
        programs: String,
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

/// How much event text a file may yield, as a multiple of its own size.
///
/// Every value of a record Windows wrote takes up its own bytes in the file,
/// and none grows much on the way to text: UTF-16 to UTF-8 by half at most, a
/// GUID from 16 bytes to 38, a FILETIME by about three and a half times. But a
/// record is a template filled with values, and a template may write one value
/// out any number of times, so a crafted file of a megabyte could put a
/// gigabyte into the graph. The parser bounds one chunk, not their sum.
const MAX_EXPANSION: u64 = 8;

/// The bytes of text in a record's `EventData`.
fn text_len(r: &serde_json::Value) -> u64 {
    let data = r.pointer("/Event/EventData").and_then(|d| d.as_object());
    data.into_iter()
        .flat_map(|d| d.values())
        .filter_map(|v| v.as_str())
        .map(|s| s.len() as u64)
        .sum()
}

type Records = Box<dyn Iterator<Item = Result<serde_json::Value, RecordError>>>;

/// The `Source::Events` type. Public because `events()` returns it.
///
/// Walks the inputs in the order given, one record at a time, so memory stays
/// bounded by what one record maps to. What the caller keeps is bounded by the
/// input: see `MAX_EXPANSION`.
pub struct EventIter<'a> {
    paths: std::slice::Iter<'a, PathBuf>,
    current: Option<Records>,
    /// Text the current file may still yield.
    text_left: u64,
    ids: &'a mut Identities,
    outcome: &'a mut Outcome,
    pending: VecDeque<Result<Event, SourceError>>,
}

/// What a pass over the inputs came to.
#[derive(Default)]
struct Outcome {
    mapped: bool,
    damaged: u64,
    first_damage: Option<String>,
}

impl Outcome {
    fn note(&mut self, item: &Result<Event, SourceError>) {
        match item {
            Ok(_) => self.mapped = true,
            // Nothing is wrong with one that is not read.
            Err(SourceError::UnsupportedRecord { .. }) => {}
            Err(e) => {
                self.damaged += 1;
                self.first_damage.get_or_insert_with(|| e.to_string());
            }
        }
    }
}

impl Iterator for EventIter<'_> {
    type Item = Result<Event, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.advance();
        if let Some(item) = &item {
            self.outcome.note(item);
        }
        item
    }
}

impl EventIter<'_> {
    fn advance(&mut self) -> Option<Result<Event, SourceError>> {
        loop {
            if let Some(item) = self.pending.pop_front() {
                return Some(item);
            }
            let Some(records) = self.current.as_mut() else {
                let path = self.paths.next()?;
                let io = |e: String| SourceError::Io(format!("{}: {e}", path.display()));
                match std::fs::metadata(path) {
                    Ok(m) => self.text_left = m.len().saturating_mul(MAX_EXPANSION),
                    Err(e) => return Some(Err(io(e.to_string()))),
                }
                match reader::records(path) {
                    Ok(r) => self.current = Some(Box::new(r)),
                    Err(e) => return Some(Err(io(e.to_string()))),
                }
                continue;
            };
            let Some(rec) = records.next() else {
                self.current = None;
                continue;
            };
            match rec {
                Err(e) => {
                    // The id is the offset. Left out of the reason, records
                    // that failed the same way are counted together.
                    let (offset, reason) = match e {
                        RecordError::Unreadable { record_id, detail } => {
                            (record_id, format!("unreadable: {detail}"))
                        }
                        e @ RecordError::Unlocated { .. } => (0, e.to_string()),
                    };
                    return Some(Err(SourceError::Malformed { offset, reason }));
                }
                Ok(v) => match map_record(&v, self.ids) {
                    // Only this record is refused: a smaller one after it
                    // may still fit in what is left.
                    Mapped::Events(evs) => match self.text_left.checked_sub(text_len(&v)) {
                        Some(left) => {
                            self.text_left = left;
                            self.pending.extend(evs.into_iter().map(Ok));
                        }
                        None => {
                            return Some(Err(SourceError::Malformed {
                                offset: record_id(&v),
                                reason: format!(
                                    "the text of its events would pass {MAX_EXPANSION} times the size of its file, which no log that Windows wrote can reach"
                                ),
                            }))
                        }
                    },
                    Mapped::Unsupported { event_id } => {
                        return Some(Err(SourceError::UnsupportedRecord {
                            kind: format!("sysmon event {event_id}"),
                            touched: Vec::new(),
                        }))
                    }
                    Mapped::Foreign { program } => {
                        return Some(Err(SourceError::UnsupportedRecord {
                            kind: format!(
                                "an event of {}",
                                program.as_deref().unwrap_or(UNPRINTABLE)
                            ),
                            touched: Vec::new(),
                        }))
                    }
                    Mapped::Malformed { reason } => {
                        return Some(Err(SourceError::Malformed {
                            offset: record_id(&v),
                            reason,
                        }))
                    }
                },
            }
        }
    }
}

pub struct SysmonSource {
    paths: Vec<PathBuf>,
    counts: Vec<InputCount>,
    ids: Identities,
    outcome: Outcome,
}

impl SysmonSource {
    /// Opens every path and counts its records. A file that is not an evtx
    /// file is an error here, not an empty input, and so is one whose records
    /// are all of other programs.
    pub fn new(paths: &[PathBuf]) -> Result<Self, SysmonError> {
        let mut counts = Vec::with_capacity(paths.len());
        for path in paths {
            counts.push(count(path)?);
        }
        Ok(SysmonSource {
            paths: paths.to_vec(),
            counts,
            ids: Identities::new(),
            outcome: Outcome::default(),
        })
    }

    /// Per-input counts, in the order the paths were given.
    pub fn input_counts(&self) -> &[InputCount] {
        &self.counts
    }

    /// Why the last pass gave no event, if damage is why: how many records were
    /// damaged, and what was wrong with the first.
    pub fn lost_to_damage(&self) -> Option<(u64, &str)> {
        let first = self.outcome.first_damage.as_deref()?;
        (!self.outcome.mapped).then_some((self.outcome.damaged, first))
    }

    #[cfg(test)]
    fn empty_for_test() -> Self {
        SysmonSource {
            paths: Vec::new(),
            counts: Vec::new(),
            ids: Identities::new(),
            outcome: Outcome::default(),
        }
    }
}

/// Stands for a program's name that cannot be shown.
const UNPRINTABLE: &str = "another program";

/// How many programs a refusal names.
const PROGRAMS_SHOWN: usize = 10;

fn count(path: &Path) -> Result<InputCount, SysmonError> {
    let records = reader::records(path).map_err(|source| SysmonError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    let mut c = InputCount::default();
    let mut foreign = 0;
    let (mut programs, mut more) = (BTreeSet::new(), "");
    for r in records {
        let Ok(r) = r else {
            c.unreadable += 1;
            continue;
        };
        c.records += 1;
        if let Some(program) = other_program(&r) {
            foreign += 1;
            programs.insert(printable(program).unwrap_or_else(|| UNPRINTABLE.to_string()));
            if programs.len() > PROGRAMS_SHOWN {
                programs.pop_last();
                more = " and more";
            }
        }
    }
    if foreign > 0 && foreign == c.records {
        let programs: Vec<String> = programs.into_iter().collect();
        return Err(SysmonError::NotSysmon {
            path: path.to_path_buf(),
            records: c.records,
            programs: programs.join(", ") + more,
        });
    }
    Ok(c)
}

impl Source for SysmonSource {
    type Events<'a> = EventIter<'a>;

    fn name(&self) -> &'static str {
        "sysmon"
    }

    fn events(&mut self) -> Self::Events<'_> {
        // Counters belong to one pass over the inputs. Identities are pure
        // hashes, so starting afresh changes no id, and a second call does
        // not count the same drops twice.
        self.ids = Identities::new();
        self.outcome = Outcome::default();
        EventIter {
            paths: self.paths.iter(),
            current: None,
            text_left: 0,
            ids: &mut self.ids,
            outcome: &mut self.outcome,
            pending: VecDeque::new(),
        }
    }

    /// Every edge here is one record, which names both its ends, except that
    /// Sysmon may not know which process an end is. What started that one, and
    /// what else it did, may be in the log under its real GUID and cannot be
    /// linked.
    fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)> {
        let reason = "a process whose GUID the log does not give";
        self.ids.unidentified().map(move |entity| {
            let side = Attribution {
                entity,
                severed: Severed::Both,
            };
            (side, reason)
        })
    }

    fn fidelity(&self) -> Result<Fidelity, FidelityError> {
        // All three come from the identity state the mapping wrote into, so
        // a drop counted while mapping is the drop declared here. Dropped and
        // assumed are accumulated and carry overflow flags that
        // `checked_from` refuses; the weakly keyed count is a set's `len`.
        let ids = &self.ids;
        Fidelity::checked_from(
            ids.dropped_accounting(),
            ids.assumed_accounting(),
            ids.weakly_keyed_entities(),
        )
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

    fn data_record(id: u64, data: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "Event": {
            "System": { "EventID": id, "TimeCreated_attributes": { "SystemTime": "2026-01-01T00:00:00Z" } },
            "EventData": data
        }})
    }

    /// The test Task 1 could not write: it fails against a literal
    /// `Fidelity::unqualified()`, because the three counts are different
    /// non-zero numbers and each is produced by mapping a real record.
    #[test]
    fn fidelity_reports_what_mapping_counted_and_each_counter_is_its_own() {
        let mut s = SysmonSource::empty_for_test();
        // A port outside u16: one dropped value, and an endpoint keyed
        // without its port, so one weakly keyed entity.
        let _ = crate::map_record(
            &data_record(
                3,
                serde_json::json!({
                    "UtcTime": "2026-01-01 00:00:01.000",
                    "ProcessGuid": "{aaaaaaaa-0000-0000-0000-000000000001}",
                    "Initiated": true,
                    "DestinationIp": "10.0.0.9",
                    "DestinationPort": 70000
                }),
            ),
            &mut s.ids,
        );
        // Two more portless addresses: three distinct weakly keyed entities,
        // so `weakly_keyed_entities` is neither of the other two counts.
        for (sec, ip) in [("02", "10.0.0.10"), ("03", "10.0.0.11")] {
            let _ = crate::map_record(
                &data_record(
                    3,
                    serde_json::json!({
                        "UtcTime": format!("2026-01-01 00:00:{sec}.000"),
                        "ProcessGuid": "{aaaaaaaa-0000-0000-0000-000000000001}",
                        "Initiated": true,
                        "DestinationIp": ip
                    }),
                ),
                &mut s.ids,
            );
        }
        // An unparseable UtcTime: a second dropped value, and one assumed
        // record because SystemTime stood in.
        let _ = crate::map_record(
            &data_record(
                1,
                serde_json::json!({
                    "UtcTime": "garbage",
                    "ProcessGuid": "{aaaaaaaa-0000-0000-0000-000000000001}",
                    "ParentProcessGuid": "{aaaaaaaa-0000-0000-0000-000000000002}",
                    "Image": "C:\\a.exe",
                    "User": "CORP\\a"
                }),
            ),
            &mut s.ids,
        );
        let f = s.fidelity().expect("in range");
        assert_eq!(f.values_dropped, 2);
        assert_eq!(f.assumed_records, 1);
        assert_eq!(f.weakly_keyed_entities, 3);
    }

    #[test]
    fn a_second_pass_does_not_inherit_the_first_passes_counts() {
        let d = std::env::temp_dir().join(format!("aetia-sysmon-src-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("empty-again.evtx");
        crate::write_empty_evtx(&p).unwrap();
        let mut s = SysmonSource::new(&[p]).expect("opens");
        s.ids.note_dropped();
        assert_eq!(s.events().count(), 0);
        assert_eq!(s.fidelity().unwrap().values_dropped, 0);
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
