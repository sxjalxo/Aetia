//! The `Source` implementation: drives the grouper and the mapper, and
//! accounts for every group it could not turn into events.
//!
//! Conservation is the property this module exists for. Every group lands in
//! exactly one of mapped, gap or unsupported, and every input line is either
//! unparseable or inside a group.

use crate::group::{Group, Grouper, Push};
use crate::identity::Identities;
use crate::map::{map_group, Mapped};
use aetia_model::{Event, Source, SourceError, Timestamp};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

pub const ADAPTER_VERSION: &str = "auditd-0.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditdCounts {
    pub lines: u64,
    pub unparseable_lines: u64,
    pub groups: u64,
    pub mapped_groups: u64,
    pub gap_groups: u64,
    pub unsupported_groups: u64,
    pub reopened_serials: u64,
    pub path_only_files: u64,
    pub pid_generations: u64,
    /// Timestamp of the first and last group in FILE order, not the minimum
    /// and maximum. A capture spans rotated files that must be concatenated
    /// oldest-first; reversed, these run backwards, which a time-respecting
    /// traversal absorbs silently instead of erroring. Reporting the range is
    /// how a human notices.
    pub first_ts: Option<Timestamp>,
    pub last_ts: Option<Timestamp>,
}

#[derive(Default)]
struct State {
    grouper: Grouper,
    ids: Identities,
    lines: u64,
    /// Lines that belong to a completed group, so the line-level conservation
    /// `lines == unparseable + grouped` is checkable.
    grouped_lines: u64,
    groups: u64,
    mapped: u64,
    gaps: u64,
    unsupported: u64,
    first_ts: Option<Timestamp>,
    last_ts: Option<Timestamp>,
    reasons: BTreeMap<String, u64>,
}

pub struct AuditdSource {
    // ponytail: the whole file is read into memory. The measured capture was
    // 29 MB, which is fine; a multi-gigabyte log would need a streaming
    // reader, which nothing needs yet.
    text: String,
    state: State,
}

impl std::fmt::Debug for AuditdSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditdSource")
            .field("bytes", &self.text.len())
            .finish()
    }
}

impl AuditdSource {
    pub fn open(path: &Path) -> Result<Self, SourceError> {
        let text = std::fs::read_to_string(path).map_err(|e| SourceError::Io(e.to_string()))?;
        Ok(Self {
            text,
            state: State::default(),
        })
    }

    /// Valid once `events()` has been drained; before that, everything is zero.
    pub fn counts(&self) -> AuditdCounts {
        let s = &self.state;
        AuditdCounts {
            lines: s.lines,
            unparseable_lines: s.grouper.unparseable_lines(),
            groups: s.groups,
            mapped_groups: s.mapped,
            gap_groups: s.gaps,
            unsupported_groups: s.unsupported,
            reopened_serials: s.grouper.reopened_groups(),
            path_only_files: s.ids.path_only_files(),
            pid_generations: s.ids.pid_generations(),
            first_ts: s.first_ts,
            last_ts: s.last_ts,
        }
    }

    /// Drop reasons and how many groups each accounts for.
    pub fn reasons(&self) -> &BTreeMap<String, u64> {
        &self.state.reasons
    }
}

pub struct AuditdEvents<'a> {
    lines: std::str::Lines<'a>,
    state: &'a mut State,
    pending: VecDeque<Result<Event, SourceError>>,
    finished: bool,
}

impl AuditdEvents<'_> {
    fn handle(&mut self, g: Group) {
        let st = &mut *self.state;
        st.groups += 1;
        st.grouped_lines += g.records.len() as u64;
        let ts = Timestamp(g.ts_secs * 1000 + i64::from(g.ts_millis));
        if st.first_ts.is_none() {
            st.first_ts = Some(ts);
        }
        st.last_ts = Some(ts);
        // Both drop classes travel as `UnsupportedRecord`: it is the only
        // variant carrying attributions. A gap has none by type, so its
        // `touched` is empty and it marks nothing severed.
        let (reason, touched) = match map_group(&g, &mut st.ids) {
            Mapped::Events(v) => {
                st.mapped += 1;
                self.pending.extend(v.into_iter().map(Ok));
                return;
            }
            Mapped::Gap { reason } => {
                st.gaps += 1;
                (reason, Vec::new())
            }
            Mapped::Unsupported { reason, touched } => {
                st.unsupported += 1;
                (reason, touched)
            }
        };
        *st.reasons.entry(reason.clone()).or_insert(0) += 1;
        self.pending.push_back(Err(SourceError::UnsupportedRecord {
            kind: reason,
            touched,
        }));
    }
}

impl Iterator for AuditdEvents<'_> {
    type Item = Result<Event, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(item) = self.pending.pop_front() {
                return Some(item);
            }
            if self.finished {
                return None;
            }
            match self.lines.next() {
                Some(line) => {
                    self.state.lines += 1;
                    if let Push::Completed(g) = self.state.grouper.push(line) {
                        self.handle(g);
                    }
                }
                None => {
                    self.finished = true;
                    if let Some(g) = self.state.grouper.finish() {
                        self.handle(g);
                    }
                }
            }
        }
    }
}

impl Source for AuditdSource {
    type Events<'a> = AuditdEvents<'a>;

    fn name(&self) -> &'static str {
        "auditd"
    }

    fn events(&mut self) -> Self::Events<'_> {
        // A fresh pass starts from fresh state, so counts never double.
        self.state = State::default();
        AuditdEvents {
            lines: self.text.lines(),
            state: &mut self.state,
            pending: VecDeque::new(),
            finished: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(name: &str, body: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join("aetia-auditd-src");
        std::fs::create_dir_all(&d).expect("dir");
        let p = d.join(name);
        std::fs::write(&p, body).expect("write");
        p
    }

    const TRACE: &str = "\
type=SYSCALL msg=audit(10.100:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"
type=PATH msg=audit(10.100:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL
type=SYSCALL msg=audit(11.0:2): syscall=257 success=yes a2=1 pid=10 ppid=1
type=PATH msg=audit(11.0:2): item=0 name=\"/tmp/out\" inode=9 dev=08:01 nametype=NORMAL
type=SYSCALL msg=audit(12.0:3): syscall=257 success=no a2=0 pid=10 ppid=1
not an audit line at all
type=SYSCALL msg=audit(13.0:4): syscall=44 success=yes pid=10 ppid=1
";

    #[test]
    fn the_adapter_reads_every_event_it_can_and_counts_the_rest() {
        let p = write("trace.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        assert_eq!(s.name(), "auditd");
        let mut ok = 0;
        let mut unsupported = 0;
        for ev in s.events() {
            match ev {
                Ok(_) => ok += 1,
                Err(SourceError::UnsupportedRecord { .. }) => unsupported += 1,
                Err(e) => panic!("unexpected: {e}"),
            }
        }
        assert_eq!(ok, 2, "the exec and the write");
        assert_eq!(unsupported, 2, "the failed open and the unmapped sendto");
        let c = s.counts();
        assert_eq!(c.lines, 7);
        assert_eq!(c.unparseable_lines, 1);
        assert_eq!(c.groups, 4);
        assert_eq!(c.mapped_groups, 2);
        assert_eq!(c.gap_groups, 1);
        assert_eq!(c.unsupported_groups, 1);
    }

    /// Conservation: every group is in exactly one bucket, and every line is
    /// either unparseable or inside a group.
    #[test]
    fn every_group_lands_in_exactly_one_bucket() {
        let p = write("conserve.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(
            c.mapped_groups + c.gap_groups + c.unsupported_groups,
            c.groups,
            "a group counted twice or not at all"
        );
        assert_eq!(
            (c.mapped_groups, c.gap_groups, c.unsupported_groups),
            (2, 1, 1)
        );
    }

    /// Reversed concatenation makes timestamps run backwards, which a
    /// time-respecting traversal absorbs silently. Reporting the range is how
    /// a human notices.
    #[test]
    fn every_line_is_unparseable_or_inside_a_group() {
        let p = write("lines.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(s.state.grouped_lines, 6);
        assert_eq!(c.lines, c.unparseable_lines + s.state.grouped_lines);
    }

    #[test]
    fn a_gap_marks_nothing_severed() {
        let p = write("touched.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        let touched: Vec<_> = s
            .events()
            .filter_map(|e| match e {
                Err(SourceError::UnsupportedRecord { touched, .. }) => Some(touched.len()),
                _ => None,
            })
            .collect();
        // Failed open is a gap (no attribution); sendto is unsupported.
        assert_eq!(touched[0], 0, "the gap lost no edge");
    }

    #[test]
    fn a_second_pass_does_not_double_the_counts() {
        let p = write("twice.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        for _ in s.events() {}
        assert_eq!(s.counts().groups, 4);
        assert_eq!(s.counts().lines, 7);
    }

    #[test]
    fn the_timestamp_range_is_reported() {
        let p = write("range.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.first_ts.map(|t| t.0), Some(10_100));
        assert_eq!(c.last_ts.map(|t| t.0), Some(13_000));
    }

    #[test]
    fn each_drop_reason_is_counted_under_its_own_name() {
        let p = write("reasons.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let total: u64 = s.reasons().values().sum();
        assert_eq!(total, 2, "one gap and one unsupported");
        assert_eq!(s.reasons().len(), 2, "two distinct reasons");
    }

    #[test]
    fn a_missing_file_is_an_error_not_a_panic() {
        let err = AuditdSource::open(std::path::Path::new("no/such/file")).expect_err("io error");
        assert!(matches!(err, SourceError::Io(_)));
    }
}
