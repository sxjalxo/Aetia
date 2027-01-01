//! The `Source` implementation: drives the grouper and the mapper, and
//! accounts for every group it could not turn into events.
//!
//! Conservation is the property this module exists for. Every group lands in
//! exactly one of mapped, gap or unsupported, and every input line is either
//! unparseable or inside a group.

use crate::follow::{FollowBounds, FollowEnd, FollowReader};
use crate::group::{Group, Grouper, Push};
use crate::identity::{on_machine, Identities};
use crate::map::{group_ts, map_group, Mapped};
use crate::parse::parse_line;
use crate::stream::{StreamEnd, StreamReader};
use aetia_model::{
    Attribution, Counted, Event, Fidelity, FidelityError, Source, SourceError, Timestamp,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;

pub const ADAPTER_VERSION: &str = "auditd-0.4";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditdCounts {
    pub lines: u64,
    pub unparseable_lines: u64,
    /// Lines belonging to a group that was accounted for, so the line-level
    /// conservation `lines == unparseable_lines + grouped_lines` is checkable
    /// from outside this crate. The manual gate is stated at line level, and
    /// an operator running it on a real capture needs this number.
    pub grouped_lines: u64,
    pub groups: u64,
    pub mapped_groups: u64,
    pub gap_groups: u64,
    pub unsupported_groups: u64,
    pub reopened_serials: u64,
    /// Machines the log has named, and the three structures their number
    /// multiplies. A machine costs its name, a slot in two vectors and, once
    /// it has an entity, an identity table; the serials are kept as ranges and
    /// the reasons by name. All four grow for the life of a read and none is
    /// pruned, so all four are printed: a follow or a stream has no length to
    /// bound them by. Sizes, not events: `reopened_serials` above counts
    /// reopen events and tracks none of them.
    pub machines: u64,
    pub closed_serials: u64,
    pub closed_ranges: u64,
    pub drop_reasons: u64,
    /// Records read under an explicit fallback assumption -- here, a `SYSCALL`
    /// record with no `arch=`, read as x86_64. Not a bound: `--limit` never
    /// moves this.
    pub assumed_records: u64,
    /// Distinct entities keyed more weakly than the input offered: here, a
    /// file identified by path because the record carried no inode. Counted
    /// once per identity ISSUED, so a second event naming the same file adds
    /// nothing -- counting uses instead would measure identity reuse rather
    /// than identity strength.
    pub weakly_keyed_entities: u64,
    pub pid_generations: u64,
    /// Timestamp of the first and last group with a REPRESENTABLE header
    /// timestamp, in FILE order, not the minimum and maximum. A capture spans
    /// rotated files that must be concatenated oldest-first; reversed, these
    /// run backwards, which a time-respecting traversal absorbs silently
    /// instead of erroring. Reporting the range is how a human notices. A
    /// group whose header names an unrepresentable instant is absent from the
    /// range rather than poisoning it: it is counted as damage instead.
    pub first_ts: Option<Timestamp>,
    pub last_ts: Option<Timestamp>,
    /// Whether `events()` ran to the end of the iterator. The counters
    /// above describe however much of the pass was consumed, and a partial
    /// pass is internally consistent, so conservation alone cannot reveal
    /// the undercount. This is the field that can.
    ///
    /// Under a follow or a stream the end of the iterator is the stop
    /// condition, not necessarily the end of the input. Why it stopped is
    /// carried by `follow_end` or `stream_end`, never by this field;
    /// whether the read was partial is what the build's `truncated` flag
    /// records.
    pub drained: bool,
    /// Whether a read pass stopped at `--limit` with input still unread,
    /// which is what makes a bounded read partial. False for a limit the
    /// input never reached, and false for a follow or a stream, which report
    /// their own stop through `follow_end` or `stream_end` instead.
    pub read_capped: bool,
    /// Whether that cap CUTS a group: some machine's last line before the cap
    /// and its first after it share a serial, so lines of the same audit event
    /// fell on both sides. Decided at open, beside `read_capped` and for the
    /// same reason, and exact: a read file is resident, so the lines after the
    /// cap are right there to compare. Nothing is read past the cap into the
    /// graph.
    ///
    /// It is NOT "a group was open at the stop". The grouper closes a group
    /// only when a different serial arrives, so the last group of a bounded
    /// read is always still open whether or not the cap cut it -- which is
    /// why the open group cannot answer this and the input has to.
    ///
    /// A cut group is accounted for from the lines it got, so an event there
    /// can be thinner than the log supports -- a `SYSCALL` whose `PATH` line
    /// fell past the cap maps without the name it would have had, and lands on
    /// the `damaged` tally with everything the log really did truncate. At
    /// most one group of each machine is cut, so a bounded run's `damaged`
    /// count is comparable with an unbounded one's to within that many.
    ///
    /// An unparseable line is in no group and is passed over. False for a cap
    /// the input never reached, and for a follow or a stream: a stream cannot answer
    /// this without blocking for a line that may never arrive, which is the
    /// same reason `--limit` does not round up to a group boundary.
    pub capped_mid_group: bool,
    /// Why a followed read stopped, or `None` for a read file.
    pub follow_end: Option<FollowEnd>,
    /// Why a stream read stopped, or `None` for a non-stream input. A
    /// separate field from `follow_end` because the two enums are different
    /// types and `FollowEnd` has no variant for a clean end. `Some(Eof)` is
    /// the only value that leaves the read complete.
    pub stream_end: Option<StreamEnd>,
    /// Lines the follow or stream reader framed, valid or not. Non-zero does
    /// not by itself mean a follow.
    pub follow_records: u64,
    /// A partial line still buffered when the stop fired, at most one. In
    /// neither `lines` nor `unparseable_lines`: it is not a line.
    pub partial_line_at_stop: u64,
    /// Lines that arrived and could not be decoded. Included in both
    /// `lines` and `unparseable_lines`.
    pub invalid_utf8_lines: u64,
}

#[derive(Default)]
struct State {
    grouper: Grouper,
    /// For each machine, by the number the grouper gave it, and only once that
    /// machine has something to key. Boxed and absent until then: a log may
    /// name as many machines as it likes and map nothing on any of them, and
    /// the table is 288 bytes next to the 8 an absent one costs. In the slot
    /// rather than the box the saving is nil, which is what the first attempt
    /// at this measured.
    ids: Vec<Option<Box<Identities>>>,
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
    drained: bool,
    // No cardinality cap, deliberately: distinct reasons are bounded by the
    // number of input lines. For a read build the whole file is resident by
    // design, so reason cardinality cannot amplify beyond a constant factor
    // of memory already committed. Under a follow that premise lapses: the
    // file is not resident and the log may run indefinitely, so the number
    // of distinct reasons is now unbounded over a follow and nothing here
    // limits it. What `map.rs` bounds is the length of each interpolated
    // value, which is where an arbitrary-length token enters a reason.
    reasons: BTreeMap<String, u64>,
}

impl State {
    /// Records read under an assumption on any machine, and whether that is a
    /// number to trust.
    fn assumed(&self) -> Counted {
        let mut all = Counted::default();
        for one in self.ids.iter().flatten().map(|i| i.assumed_accounting()) {
            all.add(one.value);
            all.overflowed |= one.overflowed;
        }
        all
    }
}

/// Whether a group has lines on both sides of the first `n` lines of `text`:
/// a machine's next line after them has the serial of its last line in them.
fn cuts_a_group(text: &str, n: u64) -> bool {
    let mut open = HashMap::new();
    for (i, line) in text.lines().enumerate() {
        let read = (i as u64) < n;
        if !read && open.is_empty() {
            return false;
        }
        let Some(l) = parse_line(line) else {
            continue;
        };
        let machine = l.node.map(str::to_ascii_lowercase);
        if read {
            open.insert(machine, l.serial);
        } else if open.remove(&machine) == Some(l.serial) {
            return true;
        }
    }
    false
}

/// Where the adapter's bytes come from.
enum Input {
    /// The whole file, resident. The measured capture was 29 MB, which is
    /// fine; `read_to_string` also makes UTF-8 whole-file and
    /// all-or-nothing, so a single invalid byte anywhere rejects every
    /// line. Failing loudly is right for a finished file, lossy decoding
    /// would silently corrupt field values, and it is moot for the input
    /// that matters, which has no non-ASCII bytes at all.
    Memory(String),
    /// A file still being written. Nothing is resident, and UTF-8 is
    /// validated per line instead, so one bad line is rejected rather than
    /// the whole log. That divergence is stated in `docs/limitations.md`.
    Follow(FollowReader),
    /// A stream the caller pushed, read blocking to its end. Nothing is
    /// resident and UTF-8 is validated per line, as under `Follow`. Unlike
    /// `Follow`, an unterminated final record is yielded rather than
    /// discarded: see `stream.rs`'s module doc.
    Stream(StreamReader<Box<dyn std::io::BufRead>>),
}

pub struct AuditdSource {
    input: Input,
    /// Framed lines a read pass may consume, or `None` for all of them.
    /// Ignored for a followed or streamed input, whose reader carries its own
    /// cap and reports it as a `FollowEnd` or a `StreamEnd`.
    limit: Option<u64>,
    /// Whether that cap will cut this input short. Decided at open rather
    /// than at the stop, because the caller marks the snapshot truncated
    /// BEFORE the pass runs and a flag only the stop could set would
    /// arrive after the freeze.
    read_capped: bool,
    /// Whether that cap cuts a group. Settled at open for the same reason as
    /// the flag above, and from the same resident text.
    capped_mid_group: bool,
    /// Passes begun. A followed file or a stream cannot be re-read, so the
    /// second pass reports an error instead of silently accounting for
    /// nothing.
    passes: u32,
    state: State,
}

impl std::fmt::Debug for AuditdSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("AuditdSource");
        match &self.input {
            Input::Memory(t) => d.field("bytes", &t.len()),
            Input::Follow(r) => d.field("followed_records", &r.records()),
            Input::Stream(r) => d.field("stream_records", &r.records()),
        };
        d.finish()
    }
}

impl AuditdSource {
    pub fn open(path: &Path) -> Result<Self, SourceError> {
        Self::open_limited(path, None)
    }

    /// Read a finished log, stopping after `limit` framed lines. The graph
    /// built from a cap that fired is partial by construction, exactly as a
    /// follow's is, and the caller is expected to say so: see
    /// `GraphBuilder::mark_truncated` and `AuditdCounts::read_capped`.
    ///
    /// The whole file is still read into memory. The cap bounds what is
    /// parsed, grouped and mapped, not what is loaded, because UTF-8 is
    /// validated for the file as a whole here -- one bad byte rejects the
    /// log rather than the line, which is the divergence from the follow
    /// reader that `docs/limitations.md` states. A cap that made the
    /// validation partial would make `--limit` change what counts as a
    /// decodable log.
    pub fn open_limited(path: &Path, limit: Option<u64>) -> Result<Self, SourceError> {
        let text = std::fs::read_to_string(path).map_err(|e| SourceError::Io(e.to_string()))?;
        // One scan of a string already resident, against a parse of the same
        // string that costs far more. It buys an exact answer to a question
        // the stop cannot answer in time: whether the cap CUT the read, or
        // the input simply ended on it. Only the first is a partial read.
        let read_capped = limit.is_some_and(|n| text.lines().count() as u64 > n);
        // Only a cap the input actually reaches can cut anything.
        let capped_mid_group = read_capped && limit.is_some_and(|n| cuts_a_group(&text, n));
        Ok(Self {
            input: Input::Memory(text),
            limit,
            read_capped,
            capped_mid_group,
            passes: 0,
            state: State::default(),
        })
    }

    /// Follow a file that is still being written, stopping at the first of
    /// `bounds` to fire. The graph built from this is partial by
    /// construction, and the caller is expected to say so: see
    /// `GraphBuilder::mark_truncated`.
    pub fn follow(path: &Path, bounds: FollowBounds) -> Result<Self, SourceError> {
        Ok(Self {
            input: Input::Follow(FollowReader::open(path, bounds)?),
            // The follow reader holds the cap itself, in `bounds`, and
            // reports its own stop as a `FollowEnd`.
            limit: None,
            read_capped: false,
            // A stream cannot look past its own cap without blocking for a
            // line that may never arrive, and a followed log has no fixed
            // end to look past. Both report their stop in their own enum.
            capped_mid_group: false,
            passes: 0,
            state: State::default(),
        })
    }

    /// Read a stream the caller pushes, stopping at its end or after `limit`
    /// framed lines. Blocking: a producer that never closes never returns,
    /// unless `limit` is reached first.
    ///
    /// Unlike `follow`, the graph built from this is NOT partial by
    /// construction. A clean end leaves the read complete, so the caller can
    /// decide that only AFTER the pass, from `AuditdCounts::stream_end`.
    pub fn stream(reader: Box<dyn std::io::BufRead>, limit: Option<u64>) -> Self {
        Self {
            input: Input::Stream(StreamReader::new(reader, limit)),
            // The stream reader holds the cap itself and reports its own stop
            // as a `StreamEnd`, exactly as the follow reader does.
            limit: None,
            read_capped: false,
            // A stream cannot look past its own cap without blocking for a
            // line that may never arrive, and a followed log has no fixed
            // end to look past. Both report their stop in their own enum.
            capped_mid_group: false,
            passes: 0,
            state: State::default(),
        }
    }

    /// What the current pass accounted for. The counts describe however much
    /// of `events()` was consumed, not necessarily the whole input, and
    /// `drained` says whether that was all of it. A partially consumed pass
    /// reports partial numbers that still satisfy conservation, so `drained`
    /// is the only way to tell a complete accounting from a plausible one.
    pub fn counts(&self) -> AuditdCounts {
        let s = &self.state;
        // An undecodable line never reaches the grouper, so it is added to
        // BOTH totals here: it is a line that arrived and could not be
        // used, and `lines == unparseable + grouped` must still hold. A
        // partial line held at the stop is added to neither, because it is
        // not a line.
        let (end, records, partial, invalid, stream_end) = match &self.input {
            Input::Memory(_) => (None, 0, 0, 0, None),
            Input::Follow(r) => (
                r.end(),
                r.records(),
                r.partial_at_stop(),
                r.invalid_utf8_lines(),
                None,
            ),
            // `partial` is 0 because the stream reader has no such counter. At
            // `eof` the unterminated tail became a record, so there is nothing
            // to hold. The bytes an `unframed` or `error` stop discards are not
            // counted; the stream block reports the `unframed` case in prose.
            Input::Stream(r) => (None, r.records(), 0, r.invalid_utf8_lines(), r.end()),
        };
        AuditdCounts {
            lines: s.lines + invalid,
            unparseable_lines: s.grouper.unparseable_lines() + invalid,
            grouped_lines: s.grouped_lines,
            groups: s.groups,
            mapped_groups: s.mapped,
            gap_groups: s.gaps,
            unsupported_groups: s.unsupported,
            reopened_serials: s.grouper.reopened_groups(),
            closed_serials: s.grouper.closed_serials(),
            closed_ranges: s.grouper.closed_ranges(),
            drop_reasons: s.reasons.len() as u64,
            machines: s.grouper.machines() as u64,
            weakly_keyed_entities: s
                .ids
                .iter()
                .flatten()
                .map(|i| i.weakly_keyed_entities())
                .sum(),
            assumed_records: s.assumed().value,
            pid_generations: s.ids.iter().flatten().map(|i| i.pid_generations()).sum(),
            first_ts: s.first_ts,
            last_ts: s.last_ts,
            drained: s.drained,
            read_capped: self.read_capped,
            capped_mid_group: self.capped_mid_group,
            follow_end: end,
            stream_end,
            follow_records: records,
            partial_line_at_stop: partial,
            invalid_utf8_lines: invalid,
        }
    }

    /// Drop reasons and how many groups each accounts for.
    pub fn reasons(&self) -> &BTreeMap<String, u64> {
        &self.state.reasons
    }
}

/// Where lines come from. An enum rather than a trait object:
/// dispatch stays static, and the batch path keeps handing out borrows of
/// the resident string with no per-line allocation.
enum Lines<'a> {
    Memory {
        lines: std::str::Lines<'a>,
        /// Framed lines still allowed, or `None` for an unbounded read.
        /// Counts LINES, not events, because `--limit` means the same
        /// thing here as it does under `--follow`, where one audit event
        /// already spans several of them.
        remaining: Option<u64>,
    },
    /// Borrowed, not owned: the reader outlives the pass so that its
    /// counters survive into `counts()`.
    Follow(&'a mut FollowReader),
    /// Borrowed for the same reason `Follow` is: the reader outlives the pass
    /// so that its counters survive into `counts()`.
    Stream(&'a mut StreamReader<Box<dyn std::io::BufRead>>),
}

impl Lines<'_> {
    /// `None` means no further line will arrive, and is FINAL: once a
    /// reader returns it, every later call returns it too. For `Memory`
    /// that is end of file. A follow reader returns it when a stop
    /// condition fires, which is how `Grouper::finish` ends up called on
    /// every exit path without the drive loop growing a second one. A
    /// reader that cannot decode a line counts it and moves on rather
    /// than reporting it here: a per-line error has no path to the
    /// caller, by design, because the one caller is this file's drive
    /// loop and it has nowhere to put one.
    fn next_line(&mut self) -> Option<&str> {
        match self {
            Lines::Memory { lines, remaining } => {
                if let Some(0) = remaining {
                    return None;
                }
                let line = lines.next()?;
                if let Some(n) = remaining {
                    *n -= 1;
                }
                Some(line)
            }
            // An undecodable line is counted and skipped inside the reader
            // rather than surfaced, and a read error becomes a stop reason.
            // Both are reported through `counts()`. That is why this
            // signature has no error channel.
            Lines::Follow(r) => r.next_line(),
            Lines::Stream(r) => r.next_line(),
        }
    }
}

pub struct AuditdEvents<'a> {
    lines: Lines<'a>,
    state: &'a mut State,
    pending: VecDeque<Result<Event, SourceError>>,
    finished: bool,
    /// This pass was refused before it began, so it read nothing and must
    /// not touch the accounting of the pass that did.
    rejected: bool,
}

impl AuditdEvents<'_> {
    fn handle(&mut self, g: Group) {
        let st = &mut *self.state;
        st.groups += 1;
        st.grouped_lines += g.records.len() as u64;
        // An unrepresentable header timestamp is absent from the range, not a
        // wrapped value that would sort before the whole graph and make
        // `first < last` read "fine". `map_group` counts such a group as
        // damage.
        let ts = group_ts(&g);
        if st.first_ts.is_none() {
            st.first_ts = ts;
        }
        if ts.is_some() {
            st.last_ts = ts;
        }
        // Both drop classes travel as `UnsupportedRecord`: it is the only
        // variant carrying attributions. A gap has none by type, so its
        // `touched` is empty and it marks nothing severed.
        if st.ids.len() <= g.machine {
            st.ids.resize_with(g.machine + 1, || None);
        }
        let host = st.grouper.machine(g.machine);
        // A machine with no table gets one on the stack and keeps it only if
        // the group put something in it. A log may name as many machines as it
        // likes and map nothing on any of them, and a table it never uses is
        // 288 bytes it holds to the end of the read.
        let mapped = match &mut st.ids[g.machine] {
            Some(ids) => map_group(&g, ids),
            none => {
                let mut fresh = Identities::after_event(g.serial);
                let mapped = map_group(&g, &mut fresh);
                if !fresh.holds_nothing() {
                    *none = Some(Box::new(fresh));
                }
                mapped
            }
        };
        let (mut events, drop) = match mapped {
            Mapped::Events(events) => {
                st.mapped += 1;
                (events, None)
            }
            Mapped::Gap { reason } => {
                st.gaps += 1;
                (Vec::new(), Some((reason, Vec::new())))
            }
            Mapped::Unsupported { reason, touched } => {
                st.unsupported += 1;
                (Vec::new(), Some((reason, touched)))
            }
            Mapped::Partly {
                events,
                reason,
                touched,
            } => {
                st.unsupported += 1;
                (events, Some((reason, touched)))
            }
        };
        if let Some(host) = host {
            for e in events.iter_mut().flat_map(|e| [&mut e.src, &mut e.dst]) {
                e.id = on_machine(host, e.id);
                e.attrs.host = Some(host.clone());
            }
        }
        self.pending.extend(events.into_iter().map(Ok));
        let Some((reason, mut touched)) = drop else {
            return;
        };
        if let Some(host) = host {
            for t in &mut touched {
                t.entity = on_machine(host, t.entity);
            }
        }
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
                // Set here rather than at EOF: the accounting is complete
                // only once the caller has taken everything the pass
                // produced.
                //
                // Never for a rejected pass. It read nothing, and claiming
                // it drained would overwrite a real pass's flag, including
                // turning an abandoned `false` into a `true`.
                if !self.rejected {
                    self.state.drained = true;
                }
                return None;
            }
            // The yielded line borrows `lines`, so `state` and `pending`
            // must be reached as separate fields rather than through
            // `self`. The block ends both borrows, and `Push::Completed`
            // owns its group, so it moves out to where `self` is free
            // again.
            let mut last = Vec::new();
            let completed: Option<Group> = {
                let Self {
                    lines,
                    state,
                    finished,
                    ..
                } = self;
                match lines.next_line() {
                    Some(line) => {
                        state.lines += 1;
                        match state.grouper.push(line) {
                            Push::Completed(g) => Some(g),
                            Push::Buffered | Push::Unparseable => None,
                        }
                    }
                    None => {
                        *finished = true;
                        last = state.grouper.finish();
                        None
                    }
                }
            };
            for g in completed.into_iter().chain(last) {
                self.handle(g);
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
        // Evaluated BEFORE the reset. A rejected pass must not destroy the
        // accounting of the pass that actually read the file: `counts()`
        // would then report a drained pass with no groups beside a non-zero
        // record count, which reads as a clean empty result rather than as
        // the caller error it is. Telling those two apart is the whole
        // reason this guard exists.
        let rejected = self.passes > 0 && matches!(self.input, Input::Follow(_) | Input::Stream(_));
        if !rejected {
            // A fresh pass starts from fresh state, so counts never double.
            self.state = State::default();
        }
        self.passes += 1;
        let Self {
            input,
            limit,
            state,
            ..
        } = self;
        let mut pending = VecDeque::new();
        let lines = match input {
            Input::Memory(text) => Lines::Memory {
                lines: text.lines(),
                remaining: *limit,
            },
            Input::Follow(r) => {
                if rejected {
                    // The bytes are consumed and gone. An empty pass would
                    // be indistinguishable from a log with no records, so
                    // this is an error the caller sees.
                    pending.push_back(Err(SourceError::Io(
                        "a followed auditd log cannot be read twice: the bytes of the first \
                         pass are consumed"
                            .to_string(),
                    )));
                }
                Lines::Follow(r)
            }
            Input::Stream(r) => {
                if rejected {
                    pending.push_back(Err(SourceError::Io(
                        "a streamed auditd log cannot be read twice: the bytes of the first \
                         pass are consumed"
                            .to_string(),
                    )));
                }
                Lines::Stream(r)
            }
        };
        AuditdEvents {
            lines,
            state,
            pending,
            finished: rejected,
            rejected,
        }
    }

    /// None. A socket here is its address and not one side of a connection, and it
    /// is only ever where a walk forward ends: no edge leads out of one.
    fn severed(&self) -> impl Iterator<Item = (Attribution, &'static str)> {
        std::iter::empty()
    }

    fn fidelity(&self) -> Result<Fidelity, FidelityError> {
        // Zero dropped values is established, not unexamined: an unusable
        // value in this adapter decides its group's fate and reaches a damage
        // reason with its own text, rather than being discarded quietly.
        //
        // Taken from the accounting rather than from `counts()`, because the
        // assumed count is accumulated and so carries an overflow flag that
        // the printed counts do not: `checked_from` refuses a flagged one and
        // the build writes nothing. The weakly keyed count adds up the `len` of
        // sets held in memory at once and cannot overflow a `u64`.
        let weak: u64 = (self.state.ids.iter().flatten())
            .map(|i| i.weakly_keyed_entities())
            .sum();
        Fidelity::checked_from(0, self.state.assumed(), weak)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::Severed;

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

    /// The contract the follow reader must match: a `\r` is stripped and a
    /// final unterminated line is yielded. The follow reader deliberately
    /// differs on the second point, because there the absence of a newline
    /// means the write is still in progress; see `follow.rs`.
    #[test]
    fn the_memory_reader_yields_what_str_lines_yields() {
        let body = "a\r\nb\nc";
        let mut l = Lines::Memory {
            lines: body.lines(),
            remaining: None,
        };
        let mut got = Vec::new();
        while let Some(line) = l.next_line() {
            got.push(line.to_string());
        }
        assert_eq!(got, vec!["a", "b", "c"]);
    }

    /// The declaration must come from the adapter's own accounting, not from a
    /// constant. A log with no `arch=` has an assumption to declare.
    #[test]
    fn the_auditd_source_declares_its_own_accounting() {
        let p = write(
            "fidelity.log",
            "type=SYSCALL msg=audit(5.0:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"\n\
             type=PATH msg=audit(5.0:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL\n\
             type=SYSCALL msg=audit(6.0:2): syscall=257 success=yes a2=1 pid=10 ppid=1\n\
             type=PATH msg=audit(6.0:2): item=0 name=\"/tmp/weak\" nametype=NORMAL\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        for e in s.events() {
            let _ = e;
        }
        let f = s.fidelity().expect("in range");
        // Two groups, each without `arch=`; one path with no inode or device.
        // The expected values differ so a swapped pair of fields fails.
        assert_eq!(f.assumed_records, 2, "the absent arch was declared twice");
        assert_eq!(f.weakly_keyed_entities, 1, "one path-only file");
        assert_eq!(f.values_dropped, 0, "auditd drops no value silently");
    }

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

    /// The manual gate is stated at line level, so it is checked through the
    /// public surface an operator would use, not the private field.
    #[test]
    fn every_line_is_unparseable_or_inside_a_group() {
        let p = write("lines.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.grouped_lines, 6);
        assert_eq!(c.lines, c.unparseable_lines + c.grouped_lines);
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

    /// Reversed concatenation makes timestamps run backwards, which a
    /// time-respecting traversal absorbs silently. Reporting the range is how
    /// a human notices.
    #[test]
    fn the_timestamp_range_is_reported() {
        let p = write("range.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.first_ts.map(|t| t.0), Some(10_100_000_000));
        assert_eq!(c.last_ts.map(|t| t.0), Some(13_000_000_000));
    }

    /// A machine the log names but that never gets an entity keeps no identity
    /// table. Each costs 288 bytes of struct, and a log naming two million
    /// machines, which maps nothing at all, held two million of them: 110 MiB
    /// of input peaked at 2.3 GiB. Nothing in the input decides how many
    /// machines it may name, so nothing bounds this but the cost of each.
    #[test]
    fn a_machine_that_gets_no_entity_keeps_no_identity_table() {
        let lines: Vec<String> = (0..64)
            .map(|i| format!("node=m{i} type=USER_ACCT msg=audit(1.000:{}): x=1", i + 1))
            .collect();
        let p = write("many-machines.log", &(lines.join("\n") + "\n"));
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        assert_eq!(s.counts().machines, 64, "each is a machine of its own");
        assert_eq!(
            s.state.ids.iter().filter(|i| i.is_some()).count(),
            0,
            "not one of them mapped anything, so not one needs a table"
        );
    }

    /// The mirror: a machine that does get one keeps it.
    #[test]
    fn a_machine_that_gets_an_entity_keeps_its_table() {
        let p = write("one-machine-ids.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        assert_eq!(s.counts().machines, 1);
        assert_eq!(s.state.ids.iter().filter(|i| i.is_some()).count(), 1);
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

    /// An unparseable line, a serial that returns after its group closed, a pid
    /// spawned twice, and a PATH record with no `dev`/`inode` — one trace that
    /// moves every counter the simple trace leaves at zero.
    const COUNTERS: &str = "\
type=SYSCALL msg=audit(1.000:1): syscall=56 success=yes exit=20 pid=10 ppid=1
type=SYSCALL msg=audit(2.000:2): syscall=56 success=yes exit=20 pid=10 ppid=1
not an audit line at all
type=SYSCALL msg=audit(3.000:1): syscall=56 success=yes exit=21 pid=10 ppid=1
type=SYSCALL msg=audit(4.000:3): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"
type=PATH msg=audit(4.000:3): item=0 name=\"/bin/sh\" nametype=NORMAL
";

    /// Every synthesised id a pass emitted, in order.
    fn ids_of(s: &mut AuditdSource) -> Vec<aetia_model::EntityId> {
        s.events()
            .filter_map(Result::ok)
            .flat_map(|e| [e.src.id, e.dst.id])
            .collect()
    }

    /// The mirror of `a_gap_marks_nothing_severed`, and the half the type
    /// system does not enforce: `Mapped::Gap` structurally cannot carry
    /// attributions, but nothing stops an `Unsupported` losing its.
    #[test]
    fn an_unsupported_drop_carries_its_attribution() {
        // one unmapped syscall: sendto, which severs its caller outbound
        let p = write(
            "unsup.log",
            "type=SYSCALL msg=audit(13.000:4): syscall=44 success=yes pid=10 ppid=1\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        let touched: Vec<usize> = s
            .events()
            .filter_map(|e| match e {
                Err(SourceError::UnsupportedRecord { touched, .. }) => Some(touched.len()),
                _ => None,
            })
            .collect();
        assert_eq!(touched, vec![1]);
    }

    /// `TRACE` has one gap and one damaged group, so the two counters are
    /// numerically symmetric there and exchanging the labels satisfies every
    /// assertion. An asymmetric split is what tells them apart.
    #[test]
    fn a_gap_and_a_damaged_group_land_in_different_buckets() {
        const SPLIT: &str = "\
type=SYSCALL msg=audit(1.000:1): syscall=257 success=no a2=0 pid=10 ppid=1
type=SYSCALL msg=audit(2.000:2): syscall=257 success=yes a2=90800 pid=10 ppid=1
type=PATH msg=audit(2.000:2): item=0 name=\"/etc\" inode=1 dev=08:01 nametype=NORMAL
type=SYSCALL msg=audit(3.000:3): syscall=44 success=yes pid=10 ppid=1
";
        let p = write("split.log", SPLIT);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        // the failed open and the directory open are gaps; sendto is damage
        assert_eq!(
            (c.mapped_groups, c.gap_groups, c.unsupported_groups),
            (0, 2, 1)
        );
        assert_eq!(c.groups, 3);
    }

    /// "Never silently lose an edge" at the layer where events cross from the
    /// mapper to the caller: no group in `TRACE` maps to more than one edge, so
    /// dropping the tail would be invisible there.
    #[test]
    fn a_mapped_group_yields_every_edge_it_produced() {
        const CREATING: &str = "\
type=SYSCALL msg=audit(5.000:1): syscall=257 success=yes a2=c1 pid=10 ppid=1
type=PATH msg=audit(5.000:1): item=0 name=\"/tmp/new\" inode=9 dev=08:01 nametype=CREATE
";
        let p = write("creating.log", CREATING);
        let mut s = AuditdSource::open(&p).expect("open");
        let kinds: Vec<_> = s.events().filter_map(Result::ok).map(|e| e.kind).collect();
        assert_eq!(
            kinds.len(),
            2,
            "a creating open declares Create and Write, not one of them"
        );
        let c = s.counts();
        assert_eq!(c.mapped_groups, 1, "two edges, still one group");
        assert_eq!(c.groups, 1);
    }

    /// File order, not min/max. The decision exists for exactly one input
    /// shape — rotated files concatenated newest-first — so that is the shape
    /// tested.
    #[test]
    fn a_reversed_concatenation_shows_in_the_reported_range() {
        const REVERSED: &str = "\
type=SYSCALL msg=audit(99.000:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"
type=PATH msg=audit(99.000:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL
type=SYSCALL msg=audit(10.000:2): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"
type=PATH msg=audit(10.000:2): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL
";
        let p = write("reversed.log", REVERSED);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.first_ts.map(|t| t.0), Some(99_000_000_000));
        assert_eq!(c.last_ts.map(|t| t.0), Some(10_000_000_000));
        assert!(
            c.first_ts.map(|t| t.0) > c.last_ts.map(|t| t.0),
            "a backwards range must be visible, not normalised away"
        );
    }

    /// Re-entrancy, over the whole published surface: a sub-object carried
    /// across passes would double a count or synthesise different ids for the
    /// same bytes, with nothing failing.
    #[test]
    fn a_second_pass_reproduces_the_first_exactly() {
        let p = write("reentrant.log", COUNTERS);
        let mut s = AuditdSource::open(&p).expect("open");
        let first = ids_of(&mut s);
        let a = s.counts();
        let second = ids_of(&mut s);
        let b = s.counts();
        assert_eq!(a, b, "every published counter must match pass 1");
        assert_eq!(a.unparseable_lines, 1);
        assert_eq!(a.reopened_serials, 1);
        assert_eq!(a.pid_generations, 1);
        assert_eq!(
            first, second,
            "the same input must synthesise the same EntityIds twice"
        );
    }

    /// A measurement that could not be taken is reported as absent, never as
    /// zero — so each of these three has to be shown to move.
    #[test]
    fn the_weaker_key_and_the_reuse_counters_are_reported() {
        let p = write("counters.log", COUNTERS);
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(
            c.weakly_keyed_entities, 1,
            "the exec PATH record carries no dev/inode"
        );
        assert_eq!(
            c.assumed_records, 4,
            "all four SYSCALL lines in the fixture lack arch="
        );
        assert_eq!(c.pid_generations, 1, "pid 20 is spawned twice");
        assert_eq!(c.reopened_serials, 1, "serial 1 returns after it closed");
    }

    /// A partial pass reports partial numbers that still satisfy conservation,
    /// so conservation alone cannot reveal the undercount.
    #[test]
    fn the_counts_say_whether_the_pass_was_drained() {
        let p = write("drained.log", TRACE);
        let mut s = AuditdSource::open(&p).expect("open");
        {
            let mut it = s.events();
            let first = it.next().expect("at least one event");
            assert!(first.is_ok(), "the exec group maps");
        }
        let partial = s.counts();
        assert!(
            !partial.drained,
            "a pass stopped early is not a drained one"
        );
        assert!(partial.groups < 4, "and it does under-report");
        assert_eq!(
            partial.mapped_groups + partial.gap_groups + partial.unsupported_groups,
            partial.groups,
            "while looking perfectly consistent, which is the problem"
        );
        for _ in s.events() {}
        let full = s.counts();
        assert!(full.drained, "a fully consumed pass says so");
        assert_eq!(full.groups, 4);
    }

    /// The exact string lands in every graph snapshot's provenance header.
    #[test]
    fn the_adapter_version_is_the_exact_string() {
        assert_eq!(ADAPTER_VERSION, "auditd-0.4");
    }

    /// `ts_secs` is parsed straight out of the line header, so the nanosecond
    /// multiply is input-controlled. Unchecked it panics in debug and — worse —
    /// wraps in release to a timestamp before every real event, which can admit
    /// a dependency a time-respecting traversal would refuse.
    #[test]
    fn an_absurd_timestamp_is_not_a_panic() {
        let p = write(
            "absurd-ts.log",
            "type=SYSCALL msg=audit(9223372036854776.000:1): syscall=59 success=yes pid=10\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        let out: Vec<_> = s.events().collect();
        assert_eq!(out.len(), 1, "one group, one drop");
        match &out[0] {
            Err(SourceError::UnsupportedRecord { kind, touched }) => {
                assert_eq!(kind, "audit timestamp out of representable range");
                assert_eq!(touched.len(), 1, "the caller is attributed");
                assert_eq!(touched[0].severed, Severed::Both);
            }
            other => panic!("expected an unsupported drop, got {other:?}"),
        }
        let c = s.counts();
        assert_eq!(c.first_ts, None, "an unrepresentable stamp is absent");
        assert_eq!(c.last_ts, None, "not a wrapped value before all time");
    }

    /// The debug panic landed between `groups += 1` and the bucket increment,
    /// so a caller that caught it read `groups == 2` against a bucket sum of 1.
    #[test]
    fn an_absurd_timestamp_is_still_conserved() {
        let p = write(
            "absurd-conserve.log",
            "type=SYSCALL msg=audit(10.100:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"\n\
             type=PATH msg=audit(10.100:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL\n\
             type=SYSCALL msg=audit(9223372036854776.000:2): syscall=59 success=yes pid=10\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.groups, 2);
        assert_eq!(
            (c.mapped_groups, c.gap_groups, c.unsupported_groups),
            (1, 0, 1),
            "the damaged header is counted as damage, exactly once"
        );
        assert_eq!(
            c.mapped_groups + c.gap_groups + c.unsupported_groups,
            c.groups
        );
        assert_eq!(c.lines, c.unparseable_lines + c.grouped_lines);
    }

    /// The wrapped value sorted ahead of every real timestamp, which also made
    /// `first < last` read "fine" on a reversed capture.
    ///
    /// The absurd group is **last**, which is the only position that pins the
    /// `ts.is_some()` guard on `last_ts`: with it in the middle both range
    /// fields come from good groups either way, and dropping the guard
    /// entirely leaves every test green.
    #[test]
    fn an_absurd_timestamp_does_not_poison_the_reported_range() {
        let p = write(
            "absurd-range.log",
            "type=SYSCALL msg=audit(20.000:1): syscall=44 success=yes pid=10 ppid=1\n\
             type=SYSCALL msg=audit(30.000:2): syscall=44 success=yes pid=10 ppid=1\n\
             type=SYSCALL msg=audit(9223372036854776.000:3): syscall=44 success=yes pid=10\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.groups, 3);
        assert_eq!(
            c.first_ts.map(|t| t.0),
            Some(20_000_000_000),
            "the first REPRESENTABLE stamp"
        );
        assert_eq!(
            c.last_ts.map(|t| t.0),
            Some(30_000_000_000),
            "the last REPRESENTABLE stamp: an unrepresentable final group must \
             not null the field that reports it"
        );
    }

    /// The same axis for `first_ts`: the absurd group is **first**, so an
    /// unrepresentable opening group must not latch `first_ts` to absent for
    /// the rest of the file.
    #[test]
    fn an_absurd_first_timestamp_does_not_null_the_start_of_the_range() {
        let p = write(
            "absurd-range-first.log",
            "type=SYSCALL msg=audit(9223372036854776.000:1): syscall=44 success=yes pid=10\n\
             type=SYSCALL msg=audit(20.000:2): syscall=44 success=yes pid=10 ppid=1\n\
             type=SYSCALL msg=audit(30.000:3): syscall=44 success=yes pid=10 ppid=1\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.groups, 3);
        assert_eq!(c.first_ts.map(|t| t.0), Some(20_000_000_000));
        assert_eq!(c.last_ts.map(|t| t.0), Some(30_000_000_000));
    }

    /// Rescaling to nanoseconds moved the `i64` overflow boundary from an
    /// absurd year to roughly **2262**, and the tests above use a header so far
    /// past it that they pass at either scale and say nothing about where the
    /// limit falls. These two sit either side of it.
    ///
    /// `i64::MAX` nanoseconds is `9_223_372_036.854_775_807` seconds after the
    /// epoch, so `9_223_372_036.000` is representable and `9_223_372_037.000`
    /// is not.
    #[test]
    fn a_header_just_inside_the_year_2262_boundary_still_maps() {
        let p = write(
            "boundary-inside.log",
            "type=SYSCALL msg=audit(9223372036.000:1): syscall=56 success=yes exit=20 pid=10 ppid=1\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        let out: Vec<_> = s.events().collect();
        assert_eq!(out.len(), 1);
        let ev = out[0].as_ref().expect("the last representable second maps");
        assert_eq!(ev.ts.0, 9_223_372_036_000_000_000);
        let c = s.counts();
        assert_eq!((c.mapped_groups, c.unsupported_groups), (1, 0));
        assert_eq!(c.first_ts.map(|t| t.0), Some(9_223_372_036_000_000_000));
    }

    /// One second past it is damage with the documented reason, not a panic in
    /// debug and not a wrap in release.
    #[test]
    fn a_header_just_outside_the_year_2262_boundary_is_damage() {
        let p = write(
            "boundary-outside.log",
            "type=SYSCALL msg=audit(9223372037.000:1): syscall=56 success=yes exit=20 pid=10 ppid=1\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        let out: Vec<_> = s.events().collect();
        assert_eq!(out.len(), 1);
        match &out[0] {
            Err(SourceError::UnsupportedRecord { kind, touched }) => {
                assert_eq!(kind, "audit timestamp out of representable range");
                assert_eq!(touched.len(), 1, "the caller is still attributed");
                assert_eq!(touched[0].severed, Severed::Both);
            }
            other => panic!("expected an unsupported drop, got {other:?}"),
        }
        let c = s.counts();
        assert_eq!((c.mapped_groups, c.unsupported_groups), (0, 1));
        assert_eq!(c.first_ts, None);
    }

    /// The millisecond field shares the same budget, so the boundary is not a
    /// whole second: at the last representable second, 854 ms is inside and
    /// 855 ms is outside.
    #[test]
    fn the_boundary_runs_through_the_millisecond_field_too() {
        let p = write(
            "boundary-millis.log",
            "type=SYSCALL msg=audit(9223372036.854:1): syscall=56 success=yes exit=20 pid=10 ppid=1\n\
             type=SYSCALL msg=audit(9223372036.855:2): syscall=56 success=yes exit=21 pid=10 ppid=1\n",
        );
        let mut s = AuditdSource::open(&p).expect("open");
        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(
            (c.mapped_groups, c.unsupported_groups),
            (1, 1),
            "854 ms maps, 855 ms overflows"
        );
        assert_eq!(c.last_ts.map(|t| t.0), Some(9_223_372_036_854_000_000));
    }

    #[test]
    fn a_missing_file_is_an_error_not_a_panic() {
        let err = AuditdSource::open(std::path::Path::new("no/such/file")).expect_err("io error");
        assert!(matches!(err, SourceError::Io(_)));
    }

    fn follow_bounds() -> FollowBounds {
        FollowBounds {
            limit: None,
            idle: std::time::Duration::from_millis(50),
        }
    }

    #[test]
    fn a_followed_file_yields_the_same_events_as_a_read_one() {
        let p = write("follow-same.log", TRACE);
        let mut batch = AuditdSource::open(&p).expect("open");
        let b: Vec<String> = batch.events().map(|e| format!("{e:?}")).collect();
        let bc = batch.counts();

        let mut f = AuditdSource::follow(&p, follow_bounds()).expect("follow");
        let g: Vec<String> = f.events().map(|e| format!("{e:?}")).collect();
        let fc = f.counts();

        assert_eq!(b, g, "the same bytes give the same events either way");
        assert_eq!(bc.lines, fc.lines);
        assert_eq!(bc.groups, fc.groups);
        assert_eq!(bc.mapped_groups, fc.mapped_groups);
        assert_eq!(fc.follow_end.map(|e| e.as_str()), Some("idle"));
    }

    /// Without `Grouper::finish` on the stop path the newest group is lost
    /// every time, and nothing else shows it: `push` completes a group only
    /// when the serial CHANGES, so the last one is always still open.
    #[test]
    fn the_last_group_survives_the_stop() {
        let one = "\
type=SYSCALL msg=audit(10.100:1): syscall=59 success=yes pid=10 ppid=1 exe=\"/bin/sh\"
type=PATH msg=audit(10.100:1): item=0 name=\"/bin/sh\" inode=3 dev=08:01 nametype=NORMAL
";
        let p = write("follow-finish.log", one);
        let mut f = AuditdSource::follow(&p, follow_bounds()).expect("follow");
        let n = f.events().filter(|e| e.is_ok()).count();
        assert_eq!(n, 1, "the only group completes at the stop, not before");
        assert_eq!(f.counts().groups, 1);
    }

    /// `lines == unparseable_lines + grouped_lines` is documented as
    /// checkable from outside the crate. An undecodable line must therefore
    /// count in BOTH `lines` and `unparseable_lines`, and a partial line
    /// held at the stop in NEITHER.
    #[test]
    fn conservation_holds_across_an_undecodable_line_and_a_partial_one() {
        let d = std::env::temp_dir().join("aetia-auditd-src");
        std::fs::create_dir_all(&d).expect("dir");
        let p = d.join("follow-conserve.log");
        let mut body = Vec::new();
        body.extend_from_slice(
            b"type=SYSCALL msg=audit(10.100:1): syscall=59 success=yes pid=10 ppid=1\n",
        );
        body.extend_from_slice(b"\xff\xfe\n");
        body.extend_from_slice(b"half a line with no newline");
        std::fs::write(&p, &body).expect("write");

        let mut f = AuditdSource::follow(&p, follow_bounds()).expect("follow");
        for _ in f.events() {}
        let c = f.counts();
        assert_eq!(
            c.lines,
            c.unparseable_lines + c.grouped_lines,
            "line-level conservation"
        );
        assert_eq!(c.invalid_utf8_lines, 1);
        assert_eq!(c.partial_line_at_stop, 1);
    }

    #[test]
    fn a_second_pass_over_a_followed_file_errors_rather_than_reads_nothing() {
        let p = write("follow-twice.log", TRACE);
        let mut f = AuditdSource::follow(&p, follow_bounds()).expect("follow");
        for _ in f.events() {}
        let second: Vec<_> = f.events().collect();
        assert_eq!(second.len(), 1, "one error and nothing else");
        assert!(
            matches!(second[0], Err(SourceError::Io(_))),
            "an empty pass would be mistaken for a log with no records"
        );
    }

    /// A followed pass consumed to its stop IS drained: the end of the
    /// iterator is the stop condition, and `follow_end` is the field that
    /// says the input itself did not end. The last assertion is a
    /// cross-check that holds because `lines` and `follow_records` both
    /// count valid and undecodable lines alike.
    #[test]
    fn a_followed_pass_consumed_to_its_stop_is_drained() {
        let p = write("follow-drained.log", TRACE);
        let mut f = AuditdSource::follow(&p, follow_bounds()).expect("follow");
        for _ in f.events() {}
        let c = f.counts();
        assert!(c.drained, "the iterator reached its stop");
        assert_eq!(c.follow_end.map(|e| e.as_str()), Some("idle"));
        assert_eq!(
            c.lines, c.follow_records,
            "every framed line either reached the grouper or was counted undecodable"
        );
    }

    /// A rejected second pass must not erase what the first one accounted
    /// for. Before the guard was ordered correctly, `counts()` reported a
    /// drained pass with zero groups beside a non-zero record count: a
    /// clean-looking empty result standing in for a caller error.
    #[test]
    fn a_rejected_second_pass_does_not_erase_the_first_ones_counts() {
        let p = write("follow-keeps.log", TRACE);
        let mut f = AuditdSource::follow(&p, follow_bounds()).expect("follow");
        for _ in f.events() {}
        let first = f.counts();
        assert!(first.groups > 0, "the fixture produced groups");

        let second: Vec<_> = f.events().collect();
        assert_eq!(second.len(), 1, "one error and nothing else");
        let after = f.counts();
        assert_eq!(
            after.groups, first.groups,
            "the pass that read the file still accounts for its groups"
        );
        assert_eq!(after.lines, first.lines);
        assert_eq!(after.grouped_lines, first.grouped_lines);
        assert_eq!(
            after.drained, first.drained,
            "a pass that read nothing does not relabel one that did"
        );
    }

    /// The `drained` guard needs its own case. The test above cannot reach
    /// it: its first pass is fully drained, so `drained` is already true
    /// and a refused pass setting it true again would still satisfy the
    /// assertion. Here the first pass is ABANDONED after one event, so
    /// `drained` is false, and a refused pass that touched it would flip a
    /// pass that stopped early into claiming it ran to its end.
    #[test]
    fn a_rejected_second_pass_does_not_claim_an_abandoned_first_one_drained() {
        let p = write("follow-abandoned.log", TRACE);
        let mut f = AuditdSource::follow(&p, follow_bounds()).expect("follow");
        {
            let mut it = f.events();
            let _ = it
                .next()
                .expect("at least one event before abandoning the pass");
        }
        assert!(!f.counts().drained, "the first pass stopped early");

        let second: Vec<_> = f.events().collect();
        assert_eq!(second.len(), 1, "one error and nothing else");
        assert!(
            !f.counts().drained,
            "a pass that read nothing cannot relabel an abandoned pass as drained"
        );
    }
    /// A bounded read stops at exactly N framed lines, the way a bounded
    /// follow does. N counts LINES, not events: one audit event spans
    /// several lines, so the two cannot be the same cap without `--limit`
    /// meaning one thing here and another under `--follow`.
    #[test]
    fn a_bounded_read_stops_at_exactly_n_lines() {
        let p = write("bounded-read.log", TRACE);
        let mut src = AuditdSource::open_limited(&p, Some(3)).expect("open");
        let _: Vec<_> = src.events().collect();
        let c = src.counts();

        assert_eq!(c.lines, 3, "the cap is a line cap and it fired");
        assert!(
            c.read_capped,
            "input was left unread, so the read is partial"
        );
        assert!(
            c.drained,
            "the caller took everything the bounded pass produced"
        );
    }

    /// The cap firing and the input ending are different facts, and only the
    /// first makes the snapshot partial. A limit equal to the line count
    /// reads the whole log, so claiming it truncated would mark a complete
    /// snapshot as a partial read forever.
    #[test]
    fn a_limit_that_the_input_never_reaches_is_not_a_capped_read() {
        let p = write("bounded-exact.log", TRACE);
        let whole = {
            let mut s = AuditdSource::open(&p).expect("open");
            let _: Vec<_> = s.events().collect();
            s.counts().lines
        };

        for (limit, capped) in [(whole, false), (whole + 1, false), (whole - 1, true)] {
            let mut src = AuditdSource::open_limited(&p, Some(limit)).expect("open");
            let _: Vec<_> = src.events().collect();
            assert_eq!(
                src.counts().read_capped,
                capped,
                "limit {limit} against {whole} lines"
            );
        }
    }

    /// `Grouper::finish` flushes the group still open at the cut, so a cap
    /// landing mid-group yields that group built from the lines it got
    /// rather than discarding it. Pinned because it is a real cost of a
    /// line cap and is stated in `docs/limitations.md`: line 3 of `TRACE`
    /// opens serial 2, whose PATH line is line 4 and is never read, so the
    /// group is accounted for without the name its own event needed.
    #[test]
    fn a_group_still_open_at_the_cut_is_flushed_from_the_lines_it_got() {
        let p = write("bounded-cut.log", TRACE);
        let mut src = AuditdSource::open_limited(&p, Some(3)).expect("open");
        let _: Vec<_> = src.events().collect();
        let c = src.counts();

        assert_eq!(c.groups, 2, "the completed group and the one cut open");
        assert_eq!(
            c.lines,
            c.unparseable_lines + c.grouped_lines,
            "conservation holds across the cut"
        );
    }

    /// A bounded read is the same reader as an unbounded one up to the cap:
    /// no limit must leave every count where `open` leaves it, or the cap
    /// is changing more than where the read stops.
    #[test]
    fn no_limit_reads_exactly_what_the_unbounded_reader_reads() {
        let p = write("bounded-none.log", TRACE);
        let mut plain = AuditdSource::open(&p).expect("open");
        let _: Vec<_> = plain.events().collect();
        let mut limited = AuditdSource::open_limited(&p, None).expect("open");
        let _: Vec<_> = limited.events().collect();

        let (a, b) = (plain.counts(), limited.counts());
        assert_eq!(
            (a.lines, a.groups, a.mapped_groups),
            (b.lines, b.groups, b.mapped_groups)
        );
        assert!(!b.read_capped, "nothing was capped");
    }

    /// A stream cannot be rewound, so the second pass must be refused -- and
    /// the refusal must not disturb the accounting of the pass that read.
    /// This is the `Follow` contract applied to the third input kind.
    #[test]
    fn a_second_pass_over_a_stream_is_refused_without_disturbing_the_first() {
        let body: Box<dyn std::io::BufRead> = Box::new(std::io::Cursor::new(
            b"type=SYSCALL msg=audit(1:2): arch=c000003e syscall=59\n".to_vec(),
        ));
        let mut s = AuditdSource::stream(body, None);

        for _ in s.events() {}
        let after_first = s.counts();
        assert!(after_first.drained, "the first pass read to the end");
        assert_eq!(after_first.lines, 1);
        assert_eq!(after_first.stream_end, Some(StreamEnd::Eof));

        let second: Vec<_> = s.events().collect();

        let after_second = s.counts();
        assert_eq!(
            after_second.lines, after_first.lines,
            "a refused pass must not overwrite the real pass's counts"
        );
        assert!(
            after_second.drained,
            "and must not turn a drained pass back into an abandoned one"
        );
        assert_eq!(
            after_second.stream_end, after_first.stream_end,
            "nor change why the real pass stopped"
        );
        assert_eq!(second.len(), 1, "one error and nothing else");
        assert!(
            matches!(second[0], Err(SourceError::Io(_))),
            "an empty pass would be mistaken for a stream with no records"
        );
    }

    #[test]
    fn a_limited_stream_stops_at_the_limit_and_says_so() {
        let body: Box<dyn std::io::BufRead> = Box::new(std::io::Cursor::new(TRACE));
        let mut s = AuditdSource::stream(body, Some(3));

        for _ in s.events() {}
        let c = s.counts();
        assert_eq!(c.lines, 3, "the limit reached the reader");
        assert_eq!(c.stream_end, Some(StreamEnd::Limit));
    }

    #[test]
    fn a_limit_cuts_a_group_when_its_machine_goes_on_with_it_later() {
        let body = "\
node=a type=SYSCALL msg=audit(1.0:1): syscall=257 success=no pid=5
node=b type=SYSCALL msg=audit(1.0:1): syscall=257 success=no pid=5
node=b type=PATH msg=audit(1.0:1): item=0 name=\"/b\"
node=a type=PATH msg=audit(1.0:1): item=0 name=\"/a\"
node=b type=SYSCALL msg=audit(2.0:2): syscall=257 success=no pid=5
";
        let p = write("limit-machines.log", body);
        for (limit, cut) in [(1, true), (2, true), (3, true), (4, false)] {
            let s = AuditdSource::open_limited(&p, Some(limit)).expect("open");
            assert_eq!(s.counts().capped_mid_group, cut, "limit {limit}");
        }
    }
}
