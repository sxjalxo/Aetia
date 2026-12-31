//! One logical audit event spans several lines sharing a serial. There is no
//! terminator: a group ends when the serial changes.
//!
//! Serials count one machine's events, so in a log that several write to, each
//! machine has a group of its own open and only its own lines end it.

use crate::parse::parse_line;
use crate::ranges::Ranges;
use std::collections::HashMap;
use std::sync::Arc;

pub struct Record {
    pub rtype: String,
    pub rest: String,
}

pub struct Group {
    /// Which machine wrote it: a number the `Grouper` gave, for `machine`.
    pub machine: usize,
    pub serial: u64,
    pub ts_secs: i64,
    pub ts_millis: u32,
    pub records: Vec<Record>,
}

impl Group {
    pub fn first(&self, rtype: &str) -> Option<&str> {
        self.records
            .iter()
            .find(|r| r.rtype == rtype)
            .map(|r| r.rest.as_str())
    }

    pub fn all<'a>(&'a self, rtype: &'a str) -> impl Iterator<Item = &'a str> {
        self.records
            .iter()
            .filter(move |r| r.rtype == rtype)
            .map(|r| r.rest.as_str())
    }
}

pub enum Push {
    Buffered,
    Completed(Group),
    Unparseable,
}

/// One machine the log has named, or the one that lines with no name are from.
struct Machine {
    /// As first spelled.
    name: Option<Arc<str>>,
    /// The group its lines are going to, and how many were opened before it.
    open: Option<(u64, Group)>,
    /// The serials of the groups it has finished with. The kernel numbers
    /// events in turn, so they form few ranges however long the log is: one,
    /// and never more than three on the way, in each of two real captures.
    closed: Ranges,
}

#[derive(Default)]
pub struct Grouper {
    machines: Vec<Machine>,
    /// Where each is in `machines`, by its name in lower case.
    known: HashMap<Option<String>, usize>,
    /// The machine of the line before, which is most often that of the next.
    latest: usize,
    opened: u64,
    unparseable: u64,
    reopened: u64,
}

impl Grouper {
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of the machine called `name`. Only ASCII letters are folded,
    /// as for a machine a Sysmon log names.
    fn number(&mut self, name: Option<&str>) -> usize {
        if let Some(m) = self.machines.get(self.latest) {
            let same = match (&m.name, name) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            };
            if same {
                return self.latest;
            }
        }
        let next = self.machines.len();
        self.latest = *self
            .known
            .entry(name.map(str::to_ascii_lowercase))
            .or_insert(next);
        if self.latest == next {
            self.machines.push(Machine {
                name: name.map(Arc::from),
                open: None,
                closed: Ranges::default(),
            });
        }
        self.latest
    }

    /// The name of a group's machine, if its lines give one.
    pub fn machine(&self, number: usize) -> Option<&Arc<str>> {
        self.machines.get(number)?.name.as_ref()
    }

    /// Feed one line. Returns a completed group when the serial changed.
    pub fn push(&mut self, line: &str) -> Push {
        let Some(l) = parse_line(line) else {
            self.unparseable += 1;
            return Push::Unparseable;
        };
        let record = Record {
            rtype: l.rtype.to_string(),
            rest: l.rest.to_string(),
        };
        let machine = self.number(l.node);
        let Machine { open, closed, .. } = &mut self.machines[machine];
        match open {
            Some((_, g)) if g.serial == l.serial => {
                g.records.push(record);
                Push::Buffered
            }
            open => {
                // A serial seen again after its group closed starts a new
                // group rather than reopening the old one: holding groups
                // open to end of input would be unbounded, and 1.1% of real
                // serials are non-contiguous.
                if closed.contains(l.serial) {
                    self.reopened += 1;
                }
                let group = Group {
                    machine,
                    serial: l.serial,
                    ts_secs: l.ts_secs,
                    ts_millis: l.ts_millis,
                    records: vec![record],
                };
                self.opened += 1;
                let done = open.replace((self.opened, group));
                if let Some((_, d)) = &done {
                    closed.insert(d.serial);
                }
                match done {
                    Some((_, d)) => Push::Completed(d),
                    None => Push::Buffered,
                }
            }
        }
    }

    /// Flush the final group of each machine at end of input, in the order
    /// they were opened.
    pub fn finish(&mut self) -> Vec<Group> {
        let mut last: Vec<_> = self
            .machines
            .iter_mut()
            .filter_map(|m| m.open.take())
            .collect();
        last.sort_by_key(|(opened, _)| *opened);
        last.into_iter().map(|(_, group)| group).collect()
    }

    pub fn unparseable_lines(&self) -> u64 {
        self.unparseable
    }

    /// How many machines the log has named. One is kept for each, with its
    /// name, its open group and its closed serials, for the life of the read:
    /// nothing in a log decides how many it may name, so this is a size an
    /// operator watching a follow is entitled to see.
    pub fn machines(&self) -> usize {
        self.machines.len()
    }

    /// Counts reopen events, not distinct serials: a serial split into N
    /// fragments contributes N-1. In the measured capture 212 distinct serials
    /// produced 343 events.
    pub fn reopened_groups(&self) -> u64 {
        self.reopened
    }

    /// How many serials the closed set holds: DISTINCT serials of one machine
    /// displaced by a later group. The group the end of input closes never
    /// reaches the set, so this trails the group count by one for each machine
    /// with a group open there, and a serial seen twice adds nothing.
    ///
    /// `reopened_groups` does NOT track it: that counts reopen events, so a
    /// log where no serial ever returns reports zero reopens while this set
    /// holds every group it closed.
    pub fn closed_serials(&self) -> u64 {
        self.machines.iter().map(|m| m.closed.len()).sum()
    }

    /// How many unbroken ranges those serials form. This is what occupies
    /// memory: it grows with the gaps in a log and not with its length.
    pub fn closed_ranges(&self) -> u64 {
        self.machines.iter().map(|m| m.closed.ranges()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(lines: &[&str]) -> (Vec<Group>, Grouper) {
        let mut g = Grouper::new();
        let mut out = Vec::new();
        for l in lines {
            if let Push::Completed(grp) = g.push(l) {
                out.push(grp);
            }
        }
        for grp in g.finish() {
            out.push(grp);
        }
        (out, g)
    }

    /// The number the report prints is the SET's size, and the point of
    /// printing it is that no existing count tracks it. Three serials, each
    /// seen once, so nothing ever reopens: `reopened_groups` stays 0 while
    /// the set grows. An operator watching only the reopen count would read
    /// zero and conclude nothing was accumulating.
    #[test]
    fn the_closed_set_grows_where_the_reopened_count_stays_flat() {
        let (groups, g) = feed(&[
            "type=SYSCALL msg=audit(1.0:1): syscall=59 pid=5",
            "type=SYSCALL msg=audit(2.0:2): syscall=59 pid=6",
            "type=SYSCALL msg=audit(3.0:3): syscall=59 pid=7",
        ]);
        assert_eq!(groups.len(), 3);
        assert_eq!(g.reopened_groups(), 0, "no serial ever returned");
        // Two, not three: the group the end of input closes is taken by
        // `finish` and never displaced, so it never enters the set.
        assert_eq!(g.closed_serials(), 2);
    }

    /// A set, not a counter, and the two numbers move independently in BOTH
    /// directions. Two serials interleaving reopen each other repeatedly, so
    /// here the reopen count EXCEEDS the set size, where the test above has
    /// it stuck at zero while the set grows. Neither is a proxy for the
    /// other, which is why the size had to be reported in its own right.
    #[test]
    fn interleaved_serials_reopen_repeatedly_while_the_set_stays_at_two() {
        let (groups, g) = feed(&[
            "type=SYSCALL msg=audit(1.0:1): syscall=59 pid=5",
            "type=SYSCALL msg=audit(2.0:2): syscall=59 pid=6",
            "type=SYSCALL msg=audit(3.0:1): syscall=59 pid=7",
            "type=SYSCALL msg=audit(4.0:2): syscall=59 pid=8",
            "type=SYSCALL msg=audit(5.0:1): syscall=59 pid=9",
        ]);
        // Each line's serial differs from the one before, so each closes the
        // group before it: five groups from two serials.
        assert_eq!(groups.len(), 5);
        assert_eq!(g.reopened_groups(), 3, "1, then 2, then 1 again");
        // Still two entries: the set holds serials, not closures.
        assert_eq!(g.closed_serials(), 2);
    }

    /// The measured capture's dominant shape: 26,585 of 31,893 groups were
    /// exactly CWD+PATH+PROCTITLE+SYSCALL, the openat shape.
    #[test]
    fn records_sharing_a_serial_become_one_group() {
        let (groups, _) = feed(&[
            "type=SYSCALL msg=audit(1.100:10): syscall=257 pid=5",
            "type=CWD msg=audit(1.100:10): cwd=\"/tmp\"",
            "type=PATH msg=audit(1.100:10): item=0 name=\"/tmp/a\" inode=7 dev=08:01",
            "type=PROCTITLE msg=audit(1.100:10): proctitle=61",
            "type=SYSCALL msg=audit(1.200:11): syscall=59 pid=6",
        ]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].serial, 10);
        assert_eq!(groups[0].records.len(), 4);
        assert_eq!(groups[0].ts_secs, 1);
        assert_eq!(groups[0].ts_millis, 100);
        assert_eq!(groups[1].serial, 11);
        assert_eq!(groups[1].records.len(), 1);
    }

    #[test]
    fn a_group_exposes_its_records_by_type() {
        let (groups, _) = feed(&[
            "type=SYSCALL msg=audit(1.0:1): syscall=257 pid=5",
            "type=PATH msg=audit(1.0:1): item=0 name=\"/a\"",
            "type=PATH msg=audit(1.0:1): item=1 name=\"/b\"",
        ]);
        let g = &groups[0];
        assert!(g.first("SYSCALL").expect("has one").contains("syscall=257"));
        assert_eq!(g.all("PATH").count(), 2);
        assert!(g.first("EXECVE").is_none());
        assert!(
            g.first("PATH").expect("has PATH").contains("/a"),
            "first() returns the first matching record, not the last"
        );
    }

    /// 1.1% of serials in the real capture were non-contiguous. A reopened
    /// serial must become its own group and be counted, not merged backwards
    /// and not buffered indefinitely.
    #[test]
    fn a_reopened_serial_is_a_new_group_and_is_counted() {
        let (groups, g) = feed(&[
            "type=SYSCALL msg=audit(1.0:1): syscall=257 pid=5",
            "type=SYSCALL msg=audit(1.0:2): syscall=257 pid=6",
            "type=PATH msg=audit(1.0:1): item=0 name=\"/late\"",
        ]);
        assert_eq!(groups.len(), 3, "the reopened serial is its own group");
        assert_eq!(g.reopened_groups(), 1);
    }

    /// A serial split into three fragments reopens twice. The counter measures
    /// reopen events, not distinct serials: in the real capture 212 distinct
    /// serials produced 343 events, with one serial split six ways.
    #[test]
    fn a_serial_reopened_twice_counts_two_events() {
        let (groups, g) = feed(&[
            "type=SYSCALL msg=audit(1.0:1): syscall=257 pid=5",
            "type=SYSCALL msg=audit(1.0:2): syscall=257 pid=6",
            "type=PATH msg=audit(1.0:1): item=0 name=\"/a\"",
            "type=SYSCALL msg=audit(1.0:2): syscall=257 pid=6",
            "type=CWD msg=audit(1.0:1): cwd=\"/tmp\"",
        ]);
        assert_eq!(groups.len(), 5, "five fragments, five groups");
        assert_eq!(
            g.reopened_groups(),
            3,
            "serial 1 reopens twice, serial 2 once"
        );
    }

    /// A group's timestamp is its FIRST line's. Later records in the same group
    /// may carry a later millisecond, and the edge-mapping task uses this value
    /// for every event the group produces.
    #[test]
    fn a_group_takes_the_timestamp_of_its_first_line() {
        let (groups, _) = feed(&[
            "type=SYSCALL msg=audit(7.100:1): syscall=257 pid=5",
            "type=PATH msg=audit(7.250:1): item=0 name=\"/a\"",
            "type=CWD msg=audit(7.900:1): cwd=\"/tmp\"",
        ]);
        assert_eq!(groups[0].ts_secs, 7);
        assert_eq!(groups[0].ts_millis, 100, "not 250 or 900");
    }

    #[test]
    fn an_empty_group_has_no_records_to_find() {
        let g = Group {
            machine: 0,
            serial: 1,
            ts_secs: 0,
            ts_millis: 0,
            records: Vec::new(),
        };
        assert!(g.first("SYSCALL").is_none());
        assert_eq!(g.all("SYSCALL").count(), 0);
    }

    #[test]
    fn an_unparseable_line_is_counted_and_does_not_break_the_group() {
        let mut g = Grouper::new();
        assert!(matches!(
            g.push("type=SYSCALL msg=audit(1.0:1): pid=5"),
            Push::Buffered
        ));
        assert!(matches!(
            g.push("this is not an audit line"),
            Push::Unparseable
        ));
        assert!(matches!(
            g.push("type=PATH msg=audit(1.0:1): name=\"/a\""),
            Push::Buffered
        ));
        let done = g.finish().pop().expect("one group");
        assert_eq!(
            done.records.len(),
            2,
            "the garbage line did not split the group"
        );
        assert_eq!(g.unparseable_lines(), 1);
    }

    #[test]
    fn empty_input_yields_nothing() {
        let (groups, g) = feed(&[]);
        assert!(groups.is_empty());
        assert_eq!(g.unparseable_lines(), 0);
        assert_eq!(g.reopened_groups(), 0);
    }

    #[test]
    fn machines_that_use_the_same_serial_each_have_their_own_group() {
        let (groups, g) = feed(&[
            "node=a type=SYSCALL msg=audit(1.0:1): pid=5",
            "node=b type=SYSCALL msg=audit(1.0:1): pid=6",
            "type=SYSCALL msg=audit(1.0:1): pid=7",
            "node=A type=PATH msg=audit(1.0:1): name=\"/a\"",
            "node=b type=PATH msg=audit(1.0:1): name=\"/b\"",
            "node=b type=SYSCALL msg=audit(2.0:2): pid=6",
        ]);
        let seen: Vec<_> = groups
            .iter()
            .map(|x| {
                let name = g.machine(x.machine).map(|n| n.to_string());
                (name, x.serial, x.records.len())
            })
            .collect();
        let named = |n: &str| Some(n.to_string());
        // `b` moved on first; the rest are in the order they were opened, and
        // a name is as it was first spelled.
        assert_eq!(
            seen,
            [
                (named("b"), 1, 2),
                (named("a"), 1, 2),
                (None, 1, 1),
                (named("b"), 2, 1),
            ]
        );
        assert_eq!(g.reopened_groups(), 0);
        assert_eq!(g.closed_serials(), 1);
    }

    /// Forwarded logs lag one another, so one machine comes to a serial long
    /// after another has finished with it.
    #[test]
    fn a_serial_one_machine_has_finished_with_is_new_on_another() {
        let (groups, g) = feed(&[
            "node=a type=SYSCALL msg=audit(1.0:1): pid=5",
            "node=a type=SYSCALL msg=audit(1.0:2): pid=5",
            "node=b type=SYSCALL msg=audit(1.0:1): pid=5",
            "node=b type=SYSCALL msg=audit(1.0:2): pid=5",
            "node=b type=SYSCALL msg=audit(1.0:1): pid=5",
        ]);
        assert_eq!(groups.len(), 5);
        assert_eq!(g.reopened_groups(), 1, "only the last goes back to one");
        assert_eq!(g.closed_serials(), 3);
        assert_eq!(g.closed_ranges(), 2, "a run of its own for each machine");
    }

    /// What is kept does not grow with the length of the log.
    #[test]
    fn a_long_unbroken_log_keeps_one_range() {
        let mut g = Grouper::new();
        for serial in 1..=10_000 {
            g.push(&format!("type=SYSCALL msg=audit(1.0:{serial}): pid=5"));
        }
        assert_eq!((g.closed_serials(), g.closed_ranges()), (9_999, 1));
    }
}
