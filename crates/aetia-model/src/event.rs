use std::sync::Arc;

use crate::{EdgeKind, EntityId, NodeKind, Timestamp};

/// Typed entity attributes. Deliberately a flat struct of optional fields
/// rather than a generic map: a map would be the back door through which
/// source-specific fields reach queries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeAttrs {
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub cmdline: Option<String>,
    pub exe_path: Option<String>,
    pub start_ts: Option<Timestamp>,
    pub path: Option<String>,
    /// The other name an event gave the file, where `path` is the one it is
    /// known by afterwards: what a rename took from it, or the name a hard
    /// link left in place beside the new one. No attribute of a node: the
    /// graph keeps it as one of the file's names.
    pub former_path: Option<Box<str>>,
    pub local_addr: Option<String>,
    pub local_port: Option<u16>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub username: Option<String>,
    /// The machine the entity was recorded on, by name or by the log's own id.
    /// Shared, unlike the texts above: every node of a host has the same one,
    /// and an event carries both its entities whole.
    pub host: Option<Arc<str>>,
}

impl NodeAttrs {
    /// The bytes of text held, which is the part of a node an input decides
    /// the size of.
    pub fn text_len(&self) -> usize {
        // Every field is named, so a new one cannot be left out unnoticed.
        let NodeAttrs {
            pid: _,
            ppid: _,
            cmdline,
            exe_path,
            start_ts: _,
            path,
            former_path,
            local_addr,
            local_port: _,
            remote_addr,
            remote_port: _,
            uid: _,
            gid: _,
            username,
            // Shared by every node of the host.
            host: _,
        } = self;
        [cmdline, exe_path, path, local_addr, remote_addr, username]
            .into_iter()
            .flatten()
            .map(String::len)
            .chain(former_path.as_deref().map(str::len))
            .sum()
    }
}

/// Which attribute of a node two events disagreed about. The discriminant
/// order is `NodeAttrs`'s field declaration order, and `merge_from` sets bit
/// `as_index()` for a conflict in that field. Reordering either list breaks
/// the mapping a stored snapshot already uses, so do not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AttrField {
    Pid,
    Ppid,
    Cmdline,
    ExePath,
    StartTs,
    Path,
    LocalAddr,
    LocalPort,
    RemoteAddr,
    RemotePort,
    Uid,
    Gid,
    Username,
    Host,
}

impl AttrField {
    pub const COUNT: usize = 14;

    pub const ALL: [AttrField; AttrField::COUNT] = [
        AttrField::Pid,
        AttrField::Ppid,
        AttrField::Cmdline,
        AttrField::ExePath,
        AttrField::StartTs,
        AttrField::Path,
        AttrField::LocalAddr,
        AttrField::LocalPort,
        AttrField::RemoteAddr,
        AttrField::RemotePort,
        AttrField::Uid,
        AttrField::Gid,
        AttrField::Username,
        AttrField::Host,
    ];

    pub fn as_index(self) -> usize {
        self as usize
    }

    /// The field's name as the struct spells it. This is display text and a
    /// JSON key, so it is part of the inspect document's contract.
    pub fn name(self) -> &'static str {
        match self {
            AttrField::Pid => "pid",
            AttrField::Ppid => "ppid",
            AttrField::Cmdline => "cmdline",
            AttrField::ExePath => "exe_path",
            AttrField::StartTs => "start_ts",
            AttrField::Path => "path",
            AttrField::LocalAddr => "local_addr",
            AttrField::LocalPort => "local_port",
            AttrField::RemoteAddr => "remote_addr",
            AttrField::RemotePort => "remote_port",
            AttrField::Uid => "uid",
            AttrField::Gid => "gid",
            AttrField::Username => "username",
            AttrField::Host => "host",
        }
    }

    /// The field a stored index names, or `None` if a snapshot carries an
    /// index this build has no field for. A forged or future index must not
    /// panic a reader.
    pub fn from_index(i: usize) -> Option<AttrField> {
        AttrField::ALL.get(i).copied()
    }
}

const _: () = assert!(AttrField::ALL.len() == AttrField::COUNT);
// `merge_from` builds its mask with `1u16 << as_index()`, so a 17th field would
// shift past the end and drop conflicts without a word. Keep this beside the
// existing `ALL.len() == COUNT` assert.
const _: () = assert!(AttrField::COUNT <= 16);

macro_rules! merge_field {
    ($mask:ident, $self:ident, $other:ident, $field:ident, $bit:expr) => {
        match (&$self.$field, &$other.$field) {
            (None, Some(v)) => $self.$field = Some(v.clone()),
            (Some(a), Some(b)) if a != b => $mask |= 1u16 << $bit.as_index(),
            _ => {}
        }
    };
}

impl NodeAttrs {
    /// First-seen non-`None` value wins. Returns one bit per field that
    /// disagreed, indexed by `AttrField::as_index()`. `count_ones()` is the
    /// conflict count the caller records in the ingest report — that identity
    /// is what keeps `attr_conflicts` meaning what it has always meant.
    ///
    /// The discarded value is deliberately not returned: it would mean
    /// allocating on a path that almost never conflicts. The caller still
    /// holds `other`, so it reads the discarded value out of there for each
    /// set bit, via `attr_as_string`.
    pub fn merge_from(&mut self, other: &NodeAttrs) -> u16 {
        let mut mask = 0u16;
        merge_field!(mask, self, other, pid, AttrField::Pid);
        merge_field!(mask, self, other, ppid, AttrField::Ppid);
        merge_field!(mask, self, other, cmdline, AttrField::Cmdline);
        merge_field!(mask, self, other, exe_path, AttrField::ExePath);
        merge_field!(mask, self, other, start_ts, AttrField::StartTs);
        merge_field!(mask, self, other, path, AttrField::Path);
        merge_field!(mask, self, other, local_addr, AttrField::LocalAddr);
        merge_field!(mask, self, other, local_port, AttrField::LocalPort);
        merge_field!(mask, self, other, remote_addr, AttrField::RemoteAddr);
        merge_field!(mask, self, other, remote_port, AttrField::RemotePort);
        merge_field!(mask, self, other, uid, AttrField::Uid);
        merge_field!(mask, self, other, gid, AttrField::Gid);
        merge_field!(mask, self, other, username, AttrField::Username);
        merge_field!(mask, self, other, host, AttrField::Host);
        mask
    }

    /// The field's value rendered for a diagnostic, or `None` when the field
    /// is absent. Only called when a conflict bit is set, so its cost does not
    /// reach the ordinary merge path.
    pub fn attr_as_string(&self, field: AttrField) -> Option<String> {
        match field {
            AttrField::Pid => self.pid.map(|v| v.to_string()),
            AttrField::Ppid => self.ppid.map(|v| v.to_string()),
            AttrField::Cmdline => self.cmdline.clone(),
            AttrField::ExePath => self.exe_path.clone(),
            AttrField::StartTs => self.start_ts.map(|v| v.0.to_string()),
            AttrField::Path => self.path.clone(),
            AttrField::LocalAddr => self.local_addr.clone(),
            AttrField::LocalPort => self.local_port.map(|v| v.to_string()),
            AttrField::RemoteAddr => self.remote_addr.clone(),
            AttrField::RemotePort => self.remote_port.map(|v| v.to_string()),
            AttrField::Uid => self.uid.map(|v| v.to_string()),
            AttrField::Gid => self.gid.map(|v| v.to_string()),
            AttrField::Username => self.username.clone(),
            AttrField::Host => self.host.as_deref().map(str::to_string),
        }
    }
}

/// An entity as named by one event, carrying whatever attributes that event
/// revealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityRef {
    pub id: EntityId,
    pub kind: NodeKind,
    pub attrs: NodeAttrs,
}

impl EntityRef {
    pub fn new(id: EntityId, kind: NodeKind) -> Self {
        Self {
            id,
            kind,
            attrs: NodeAttrs::default(),
        }
    }
}

/// One telemetry fact, before it becomes graph structure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub ts: Timestamp,
    pub kind: EdgeKind,
    pub src: EntityRef,
    pub dst: EntityRef,
    /// Record offset within the origin file. The provenance of the provenance:
    /// every edge must remain traceable to the telemetry record that produced it.
    pub source_offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventInvalid {
    SrcKind { expected: NodeKind, found: NodeKind },
    DstKind { expected: NodeKind, found: NodeKind },
}

impl Event {
    pub fn validate(&self) -> Result<(), EventInvalid> {
        let (want_src, want_dst) = self.kind.endpoints();
        if self.src.kind != want_src {
            return Err(EventInvalid::SrcKind {
                expected: want_src,
                found: self.src.kind,
            });
        }
        if self.dst.kind != want_dst {
            return Err(EventInvalid::DstKind {
                expected: want_dst,
                found: self.dst.kind,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EdgeKind, EntityId, NodeKind, Timestamp};

    fn proc_ref(id: u128) -> EntityRef {
        EntityRef::new(EntityId(id), NodeKind::Process)
    }

    fn file_ref(id: u128) -> EntityRef {
        EntityRef::new(EntityId(id), NodeKind::File)
    }

    #[test]
    fn count_ones_reproduces_the_old_conflict_count() {
        // Each row: (first attrs, second attrs, how many fields disagree).
        // The old merge_from returned the third column; count_ones() must equal it.
        let cases: [(NodeAttrs, NodeAttrs, u32); 4] = [
            (NodeAttrs::default(), NodeAttrs::default(), 0),
            (
                NodeAttrs {
                    pid: Some(1),
                    ..Default::default()
                },
                NodeAttrs {
                    pid: Some(2),
                    ..Default::default()
                },
                1,
            ),
            (
                NodeAttrs {
                    pid: Some(1),
                    uid: Some(7),
                    ..Default::default()
                },
                NodeAttrs {
                    pid: Some(2),
                    uid: Some(8),
                    ..Default::default()
                },
                2,
            ),
            // A None on either side is not a disagreement.
            (
                NodeAttrs {
                    pid: Some(1),
                    ..Default::default()
                },
                NodeAttrs {
                    uid: Some(8),
                    ..Default::default()
                },
                0,
            ),
        ];
        for (i, (a, b, expected)) in cases.into_iter().enumerate() {
            let mut a = a;
            assert_eq!(a.merge_from(&b).count_ones(), expected, "case {i}");
        }
    }

    #[test]
    fn every_field_sets_its_own_bit_and_no_other() {
        for field in AttrField::ALL {
            let mut a = NodeAttrs::default();
            let mut b = NodeAttrs::default();
            set_distinct_pair(&mut a, &mut b, field);
            let mask = a.merge_from(&b);
            assert_eq!(
                mask,
                1u16 << field.as_index(),
                "{} set the wrong bit: {mask:#b}",
                field.name()
            );
        }
    }

    /// Put two different values in `field` and nothing else, so exactly one bit
    /// can be set. Every arm must differ between `a` and `b`.
    fn set_distinct_pair(a: &mut NodeAttrs, b: &mut NodeAttrs, field: AttrField) {
        match field {
            AttrField::Pid => {
                a.pid = Some(1);
                b.pid = Some(2);
            }
            AttrField::Ppid => {
                a.ppid = Some(1);
                b.ppid = Some(2);
            }
            AttrField::Cmdline => {
                a.cmdline = Some("a".into());
                b.cmdline = Some("b".into());
            }
            AttrField::ExePath => {
                a.exe_path = Some("a".into());
                b.exe_path = Some("b".into());
            }
            AttrField::StartTs => {
                a.start_ts = Some(Timestamp(1));
                b.start_ts = Some(Timestamp(2));
            }
            AttrField::Path => {
                a.path = Some("a".into());
                b.path = Some("b".into());
            }
            AttrField::LocalAddr => {
                a.local_addr = Some("a".into());
                b.local_addr = Some("b".into());
            }
            AttrField::LocalPort => {
                a.local_port = Some(1);
                b.local_port = Some(2);
            }
            AttrField::RemoteAddr => {
                a.remote_addr = Some("a".into());
                b.remote_addr = Some("b".into());
            }
            AttrField::RemotePort => {
                a.remote_port = Some(1);
                b.remote_port = Some(2);
            }
            AttrField::Uid => {
                a.uid = Some(1);
                b.uid = Some(2);
            }
            AttrField::Gid => {
                a.gid = Some(1);
                b.gid = Some(2);
            }
            AttrField::Username => {
                a.username = Some("a".into());
                b.username = Some("b".into());
            }
            AttrField::Host => {
                a.host = Some("a".into());
                b.host = Some("b".into());
            }
        }
    }

    #[test]
    fn all_is_ordered_by_discriminant_so_from_index_cannot_lie() {
        // `from_index` is `ALL.get(i)`, and the snapshot read path turns a stored
        // index back into a field through it. Reordering `ALL` alone would make
        // every stored conflict read back against the wrong attribute, and the
        // discriminant pin test would not notice, because it checks `as_index()`.
        for (i, field) in AttrField::ALL.into_iter().enumerate() {
            assert_eq!(field.as_index(), i, "ALL[{i}] is {}", field.name());
            assert_eq!(AttrField::from_index(i), Some(field));
        }
    }

    #[test]
    fn the_discriminants_are_pinned_because_a_snapshot_stores_them() {
        // Snapshot format 9 persists `as_index()` values. A reorder of the enum and
        // the `merge_field!` calls, done consistently, passes every other test here,
        // so these literals are the only thing guarding the stored mapping.
        // Changing any of them is a format break, not a refactor.
        assert_eq!(AttrField::Pid.as_index(), 0);
        assert_eq!(AttrField::Ppid.as_index(), 1);
        assert_eq!(AttrField::Cmdline.as_index(), 2);
        assert_eq!(AttrField::ExePath.as_index(), 3);
        assert_eq!(AttrField::StartTs.as_index(), 4);
        assert_eq!(AttrField::Path.as_index(), 5);
        assert_eq!(AttrField::LocalAddr.as_index(), 6);
        assert_eq!(AttrField::LocalPort.as_index(), 7);
        assert_eq!(AttrField::RemoteAddr.as_index(), 8);
        assert_eq!(AttrField::RemotePort.as_index(), 9);
        assert_eq!(AttrField::Uid.as_index(), 10);
        assert_eq!(AttrField::Gid.as_index(), 11);
        assert_eq!(AttrField::Username.as_index(), 12);
        assert_eq!(AttrField::Host.as_index(), 13);
        assert_eq!(AttrField::COUNT, 14);
    }

    #[test]
    fn from_index_names_a_field_or_declines_without_panicking() {
        assert_eq!(AttrField::from_index(0), Some(AttrField::Pid));
        assert_eq!(AttrField::from_index(12), Some(AttrField::Username));
        assert_eq!(AttrField::from_index(13), Some(AttrField::Host));
        assert_eq!(AttrField::from_index(14), None);
        assert_eq!(AttrField::from_index(usize::MAX), None);
    }

    #[test]
    fn attr_as_string_renders_every_field_and_absence() {
        let full = NodeAttrs {
            pid: Some(4),
            ppid: Some(5),
            cmdline: Some("c".into()),
            exe_path: Some("e".into()),
            start_ts: Some(Timestamp(7)),
            path: Some("p".into()),
            former_path: None,
            local_addr: Some("la".into()),
            local_port: Some(8),
            remote_addr: Some("ra".into()),
            remote_port: Some(9),
            uid: Some(10),
            gid: Some(11),
            username: Some("u".into()),
            host: Some("h".into()),
        };
        assert_eq!(full.attr_as_string(AttrField::Pid).as_deref(), Some("4"));
        assert_eq!(
            full.attr_as_string(AttrField::StartTs).as_deref(),
            Some("7")
        );
        assert_eq!(
            full.attr_as_string(AttrField::Username).as_deref(),
            Some("u")
        );
        // The brief's three spot checks leave ten arms unpinned (a Uid arm that
        // read gid passed), so pin every field against its distinct value.
        let expected = [
            "4", "5", "c", "e", "7", "p", "la", "8", "ra", "9", "10", "11", "u", "h",
        ];
        for (field, want) in AttrField::ALL.into_iter().zip(expected) {
            assert_eq!(
                full.attr_as_string(field).as_deref(),
                Some(want),
                "{}",
                field.name()
            );
        }
        let empty = NodeAttrs::default();
        for field in AttrField::ALL {
            assert_eq!(empty.attr_as_string(field), None, "{}", field.name());
        }
    }

    #[test]
    fn two_hosts_on_one_node_are_one_conflict_and_the_first_stays() {
        let on = |h: &str| NodeAttrs {
            host: Some(h.into()),
            ..NodeAttrs::default()
        };
        let mut a = on("alpha");
        assert_eq!(a.merge_from(&on("alpha")), 0);
        assert_eq!(a.merge_from(&on("beta")), 1 << AttrField::Host.as_index());
        assert_eq!(a.host.as_deref(), Some("alpha"));
        assert_eq!(
            a.text_len(),
            0,
            "a host's name is shared, not the node's own"
        );
    }

    #[test]
    fn valid_event_passes_validation() {
        let ev = Event {
            ts: Timestamp(10),
            kind: EdgeKind::Write,
            src: proc_ref(1),
            dst: file_ref(2),
            source_offset: 99,
        };
        assert_eq!(ev.validate(), Ok(()));
    }

    #[test]
    fn event_with_swapped_endpoints_is_rejected() {
        let ev = Event {
            ts: Timestamp(10),
            kind: EdgeKind::Write,
            src: file_ref(2),
            dst: proc_ref(1),
            source_offset: 99,
        };
        assert_eq!(
            ev.validate(),
            Err(EventInvalid::SrcKind {
                expected: NodeKind::Process,
                found: NodeKind::File
            })
        );
    }

    #[test]
    fn merge_keeps_first_seen_and_counts_conflicts() {
        let mut first = NodeAttrs {
            pid: Some(42),
            cmdline: Some("wget http://host/x".to_string()),
            ..NodeAttrs::default()
        };
        let later = NodeAttrs {
            pid: Some(42),                               // agrees, not a conflict
            cmdline: Some("something else".to_string()), // conflicts
            exe_path: Some("/usr/bin/wget".to_string()), // fills a gap
            ..NodeAttrs::default()
        };

        let conflicts = first.merge_from(&later);

        assert_eq!(conflicts.count_ones(), 1);
        assert_eq!(conflicts, 1u16 << AttrField::Cmdline.as_index());
        assert_eq!(first.pid, Some(42));
        assert_eq!(first.cmdline.as_deref(), Some("wget http://host/x"));
        assert_eq!(first.exe_path.as_deref(), Some("/usr/bin/wget"));
    }

    #[test]
    fn merge_into_empty_fills_every_field_without_conflicts() {
        let mut empty = NodeAttrs::default();
        let full = NodeAttrs {
            pid: Some(1),
            ppid: Some(0),
            cmdline: Some("init".into()),
            exe_path: Some("/sbin/init".into()),
            start_ts: Some(Timestamp(5)),
            path: Some("/sbin/init".into()),
            former_path: None,
            local_addr: Some("127.0.0.1".into()),
            local_port: Some(80),
            remote_addr: Some("10.0.0.1".into()),
            remote_port: Some(443),
            uid: Some(0),
            gid: Some(1000),
            username: Some("root".into()),
            host: Some("alpha".into()),
        };
        assert_eq!(empty.merge_from(&full), 0);
        assert_eq!(empty, full);
    }
    fn sock_ref(id: u128) -> EntityRef {
        EntityRef::new(EntityId(id), NodeKind::UnixSocket)
    }

    /// `ConnectUnix` exists BECAUSE `Connect` cannot carry this. `validate`
    /// checks both ends against `endpoints()`, and `GraphBuilder::push`
    /// calls it on every event, so a unix connect sent as `Connect` would
    /// not be stored at all — it would be dropped and counted, with both
    /// ends severed, which is worse than the damage the socket node was
    /// added to remove.
    ///
    /// The second half of this test is the one that documents that, and it
    /// is why the edge kind is not optional.
    #[test]
    fn a_unix_connect_validates_only_as_connect_unix() {
        let good = Event {
            ts: Timestamp(10),
            kind: EdgeKind::ConnectUnix,
            src: proc_ref(1),
            dst: sock_ref(2),
            source_offset: 99,
        };
        assert_eq!(good.validate(), Ok(()));

        let bad = Event {
            kind: EdgeKind::Connect,
            ..good
        };
        assert_eq!(
            bad.validate(),
            Err(EventInvalid::DstKind {
                expected: NodeKind::NetworkEndpoint,
                found: NodeKind::UnixSocket,
            })
        );
    }
}
