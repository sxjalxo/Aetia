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
    pub local_addr: Option<String>,
    pub local_port: Option<u16>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub username: Option<String>,
}

macro_rules! merge_field {
    ($conflicts:ident, $self:ident, $other:ident, $field:ident) => {
        match (&$self.$field, &$other.$field) {
            (None, Some(v)) => $self.$field = Some(v.clone()),
            (Some(a), Some(b)) if a != b => $conflicts += 1,
            _ => {}
        }
    };
}

impl NodeAttrs {
    /// First-seen non-`None` value wins. Returns how many fields disagreed;
    /// the caller records that count in the ingest report.
    pub fn merge_from(&mut self, other: &NodeAttrs) -> u32 {
        let mut conflicts = 0u32;
        merge_field!(conflicts, self, other, pid);
        merge_field!(conflicts, self, other, ppid);
        merge_field!(conflicts, self, other, cmdline);
        merge_field!(conflicts, self, other, exe_path);
        merge_field!(conflicts, self, other, start_ts);
        merge_field!(conflicts, self, other, path);
        merge_field!(conflicts, self, other, local_addr);
        merge_field!(conflicts, self, other, local_port);
        merge_field!(conflicts, self, other, remote_addr);
        merge_field!(conflicts, self, other, remote_port);
        merge_field!(conflicts, self, other, uid);
        merge_field!(conflicts, self, other, gid);
        merge_field!(conflicts, self, other, username);
        conflicts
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

        assert_eq!(conflicts, 1);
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
            local_addr: Some("127.0.0.1".into()),
            local_port: Some(80),
            remote_addr: Some("10.0.0.1".into()),
            remote_port: Some(443),
            uid: Some(0),
            gid: Some(1000),
            username: Some("root".into()),
        };
        assert_eq!(empty.merge_from(&full), 0);
        assert_eq!(empty, full);
    }
}
