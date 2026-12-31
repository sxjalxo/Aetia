use aetia_model::{Counted, EntityId, EntityRef, NodeAttrs, NodeKind, Timestamp};
use apache_avro::types::Value;

use crate::value::{as_enum, as_i32, as_i64, as_str, as_uuid, attr, field, Acct};

/// The CDM record types `entity_from_record` maps. Kept beside the mapper and
/// pinned to it by `the_mapped_types_list_agrees_with_the_mapper` and its
/// `_on_cdm20` counterpart, because a type that drifts out of this list would
/// have its failures reported as a mapping gap when they are in fact damage.
pub(crate) const MAPPED_TYPES: [&str; 6] = [
    "Subject",
    "FileObject",
    "UnnamedPipeObject",
    "IpcObject",
    "NetFlowObject",
    "Principal",
];

/// Why `entity_from_record` returned `None` for this record, as a tally key.
///
/// Every reason is either a GAP (no mapping in this adapter; expected, ignore)
/// or DAMAGE (the input is not what CDM says it should be; investigate):
/// - `<Type>`: GAP, a type with no mapping (e.g. `SrcSinkObject`).
/// - `Subject of type <T>`: GAP, a subject that is not a process.
/// - `IpcObject of type <T>`: GAP, an IPC object this model has no kind for.
/// - `<Type> with an undecodable uuid`: DAMAGE, a mapped type whose `uuid`
///   is missing or does not decode.
/// - `Subject with a missing or unreadable type`: DAMAGE.
/// - `IpcObject with a missing or unreadable type`: DAMAGE.
/// - `<Type> that could not be mapped`: DAMAGE, a mapped type that failed for
///   a reason not listed above. This is a catch-all with no reachable path
///   today: once its uuid decodes, a mapped type either succeeds or has one of
///   the reasons above, so no input produces it. It stays so a future mapping
///   that can fail is still counted.
pub(crate) fn unsupported_reason(name: &str, value: &Value) -> String {
    if !MAPPED_TYPES.contains(&name) {
        return name.to_string();
    }
    if field(value, "uuid").and_then(as_uuid).is_none() {
        return format!("{name} with an undecodable uuid");
    }
    if name == "Subject" {
        return match field(value, "type").and_then(as_enum) {
            Some(t) if t != "SUBJECT_PROCESS" => format!("Subject of type {t}"),
            _ => "Subject with a missing or unreadable type".to_string(),
        };
    }
    if name == "IpcObject" {
        return match field(value, "type").and_then(as_enum) {
            Some(t) => format!("IpcObject of type {t}"),
            None => "IpcObject with a missing or unreadable type".to_string(),
        };
    }
    format!("{name} that could not be mapped")
}

/// Attributes this adapter had to discard, by attribute.
///
/// Counted only when the field was PRESENT and could not be used. An absent
/// field loses nothing and is not counted, which is the distinction the
/// attribute itself cannot carry: both reach `NodeAttrs` as `None`.
///
/// Per RECORD, not per entity: a duplicate record whose attribute is unusable
/// counts here even though the index drops the entity, the same way `records`
/// and `unsupported` count attempts rather than survivors.
///
/// Eight of the nine are entity attributes, read in pass one as the index is
/// built. The ninth, `event_path`, is read on the event path -- also in pass
/// one, which visits every `Event` record -- and its record keeps no node at
/// all, so "per RECORD" above is what makes one struct hold both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttrLoss {
    /// A `cid` that is not a `u32`, so a process has no pid. Since CDM types
    /// `cid` as a signed int, the only way to fail is a negative value, which
    /// may well be the same "none" sentinel `is_negative_sentinel` reads
    /// elsewhere. It is still counted here, because the E3 trace contained no
    /// such record and reclassifying an unobserved case would be a guess
    /// dressed as a reading. A trace that shows one settles it.
    pub pid: u64,
    /// A `startTimestampNanos` that is not an `i64`.
    pub start_ts: u64,
    /// A `localPort` or `remotePort` outside `u16`.
    pub port: u64,
    /// A `userId` that is not numeric on this platform.
    pub uid: u64,
    /// A `cmdLine` that is not a string. Under CDM's own schema the field is a
    /// `["null","string"]` union, so this cannot fire; it is reachable through
    /// `build --schema`, where the operator supplies the schema. Counted
    /// rather than assumed away, because the schema is not this project's to
    /// guarantee. Also a `cmdLine` or `exec` among an event's `properties`,
    /// where CADETS puts them, and which CDM types as a map of strings.
    pub cmdline: u64,
    /// A `localAddress` that is not a string. CDM types this one as a plain
    /// `"string"` -- required, not a union -- so under CDM's own schema it can
    /// be neither absent, nor null, nor a non-string. Reachable only through
    /// `build --schema`.
    pub local_addr: u64,
    /// A `remoteAddress` that is not a string. Same as `local_addr`: a
    /// required `"string"` in CDM, not a union.
    pub remote_addr: u64,
    /// A `username` that is not a string. A `["null","string"]` union, as
    /// `cmdline` is.
    ///
    /// Finer-grained than `port`, which counts `localPort` and `remotePort`
    /// together: the two ports are the same kind of thing, while an address
    /// and a name are distinct slots. The asymmetry is deliberate.
    pub username: u64,
    /// A `predicateObjectPath` that is not a string, or a rename's
    /// `predicateObject2Path`, its new name. The only attribute this
    /// adapter reads on the EVENT path, and the only counted one whose record
    /// keeps no node: an event is a relationship, not an entity.
    ///
    /// Counted in pass one, which already visits every `Event` record and is
    /// the only pass holding an `AttrLoss`. Pass two reads the field again for
    /// use and accounts for its own discard as an exemption, because a valid
    /// path dropped for a non-`File` target converted successfully and is no
    /// loss.
    ///
    /// A `["null","string"]` union in CDM, as `cmdline` is, so this cannot
    /// fire under CDM's own schema; it is reachable through `build --schema`.
    pub event_path: u64,
    /// Set when an increment above, or the sum of them, overflowed a `u64`.
    ///
    /// The counters are persisted as `values_dropped`, so a wrapped one would
    /// be a stored lie. `Fidelity::checked_from` refuses a flagged accounting
    /// and the build writes no snapshot. Unreachable at any real trace size --
    /// E3 is 13.9M records against a 2^64 ceiling -- and checked anyway,
    /// because the persisted number cannot be allowed to be wrong.
    pub overflowed: bool,
}

impl AttrLoss {
    /// The nine counts as one, carrying the overflow flag of the increments
    /// that produced them and of this sum.
    pub fn total(&self) -> Counted {
        let mut t = Counted {
            value: 0,
            overflowed: self.overflowed,
        };
        for n in [
            self.pid,
            self.start_ts,
            self.port,
            self.uid,
            self.cmdline,
            self.local_addr,
            self.remote_addr,
            self.username,
            self.event_path,
        ] {
            t.add(n);
        }
        t
    }

    /// Every non-zero attribute, for a report that names what was lost.
    pub fn named(&self) -> Vec<(&'static str, u64)> {
        [
            ("pid", self.pid),
            ("start_ts", self.start_ts),
            ("port", self.port),
            ("uid", self.uid),
            ("cmdline", self.cmdline),
            ("local_addr", self.local_addr),
            ("remote_addr", self.remote_addr),
            ("username", self.username),
            ("event_path", self.event_path),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .collect()
    }
}

/// Whether a present value is one of CADETS's negative "none" sentinels.
///
/// CDM types a port as a signed int and a `userId` as a string, so a source
/// with nothing to report has no null to write INSIDE either field and writes
/// -1 instead: as a number in the first case, as the text "-1" in the second.
/// Both mean absent, so neither is a lost value.
///
/// Measured on the E3 trace, over 13,911,713 records: all 9,739 unusable ports
/// were -1, none exceeded 65535, and the single unusable `userId` was "-1".
/// Counting those would have published 9,740 lost attributes for a trace that
/// lost none.
/// The CADETS producer's "this object has no path", written in the field a
/// path would occupy.
///
/// It is not a path, and storing it made it one. Measured on the committed E3
/// snapshot: `why "path:<unknown>"` resolves to **21,355 File nodes**, so a
/// selector that should name one file named 21,355 unrelated ones, and the
/// attribute appeared in answers as though the trace had said it. Over the
/// first 3,000,000 E3 records, 52,460 events carry it and 42,996 of those
/// reached a `File` node and became its path.
///
/// Treated as absence, on the same ground as `is_negative_sentinel`: absent is
/// not a lost value, so nothing is counted for it.
///
/// **The cost, stated.** Angle brackets are legal in a FreeBSD path, so a file
/// genuinely named `<unknown>` is read as unnamed. That trade is deliberate:
/// one hypothetical file against 21,355 measured false matches. The comparison
/// is exact -- no trimming, no case folding -- so nothing else is swept up
/// with it.
pub(crate) const UNKNOWN_PATH: &str = "<unknown>";

fn is_negative_sentinel(v: &Value) -> bool {
    if let Some(n) = as_i32(v) {
        return n < 0;
    }
    as_str(v)
        .and_then(|s| s.parse::<i64>().ok())
        .is_some_and(|n| n < 0)
}

/// A CDM entity record as an `EntityRef`, or `None` when this adapter does not
/// map that record type. `None` is the caller's signal to count an unsupported
/// record rather than to skip silently.
pub(crate) fn entity_from_record(
    name: &str,
    value: &Value,
    lost: &mut AttrLoss,
) -> Option<EntityRef> {
    let id = EntityId(as_uuid(field(value, "uuid")?)?);

    let (kind, attrs) = match name {
        "Subject" => {
            // Only processes are entities in our model. Threads, units and
            // basic blocks describe execution inside a process, which the
            // canonical model deliberately does not represent.
            if as_enum(field(value, "type")?)? != "SUBJECT_PROCESS" {
                return None;
            }
            // `ppid` stays unset on purpose: CDM gives `parentSubject` as a
            // UUID, not a pid, and the parent relationship reaches the graph
            // as a Spawn edge from the fork event — which is the telemetry
            // fact rather than a convenience derived from it.
            let attrs = NodeAttrs {
                pid: attr(value, "cid")
                    .read(Acct::Count(&mut lost.pid, &mut lost.overflowed), |v| {
                        as_i32(v).and_then(|n| u32::try_from(n).ok())
                    }),
                cmdline: attr(value, "cmdLine")
                    .read(Acct::Count(&mut lost.cmdline, &mut lost.overflowed), |v| {
                        as_str(v).map(str::to_string)
                    }),
                start_ts: attr(value, "startTimestampNanos")
                    .read(Acct::Count(&mut lost.start_ts, &mut lost.overflowed), |v| {
                        as_i64(v).map(Timestamp)
                    }),
                ..NodeAttrs::default()
            };
            (NodeKind::Process, attrs)
        }
        // CDM18's FileObject has no path field at all. A file's name reaches
        // the graph only via an Event's predicateObjectPath.
        //
        // A unix socket is a FileObject of its own subtype, and took the
        // `File` kind until format 14: on E3 four in five FileObject records
        // are sockets, so 352,796 of the graph's 412,063 `File` nodes were
        // not files. A subtype this build has no name for is a file, as every
        // record of this type was before: the type is a hint about a file and
        // the only one that changes the kind is this one.
        "FileObject" => match field(value, "type").and_then(as_enum) {
            Some("FILE_OBJECT_UNIX_SOCKET") => (NodeKind::UnixSocket, NodeAttrs::default()),
            _ => (NodeKind::File, NodeAttrs::default()),
        },
        "UnnamedPipeObject" => (NodeKind::Pipe, NodeAttrs::default()),
        // CDM20 replaced UnnamedPipeObject with IpcObject, one record covering
        // pipes AND unix sockets with a subtype. Both are byte channels between
        // processes, and each gets the kind its subtype names: the sockets
        // went to Pipe until format 13, because the edge kind is chosen from
        // the object's node kind and no UnixSocket edge carried transit. On
        // E5 that made 16,157 of 421,107 channel nodes, 3.8%, pipes that are
        // not pipes. `SocketWrite` and `SocketRead` now carry what goes
        // through one, and `ConnectUnix`, which the auditd adapter has always
        // emitted, carries a connect to one.
        //
        // The record has no path field, and a path on an Event is attached to
        // a File only, so these nodes stay unnamed whichever kind they take;
        // the subtype beyond pipe-or-socket still survives nowhere. An
        // IpcObject that names its two ends is replaced by them in `KindIndex`,
        // which reads the record type and not the kind, so that holds for both.
        //
        // Netlink is a channel to the KERNEL rather than between processes, and
        // the two Windows mechanisms have no kind here, so those are refused.
        "IpcObject" => match as_enum(field(value, "type")?)? {
            "IPC_OBJECT_PIPE_NAMED" | "IPC_OBJECT_PIPE_UNNAMED" => {
                (NodeKind::Pipe, NodeAttrs::default())
            }
            "IPC_OBJECT_SOCKET_PATHNAME"
            | "IPC_OBJECT_SOCKET_ABSTRACT"
            | "IPC_OBJECT_SOCKET_PAIR"
            | "IPC_OBJECT_SOCKET_UNNAMED" => (NodeKind::UnixSocket, NodeAttrs::default()),
            _ => return None,
        },
        "NetFlowObject" => {
            // -1 means "no port" and is absence, not loss. A port ABOVE
            // 65535 is the opposite case: a real value this model cannot hold,
            // which is counted. E3 contained the first 9,739 times and the
            // second never.
            let port = |f: &str, n: &mut u64, over: &mut bool| {
                if field(value, f).is_some_and(is_negative_sentinel) {
                    return None;
                }
                attr(value, f).read(Acct::Count(n, over), |v| {
                    as_i32(v).and_then(|k| u16::try_from(k).ok())
                })
            };
            let local_port = port("localPort", &mut lost.port, &mut lost.overflowed);
            let remote_port = port("remotePort", &mut lost.port, &mut lost.overflowed);
            let attrs = NodeAttrs {
                local_addr: attr(value, "localAddress").read(
                    Acct::Count(&mut lost.local_addr, &mut lost.overflowed),
                    |v| as_str(v).map(str::to_string),
                ),
                local_port,
                remote_addr: attr(value, "remoteAddress").read(
                    Acct::Count(&mut lost.remote_addr, &mut lost.overflowed),
                    |v| as_str(v).map(str::to_string),
                ),
                remote_port,
                ..NodeAttrs::default()
            };
            (NodeKind::NetworkEndpoint, attrs)
        }
        "Principal" => {
            let attrs = NodeAttrs {
                // userId is a string in CDM and is not numeric on every
                // platform; a value that does not parse is left unset rather
                // than coerced into a wrong number.
                uid: if field(value, "userId").is_some_and(is_negative_sentinel) {
                    // "-1" is the string form of the same sentinel: absent,
                    // not lost. A `userId` that is not numeric AT ALL, such as
                    // a name, is a real value this column cannot hold and is
                    // counted.
                    None
                } else {
                    attr(value, "userId")
                        .read(Acct::Count(&mut lost.uid, &mut lost.overflowed), |v| {
                            as_str(v).and_then(|s| s.parse().ok())
                        })
                },
                username: attr(value, "username")
                    .read(Acct::Count(&mut lost.username, &mut lost.overflowed), |v| {
                        as_str(v).map(str::to_string)
                    }),
                ..NodeAttrs::default()
            };
            (NodeKind::User, attrs)
        }
        _ => return None,
    };

    Some(EntityRef { id, kind, attrs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EntityId, NodeKind};
    use apache_avro::types::Value;

    /// A throwaway counter keeps the call sites below about what they test.
    /// The counting itself has its own tests at the end of this module.
    fn entity_of(name: &str, v: &Value) -> Option<EntityRef> {
        entity_from_record(name, v, &mut AttrLoss::default())
    }

    fn rec(fields: Vec<(&str, Value)>) -> Value {
        Value::Record(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    fn uuid(n: u8) -> Value {
        let mut bytes = vec![0u8; 16];
        bytes[15] = n;
        Value::Fixed(16, bytes)
    }

    fn some(v: Value) -> Value {
        Value::Union(1, Box::new(v))
    }

    fn none() -> Value {
        Value::Union(0, Box::new(Value::Null))
    }

    #[test]
    fn a_process_subject_becomes_a_process_with_its_pid_and_cmdline() {
        let r = rec(vec![
            ("uuid", uuid(4)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", Value::Int(4991)),
            (
                "startTimestampNanos",
                Value::Long(1_523_014_338_000_000_000),
            ),
            ("cmdLine", some(Value::String("wget http://host/x".into()))),
        ]);
        let e = entity_of("Subject", &r).expect("mapped");
        assert_eq!(e.id, EntityId(4));
        assert_eq!(e.kind, NodeKind::Process);
        assert_eq!(e.attrs.pid, Some(4991));
        assert_eq!(e.attrs.cmdline.as_deref(), Some("wget http://host/x"));
        assert_eq!(
            e.attrs.start_ts.map(|t| t.0),
            Some(1_523_014_338_000_000_000)
        );
        assert_eq!(e.attrs.ppid, None, "ppid is deliberately not derived");
    }

    #[test]
    fn a_thread_subject_is_not_an_entity_in_our_model() {
        let r = rec(vec![
            ("uuid", uuid(5)),
            ("type", Value::Enum(1, "SUBJECT_THREAD".into())),
            ("cid", Value::Int(7)),
            ("startTimestampNanos", Value::Long(1)),
            ("cmdLine", none()),
        ]);
        assert!(entity_of("Subject", &r).is_none());
    }

    #[test]
    fn a_file_object_becomes_a_file_with_no_path() {
        let r = rec(vec![
            ("uuid", uuid(2)),
            ("type", Value::Enum(3, "FILE_OBJECT_FILE".into())),
        ]);
        let e = entity_of("FileObject", &r).expect("mapped");
        assert_eq!(e.kind, NodeKind::File);
        assert_eq!(
            e.attrs.path, None,
            "FileObject carries no path in CDM18; paths arrive on events"
        );
    }

    #[test]
    fn a_netflow_object_keeps_both_ends_of_the_connection() {
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("localAddress", Value::String("10.0.0.5".into())),
            ("localPort", Value::Int(51234)),
            ("remoteAddress", Value::String("81.49.200.166".into())),
            ("remotePort", Value::Int(80)),
        ]);
        let e = entity_of("NetFlowObject", &r).expect("mapped");
        assert_eq!(e.kind, NodeKind::NetworkEndpoint);
        assert_eq!(e.attrs.local_addr.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.attrs.local_port, Some(51234));
        assert_eq!(e.attrs.remote_addr.as_deref(), Some("81.49.200.166"));
        assert_eq!(e.attrs.remote_port, Some(80));
    }

    #[test]
    fn a_port_outside_sixteen_bits_is_dropped_rather_than_truncated() {
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("localAddress", Value::String("10.0.0.5".into())),
            ("localPort", Value::Int(-1)),
            ("remoteAddress", Value::String("81.49.200.166".into())),
            ("remotePort", Value::Int(70000)),
        ]);
        let e = entity_of("NetFlowObject", &r).expect("mapped");
        assert_eq!(e.attrs.local_port, None);
        assert_eq!(e.attrs.remote_port, None);
    }

    #[test]
    fn an_unnamed_pipe_becomes_a_pipe() {
        let r = rec(vec![("uuid", uuid(9))]);
        let e = entity_of("UnnamedPipeObject", &r).expect("mapped");
        assert_eq!(e.kind, NodeKind::Pipe);
    }

    fn ipc_record(n: u8, subtype: &str) -> Value {
        rec(vec![
            ("uuid", uuid(n)),
            ("type", Value::Enum(0, subtype.to_string())),
        ])
    }

    /// The subtypes are written out on both sides, so one that moves between
    /// them has to move here too. A pipe is a `Pipe` and a socket is a
    /// `UnixSocket`: before format 13 both were pipes, which is what made one
    /// in six of E5's pipes a thing that is not a pipe.
    #[test]
    fn every_ipc_subtype_lands_where_the_spec_says() {
        for (n, subtype, kind) in (1u8..)
            .zip([
                ("IPC_OBJECT_PIPE_NAMED", NodeKind::Pipe),
                ("IPC_OBJECT_PIPE_UNNAMED", NodeKind::Pipe),
                ("IPC_OBJECT_SOCKET_PATHNAME", NodeKind::UnixSocket),
                ("IPC_OBJECT_SOCKET_ABSTRACT", NodeKind::UnixSocket),
                ("IPC_OBJECT_SOCKET_PAIR", NodeKind::UnixSocket),
                ("IPC_OBJECT_SOCKET_UNNAMED", NodeKind::UnixSocket),
            ])
            .map(|(n, (subtype, kind))| (n, subtype, kind))
        {
            let e = entity_of("IpcObject", &ipc_record(n, subtype))
                .unwrap_or_else(|| panic!("{subtype} maps"));
            assert_eq!(e.kind, kind, "{subtype}");
            assert_eq!(e.id, EntityId(u128::from(n)), "{subtype}");
            assert_eq!(e.attrs, NodeAttrs::default(), "{subtype}");
        }
        for subtype in [
            "IPC_OBJECT_SOCKET_NETLINK",
            "IPC_OBJECT_WINDOWS_ALPC",
            "IPC_OBJECT_WINDOWS_MAILSLOT",
        ] {
            let r = ipc_record(1, subtype);
            assert!(entity_of("IpcObject", &r).is_none(), "{subtype} is refused");
            assert_eq!(
                unsupported_reason("IpcObject", &r),
                format!("IpcObject of type {subtype}")
            );
        }
    }

    /// `IpcObject` is in `MAPPED_TYPES`, so without an arm of its own a refusal
    /// would fall through to the damage catch-all. Netlink and the Windows
    /// types are gaps: the record was read and this model has no kind for it.
    #[test]
    fn a_refused_ipc_subtype_is_a_gap_and_not_damage() {
        let r = ipc_record(1, "IPC_OBJECT_SOCKET_NETLINK");
        let reason = unsupported_reason("IpcObject", &r);
        assert_eq!(reason, "IpcObject of type IPC_OBJECT_SOCKET_NETLINK");

        // A missing subtype IS damage: CDM says the field is required.
        let bare = rec(vec![("uuid", uuid(1))]);
        assert!(entity_of("IpcObject", &bare).is_none());
        assert_eq!(
            unsupported_reason("IpcObject", &bare),
            "IpcObject with a missing or unreadable type"
        );
    }

    /// New at union index 3 in CDM20. It is a provenance-tag node, which this
    /// adapter does not map, and it must still reach a counter as a gap.
    #[test]
    fn an_unknown_provenance_node_is_a_gap() {
        let r = rec(vec![("upnTagId", uuid(1))]);
        assert!(entity_of("UnknownProvenanceNode", &r).is_none());
        assert_eq!(
            unsupported_reason("UnknownProvenanceNode", &r),
            "UnknownProvenanceNode"
        );
    }

    /// CDM20 added `SrcSinkType` symbols. `SrcSinkObject` is unmapped, so its
    /// subtype is never consulted and a new one changes nothing.
    #[test]
    fn a_new_src_sink_symbol_is_handled_like_the_old_ones() {
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("type", Value::Enum(0, "SRCSINK_LOWPAN".to_string())),
        ]);
        assert!(entity_of("SrcSinkObject", &r).is_none());
        assert_eq!(unsupported_reason("SrcSinkObject", &r), "SrcSinkObject");
    }

    /// CDM20 moved fields from required to nullable. `field` unwraps unions, so
    /// a null reads as absent and a wrapped value reads as itself.
    #[test]
    fn the_nullability_sweep_really_is_absorbed() {
        let mut lost = AttrLoss::default();
        let subject = rec(vec![
            ("uuid", uuid(3)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".to_string())),
            ("localPrincipal", none()),
            ("cmdLine", some(Value::String("/run/app".to_string()))),
        ]);
        let e = entity_from_record("Subject", &subject, &mut lost)
            .expect("a null localPrincipal loses nothing");
        assert_eq!(e.kind, NodeKind::Process);
        assert_eq!(e.attrs.cmdline.as_deref(), Some("/run/app"));

        let netflow = rec(vec![
            ("uuid", uuid(4)),
            ("localAddress", none()),
            ("localPort", none()),
            ("remoteAddress", none()),
            ("remotePort", none()),
        ]);
        let e = entity_from_record("NetFlowObject", &netflow, &mut lost)
            .expect("an endpoint with nothing known is still an endpoint");
        assert_eq!(e.kind, NodeKind::NetworkEndpoint);
        assert_eq!(e.attrs, NodeAttrs::default());
        assert_eq!(lost, AttrLoss::default(), "a null is not a lost value");
    }

    /// The CDM20 half of `the_mapped_types_list_agrees_with_the_mapper`.
    /// `IpcObject` needs a subtype of its own where `Subject` needs another.
    #[test]
    fn the_mapped_types_list_agrees_with_the_mapper_on_cdm20() {
        for name in crate::value::DATUM_BRANCHES_V20 {
            let subtype = if name == "IpcObject" {
                "IPC_OBJECT_PIPE_UNNAMED"
            } else {
                "SUBJECT_PROCESS"
            };
            assert_eq!(
                entity_of(name, &ipc_record(1, subtype)).is_some(),
                MAPPED_TYPES.contains(&name),
                "{name} maps but is not listed in MAPPED_TYPES, or vice versa"
            );
        }
    }

    #[test]
    fn a_principal_becomes_a_user_with_a_numeric_uid_when_it_parses() {
        let r = rec(vec![
            ("uuid", uuid(7)),
            ("userId", Value::String("1001".into())),
            ("username", some(Value::String("sujal".into()))),
        ]);
        let e = entity_of("Principal", &r).expect("mapped");
        assert_eq!(e.kind, NodeKind::User);
        assert_eq!(e.attrs.uid, Some(1001));
        assert_eq!(e.attrs.username.as_deref(), Some("sujal"));
    }

    #[test]
    fn a_non_numeric_user_id_leaves_uid_unset_rather_than_guessing() {
        let r = rec(vec![
            ("uuid", uuid(8)),
            ("userId", Value::String("S-1-5-21-xyz".into())),
            ("username", none()),
        ]);
        let e = entity_of("Principal", &r).expect("mapped");
        assert_eq!(e.attrs.uid, None);
        assert_eq!(e.attrs.username, None);
    }

    #[test]
    fn record_types_outside_the_mapping_are_reported_as_unmapped() {
        for name in [
            "Host",
            "MemoryObject",
            "SrcSinkObject",
            "ProvenanceTagNode",
            "TimeMarker",
        ] {
            let r = rec(vec![("uuid", uuid(1))]);
            assert!(entity_of(name, &r).is_none(), "{name} should be unmapped");
        }
    }

    #[test]
    fn a_record_without_a_decodable_uuid_is_unmapped() {
        let r = rec(vec![("uuid", Value::Fixed(8, vec![0; 8]))]);
        assert!(entity_of("UnnamedPipeObject", &r).is_none());
    }

    #[test]
    fn the_mapped_types_list_agrees_with_the_mapper() {
        // A record carrying a decodable uuid and a process subject type, which
        // is enough for every mapped type to succeed. Any branch name that
        // maps must therefore be in MAPPED_TYPES, and any name that is not in
        // MAPPED_TYPES must fail to map — drift either way fails here rather
        // than silently mislabelling a drop as a gap.
        let value = rec(vec![
            ("uuid", uuid(1)),
            ("type", some(Value::Enum(0, "SUBJECT_PROCESS".into()))),
        ]);
        for name in crate::value::DATUM_BRANCHES {
            assert_eq!(
                entity_of(name, &value).is_some(),
                MAPPED_TYPES.contains(&name),
                "{name} maps but is not listed in MAPPED_TYPES, or vice versa"
            );
        }
    }

    /// A `cid` the model cannot hold is a LOST value; an absent `cid` lost
    /// nothing. Both reach `NodeAttrs.pid` as `None`, which is exactly why the
    /// counter exists.
    #[test]
    fn a_present_but_unusable_pid_is_counted_and_an_absent_one_is_not() {
        let mut lost = AttrLoss::default();
        let bad = rec(vec![
            ("uuid", uuid(1)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", Value::Int(-5)),
            ("startTimestampNanos", Value::Long(1)),
            ("cmdLine", none()),
        ]);
        let e = entity_from_record("Subject", &bad, &mut lost).expect("still maps");
        assert_eq!(e.attrs.pid, None, "the value is still dropped, not coerced");
        assert_eq!(lost.pid, 1);

        let mut absent = AttrLoss::default();
        let missing = rec(vec![
            ("uuid", uuid(2)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("startTimestampNanos", Value::Long(1)),
            ("cmdLine", none()),
        ]);
        entity_from_record("Subject", &missing, &mut absent).expect("still maps");
        assert_eq!(absent.pid, 0, "an absent field lost nothing");
        assert_eq!(absent.total().value, 0);
    }

    #[test]
    fn a_start_timestamp_of_the_wrong_type_is_counted() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(3)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", Value::Int(7)),
            ("startTimestampNanos", Value::String("not a number".into())),
            ("cmdLine", none()),
        ]);
        let e = entity_from_record("Subject", &r, &mut lost).expect("still maps");
        assert_eq!(e.attrs.start_ts, None);
        assert_eq!(lost.start_ts, 1);
        assert_eq!(lost.pid, 0, "the usable pid is untouched");
    }

    /// Both ports are dropped, and only ONE of them was lost. `-1` is the
    /// producer saying "no port" in a field CDM types as signed, so there was
    /// nothing to lose; 70000 is a real value this model cannot hold. Were
    /// both counted, the E3 trace would report 9,739 lost ports, every one of
    /// them a -1 that meant nothing was there.
    #[test]
    fn a_negative_port_is_absence_and_an_oversized_one_is_a_loss() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(4)),
            ("localAddress", Value::String("10.0.0.5".into())),
            ("localPort", Value::Int(-1)),
            ("remoteAddress", Value::String("81.49.200.166".into())),
            ("remotePort", Value::Int(70000)),
        ]);
        let e = entity_from_record("NetFlowObject", &r, &mut lost).expect("still maps");
        assert_eq!(e.attrs.local_port, None, "both values are still dropped");
        assert_eq!(e.attrs.remote_port, None);
        assert_eq!(lost.port, 1, "only the oversized one lost anything");
        assert_eq!(lost.named(), vec![("port", 1)]);
    }

    /// Two oversized ports on one record are two lost values, not one lost
    /// record: the counter is per attribute, which is the point of it.
    #[test]
    fn two_oversized_ports_on_one_record_are_counted_separately() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(5)),
            ("localPort", Value::Int(70000)),
            ("remotePort", Value::Int(99999)),
        ]);
        entity_from_record("NetFlowObject", &r, &mut lost).expect("still maps");
        assert_eq!(lost.port, 2);
    }

    /// The string form of the port sentinel, in the one field CDM types as
    /// text. The single `userId` the E3 trace could not parse was exactly
    /// this, so without the rule the published figure would have been 1 lost
    /// attribute for a value that was never there.
    #[test]
    fn a_user_id_of_minus_one_is_absence_and_not_a_lost_value() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("userId", Value::String("-1".into())),
            ("username", none()),
        ]);
        let e = entity_from_record("Principal", &r, &mut lost).expect("still maps");
        assert_eq!(e.attrs.uid, None);
        assert_eq!(lost, AttrLoss::default());
    }

    #[test]
    fn a_non_numeric_user_id_is_counted() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(5)),
            ("userId", Value::String("root".into())),
            ("username", none()),
        ]);
        let e = entity_from_record("Principal", &r, &mut lost).expect("still maps");
        assert_eq!(e.attrs.uid, None);
        assert_eq!(lost.uid, 1);
    }

    /// The counter must not fire for a record that simply does not carry the
    /// field. A trace of these would otherwise report a loss on every record.
    #[test]
    fn a_record_with_its_attributes_absent_counts_no_loss() {
        let mut lost = AttrLoss::default();
        entity_from_record("FileObject", &rec(vec![("uuid", uuid(6))]), &mut lost);
        entity_from_record(
            "UnnamedPipeObject",
            &rec(vec![("uuid", uuid(7))]),
            &mut lost,
        );
        entity_from_record("NetFlowObject", &rec(vec![("uuid", uuid(8))]), &mut lost);
        entity_from_record("Principal", &rec(vec![("uuid", uuid(9))]), &mut lost);
        assert_eq!(lost, AttrLoss::default(), "nothing present, nothing lost");
        assert!(lost.named().is_empty());
    }

    /// The trap this counter could have fallen into. Every optional CDM field
    /// is a union with `null`, and `field` returns a null union as
    /// `Some(&Value::Null)` rather than `None`. Were that treated as a present
    /// value, a `Principal` whose `userId` the producer wrote as null would be
    /// reported as a lost attribute, and the total would describe the shape of
    /// CDM instead of anything that went wrong.
    #[test]
    fn an_explicit_cdm_null_is_absence_and_not_a_lost_value() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("userId", none()),
            ("username", none()),
        ]);
        let e = entity_from_record("Principal", &r, &mut lost).expect("still maps");
        assert_eq!(e.attrs.uid, None);
        assert_eq!(
            lost,
            AttrLoss::default(),
            "null is the producer saying absent"
        );

        let mut subj = AttrLoss::default();
        let p = rec(vec![
            ("uuid", uuid(2)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", none()),
            ("startTimestampNanos", none()),
            ("cmdLine", none()),
        ]);
        entity_from_record("Subject", &p, &mut subj).expect("still maps");
        assert_eq!(subj, AttrLoss::default());
    }

    /// One counter over many records, since the report quotes a total for the
    /// whole input rather than for the record it happened on.
    #[test]
    fn the_counter_accumulates_across_records_and_names_what_it_lost() {
        let mut lost = AttrLoss::default();
        for n in 1..=3u8 {
            let r = rec(vec![
                ("uuid", uuid(n)),
                ("userId", Value::String("daemon".into())),
                ("username", none()),
            ]);
            entity_from_record("Principal", &r, &mut lost).expect("still maps");
        }
        assert_eq!(lost.uid, 3);
        assert_eq!(lost.total().value, 3);
        assert_eq!(lost.named(), vec![("uid", 3)]);
    }

    /// An entity with an undecodable UUID is rejected (`None`) and does not
    /// count a lost attribute. That it is then tallied as `unsupported` happens
    /// in `index.rs`; the end-to-end consequence for `Fidelity` is pinned by
    /// `the_cadets_source_declares_its_own_accounting` in `source.rs`.
    #[test]
    fn an_undecodable_uuid_rejects_the_entity_without_counting_a_lost_attribute() {
        let mut lost = AttrLoss::default();
        // A uuid that is not sixteen bytes wide fails `as_uuid`.
        let v = rec(vec![
            ("uuid", Value::Fixed(8, vec![0u8; 8])),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", Value::Int(1)),
            ("startTimestampNanos", Value::Long(1)),
            ("cmdLine", none()),
        ]);
        assert!(
            entity_from_record("Subject", &v, &mut lost).is_none(),
            "the entity is rejected"
        );
        assert_eq!(
            lost.total().value,
            0,
            "a rejection is not an attribute loss"
        );
    }

    /// The increment is checked, and the flag is what says so. A plain `+`
    /// would wrap to 0 and the snapshot would persist "no value was dropped"
    /// for a build that dropped every one of them. Reaching this from input is
    /// impossible at any trace size, so the brink is set directly.
    #[test]
    fn an_increment_past_the_ceiling_flags_the_accounting_rather_than_wrapping() {
        let mut lost = AttrLoss {
            uid: u64::MAX,
            ..AttrLoss::default()
        };
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("userId", Value::String("root".into())),
            ("username", none()),
        ]);
        entity_from_record("Principal", &r, &mut lost).expect("still maps");
        assert_eq!(lost.uid, u64::MAX, "the count stops rather than wrapping");
        assert!(lost.overflowed, "and says that it stopped");
        assert!(lost.total().overflowed, "which the total carries");
    }

    /// The nine counts can each be in range while their sum is not, so the
    /// sum is checked too and carries its own flag.
    #[test]
    fn a_total_that_does_not_fit_is_flagged_even_when_each_count_does() {
        let lost = AttrLoss {
            pid: u64::MAX,
            uid: 1,
            ..AttrLoss::default()
        };
        assert!(!lost.overflowed, "no increment overflowed");
        assert!(lost.total().overflowed, "but the sum of them does");
    }

    /// Each of the nine counters must reach `total()`. A field left out of
    /// that array is never counted, and `values_dropped` is quietly wrong
    /// while every other test still passes.
    #[test]
    fn every_attr_loss_field_reaches_the_total() {
        let one_each: [fn(&mut AttrLoss); 9] = [
            |l| l.pid = 1,
            |l| l.start_ts = 1,
            |l| l.port = 1,
            |l| l.uid = 1,
            |l| l.cmdline = 1,
            |l| l.local_addr = 1,
            |l| l.remote_addr = 1,
            |l| l.username = 1,
            |l| l.event_path = 1,
        ];
        for (i, set) in one_each.iter().enumerate() {
            let mut l = AttrLoss::default();
            set(&mut l);
            assert_eq!(l.total().value, 1, "field {i} is missing from total()");
        }
    }

    /// And each must reach `named()`, which is a SECOND array. A field in
    /// `total()` but not `named()` is counted and never named, so the build
    /// report's total exceeds the sum of its parts.
    #[test]
    fn every_attr_loss_field_reaches_the_named_breakdown() {
        type Setter = fn(&mut AttrLoss);
        let one_each: [(&str, Setter); 9] = [
            ("pid", |l| l.pid = 1),
            ("start_ts", |l| l.start_ts = 1),
            ("port", |l| l.port = 1),
            ("uid", |l| l.uid = 1),
            ("cmdline", |l| l.cmdline = 1),
            ("local_addr", |l| l.local_addr = 1),
            ("remote_addr", |l| l.remote_addr = 1),
            ("username", |l| l.username = 1),
            ("event_path", |l| l.event_path = 1),
        ];
        for (label, set) in one_each.iter() {
            let mut l = AttrLoss::default();
            set(&mut l);
            let named = l.named();
            assert_eq!(named.len(), 1, "{label} is missing from named()");
            assert_eq!(named[0].0, *label, "{label} is named under another label");
            assert_eq!(named[0].1, 1, "{label} named with the wrong count");
        }
    }

    /// A present, non-null `cmdLine` that is not a string is a value this
    /// model cannot hold. Unreachable under CDM's own schema, where the field
    /// is a `["null","string"]` union, and reachable through `build --schema`
    /// with an operator-supplied schema -- which is why it is counted rather
    /// than assumed away.
    #[test]
    fn an_unusable_cmdline_is_counted_against_its_own_field() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", Value::Int(5)),
            ("startTimestampNanos", Value::Long(1)),
            ("cmdLine", Value::Long(7)),
        ]);
        entity_from_record("Subject", &r, &mut lost).expect("still maps");
        assert_eq!(lost.cmdline, 1);
        assert_eq!(lost.total().value, 1, "and nothing else moved");
    }

    #[test]
    fn an_unusable_local_address_is_counted_against_its_own_field() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("localAddress", Value::Long(7)),
            ("remoteAddress", Value::String("10.0.0.1".into())),
            ("localPort", Value::Int(80)),
            ("remotePort", Value::Int(443)),
        ]);
        entity_from_record("NetFlowObject", &r, &mut lost).expect("still maps");
        assert_eq!(lost.local_addr, 1);
        assert_eq!(lost.total().value, 1, "and nothing else moved");
    }

    #[test]
    fn an_unusable_remote_address_is_counted_against_its_own_field() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("localAddress", Value::String("10.0.0.1".into())),
            ("remoteAddress", Value::Long(7)),
            ("localPort", Value::Int(80)),
            ("remotePort", Value::Int(443)),
        ]);
        entity_from_record("NetFlowObject", &r, &mut lost).expect("still maps");
        assert_eq!(lost.remote_addr, 1);
        assert_eq!(lost.total().value, 1, "and nothing else moved");
    }

    #[test]
    fn an_unusable_username_is_counted_against_its_own_field() {
        let mut lost = AttrLoss::default();
        let r = rec(vec![
            ("uuid", uuid(1)),
            ("userId", Value::String("0".into())),
            ("username", Value::Long(7)),
        ]);
        entity_from_record("Principal", &r, &mut lost).expect("still maps");
        assert_eq!(lost.username, 1);
        assert_eq!(lost.total().value, 1, "and nothing else moved");
    }

    /// The same attribute unusable on two records is two lost values, not one
    /// unusable attribute.
    #[test]
    fn the_same_attribute_unusable_twice_counts_twice() {
        let mut lost = AttrLoss::default();
        for n in 1..=2u8 {
            let r = rec(vec![
                ("uuid", uuid(n)),
                ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
                ("cid", Value::Int(5)),
                ("startTimestampNanos", Value::Long(1)),
                ("cmdLine", Value::Long(7)),
            ]);
            entity_from_record("Subject", &r, &mut lost).expect("still maps");
        }
        assert_eq!(lost.cmdline, 2);
    }

    /// Absence in both of its spellings, across the new attributes. Counting
    /// an explicit CDM null as a loss would inflate the counter on real data,
    /// where optional fields are written as null unions constantly.
    #[test]
    fn absent_and_null_new_attributes_are_not_counted() {
        let mut lost = AttrLoss::default();

        let absent = rec(vec![
            ("uuid", uuid(1)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", Value::Int(5)),
            ("startTimestampNanos", Value::Long(1)),
        ]);
        entity_from_record("Subject", &absent, &mut lost).expect("still maps");

        let null = rec(vec![
            ("uuid", uuid(2)),
            ("type", Value::Enum(0, "SUBJECT_PROCESS".into())),
            ("cid", Value::Int(5)),
            ("startTimestampNanos", Value::Long(1)),
            ("cmdLine", none()),
        ]);
        entity_from_record("Subject", &null, &mut lost).expect("still maps");

        assert_eq!(lost.total().value, 0, "absence is not loss");
    }
}
