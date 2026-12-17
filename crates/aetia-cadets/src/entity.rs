use aetia_model::{EntityId, EntityRef, NodeAttrs, NodeKind, Timestamp};
use apache_avro::types::Value;

use crate::value::{as_enum, as_i32, as_i64, as_str, as_uuid, field};

/// The CDM record types `entity_from_record` maps. Kept beside the mapper and
/// pinned to it by `the_mapped_types_list_agrees_with_the_mapper`, because a
/// type that drifts out of this list would have its failures reported as a
/// mapping gap when they are in fact damage.
pub(crate) const MAPPED_TYPES: [&str; 5] = [
    "Subject",
    "FileObject",
    "UnnamedPipeObject",
    "NetFlowObject",
    "Principal",
];

/// Why `entity_from_record` returned `None` for this record, as a tally key.
///
/// Every reason is either a GAP (no mapping in this adapter; expected, ignore)
/// or DAMAGE (the input is not what CDM says it should be; investigate):
/// - `<Type>`: GAP, a type with no mapping (e.g. `SrcSinkObject`).
/// - `Subject of type <T>`: GAP, a subject that is not a process.
/// - `<Type> with an undecodable uuid`: DAMAGE, a mapped type whose `uuid`
///   is missing or does not decode.
/// - `Subject with a missing or unreadable type`: DAMAGE.
/// - `<Type> that could not be mapped`: DAMAGE, a mapped type that failed for
///   a reason not listed above. This is a catch-all with no reachable path
///   today: every mapped type succeeds once its uuid decodes, so no input
///   produces it. It stays so a future mapping that can fail is still counted.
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
    format!("{name} that could not be mapped")
}

/// A CDM entity record as an `EntityRef`, or `None` when this adapter does not
/// map that record type. `None` is the caller's signal to count an unsupported
/// record rather than to skip silently.
/// Attributes this adapter had to discard, by attribute.
///
/// Counted only when the field was PRESENT and could not be used. An absent
/// field loses nothing and is not counted, which is the distinction the
/// attribute itself cannot carry: both reach `NodeAttrs` as `None`.
///
/// Per RECORD, not per entity: a duplicate record whose attribute is unusable
/// counts here even though the index drops the entity, the same way `records`
/// and `unsupported` count attempts rather than survivors.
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
}

impl AttrLoss {
    pub fn total(&self) -> u64 {
        self.pid + self.start_ts + self.port + self.uid
    }

    /// Every non-zero attribute, for a report that names what was lost.
    pub fn named(&self) -> Vec<(&'static str, u64)> {
        [
            ("pid", self.pid),
            ("start_ts", self.start_ts),
            ("port", self.port),
            ("uid", self.uid),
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
fn is_negative_sentinel(v: &Value) -> bool {
    if let Some(n) = as_i32(v) {
        return n < 0;
    }
    as_str(v)
        .and_then(|s| s.parse::<i64>().ok())
        .is_some_and(|n| n < 0)
}

/// `f` applied to a field that is there, counting a conversion failure as one
/// lost attribute.
///
/// An absent field is not a loss and is not counted. Nor is an explicit CDM
/// null: every optional field in CDM is a union with `null`, `field` hands one
/// back as `Some(&Value::Null)` by documented design, and a producer writing
/// null is SAYING the value is absent. Counting those would report a loss on
/// almost every record and make the total meaningless.
fn kept<T>(v: Option<&Value>, n: &mut u64, f: impl FnOnce(&Value) -> Option<T>) -> Option<T> {
    let v = v.filter(|v| !matches!(v, Value::Null))?;
    let out = f(v);
    if out.is_none() {
        *n += 1;
    }
    out
}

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
                pid: kept(field(value, "cid"), &mut lost.pid, |v| {
                    as_i32(v).and_then(|n| u32::try_from(n).ok())
                }),
                cmdline: field(value, "cmdLine").and_then(as_str).map(str::to_string),
                start_ts: kept(
                    field(value, "startTimestampNanos"),
                    &mut lost.start_ts,
                    |v| as_i64(v).map(Timestamp),
                ),
                ..NodeAttrs::default()
            };
            (NodeKind::Process, attrs)
        }
        // CDM18's FileObject has no path field at all. A file's name reaches
        // the graph only via an Event's predicateObjectPath.
        "FileObject" => (NodeKind::File, NodeAttrs::default()),
        "UnnamedPipeObject" => (NodeKind::Pipe, NodeAttrs::default()),
        "NetFlowObject" => {
            // -1 means "no port" and is absence, not loss. A port ABOVE
            // 65535 is the opposite case: a real value this model cannot hold,
            // which is counted. E3 contained the first 9,739 times and the
            // second never.
            let port = |f: &str, n: &mut u64| {
                if field(value, f).is_some_and(is_negative_sentinel) {
                    return None;
                }
                kept(field(value, f), n, |v| {
                    as_i32(v).and_then(|k| u16::try_from(k).ok())
                })
            };
            let local_port = port("localPort", &mut lost.port);
            let remote_port = port("remotePort", &mut lost.port);
            let attrs = NodeAttrs {
                local_addr: field(value, "localAddress")
                    .and_then(as_str)
                    .map(str::to_string),
                local_port,
                remote_addr: field(value, "remoteAddress")
                    .and_then(as_str)
                    .map(str::to_string),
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
                    kept(field(value, "userId"), &mut lost.uid, |v| {
                        as_str(v).and_then(|s| s.parse().ok())
                    })
                },
                username: field(value, "username")
                    .and_then(as_str)
                    .map(str::to_string),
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
        assert_eq!(absent.total(), 0);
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
        assert_eq!(lost.total(), 3);
        assert_eq!(lost.named(), vec![("uid", 3)]);
    }

    /// An entity REJECTED for an undecodable UUID is `unsupported`. It issues
    /// no identity, so it is not a weakly keyed entity -- the two counters
    /// must never both move for one record, and nothing in this adapter may
    /// start reading a rejection as a weak key.
    #[test]
    fn an_undecodable_uuid_is_unsupported_and_never_weakly_keyed() {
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
            "the entity is rejected, not weakly keyed"
        );
        assert_eq!(lost.total(), 0, "a rejection is not an attribute loss");
    }

    #[test]
    fn a_rejected_entity_leaves_weakly_keyed_entities_at_zero() {
        // CADETS declares 0 for this counter positively: it has no weak-key
        // fallback at all. The test guards the declaration, not the branch.
        let f = aetia_model::Fidelity::checked_from(0, 0, 0).expect("in range");
        assert_eq!(f.weakly_keyed_entities, 0);
    }
}
