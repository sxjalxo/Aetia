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
pub(crate) fn entity_from_record(name: &str, value: &Value) -> Option<EntityRef> {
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
                pid: field(value, "cid")
                    .and_then(as_i32)
                    .and_then(|n| u32::try_from(n).ok()),
                cmdline: field(value, "cmdLine").and_then(as_str).map(str::to_string),
                start_ts: field(value, "startTimestampNanos")
                    .and_then(as_i64)
                    .map(Timestamp),
                ..NodeAttrs::default()
            };
            (NodeKind::Process, attrs)
        }
        // CDM18's FileObject has no path field at all. A file's name reaches
        // the graph only via an Event's predicateObjectPath.
        "FileObject" => (NodeKind::File, NodeAttrs::default()),
        "UnnamedPipeObject" => (NodeKind::Pipe, NodeAttrs::default()),
        "NetFlowObject" => {
            let port = |f: &str| {
                field(value, f)
                    .and_then(as_i32)
                    .and_then(|n| u16::try_from(n).ok())
            };
            let attrs = NodeAttrs {
                local_addr: field(value, "localAddress")
                    .and_then(as_str)
                    .map(str::to_string),
                local_port: port("localPort"),
                remote_addr: field(value, "remoteAddress")
                    .and_then(as_str)
                    .map(str::to_string),
                remote_port: port("remotePort"),
                ..NodeAttrs::default()
            };
            (NodeKind::NetworkEndpoint, attrs)
        }
        "Principal" => {
            let attrs = NodeAttrs {
                // userId is a string in CDM and is not numeric on every
                // platform; a value that does not parse is left unset rather
                // than coerced into a wrong number.
                uid: field(value, "userId")
                    .and_then(as_str)
                    .and_then(|s| s.parse().ok()),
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
        let e = entity_from_record("Subject", &r).expect("mapped");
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
        assert!(entity_from_record("Subject", &r).is_none());
    }

    #[test]
    fn a_file_object_becomes_a_file_with_no_path() {
        let r = rec(vec![
            ("uuid", uuid(2)),
            ("type", Value::Enum(3, "FILE_OBJECT_FILE".into())),
        ]);
        let e = entity_from_record("FileObject", &r).expect("mapped");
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
        let e = entity_from_record("NetFlowObject", &r).expect("mapped");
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
        let e = entity_from_record("NetFlowObject", &r).expect("mapped");
        assert_eq!(e.attrs.local_port, None);
        assert_eq!(e.attrs.remote_port, None);
    }

    #[test]
    fn an_unnamed_pipe_becomes_a_pipe() {
        let r = rec(vec![("uuid", uuid(9))]);
        let e = entity_from_record("UnnamedPipeObject", &r).expect("mapped");
        assert_eq!(e.kind, NodeKind::Pipe);
    }

    #[test]
    fn a_principal_becomes_a_user_with_a_numeric_uid_when_it_parses() {
        let r = rec(vec![
            ("uuid", uuid(7)),
            ("userId", Value::String("1001".into())),
            ("username", some(Value::String("sujal".into()))),
        ]);
        let e = entity_from_record("Principal", &r).expect("mapped");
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
        let e = entity_from_record("Principal", &r).expect("mapped");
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
            assert!(
                entity_from_record(name, &r).is_none(),
                "{name} should be unmapped"
            );
        }
    }

    #[test]
    fn a_record_without_a_decodable_uuid_is_unmapped() {
        let r = rec(vec![("uuid", Value::Fixed(8, vec![0; 8]))]);
        assert!(entity_from_record("UnnamedPipeObject", &r).is_none());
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
                entity_from_record(name, &value).is_some(),
                MAPPED_TYPES.contains(&name),
                "{name} maps but is not listed in MAPPED_TYPES, or vice versa"
            );
        }
    }
}
