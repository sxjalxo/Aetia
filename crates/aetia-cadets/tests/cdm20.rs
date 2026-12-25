use std::path::{Path, PathBuf};

use aetia_cadets::{variant, write_ocf, CadetsSource, CdmVersion, RecordStream};
use aetia_fixtures::{self as fixtures, cdm_uuid};
use aetia_model::{Attribution, EdgeKind, EntityId, NodeKind, Severed, Source, SourceError};
use apache_avro::types::Value;

fn tmpdir(name: &str) -> std::path::PathBuf {
    // Each test passes a unique name, so parallel tests never share a file.
    let dir = std::env::temp_dir().join("aetia-cadets-cdm20").join(name);
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

/// The union index under an envelope's `datum`, read off the decoded value
/// without consulting any branch table.
fn datum_index(envelope: &Value) -> u32 {
    let Value::Record(fields) = envelope else {
        panic!("expected an envelope record, got {envelope:?}");
    };
    match fields.iter().find(|(k, _)| k == "datum") {
        Some((_, Value::Union(index, _))) => *index,
        other => panic!("expected a union datum, got {other:?}"),
    }
}

#[test]
fn a_real_cdm20_union_resolves_by_index_not_by_name() {
    // The fixtures elsewhere are a map-of-map, so they name their branch in
    // the key and never touch the index table. This one is a genuine Avro
    // union, which is what an E5 container actually contains.
    let dir = tmpdir("cdm20-union");
    let p = fixtures::cdm20_minimal_trace(&dir).expect("fixture");
    let mut s = RecordStream::open(&p, None).expect("opens");
    assert_eq!(s.version(), CdmVersion::V20);

    let (_, v) = s.next().expect("a record").expect("decodes");
    assert_eq!(datum_index(&v), 11);
    let (name, _) = variant(&v, s.version()).expect("names its branch");
    // Index 11 under CDM20. If the CDM18 table were used this would read
    // "Event", which is exactly the silent misnaming the version gate exists
    // to prevent.
    assert_eq!(name, "SrcSinkObject");
}

#[test]
fn a_cdm20_source_names_itself_cadets20() {
    // The snapshot's source string is the only thing distinguishing an E5
    // build from an E3 one, since no schema version moves for this change.
    let dir = tmpdir("cdm20-name");
    let p = fixtures::cdm20_minimal_trace(&dir).expect("fixture");
    let s = CadetsSource::open(&[p], None).expect("opens");
    assert_eq!(s.name(), "cadets20");
}

#[test]
fn the_ipc_trace_decodes_to_the_records_it_claims() {
    // Every expected value here is written out, so a table that moved would
    // disagree with it rather than move it.
    let dir = tmpdir("cdm20-ipc-shape");
    let p = fixtures::cdm20_ipc_trace(&dir).expect("fixture");

    let records: Vec<(u32, String)> = RecordStream::open(&p, None)
        .expect("opens")
        .map(|r| {
            let (_, v) = r.expect("decodes");
            let (name, _) = variant(&v, CdmVersion::V20).expect("names its branch");
            (datum_index(&v), name.to_string())
        })
        .collect();
    let mut want = vec![(6, "IpcObject".to_string()); 9];
    want.push((4, "Subject".to_string()));
    want.push((12, "Event".to_string()));
    assert_eq!(records, want);

    // No record contradicts its own RecordType.
    let s = CadetsSource::open(&[p], None).expect("opens");
    assert_eq!(s.index_counts().records, 11);
    assert_eq!(s.index_counts().malformed, 0);
}

/// The fixture's six `IpcObject` subtypes that map, with the uuid each has.
const PIPE_MAPPED: [(u8, &str); 6] = [
    (1, "IPC_OBJECT_PIPE_NAMED"),
    (2, "IPC_OBJECT_PIPE_UNNAMED"),
    (3, "IPC_OBJECT_SOCKET_ABSTRACT"),
    (4, "IPC_OBJECT_SOCKET_PAIR"),
    (5, "IPC_OBJECT_SOCKET_PATHNAME"),
    (6, "IPC_OBJECT_SOCKET_UNNAMED"),
];

/// A field under an envelope's `datum`, unwrapped from its nullable union.
fn datum_field<'v>(envelope: &'v mut Value, name: &str) -> &'v mut Value {
    let Value::Record(fields) = envelope else {
        panic!("expected an envelope record");
    };
    let Some((_, Value::Union(_, record))) = fields.iter_mut().find(|(k, _)| k == "datum") else {
        panic!("expected a union datum");
    };
    let Value::Record(fields) = record.as_mut() else {
        panic!("expected a record under the union");
    };
    match fields.iter_mut().find(|(k, _)| k == name) {
        Some((_, Value::Union(_, value))) => value,
        other => panic!("expected a nullable field {name}, got {other:?}"),
    }
}

/// The IPC fixture's objects and process, followed by a write and a read by
/// that process on every object that maps. The fixture itself writes to one
/// socket only, so the other five would never be an endpoint of anything.
///
/// Each event is the fixture's own, edited, so the container stays the
/// fixture's: a real sixteen branch union.
fn ipc_traffic_trace(dir: &Path) -> PathBuf {
    let base = fixtures::cdm20_ipc_trace(dir).expect("fixture");
    let mut records: Vec<Value> = RecordStream::open(&base, None)
        .expect("opens")
        .map(|r| r.expect("decodes").1)
        .collect();
    let template = records.pop().expect("the event is last");

    // Premise: each uuid really is the subtype this file says it is.
    for (n, subtype) in PIPE_MAPPED {
        let r = &mut records[usize::from(n) - 1];
        assert_eq!(*datum_field(r, "uuid"), cdm_uuid(n));
        assert_eq!(*datum_field(r, "type"), Value::String(subtype.to_string()));
    }

    let mut ts = 1_000;
    for (n, _) in PIPE_MAPPED {
        for event_type in ["EVENT_WRITE", "EVENT_READ"] {
            let mut e = template.clone();
            *datum_field(&mut e, "type") = Value::String(event_type.to_string());
            *datum_field(&mut e, "predicateObject") = cdm_uuid(n);
            *datum_field(&mut e, "timestampNanos") = Value::Long(ts);
            records.push(e);
            ts += 1;
        }
    }

    let p = dir.join("cdm20-ipc-traffic.avro");
    write_ocf(&p, &records, &fixtures::cdm20_union_schema()).expect("write");
    p
}

/// An edge as its kind, source, destination and the path on the IPC end.
type Edge = (
    EdgeKind,
    (EntityId, NodeKind),
    (EntityId, NodeKind),
    Option<String>,
);

#[test]
fn a_read_and_a_write_on_an_ipc_object_become_pipe_edges() {
    // The reason sockets map to Pipe. An object whose kind has no edge for the
    // event yields no edge at all, so this compares the whole list: a missing
    // one shows up as the gap that took its place.
    let dir = tmpdir("cdm20-ipc-traffic");
    let p = ipc_traffic_trace(&dir);
    let mut src = CadetsSource::open(&[p], None).expect("opens");

    let got: Vec<Result<Edge, String>> = src
        .events()
        .map(|item| {
            let e = item.map_err(|e| e.to_string())?;
            // What the graph builder requires of an edge before it keeps it.
            e.validate().map_err(|e| format!("{e:?}"))?;
            let ipc = if e.src.kind == NodeKind::Process {
                &e.dst
            } else {
                &e.src
            };
            let path = ipc.attrs.path.clone();
            Ok((e.kind, (e.src.id, e.src.kind), (e.dst.id, e.dst.kind), path))
        })
        .collect();

    let process = (EntityId(10), NodeKind::Process);
    let want: Vec<Result<Edge, String>> = PIPE_MAPPED
        .iter()
        .flat_map(|&(n, _)| {
            let pipe = (EntityId(u128::from(n)), NodeKind::Pipe);
            // Every event carries a predicateObjectPath. The adapter attaches
            // one to a File only, so an IPC object is left without it.
            [
                Ok((EdgeKind::PipeWrite, process, pipe, None)),
                Ok((EdgeKind::PipeRead, pipe, process, None)),
            ]
        })
        .collect();
    assert_eq!(got, want);
}

#[test]
fn a_cdm20_read_produces_no_unix_socket_node() {
    // UnixSocket is auditd's kind, where identity is derived from a name. No
    // edge this adapter emits ends on one, so a CDM object of that kind would
    // never become a graph node: it would show up only as a gap naming it.
    // Both places are checked.
    let dir = tmpdir("cdm20-no-unix-socket");
    let p = ipc_traffic_trace(&dir);
    let mut src = CadetsSource::open(&[p], None).expect("opens");

    let mut seen = 0;
    for item in src.events() {
        seen += 1;
        match item {
            Ok(e) => {
                assert_ne!(e.src.kind, NodeKind::UnixSocket);
                assert_ne!(e.dst.kind, NodeKind::UnixSocket);
            }
            Err(SourceError::UnsupportedRecord { kind, .. }) => {
                assert!(!kind.contains("UnixSocket"), "{kind}");
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(seen, 12, "premise: every event was looked at");
}

/// The version gate on the exclusion, end to end and on a real sixteen-branch
/// union. A created pipe loses no causality *when the processes sharing it can
/// only have inherited it*, which is what the fork edge carries. On CDM20 a
/// `Pipe` node may be any of six `IpcObject` subtypes, and three of them —
/// `IPC_OBJECT_PIPE_NAMED` here — are reached by name by processes with no fork
/// relationship, so that argument does not hold and the node does not carry the
/// subtype to tell them apart. The drop is still counted under the same reason,
/// and both ends are marked: over-attribution, this project's safe direction.
///
/// Its CDM18 twin is `a_dropped_pipe_creation_is_counted_but_severs_neither_end`
/// in `tests/source.rs`, which builds `UnnamedPipeObject` and asserts the
/// opposite. The two must disagree, or the gate is not there.
#[test]
fn a_created_named_pipe_on_cdm20_severs_both_ends() {
    let dir = tmpdir("cdm20-pipe-create");
    let base = fixtures::cdm20_ipc_trace(&dir).expect("fixture");
    let mut records: Vec<Value> = RecordStream::open(&base, None)
        .expect("opens")
        .map(|r| r.expect("decodes").1)
        .collect();
    let mut created = records.pop().expect("the event is last");

    // Premise: uuid 1 really is the named pipe, read off the fixture rather
    // than assumed.
    let (named, subtype) = PIPE_MAPPED[0];
    assert_eq!(subtype, "IPC_OBJECT_PIPE_NAMED");
    let first = &mut records[usize::from(named) - 1];
    assert_eq!(*datum_field(first, "uuid"), cdm_uuid(named));
    assert_eq!(
        *datum_field(first, "type"),
        Value::String(subtype.to_string())
    );

    *datum_field(&mut created, "type") = Value::String("EVENT_CREATE_OBJECT".to_string());
    *datum_field(&mut created, "predicateObject") = cdm_uuid(named);
    records.push(created);

    let p = dir.join("cdm20-pipe-create.avro");
    write_ocf(&p, &records, &fixtures::cdm20_union_schema()).expect("write");

    let mut src = CadetsSource::open(std::slice::from_ref(&p), None).expect("opens");
    let got: Vec<(String, Vec<Attribution>)> = src
        .events()
        .map(|item| match item {
            Err(SourceError::UnsupportedRecord { kind, touched }) => (kind, touched),
            other => panic!("the creation must drop, not map: {other:?}"),
        })
        .collect();

    assert_eq!(
        got,
        vec![(
            "EVENT_CREATE_OBJECT on Pipe".to_string(),
            vec![
                Attribution {
                    entity: EntityId(10),
                    severed: Severed::Outbound,
                },
                Attribution {
                    entity: EntityId(u128::from(named)),
                    severed: Severed::Inbound,
                },
            ]
        )],
        "a created named channel is not covered by the fork edge, so neither \
         end may be left unmarked"
    );
}

#[test]
fn conservation_holds_on_a_cdm20_trace() {
    // Every record is an entity, a duplicate, a gap, damage or an event. A
    // release that broke that would still produce a graph.
    let dir = tmpdir("cdm20-conserve");
    let p = fixtures::cdm20_ipc_trace(&dir).expect("fixture");
    let mut src = CadetsSource::open(&[p], None).expect("opens");
    let events = src.events().count() as u64;
    let c = src.index_counts();

    assert_eq!(
        (c.records, c.entities, c.unsupported, events),
        (11, 7, 3, 1)
    );
    assert_eq!((c.duplicates, c.malformed), (0, 0));
    assert_eq!(
        c.entities + c.duplicates + c.unsupported + c.malformed + events,
        c.records
    );

    let mut reasons: Vec<(&str, u64)> = src
        .index_unsupported_reasons()
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    reasons.sort_unstable();
    assert_eq!(
        reasons,
        [
            ("IpcObject of type IPC_OBJECT_SOCKET_NETLINK", 1),
            ("IpcObject of type IPC_OBJECT_WINDOWS_ALPC", 1),
            ("IpcObject of type IPC_OBJECT_WINDOWS_MAILSLOT", 1),
        ]
    );
}

#[test]
fn a_record_contradicting_its_stream_fails_the_read_rather_than_counting_as_damage() {
    let dir = tmpdir("cdm20-version-disagreement");
    let p = fixtures::cdm20_trace_declaring_version(&dir, "18").expect("fixture");

    // No --strict anywhere: a void read fails on its own terms.
    let Err(err) = CadetsSource::open(std::slice::from_ref(&p), None) else {
        panic!("a stream that contradicts itself must not open");
    };

    match err {
        SourceError::Void(v) => {
            assert!(
                v.reason.contains("\"18\""),
                "names the version the record declared: {v:?}"
            );
            assert!(
                v.reason.contains("\"20\""),
                "names the release the stream is: {v:?}"
            );
            assert!(
                v.input.contains("cdm20-declaring-18"),
                "names the input it read: {v:?}"
            );
        }
        other => panic!("a version disagreement is a void read, not {other:?}"),
    }
}

#[test]
fn a_void_read_is_never_yielded_as_a_stream_item() {
    let dir = tmpdir("cdm20-void-not-an-item");
    let p = fixtures::cdm20_trace_declaring_version(&dir, "18").expect("fixture");
    let mut stream = RecordStream::open(&p, None).expect("the container itself opens");

    let items: Vec<_> = stream.by_ref().collect();

    // The contract: a consumer matching on Err cannot mistake a void read for
    // damage, because it never arrives as one.
    assert!(
        !items.iter().any(|i| matches!(i, Err(SourceError::Void(_)))),
        "the void must not be a stream item: {items:?}"
    );
    assert!(
        stream.void().is_some(),
        "but the stream must still report it, or nothing would"
    );
}

#[test]
fn a_build_mixing_two_releases_is_a_void_read() {
    let dir = tmpdir("cdm20-mixed-release");
    let cdm18 = fixtures::envelope_trace(&dir).expect("cdm18 fixture");
    let cdm20 = fixtures::cdm20_minimal_trace(&dir).expect("cdm20 fixture");

    // `expect_err` needs `CadetsSource: Debug`, which it does not implement.
    let Err(err) = CadetsSource::open(&[cdm18, cdm20], None) else {
        panic!("one build reads one release");
    };

    match err {
        SourceError::Void(v) => {
            // The wording is load-bearing: it is what tells the user why one
            // build cannot span releases. It must not drift.
            assert!(
                v.reason.contains("one build reads one release"),
                "keeps the explanation it has always given: {v:?}"
            );
        }
        other => panic!("a mixed-release build is a void read, not {other:?}"),
    }
}
