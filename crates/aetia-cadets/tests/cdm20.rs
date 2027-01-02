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

/// The path every event of the IPC fixture carries, which a socket takes as
/// its name and a pipe does not.
const PATH: &str = "/var/run/app.sock";

/// The fixture's six `IpcObject` subtypes that map, with the uuid each has and
/// the kind it takes. A pipe is a `Pipe` and a socket is a `UnixSocket`.
const PIPE_MAPPED: [(u8, &str, NodeKind); 6] = [
    (1, "IPC_OBJECT_PIPE_NAMED", NodeKind::Pipe),
    (2, "IPC_OBJECT_PIPE_UNNAMED", NodeKind::Pipe),
    (3, "IPC_OBJECT_SOCKET_ABSTRACT", NodeKind::UnixSocket),
    (4, "IPC_OBJECT_SOCKET_PAIR", NodeKind::UnixSocket),
    (5, "IPC_OBJECT_SOCKET_PATHNAME", NodeKind::UnixSocket),
    (6, "IPC_OBJECT_SOCKET_UNNAMED", NodeKind::UnixSocket),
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
    for (n, subtype, _) in PIPE_MAPPED {
        let r = &mut records[usize::from(n) - 1];
        assert_eq!(*datum_field(r, "uuid"), cdm_uuid(n));
        assert_eq!(*datum_field(r, "type"), Value::String(subtype.to_string()));
    }

    let mut ts = 1_000;
    for (n, _, _) in PIPE_MAPPED {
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
fn a_read_and_a_write_on_an_ipc_object_become_transit_edges() {
    // An object whose kind has no edge for the event yields no edge at all, so
    // this compares the whole list: a missing one shows up as the gap that took
    // its place. Which pair of kinds each object gets is the subtype's doing.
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
        .flat_map(|&(n, _, kind)| {
            let object = (EntityId(u128::from(n)), kind);
            let (write, read) = match kind {
                NodeKind::Pipe => (EdgeKind::PipeWrite, EdgeKind::PipeRead),
                _ => (EdgeKind::SocketWrite, EdgeKind::SocketRead),
            };
            // Every event carries a predicateObjectPath. It lands on a file
            // and, since format 14, on a unix socket, which is the only name
            // either has; a pipe is still left without one. On the real
            // traces every path discarded on a non-file was the `<unknown>`
            // sentinel, which is filtered before this.
            let named = (kind == NodeKind::UnixSocket).then(|| PATH.to_string());
            [
                Ok((write, process, object, named.clone())),
                Ok((read, object, process, named)),
            ]
        })
        .collect();
    assert_eq!(got, want);
}

#[test]
fn a_cdm20_socket_is_a_unix_socket_node_and_a_pipe_is_not() {
    // The mirror of what this test asserted until format 13, when the only
    // edges ending on a `UnixSocket` were auditd's and a CDM socket had to be
    // a `Pipe` to have any. Now the four socket subtypes of the fixture end on
    // one and its two pipe subtypes do not.
    let dir = tmpdir("cdm20-unix-socket");
    let p = ipc_traffic_trace(&dir);
    let mut src = CadetsSource::open(&[p], None).expect("opens");

    let mut sockets = 0;
    let mut pipes = 0;
    let mut seen = 0;
    for item in src.events() {
        seen += 1;
        match item {
            Ok(e) => {
                for end in [&e.src, &e.dst] {
                    sockets += u32::from(end.kind == NodeKind::UnixSocket);
                    pipes += u32::from(end.kind == NodeKind::Pipe);
                }
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(seen, 12, "premise: every event was looked at");
    assert_eq!(sockets, 8, "four socket subtypes, a write and a read each");
    assert_eq!(pipes, 4, "two pipe subtypes, a write and a read each");
}

/// The limit of the created-pipe exclusion, end to end and on a real
/// sixteen-branch union. A created pipe loses no causality *when the processes
/// sharing it can only have inherited it*, which is what the fork edge carries.
/// `IPC_OBJECT_PIPE_NAMED` is reached by name by processes with no fork
/// relationship, so that argument does not hold: the drop is counted under the
/// same reason and both ends are marked.
///
/// `an_event_that_does_not_say_which_end_marks_what_it_could_have_been` has the
/// unnamed pipe, and `a_dropped_pipe_creation_is_counted_but_severs_neither_end`
/// in `tests/source.rs` the CDM18 one. Both assert the opposite.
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
    let (named, subtype, _) = PIPE_MAPPED[0];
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

const SUBJECT: u32 = 4;
const FILE_OBJECT: u32 = 5;
const IPC_OBJECT: u32 = 6;
const SRC_SINK_OBJECT: u32 = 11;
const EVENT: u32 = 12;

fn text(s: &str) -> Value {
    Value::String(s.to_string())
}

fn process(n: u8) -> Value {
    let fields = vec![
        ("uuid", cdm_uuid(n)),
        ("type", text("SUBJECT_PROCESS")),
        ("cid", Value::Long(i64::from(n))),
    ];
    fixtures::cdm20_envelope(SUBJECT, fields)
}

fn object(branch: u32, n: u8) -> Value {
    fixtures::cdm20_envelope(branch, vec![("uuid", cdm_uuid(n))])
}

fn channel(n: u8, subtype: &str, end1: u8, end2: u8) -> Value {
    let fields = vec![
        ("uuid", cdm_uuid(n)),
        ("type", text(subtype)),
        ("uuid1", cdm_uuid(end1)),
        ("uuid2", cdm_uuid(end2)),
    ];
    fixtures::cdm20_envelope(IPC_OBJECT, fields)
}

fn event(ts: i64, ty: &str, subject: u8, object: u8, path: Option<&str>) -> Value {
    let mut fields = vec![
        ("uuid", cdm_uuid(200)),
        ("type", text(ty)),
        ("subject", cdm_uuid(subject)),
        ("predicateObject", cdm_uuid(object)),
        ("timestampNanos", Value::Long(ts)),
    ];
    if let Some(p) = path {
        fields.push(("predicateObjectPath", text(p)));
    }
    fixtures::cdm20_envelope(EVENT, fields)
}

/// What the kind move did NOT change: a CDM unix socket carries transit, so
/// what one process writes to it another can read, and the two are linked
/// through it. That held when the socket was a `Pipe` -- `PipeWrite` and
/// `PipeRead` are transit edges too -- so format 13 renamed the kind and left
/// reachability where it was.
///
/// It is also the hazard `aetia-query/tests/socket_is_a_sink.rs` names: a
/// PATHNAME socket may be a bus with many clients, and transit through one
/// joins every writer to every reader. True of this adapter before and after,
/// and stated in `docs/limitations.md` rather than fixed here; auditd's unix
/// sockets remain sinks, because an audit log gives a connect and no transit.
#[test]
fn a_cdm_socket_carries_transit_between_two_processes() {
    let records = vec![
        process(10),
        process(11),
        channel(4, "IPC_OBJECT_SOCKET_PATHNAME", 0, 0),
        event(1_000, "EVENT_WRITE", 10, 4, None),
        event(2_000, "EVENT_READ", 11, 4, None),
    ];
    let mut src = source("cdm20-socket-transit", &records);
    assert_eq!(
        outcomes(&mut src),
        vec![
            Ok((EdgeKind::SocketWrite, 10, 4)),
            Ok((EdgeKind::SocketRead, 4, 11)),
        ],
        "the socket is between the two, with an edge each way"
    );
}

/// A subject names the principal it runs under, and a privilege change names
/// the identity it moved to. Both are the same user when the uid is the same,
/// so a process that started as one and became another has two edges to two
/// nodes, never three.
#[test]
fn a_subject_and_a_privilege_change_reach_one_identity() {
    const PRINCIPAL: u32 = 1;
    let principal = fixtures::cdm20_envelope(
        PRINCIPAL,
        vec![
            ("uuid", cdm_uuid(50)),
            ("userId", text("0")),
            ("startTimestampNanos", Value::Long(1)),
        ],
    );
    let owned = fixtures::cdm20_envelope(
        SUBJECT,
        vec![
            ("uuid", cdm_uuid(10)),
            ("type", text("SUBJECT_PROCESS")),
            ("cid", Value::Long(10)),
            ("startTimestampNanos", Value::Long(5)),
            ("localPrincipal", cdm_uuid(50)),
        ],
    );
    let mut src = source(
        "subject_and_change",
        &[
            principal,
            owned,
            principal_event("aue_setuid", &[("arg_uid", "0"), ("return_value", "0")]),
        ],
    );
    let events: Vec<_> = src.events().map(|e| e.expect("mapped")).collect();
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| e.kind == EdgeKind::RunsAs));
    assert_eq!(
        events[0].src.id, events[1].src.id,
        "one identity, whichever record named it"
    );
    assert_eq!(events[0].dst.id, events[1].dst.id, "the same process");
}

/// An `EVENT_CHANGE_PRINCIPAL` as E3 and E5 write one: the object is the
/// process itself, the call is in `name`, and the new id is a string property.
fn principal_event(call: &str, props: &[(&str, &str)]) -> Value {
    let properties: std::collections::HashMap<String, Value> = props
        .iter()
        .map(|(k, v)| ((*k).to_string(), text(v)))
        .collect();
    fixtures::cdm20_envelope(
        EVENT,
        vec![
            ("uuid", cdm_uuid(200)),
            ("type", text("EVENT_CHANGE_PRINCIPAL")),
            ("subject", cdm_uuid(10)),
            ("predicateObject", cdm_uuid(10)),
            ("timestampNanos", Value::Long(10)),
            ("name", text(call)),
            ("properties", Value::Map(properties)),
        ],
    )
}

fn principal_outcome(
    name: &str,
    call: &str,
    props: &[(&str, &str)],
) -> Result<aetia_model::Event, SourceError> {
    let mut src = source(name, &[process(10), principal_event(call, props)]);
    src.events().next().expect("one event")
}

/// Every call CDM reports, and the id each is read from. **The effective id is
/// the one taken**, which is the rule the auditd adapter states for the same
/// syscalls: the real id does not govern privilege. E3 drops 63,531 of these
/// and E5 389,354 without this.
#[test]
fn a_principal_change_runs_the_process_under_the_identity_it_moved_to() {
    /// A call, the properties it carries, and what the adapter must make of it.
    type Case = (
        &'static str,
        &'static [(&'static str, &'static str)],
        EdgeKind,
        Option<u32>,
        Option<u32>,
    );
    let cases: [Case; 6] = [
        (
            "aue_setuid",
            &[("arg_uid", "0")],
            EdgeKind::RunsAs,
            Some(0),
            None,
        ),
        (
            "aue_seteuid",
            &[("arg_euid", "7")],
            EdgeKind::RunsAs,
            Some(7),
            None,
        ),
        (
            "aue_setgid",
            &[("arg_gid", "1001")],
            EdgeKind::RunsAsGroup,
            None,
            Some(1001),
        ),
        (
            "aue_setegid",
            &[("arg_egid", "20")],
            EdgeKind::RunsAsGroup,
            None,
            Some(20),
        ),
        // The real and saved ids are beside it and are not what privilege
        // follows: a call that drops privilege asymmetrically would otherwise
        // name the wrong identity.
        (
            "aue_setresuid",
            &[
                ("arg_ruid", "1000"),
                ("arg_euid", "0"),
                ("arg_suid", "1000"),
            ],
            EdgeKind::RunsAs,
            Some(0),
            None,
        ),
        (
            "aue_setresgid",
            &[
                ("arg_rgid", "1000"),
                ("arg_egid", "20"),
                ("arg_sgid", "1000"),
            ],
            EdgeKind::RunsAsGroup,
            None,
            Some(20),
        ),
    ];
    for (call, props, kind, uid, gid) in cases {
        let mut with_return = props.to_vec();
        with_return.push(("return_value", "0"));
        let e = principal_outcome(&format!("principal_{call}"), call, &with_return)
            .unwrap_or_else(|e| panic!("{call}: {e:?}"));
        assert_eq!(e.kind, kind, "{call}");
        assert_eq!(
            e.dst.id,
            EntityId(10),
            "{call}: the process is the destination"
        );
        assert_eq!(e.src.attrs.uid, uid, "{call}");
        assert_eq!(e.src.attrs.gid, gid, "{call}");
        assert_ne!(
            e.src.id,
            EntityId(10),
            "{call}: the identity is its own node"
        );
    }
}

/// **CDM20 does not write `name`: it writes `names`, an array.** E5's 389,354
/// principal changes were read through `name` alone and every one fell through,
/// which a rebuild of all 24 files caught and the unit tests did not, because
/// the fixture wrote the field CDM18 uses. Both fields are read now, and this
/// drives the one a CDM20 trace really carries.
#[test]
fn a_principal_change_is_read_from_the_names_array_cdm20_writes() {
    let event = fixtures::cdm20_envelope(
        EVENT,
        vec![
            ("uuid", cdm_uuid(200)),
            ("type", text("EVENT_CHANGE_PRINCIPAL")),
            ("subject", cdm_uuid(10)),
            ("predicateObject", cdm_uuid(10)),
            ("timestampNanos", Value::Long(10)),
            ("names", Value::Array(vec![text("aue_setgid")])),
            (
                "properties",
                Value::Map(std::collections::HashMap::from([
                    ("arg_gid".to_string(), text("0")),
                    ("return_value".to_string(), text("0")),
                ])),
            ),
        ],
    );
    let mut src = source("principal_names", &[process(10), event]);
    let e = src.events().next().expect("one event").expect("mapped");
    assert_eq!(e.kind, EdgeKind::RunsAsGroup);
    assert_eq!(e.src.attrs.gid, Some(0));
    assert_eq!(e.dst.id, EntityId(10));
}

/// The same rename took the socket pairing with it: `aue_socketpair` is what
/// says two sockets are one call's, and on a CDM20 trace nothing matched it.
#[test]
fn a_socket_pair_is_read_from_the_names_array_too() {
    let pair = |a: u8, b: u8| {
        fixtures::cdm20_envelope(
            EVENT,
            vec![
                ("uuid", cdm_uuid(201)),
                ("type", text("EVENT_OTHER")),
                ("subject", cdm_uuid(10)),
                ("predicateObject", cdm_uuid(a)),
                ("predicateObject2", cdm_uuid(b)),
                ("timestampNanos", Value::Long(5)),
                ("names", Value::Array(vec![text("aue_socketpair")])),
            ],
        )
    };
    let mut src = source(
        "socketpair_names",
        &[
            process(10),
            process(11),
            unix_socket(21),
            unix_socket(22),
            pair(21, 22),
            event(1_000, "EVENT_WRITE", 10, 21, None),
            event(2_000, "EVENT_READ", 11, 22, None),
        ],
    );
    // What is written to one end is read from the other, which is what the
    // pairing is for: the write lands on the socket its reader names.
    let got = outcomes(&mut src);
    assert_eq!(
        got,
        [
            // The call that makes two sockets is no edge of its own, and says
            // so where it is counted.
            Err(("EVENT_OTHER on UnixSocket".to_string(), vec![])),
            Ok((EdgeKind::SocketWrite, 10, 22)),
            Ok((EdgeKind::SocketRead, 22, 11)),
        ],
        "the pair was not linked: {got:?}"
    );
}

/// A uid and a gid of the same number are two identities, as they are in the
/// auditd adapter, where a hash domain keeps them apart.
#[test]
fn a_uid_and_a_gid_of_one_number_are_two_nodes() {
    let user = principal_outcome(
        "principal_uid_5",
        "aue_setuid",
        &[("arg_uid", "5"), ("return_value", "0")],
    )
    .expect("mapped");
    let group = principal_outcome(
        "principal_gid_5",
        "aue_setgid",
        &[("arg_gid", "5"), ("return_value", "0")],
    )
    .expect("mapped");
    assert_ne!(user.src.id, group.src.id);
}

/// A call that failed moved no identity, as a failed syscall does not for
/// auditd, and one that says `-1` deliberately left the id alone. Both stay
/// where they were counted.
#[test]
fn a_principal_change_that_moved_nothing_is_no_edge() {
    for (name, props) in [
        (
            "principal_failed",
            &[("arg_uid", "0"), ("return_value", "-1")][..],
        ),
        (
            "principal_unchanged",
            &[("arg_euid", "4294967295"), ("return_value", "0")][..],
        ),
        ("principal_no_return", &[("arg_uid", "0")][..]),
    ] {
        let call = if props.iter().any(|(k, _)| *k == "arg_euid") {
            "aue_seteuid"
        } else {
            "aue_setuid"
        };
        let out = principal_outcome(name, call, props);
        let Err(SourceError::UnsupportedRecord { kind, .. }) = out else {
            panic!("{name}: expected an unsupported record, got {out:?}");
        };
        assert_eq!(kind, "EVENT_CHANGE_PRINCIPAL on Process", "{name}");
    }
}

fn source(name: &str, records: &[Value]) -> CadetsSource {
    let p = tmpdir(name).join("trace.avro");
    write_ocf(&p, records, &fixtures::cdm20_union_schema()).expect("write");
    CadetsSource::open(&[p], None).expect("opens")
}

/// What each event became: an edge as its kind and ends, or the drop's reason
/// and what it marked.
type Outcome = Result<(EdgeKind, u128, u128), (String, Vec<(u128, Severed)>)>;

fn outcomes(src: &mut CadetsSource) -> Vec<Outcome> {
    src.events()
        .map(|item| match item {
            Ok(e) => {
                e.validate().expect("an edge the graph accepts");
                Ok((e.kind, e.src.id.0, e.dst.id.0))
            }
            Err(SourceError::UnsupportedRecord { kind, touched }) => Err((
                kind,
                touched.iter().map(|a| (a.entity.0, a.severed)).collect(),
            )),
            Err(e) => panic!("{e}"),
        })
        .collect()
}

#[test]
fn a_uuid_two_hosts_define_is_a_different_file_on_each() {
    // CADETS derives a file's UUID from the file, so two machines installed from
    // one image give unrelated files the same one. Read as one file, a write on
    // the first machine would explain a read on the second.
    let on = fixtures::cdm20_on_host;
    let mut src = source(
        "one-uuid-two-hosts",
        &[
            on(101, process(10)),
            on(102, process(11)),
            on(101, object(FILE_OBJECT, 5)),
            on(102, object(FILE_OBJECT, 5)),
            on(102, object(FILE_OBJECT, 6)),
            on(101, event(1_000, "EVENT_WRITE", 10, 5, Some("/one"))),
            on(102, event(2_000, "EVENT_READ", 11, 5, Some("/two"))),
            on(102, event(3_000, "EVENT_WRITE", 11, 6, None)),
            on(101, event(4_000, "EVENT_WRITE", 10, 5, None)),
            // Defined, but not on the host that names it.
            on(101, event(5_000, "EVENT_WRITE", 10, 6, None)),
        ],
    );
    let c = src.index_counts();
    assert_eq!((c.entities, c.duplicates, c.kind_conflicts), (5, 0, 0));

    let paths: Vec<Option<String>> = src
        .events()
        .filter_map(|e| e.ok())
        .map(|e| {
            if e.kind == EdgeKind::Read {
                e.src
            } else {
                e.dst
            }
        })
        .map(|file| file.attrs.path)
        .collect();
    let path = |p: &str| Some(p.to_string());
    assert_eq!(paths, [path("/one"), path("/two"), None, None]);

    let got = outcomes(&mut src);
    let Ok((EdgeKind::Write, 10, one)) = got[0] else {
        panic!("{got:?}")
    };
    let Ok((EdgeKind::Read, two, 11)) = got[1] else {
        panic!("{got:?}")
    };
    assert_ne!(one, two, "a file each");
    // Neither keeps the shared UUID, or looking it up would answer for one host
    // as though it were the only one.
    assert!(one != 5 && two != 5, "{one} {two}");
    // One that a single host defines is left as the log has it.
    assert_eq!(got[2], Ok((EdgeKind::Write, 11, 6)));
    assert_eq!(got[3], Ok((EdgeKind::Write, 10, one)));
    assert!(
        matches!(&got[4], Err((r, _)) if r == "EVENT_WRITE whose object was never defined"),
        "{got:?}"
    );
}

#[test]
fn a_uuid_is_unchanged_when_one_host_is_all_there_is() {
    let on = fixtures::cdm20_on_host;
    let records = [
        process(10),
        object(FILE_OBJECT, 5),
        event(1_000, "EVENT_WRITE", 10, 5, None),
    ];
    let want = vec![Ok((EdgeKind::Write, 10, 5))];
    assert_eq!(outcomes(&mut source("no-host", &records)), want);
    let records = records.map(|r| on(101, r));
    assert_eq!(outcomes(&mut source("one-host", &records)), want);
}

#[test]
fn what_is_written_to_one_end_of_a_channel_is_read_from_the_other() {
    // Real CDM20 events name an end and never the channel. The first end is
    // also a file here and used before the channel is reported, which is what
    // CADETS writes for a descriptor it has not placed yet.
    let mut src = source(
        "channel-ends",
        &[
            process(10),
            process(11),
            object(FILE_OBJECT, 21),
            object(SRC_SINK_OBJECT, 22),
            event(1_000, "EVENT_SENDTO", 10, 21, None),
            channel(20, "IPC_OBJECT_SOCKET_PAIR", 21, 22),
            event(2_000, "EVENT_RECVFROM", 11, 22, None),
            event(3_000, "EVENT_SENDMSG", 11, 22, None),
            event(4_000, "EVENT_RECVMSG", 10, 21, None),
            event(5_000, "EVENT_WRITE", 10, 21, None),
            event(6_000, "EVENT_READ", 11, 22, None),
        ],
    );
    // The ends of a socket pair are sockets: the kind of the channel, which is
    // the thing they are. Until format 13 every end was a `Pipe`, whatever the
    // channel was, and since an event names an end and never the channel, that
    // is what made every E5 socket pair a pipe in the graph.
    use EdgeKind::{SocketRead, SocketWrite};
    assert_eq!(
        outcomes(&mut src),
        [
            Ok((SocketWrite, 10, 22)),
            Ok((SocketRead, 22, 11)),
            // The other way is another node, so nothing 10 sent can seem to come
            // back to it, or to reach whoever shares its end.
            Ok((SocketWrite, 11, 21)),
            Ok((SocketRead, 21, 10)),
            Ok((SocketWrite, 10, 22)),
            Ok((SocketRead, 22, 11)),
        ]
    );
}

/// The mirror, so the kind comes from the channel and not from the code path: a
/// pipe's ends are pipes, with the same events on them.
#[test]
fn what_is_written_to_one_end_of_a_pipe_is_read_from_the_other() {
    let mut src = source(
        "pipe-ends",
        &[
            process(10),
            process(11),
            object(FILE_OBJECT, 21),
            object(SRC_SINK_OBJECT, 22),
            event(1_000, "EVENT_WRITE", 10, 21, None),
            channel(20, "IPC_OBJECT_PIPE_UNNAMED", 21, 22),
            event(2_000, "EVENT_READ", 11, 22, None),
        ],
    );
    use EdgeKind::{PipeRead, PipeWrite};
    assert_eq!(
        outcomes(&mut src),
        [Ok((PipeWrite, 10, 22)), Ok((PipeRead, 22, 11))]
    );
}

#[test]
fn an_event_that_does_not_say_which_end_marks_what_it_could_have_been() {
    let both = |n| (n, Severed::Both);
    let mut src = source(
        "channel-unsaid",
        &[
            process(10),
            channel(20, "IPC_OBJECT_PIPE_UNNAMED", 21, 22),
            // On the channel itself: the direction is lost.
            event(1_000, "EVENT_READ", 10, 20, None),
            // Either way through an end, so both ends are in doubt.
            event(2_000, "EVENT_SPLICE", 10, 21, None),
            // Only processes that inherit it can use it, and a fork is an edge.
            event(3_000, "EVENT_CREATE_OBJECT", 10, 20, None),
            event(4_000, "EVENT_CLOSE", 10, 21, None),
        ],
    );
    assert_eq!(
        outcomes(&mut src),
        [
            Err((
                "EVENT_READ on Pipe".to_string(),
                vec![(10, Severed::Inbound), (20, Severed::Outbound)]
            )),
            Err((
                "EVENT_SPLICE on Pipe".to_string(),
                vec![both(10), both(21), both(22)]
            )),
            Err(("EVENT_CREATE_OBJECT on Pipe".to_string(), vec![])),
            Err(("EVENT_CLOSE on Pipe".to_string(), vec![])),
        ]
    );
}

#[test]
fn a_channel_cannot_claim_something_that_is_not_an_end() {
    // Nothing genuine does this. A channel naming a process as its end must not
    // make a pipe of it, and an end belongs to the first channel naming it.
    let mut src = source(
        "channel-claims",
        &[
            process(10),
            channel(20, "IPC_OBJECT_PIPE_UNNAMED", 10, 22),
            channel(30, "IPC_OBJECT_PIPE_UNNAMED", 31, 32),
            channel(40, "IPC_OBJECT_PIPE_UNNAMED", 32, 41),
            channel(50, "IPC_OBJECT_PIPE_UNNAMED", 51, 51),
            channel(60, "IPC_OBJECT_PIPE_UNNAMED", 60, 61),
            event(1_000, "EVENT_WRITE", 10, 32, None),
            // These two name no usable pair, so each is one node as before.
            event(2_000, "EVENT_WRITE", 10, 20, None),
            event(3_000, "EVENT_WRITE", 10, 60, None),
        ],
    );
    assert_eq!(
        outcomes(&mut src),
        [
            Ok((EdgeKind::PipeWrite, 10, 31)),
            Ok((EdgeKind::PipeWrite, 10, 20)),
            Ok((EdgeKind::PipeWrite, 10, 60)),
        ]
    );
}

#[test]
fn a_file_only_its_open_names_still_has_that_name() {
    // CDM20 gives the path on the event opening a file, which is no edge, and
    // leaves it off the reads and writes that are.
    let on = fixtures::cdm20_on_host;
    let mut src = source(
        "named-by-open",
        &[
            on(101, process(10)),
            on(102, process(11)),
            on(101, object(FILE_OBJECT, 5)),
            on(102, object(FILE_OBJECT, 5)),
            on(101, object(FILE_OBJECT, 6)),
            on(101, object(FILE_OBJECT, 7)),
            on(101, object(FILE_OBJECT, 8)),
            on(101, event(1_000, "EVENT_READ", 10, 5, None)),
            on(101, event(2_000, "EVENT_OPEN", 10, 5, Some("<unknown>"))),
            on(101, event(3_000, "EVENT_OPEN", 10, 5, Some("/first"))),
            on(101, event(4_000, "EVENT_OPEN", 10, 5, Some("/second"))),
            on(102, event(5_000, "EVENT_OPEN", 11, 5, Some("/other-host"))),
            on(102, event(6_000, "EVENT_READ", 11, 5, None)),
            // An edge that carries a path names the file itself, in either order,
            // and an edge without one is not given a path the log did not.
            on(101, event(7_000, "EVENT_OPEN", 10, 6, Some("/opened"))),
            on(101, event(8_000, "EVENT_WRITE", 10, 6, None)),
            on(101, event(9_000, "EVENT_WRITE", 10, 6, Some("/written"))),
            on(101, event(10_000, "EVENT_WRITE", 10, 7, Some("/written"))),
            on(101, event(11_000, "EVENT_OPEN", 10, 7, Some("/opened"))),
            on(101, event(12_000, "EVENT_WRITE", 10, 7, None)),
            on(101, event(13_000, "EVENT_WRITE", 10, 8, None)),
        ],
    );
    let paths: Vec<Option<String>> = src
        .events()
        .filter_map(|e| e.ok())
        .map(|e| {
            if e.kind == EdgeKind::Read {
                e.src
            } else {
                e.dst
            }
        })
        .map(|file| file.attrs.path)
        .collect();
    let path = |p: &str| Some(p.to_string());
    assert_eq!(
        paths,
        [
            path("/first"),
            path("/other-host"),
            None,
            path("/written"),
            path("/written"),
            None,
            None,
        ]
    );
}

/// An event as CADETS writes one, with what CDM has no field for in a map.
fn event_with(
    ts: i64,
    ty: &str,
    ends: (u8, u8),
    path: Option<&str>,
    extra: &[(&str, &str)],
) -> Value {
    let mut fields = vec![
        ("uuid", cdm_uuid(200)),
        ("type", text(ty)),
        ("subject", cdm_uuid(ends.0)),
        ("predicateObject", cdm_uuid(ends.1)),
        ("timestampNanos", Value::Long(ts)),
        (
            "properties",
            Value::Map(
                extra
                    .iter()
                    .map(|(k, v)| (k.to_string(), text(v)))
                    .collect(),
            ),
        ),
    ];
    if let Some(p) = path {
        fields.push(("predicateObjectPath", text(p)));
    }
    fixtures::cdm20_envelope(EVENT, fields)
}

/// Each process's program and command line as the graph would keep them, and
/// how many later values disagreed.
fn programs(src: &mut CadetsSource) -> Vec<(u128, Option<String>, Option<String>, u32)> {
    let mut seen: std::collections::BTreeMap<u128, (aetia_model::NodeAttrs, u32)> =
        std::collections::BTreeMap::new();
    for e in src.events().filter_map(|e| e.ok()) {
        for end in [e.src, e.dst] {
            if end.kind == NodeKind::Process {
                let (kept, conflicts) = seen.entry(end.id.0).or_default();
                *conflicts += kept.merge_from(&end.attrs).count_ones();
            }
        }
    }
    seen.into_iter()
        .map(|(id, (a, n))| (id, a.exe_path, a.cmdline, n))
        .collect()
}

#[test]
fn a_process_has_the_command_line_of_the_program_it_started() {
    let mut src = source(
        "command-lines",
        &[
            process(10),
            process(11),
            process(12),
            object(FILE_OBJECT, 5),
            object(FILE_OBJECT, 6),
            event_with(1_000, "EVENT_READ", (10, 5), None, &[("exec", "sshd")]),
            event_with(
                2_000,
                "EVENT_EXECUTE",
                (10, 5),
                Some("/bin/sh"),
                &[("exec", "sshd"), ("cmdLine", "/bin/sh -c atrun")],
            ),
            event_with(3_000, "EVENT_READ", (10, 6), None, &[("exec", "sh")]),
            // A second start is a second program, and both its values lose.
            event_with(
                4_000,
                "EVENT_EXECUTE",
                (10, 6),
                Some("/usr/libexec/atrun"),
                &[("cmdLine", "atrun")],
            ),
            event_with(5_000, "EVENT_READ", (10, 6), None, &[("exec", "atrun")]),
            // CADETS leaves the command line empty for some programs.
            event_with(
                6_000,
                "EVENT_EXECUTE",
                (11, 5),
                Some("/usr/bin/cc"),
                &[("cmdLine", "")],
            ),
            event_with(
                7_000,
                "EVENT_EXECUTE",
                (12, 5),
                Some("<unknown>"),
                &[("cmdLine", "cc -c x.c")],
            ),
        ],
    );
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
        programs(&mut src),
        [
            (10, some("/bin/sh"), some("/bin/sh -c atrun"), 2),
            (11, some("/usr/bin/cc"), None, 0),
            (12, None, some("cc -c x.c"), 0),
        ]
    );
}

#[test]
fn a_process_no_exec_edge_names_is_named_from_its_other_events() {
    let on = fixtures::cdm20_on_host;
    let start = |ts, ends, path, line| {
        event_with(ts, "EVENT_EXECUTE", ends, Some(path), &[("cmdLine", line)])
    };
    let read =
        |ts, process, name| event_with(ts, "EVENT_READ", (process, 5), None, &[("exec", name)]);
    let mut src = source(
        "no-exec-edge",
        &[
            // A worker acts before anything defines it, and starts nothing.
            on(
                101,
                event_with(500, "EVENT_CLOSE", (10, 5), None, &[("exec", "nginx")]),
            ),
            on(101, process(10)),
            on(101, process(11)),
            on(101, process(12)),
            on(101, process(13)),
            on(101, process(14)),
            on(102, process(10)),
            on(101, object(FILE_OBJECT, 5)),
            on(102, object(FILE_OBJECT, 5)),
            on(101, read(1_000, 10, "nginx")),
            on(101, read(1_500, 10, "renamed")),
            on(102, read(2_000, 10, "cron")),
            // The programs this one started were never defined, so no edge can
            // hold them. The first of them replaces the name it had before.
            on(101, read(3_000, 11, "make")),
            on(101, start(4_000, (11, 90), "/bin/sh", "sh -ev")),
            on(101, start(5_000, (11, 91), "/usr/bin/cc", "cc -c x.c")),
            on(101, read(6_000, 11, "cc")),
            // One start is an edge, so the other is not laid over it.
            on(101, start(7_000, (12, 90), "/bin/sh", "sh -ev")),
            on(101, start(8_000, (12, 5), "/usr/bin/cc", "cc -c x.c")),
            on(101, read(9_000, 12, "cc")),
            // A start with no time makes no edge either.
            on(101, start(0, (13, 5), "/bin/ls", "ls")),
            on(101, read(10_000, 13, "ls")),
            on(101, event(11_000, "EVENT_READ", 14, 5, None)),
        ],
    );
    let mut found = programs(&mut src);
    // The two hosts' process 10 has a derived id on each.
    let shared: Vec<_> = found
        .iter()
        .filter(|p| p.0 > 255)
        .map(|p| p.1.clone())
        .collect();
    assert_eq!(shared.len(), 2);
    assert!(shared.contains(&Some("nginx".into())) && shared.contains(&Some("cron".into())));
    found.retain(|p| p.0 <= 255);
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
        found,
        [
            (11, some("/bin/sh"), some("sh -ev"), 0),
            (12, some("/usr/bin/cc"), some("cc -c x.c"), 0),
            (13, some("/bin/ls"), some("ls"), 0),
            (14, None, None, 0),
        ]
    );
}

#[test]
fn a_command_line_on_the_process_itself_comes_before_an_events() {
    let given = |n: u8| {
        let fields = vec![
            ("uuid", cdm_uuid(n)),
            ("type", text("SUBJECT_PROCESS")),
            ("cmdLine", text("own")),
        ];
        fixtures::cdm20_envelope(SUBJECT, fields)
    };
    let start = |ts, ends| {
        let line = [("cmdLine", "from the event")];
        event_with(ts, "EVENT_EXECUTE", ends, Some("/bin/ls"), &line)
    };
    let mut src = source(
        "own-command-line",
        &[
            given(10),
            given(11),
            object(FILE_OBJECT, 5),
            start(1_000, (10, 5)),
            start(2_000, (11, 90)),
            event(3_000, "EVENT_READ", 11, 5, None),
        ],
    );
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
        programs(&mut src),
        [
            (10, some("/bin/ls"), some("own"), 0),
            (11, some("/bin/ls"), some("own"), 0),
        ]
    );
}

fn unix_socket(n: u8) -> Value {
    let fields = vec![
        ("uuid", cdm_uuid(n)),
        ("type", text("FILE_OBJECT_UNIX_SOCKET")),
    ];
    fixtures::cdm20_envelope(FILE_OBJECT, fields)
}

fn severed(src: &CadetsSource) -> Vec<(u128, Severed)> {
    let mut all: Vec<_> = src
        .severed()
        .map(|(a, _)| (a.entity.0, a.severed))
        .collect();
    all.sort_unstable_by_key(|s| s.0);
    all
}

#[test]
fn a_socket_whose_other_end_is_known_is_not_cut_off() {
    // CADETS reports an end as a file until the channel that has it is reported.
    let mut src = source(
        "socket-known-end",
        &[
            process(10),
            process(11),
            unix_socket(21),
            unix_socket(22),
            unix_socket(23),
            event(1_000, "EVENT_WRITE", 10, 21, None),
            event(2_000, "EVENT_READ", 11, 22, None),
            channel(20, "IPC_OBJECT_SOCKET_PAIR", 21, 22),
            event(3_000, "EVENT_READ", 11, 23, None),
        ],
    );
    // Socket 23 is a socket of its own with no peer, so its read is a socket
    // read like the others: before format 14 every one of these objects was a
    // `File` and the kinds said `Write` and `Read`.
    use EdgeKind::{SocketRead, SocketWrite};
    assert_eq!(
        outcomes(&mut src),
        [
            Ok((SocketWrite, 10, 22)),
            Ok((SocketRead, 22, 11)),
            Ok((SocketRead, 23, 11)),
        ]
    );
    assert_eq!(severed(&src), [(23, Severed::Inbound)]);
}

#[test]
fn a_socket_two_hosts_define_is_cut_off_on_each() {
    let on = fixtures::cdm20_on_host;
    let mut src = source(
        "one-socket-two-hosts",
        &[
            on(101, process(10)),
            on(102, process(11)),
            on(101, unix_socket(5)),
            on(102, unix_socket(5)),
            on(101, event(1_000, "EVENT_WRITE", 10, 5, None)),
            on(101, event(2_000, "EVENT_READ", 10, 5, None)),
            on(102, event(3_000, "EVENT_WRITE", 11, 5, None)),
            on(102, event(4_000, "EVENT_READ", 11, 5, None)),
        ],
    );
    let got = outcomes(&mut src);
    let [Ok((_, 10, out1)), Ok((_, in1, 10)), Ok((_, 11, out2)), Ok((_, in2, 11))] = got[..] else {
        panic!("{got:?}")
    };
    let mut want = vec![
        (in1, Severed::Inbound),
        (out1, Severed::Outbound),
        (in2, Severed::Inbound),
        (out2, Severed::Outbound),
    ];
    want.sort_unstable_by_key(|s| s.0);
    assert_eq!(severed(&src), want);
    want.dedup_by_key(|s| s.0);
    assert_eq!(want.len(), 4, "four halves, none shared: {got:?}");
}

fn message(ts: i64, ty: &str, subject: u8, object: u8, number: &str) -> Value {
    event_with(ts, ty, (subject, object), None, &[("ret_msgid", number)])
}

/// The two sides are different objects, and the number is all they share.
#[test]
fn a_numbered_message_leads_from_its_sender_to_the_socket_that_received_it() {
    let mut src = source(
        "message-linked",
        &[
            process(10),
            process(11),
            process(12),
            unix_socket(20),
            unix_socket(30),
            // The log can put the receive first. Its time is what counts.
            message(2_000, "EVENT_RECVFROM", 12, 30, "123456789012345678"),
            message(1_000, "EVENT_SENDTO", 10, 20, "123456789012345678"),
            // This sender's own socket is defined by no record.
            message(3_000, "EVENT_SENDMSG", 11, 21, "7"),
            message(3_000, "EVENT_RECVMSG", 12, 30, "7"),
        ],
    );
    use EdgeKind::{SocketRead, SocketWrite};
    assert_eq!(
        outcomes(&mut src),
        [
            Ok((SocketRead, 30, 12)),
            Ok((SocketWrite, 10, 30)),
            Ok((SocketWrite, 11, 30)),
            Ok((SocketRead, 30, 12)),
        ]
    );
    assert_eq!(severed(&src), [], "every message is accounted for");
}

/// A receiver usually has one socket for everyone. Were the message nobody sent
/// kept with the rest, finding another sender would look like finding its own.
#[test]
fn a_message_from_no_known_sender_is_kept_apart_from_those_that_have_one() {
    let mut src = source(
        "message-unknown-sender",
        &[
            process(10),
            process(12),
            unix_socket(20),
            unix_socket(30),
            message(1_000, "EVENT_SENDTO", 10, 20, "1"),
            message(1_100, "EVENT_RECVFROM", 12, 30, "1"),
            message(2_000, "EVENT_RECVFROM", 12, 30, "2"),
            message(3_000, "EVENT_SENDTO", 10, 20, "3"),
        ],
    );
    let got = outcomes(&mut src);
    use EdgeKind::{SocketRead, SocketWrite};
    let [Ok((SocketWrite, 10, 30)), Ok((SocketRead, 30, 12)), Ok((SocketRead, unknown, 12)), Ok((SocketWrite, 10, 20))] =
        got[..]
    else {
        panic!("{got:?}")
    };
    assert!(![10, 12, 20, 30].contains(&unknown), "{unknown}");
    let mut want = vec![(20, Severed::Outbound), (unknown, Severed::Inbound)];
    want.sort_unstable_by_key(|s| s.0);
    assert_eq!(severed(&src), want);
}

/// One send, one receive, the receive not earlier, on one host. Anything else has
/// more than one reading, and a wrong link is a false dependency.
#[test]
fn a_message_number_that_leaves_any_doubt_links_nothing() {
    let on = fixtures::cdm20_on_host;
    let send = |ts, number| message(ts, "EVENT_SENDTO", 10, 20, number);
    let receive = |ts, number| message(ts, "EVENT_RECVFROM", 12, 30, number);
    let doubtful: [(&str, Vec<Value>); 6] = [
        (
            "sent-twice",
            vec![send(1, "1"), send(2, "1"), receive(3, "1")],
        ),
        (
            "received-twice",
            vec![send(1, "1"), receive(2, "1"), receive(3, "1")],
        ),
        ("received-first", vec![send(5, "1"), receive(4, "1")]),
        ("not-a-number", vec![send(1, "x"), receive(2, "x")]),
        ("no-number", vec![send(1, ""), receive(2, "")]),
        (
            "two-hosts",
            vec![on(101, send(1, "1")), on(102, receive(2, "1"))],
        ),
    ];
    for (name, events) in doubtful {
        let mut records = Vec::new();
        for host in [101, 102] {
            for r in [process(10), process(12), unix_socket(20), unix_socket(30)] {
                records.push(if name == "two-hosts" { on(host, r) } else { r });
            }
        }
        records.extend(events);
        let mut src = source(&format!("doubt-{name}"), &records);
        let got = outcomes(&mut src);
        let into: Vec<u128> = got
            .iter()
            .filter_map(|o| match o {
                Ok((EdgeKind::SocketWrite, _, to)) => Some(*to),
                _ => None,
            })
            .collect();
        let read: Vec<u128> = got
            .iter()
            .filter_map(|o| match o {
                Ok((EdgeKind::SocketRead, from, _)) => Some(*from),
                _ => None,
            })
            .collect();
        assert!(!into.is_empty() && !read.is_empty(), "{name}: {got:?}");
        assert!(into.iter().all(|to| !read.contains(to)), "{name}: {got:?}");
        for from in read {
            assert!(
                severed(&src).contains(&(from, Severed::Inbound)),
                "{name}: {got:?}"
            );
        }
    }
}

/// A network socket's messages carry numbers too, and its address already says
/// who is at the other side.
#[test]
fn a_numbered_message_on_a_network_socket_stays_on_it() {
    let send = message(1_000, "EVENT_SENDTO", 10, 20, "1");
    // The log can define an object after the events that use it.
    for (name, first, then) in [
        ("defined-first", object(9, 20), send.clone()),
        ("defined-late", send, object(9, 20)),
    ] {
        let mut src = source(
            &format!("message-network-{name}"),
            &[
                process(10),
                process(12),
                unix_socket(30),
                first,
                then,
                message(2_000, "EVENT_RECVFROM", 12, 30, "1"),
            ],
        );
        use EdgeKind::{Send, SocketRead};
        assert_eq!(
            outcomes(&mut src),
            [Ok((Send, 10, 20)), Ok((SocketRead, 30, 12))],
            "{name}"
        );
        assert_eq!(severed(&src), [(30, Severed::Inbound)], "{name}");
    }
}

/// A process the log never defines gets no edge, so a link to or from it would
/// leave its message out of an answer that found the socket's other messages.
#[test]
fn a_message_whose_sender_or_receiver_is_never_defined_is_not_linked() {
    let mut src = source(
        "message-undefined-process",
        &[
            process(10),
            process(12),
            unix_socket(20),
            unix_socket(21),
            unix_socket(30),
            message(1_000, "EVENT_SENDTO", 10, 20, "1"),
            message(1_100, "EVENT_RECVFROM", 12, 30, "1"),
            message(2_000, "EVENT_SENDTO", 77, 21, "2"),
            message(2_100, "EVENT_RECVFROM", 12, 30, "2"),
            message(3_000, "EVENT_SENDTO", 10, 20, "3"),
            message(3_100, "EVENT_RECVFROM", 78, 30, "3"),
        ],
    );
    let got = outcomes(&mut src);
    use EdgeKind::{SocketRead, SocketWrite};
    let linked = &got[..2];
    assert_eq!(
        linked,
        [Ok((SocketWrite, 10, 30)), Ok((SocketRead, 30, 12))]
    );
    let (Ok((SocketRead, unknown, 12)), Ok((SocketWrite, 10, 20))) = (&got[3], &got[4]) else {
        panic!("{got:?}")
    };
    assert_ne!(*unknown, 30);
    assert!(got[2].is_err() && got[5].is_err(), "{got:?}");
    let marks = severed(&src);
    assert!(marks.contains(&(*unknown, Severed::Inbound)), "{marks:?}");
    assert!(marks.contains(&(20, Severed::Outbound)), "{marks:?}");
}

const HOST: u32 = 0;
const HOST_101: &str = "00000000-0000-0000-0000-000000000065";
const HOST_102: &str = "00000000-0000-0000-0000-000000000066";

/// The record naming a host, as the host itself writes it.
fn host_record(n: u8, name: &str) -> Value {
    let fields = vec![("uuid", cdm_uuid(n)), ("hostName", text(name))];
    fixtures::cdm20_on_host(n, fixtures::cdm20_envelope(HOST, fields))
}

/// The host of each edge's two ends.
fn hosts(src: &mut CadetsSource) -> Vec<(Option<String>, Option<String>)> {
    let name = |e: &aetia_model::EntityRef| e.attrs.host.as_deref().map(str::to_string);
    src.events()
        .filter_map(|e| e.ok())
        .map(|e| (name(&e.src), name(&e.dst)))
        .collect()
}

/// A process writing to a file on each of hosts 101 and 102, then `named`.
fn two_machines(name: &str, named: &[(u8, &str)]) -> Vec<(Option<String>, Option<String>)> {
    let on = fixtures::cdm20_on_host;
    let mut records = Vec::new();
    for host in [101, 102] {
        records.push(on(host, process(10)));
        records.push(on(host, object(FILE_OBJECT, 5)));
        records.push(on(host, event(1_000, "EVENT_WRITE", 10, 5, None)));
    }
    records.extend(named.iter().map(|(n, name)| host_record(*n, name)));
    hosts(&mut source(name, &records))
}

fn both(host: &str) -> (Option<String>, Option<String>) {
    (Some(host.to_string()), Some(host.to_string()))
}

#[test]
fn a_node_has_the_name_of_its_host_wherever_the_log_gives_it() {
    // The names come last here. In the first E5 file one comes 10,631 records in.
    let got = two_machines("host-names", &[(101, "alpha"), (102, "beta")]);
    assert_eq!(got, [both("alpha"), both("beta")]);
}

/// A case, the hosts it names, and what hosts 101 and 102 then go by.
type Naming<'a> = (&'a str, &'a [(u8, &'a str)], &'a str, &'a str);

#[test]
fn a_host_without_a_usable_name_goes_by_its_id() {
    let long = "x".repeat(256);
    let cases: [Naming; 6] = [
        ("unnamed", &[], HOST_101, HOST_102),
        ("one-named", &[(102, "beta")], HOST_101, "beta"),
        ("empty", &[(101, ""), (102, "beta")], HOST_101, "beta"),
        ("long", &[(101, &long), (102, "beta")], HOST_101, "beta"),
        // Neither may stand for the other.
        (
            "same",
            &[(101, "Alpha"), (102, "alpha")],
            HOST_101,
            HOST_102,
        ),
        ("id", &[(102, HOST_101)], HOST_101, HOST_102),
    ];
    for (name, named, one, two) in cases {
        let got = two_machines(&format!("host-{name}"), named);
        assert_eq!(got, [both(one), both(two)], "{name}");
    }
}

/// A name is printed as it stands, so one holding a newline or an escape could
/// forge a line of output or drive a terminal.
#[test]
fn a_name_with_a_control_character_is_not_used() {
    for (case, bad) in [("newline", "al\nnode#9"), ("escape", "al\u{1b}[2J")] {
        let got = two_machines(&format!("host-{case}"), &[(101, bad), (102, "beta")]);
        assert_eq!(got, [both(HOST_101), both("beta")], "{case}");
        let later = [(101, bad), (101, "alpha"), (102, "beta")];
        let got = two_machines(&format!("host-{case}-later"), &later);
        assert_eq!(got, [both("alpha"), both("beta")], "{case}");
    }
}

#[test]
fn a_host_named_twice_keeps_its_first_usable_name() {
    let got = two_machines("host-twice", &[(101, ""), (101, "alpha"), (101, "other")]);
    assert_eq!(got, [both("alpha"), both(HOST_102)]);
}

#[test]
fn a_record_that_names_no_host_gives_none() {
    let records = [
        process(10),
        object(FILE_OBJECT, 5),
        event(1_000, "EVENT_WRITE", 10, 5, None),
        host_record(101, "alpha"),
    ];
    assert_eq!(hosts(&mut source("host-none", &records)), [(None, None)]);
}

#[test]
fn an_end_no_record_defines_is_on_the_host_of_its_channel() {
    let on = fixtures::cdm20_on_host;
    let records = [
        on(101, process(10)),
        on(101, channel(20, "IPC_OBJECT_PIPE_UNNAMED", 21, 22)),
        on(101, event(1_000, "EVENT_WRITE", 10, 21, None)),
        on(101, unix_socket(30)),
        on(101, event(2_000, "EVENT_SENDTO", 10, 30, None)),
        on(101, event(3_000, "EVENT_RECVFROM", 10, 30, None)),
        host_record(101, "alpha"),
    ];
    let got = hosts(&mut source("host-ends", &records));
    assert_eq!(got, vec![both("alpha"); 3]);
}

#[test]
fn a_host_record_is_still_counted_as_unsupported() {
    // It names a host and is still not an entity this adapter maps.
    let on = fixtures::cdm20_on_host;
    let records = [
        on(101, process(10)),
        on(101, object(FILE_OBJECT, 5)),
        on(101, event(1_000, "EVENT_WRITE", 10, 5, None)),
        host_record(101, "alpha"),
    ];
    let mut src = source("cdm20-host-counted", &records);
    let events = src.events().count() as u64;
    let c = src.index_counts();

    assert_eq!((c.records, c.entities, c.unsupported, events), (4, 2, 1, 1));
    assert_eq!((c.duplicates, c.malformed), (0, 0));
    assert_eq!(
        c.entities + c.duplicates + c.unsupported + c.malformed + events,
        c.records
    );
    let reasons = src.index_unsupported_reasons();
    assert_eq!((reasons.len(), reasons.get("Host")), (1, Some(&1)));
}
