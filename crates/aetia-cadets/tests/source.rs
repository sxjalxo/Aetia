use aetia_cadets::{write_ocf, CadetsSource};
use aetia_model::{Attribution, EdgeKind, EntityId, NodeKind, Severed, Source, SourceError};
use apache_avro::types::Value;

use aetia_fixtures::{cdm_schema as schema, cdm_uuid as uuid, datum};

fn write(name: &str, records: &[Value]) -> std::path::PathBuf {
    // Each test uses a unique file name; it doubles as the directory name.
    let dir = std::env::temp_dir().join("aetia-cadets-source").join(name);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(name);
    write_ocf(&path, records, &schema()).expect("write");
    path
}

fn process(n: u8, pid: i64) -> Value {
    datum(
        "Subject",
        vec![
            ("uuid", uuid(n)),
            ("type", Value::String("SUBJECT_PROCESS".into())),
            ("cid", Value::Long(pid)),
            ("startTimestampNanos", Value::Long(1)),
        ],
    )
}

fn event(ty: &str, subject: u8, object: u8, ts: i64, path: Option<&str>) -> Value {
    let mut fields = vec![
        ("uuid", uuid(200)),
        ("type", Value::String(ty.into())),
        ("subject", uuid(subject)),
        ("predicateObject", uuid(object)),
        ("timestampNanos", Value::Long(ts)),
    ];
    if let Some(p) = path {
        fields.push(("predicateObjectPath", Value::String(p.into())));
    }
    datum("Event", fields)
}

#[test]
fn a_write_event_becomes_a_write_edge_from_process_to_file() {
    let path = write(
        "write.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_WRITE", 1, 2, 4000, Some("/tmp/vUgefal")),
        ],
    );

    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    assert_eq!(src.name(), "cadets");
    let events: Vec<_> = src.events().collect();
    assert_eq!(events.len(), 1);

    let e = events[0].as_ref().expect("mapped");
    assert_eq!(e.kind, EdgeKind::Write);
    assert_eq!(e.src.id, EntityId(1));
    assert_eq!(e.src.kind, NodeKind::Process);
    assert_eq!(e.dst.id, EntityId(2));
    assert_eq!(e.dst.kind, NodeKind::File);
    assert_eq!(e.ts.0, 4000);
    assert_eq!(
        e.source_offset, 2,
        "the event is the third record, ordinal 2"
    );
}

/// The only route by which a file ever gets a name.
#[test]
fn the_predicate_object_path_lands_on_the_object_endpoint() {
    let path = write(
        "path.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_WRITE", 1, 2, 4000, Some("/tmp/vUgefal")),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let e = src.events().next().unwrap().expect("mapped");
    assert_eq!(e.dst.attrs.path.as_deref(), Some("/tmp/vUgefal"));
    assert_eq!(
        e.src.attrs.path, None,
        "the process is not the path's owner"
    );
}

/// A rename of file 2. It names the file again with the new name.
fn rename(again: u8, old: Option<&str>, new: Option<Value>) -> Value {
    let mut fields = vec![
        ("uuid", uuid(200)),
        ("type", Value::String("EVENT_RENAME".into())),
        ("subject", uuid(1)),
        ("predicateObject", uuid(2)),
        ("predicateObject2", uuid(again)),
        ("timestampNanos", Value::Long(10)),
    ];
    let old = old.map(|p| Value::String(p.into()));
    fields.extend(old.map(|p| ("predicateObjectPath", p)));
    fields.extend(new.map(|p| ("predicateObject2Path", p)));
    datum("Event", fields)
}

#[test]
fn a_rename_is_an_edge_that_carries_both_names() {
    let text = |p: &str| Some(Value::String(p.into()));
    for (again, old, new, want) in [
        (2, Some("/a"), text("/b"), (Some("/a"), Some("/b"))),
        // The one name there is, whichever it is, is the name of the file.
        (2, Some("/a"), None, (None, Some("/a"))),
        (2, Some("/a"), text("<unknown>"), (None, Some("/a"))),
        (2, None, text("/b"), (None, Some("/b"))),
        // The second name is that of another file.
        (3, Some("/a"), text("/b"), (None, Some("/a"))),
    ] {
        let records = [
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            datum("FileObject", vec![("uuid", uuid(3))]),
            rename(again, old, new),
        ];
        let path = write("rename.bin", &records);
        let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
        let e = src.events().next().expect("one").expect("mapped");
        assert_eq!((e.kind, e.src.id), (EdgeKind::Rename, EntityId(1)));
        assert_eq!((e.dst.kind, e.dst.id), (NodeKind::File, EntityId(2)));
        let a = &e.dst.attrs;
        assert_eq!((a.former_path.as_deref(), a.path.as_deref()), want);
        assert_eq!(src.fidelity().expect("in range").values_dropped, 0);
    }
}

/// Every subject in E3 and E5 names the principal it runs under, and nothing
/// read it: a process that never changed identity had no `RunsAs` edge, so the
/// question asked of a process first -- who was it running as -- had no answer.
/// The edge goes to the identity the uid IS, which is the node a privilege
/// change makes, so one process that started as a user and became another has
/// two edges and not three nodes.
#[test]
fn a_subject_runs_as_the_principal_it_names() {
    let principal = |n: u8, uid: &str, name: Option<&str>| {
        let mut fields = vec![
            ("uuid", uuid(n)),
            ("type", Value::String("PRINCIPAL_LOCAL".into())),
            ("userId", Value::String(uid.into())),
        ];
        fields.extend(name.map(|u| ("username", Value::String(u.into()))));
        datum("Principal", fields)
    };
    let under = |n: u8, pid: i64, owner: u8| {
        datum(
            "Subject",
            vec![
                ("uuid", uuid(n)),
                ("type", Value::String("SUBJECT_PROCESS".into())),
                ("cid", Value::Long(pid)),
                ("startTimestampNanos", Value::Long(7)),
                ("localPrincipal", uuid(owner)),
            ],
        )
    };
    let path = write(
        "subject_principal",
        &[
            principal(50, "0", Some("root")),
            principal(51, "1001", None),
            under(1, 100, 50),
            under(2, 200, 51),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let events: Vec<_> = src.events().map(|e| e.expect("mapped")).collect();
    assert_eq!(events.len(), 2, "{events:?}");

    let started = &events[0];
    assert_eq!(started.kind, EdgeKind::RunsAs);
    assert_eq!(started.src.kind, NodeKind::User);
    assert_eq!(started.src.attrs.uid, Some(0));
    // The name is the principal's, which a privilege change never carries.
    assert_eq!(started.src.attrs.username.as_deref(), Some("root"));
    assert_eq!(started.dst.id, EntityId(1), "the process it owns");
    assert_eq!(started.ts.0, 7, "the subject's own start");

    let other = &events[1];
    assert_eq!(other.src.attrs.uid, Some(1001));
    assert_eq!(other.src.attrs.username, None, "that principal has no name");
    assert_ne!(other.src.id, started.src.id, "two identities, two nodes");
}

/// A subject that names no principal asserted nothing, and CDM makes the field
/// optional for exactly that. One that names a principal no record defines
/// asserted something this adapter could not follow, and is counted.
#[test]
fn a_subject_naming_an_unknown_principal_is_counted_and_one_naming_none_is_not() {
    let path = write(
        "subject_principal_unknown",
        &[
            process(1, 100),
            datum(
                "Subject",
                vec![
                    ("uuid", uuid(2)),
                    ("type", Value::String("SUBJECT_PROCESS".into())),
                    ("cid", Value::Long(200)),
                    ("startTimestampNanos", Value::Long(7)),
                    ("localPrincipal", uuid(60)),
                ],
            ),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let items: Vec<_> = src.events().collect();
    assert_eq!(items.len(), 1, "only the subject that named one: {items:?}");
    match &items[0] {
        Err(SourceError::UnsupportedRecord { kind, touched }) => {
            assert_eq!(kind, "a subject whose principal was never defined");
            assert_eq!(touched.len(), 1, "the process is the end that lost it");
            assert_eq!(touched[0].severed, Severed::Inbound);
        }
        other => panic!("{other:?}"),
    }
}

/// A signal is one process acting on another, and a change of a file's mode,
/// owner or times is a process acting on a file: the last two CDM event types
/// that carry an act and were reported as gaps. E3 holds 1,544 signals and
/// 12,090 attribute changes, E5 4,483 and 71,712.
#[test]
fn a_signal_and_an_attribute_change_are_acts_on_their_target() {
    let act = |n: u8, ty: &str, call: &str, object: u8| {
        datum(
            "Event",
            vec![
                ("uuid", uuid(n)),
                ("type", Value::String(ty.into())),
                ("subject", uuid(1)),
                ("predicateObject", uuid(object)),
                ("timestampNanos", Value::Long(10)),
                ("name", Value::String(call.into())),
            ],
        )
    };
    let path = write(
        "acts",
        &[
            process(1, 100),
            process(2, 200),
            file_object(3, "FILE_OBJECT_FILE"),
            act(200, "EVENT_SIGNAL", "aue_kill", 2),
            act(201, "EVENT_MODIFY_FILE_ATTRIBUTES", "aue_chmod", 3),
            act(202, "EVENT_MODIFY_FILE_ATTRIBUTES", "aue_chown", 3),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let got: Vec<_> = src
        .events()
        .map(|e| {
            let e = e.expect("mapped");
            (e.kind, e.src.id, e.dst.id)
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (EdgeKind::Signal, EntityId(1), EntityId(2)),
            (EdgeKind::ChangeAttributes, EntityId(1), EntityId(3)),
            // Mode, owner and times are the same act on the same file: one
            // kind covers the six calls that make them.
            (EdgeKind::ChangeAttributes, EntityId(1), EntityId(3)),
        ]
    );
}

/// A hard link gives the file another name and leaves the first: §3 has
/// promised that a file keeps every name it was seen under "through a hard
/// link" from the start, and nothing read one. E3 holds 2,986 and E5 3,046.
/// The `Link` edge says which process made the name, where the name alone
/// would not.
#[test]
fn a_hard_link_is_an_edge_that_gives_the_file_another_name() {
    let link = |second: Option<u8>| {
        let mut fields = vec![
            ("uuid", uuid(200)),
            ("type", Value::String("EVENT_LINK".into())),
            ("subject", uuid(1)),
            ("predicateObject", uuid(2)),
            ("timestampNanos", Value::Long(10)),
            (
                "predicateObjectPath",
                Value::String("/var/log/maillog".into()),
            ),
            (
                "predicateObject2Path",
                Value::String("/var/log/maillog.0".into()),
            ),
        ];
        // A link names the same inode, so E3 and E5 give no second object at
        // all. One naming ANOTHER file means the path is that file's.
        fields.extend(second.map(|n| ("predicateObject2", uuid(n))));
        datum("Event", fields)
    };
    let one = |name: &str, record: Value| {
        let path = write(
            name,
            &[process(1, 100), file_object(2, "FILE_OBJECT_FILE"), record],
        );
        let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
        src.events().next().expect("one event").expect("mapped")
    };

    for (name, second) in [("link_no_second", None), ("link_same_file", Some(2))] {
        let e = one(name, link(second));
        assert_eq!(e.kind, EdgeKind::Link, "{name}");
        assert_eq!(e.src.id, EntityId(1), "{name}: the process made the name");
        assert_eq!(e.dst.id, EntityId(2), "{name}: the file took it");
        assert_eq!(
            (
                e.dst.attrs.former_path.as_deref(),
                e.dst.attrs.path.as_deref()
            ),
            (Some("/var/log/maillog"), Some("/var/log/maillog.0")),
            "{name}: both names travel, the new one as the file's own"
        );
    }

    // The rename rule is unchanged: a second object naming another file takes
    // the path with it.
    let e = one("link_other_file", link(Some(3)));
    assert_eq!(e.kind, EdgeKind::Link);
    assert_eq!(e.dst.attrs.former_path, None);
    assert_eq!(e.dst.attrs.path.as_deref(), Some("/var/log/maillog"));
}

#[test]
fn a_new_name_that_is_not_text_is_counted_as_lost() {
    let records = [
        process(1, 4991),
        datum("FileObject", vec![("uuid", uuid(2))]),
        rename(2, Some("/a"), Some(Value::Long(7))),
    ];
    let path = write("rename-lost.bin", &records);
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    assert!(src.events().next().expect("one").is_ok());
    assert_eq!(src.fidelity().expect("in range").values_dropped, 1);
}

#[test]
fn a_read_event_reverses_the_direction() {
    let path = write(
        "read.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_READ", 1, 2, 5000, Some("/etc/shadow")),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let e = src.events().next().unwrap().expect("mapped");
    assert_eq!(e.kind, EdgeKind::Read);
    assert_eq!(e.src.id, EntityId(2), "the file influenced the process");
    assert_eq!(e.dst.id, EntityId(1));
    assert_eq!(e.src.attrs.path.as_deref(), Some("/etc/shadow"));
}

#[test]
fn a_write_to_a_socket_is_a_send_not_a_write() {
    let path = write(
        "socket.bin",
        &[
            process(1, 4991),
            datum(
                "NetFlowObject",
                vec![
                    ("uuid", uuid(3)),
                    ("localAddress", Value::String("10.0.0.5".into())),
                    ("localPort", Value::Long(1234)),
                    ("remoteAddress", Value::String("81.49.200.166".into())),
                    ("remotePort", Value::Long(80)),
                ],
            ),
            event("EVENT_WRITE", 1, 3, 2000, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let e = src.events().next().unwrap().expect("mapped");
    assert_eq!(e.kind, EdgeKind::Send);
    assert_eq!(e.dst.attrs.remote_addr.as_deref(), Some("81.49.200.166"));
}

#[test]
fn entity_attributes_from_pass_one_ride_along_on_the_event() {
    let path = write(
        "attrs.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_WRITE", 1, 2, 4000, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let e = src.events().next().unwrap().expect("mapped");
    assert_eq!(e.src.attrs.pid, Some(4991));
}

#[test]
fn an_event_whose_object_was_never_defined_is_unsupported_not_dropped_silently() {
    let path = write(
        "unknown.bin",
        &[process(1, 4991), event("EVENT_WRITE", 1, 77, 4000, None)],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let results: Vec<_> = src.events().collect();
    assert_eq!(results.len(), 1);
    assert!(matches!(
        &results[0],
        Err(SourceError::UnsupportedRecord { kind, .. })
            if kind.contains("object was never defined")
    ));
}

/// A zero or negative `timestampNanos` is not a time. The edge it would make
/// precedes every real event, so it would read as an ancestor of everything —
/// the manufactured false dependency this project's time model exists to
/// prevent, and invisible once it is in the graph.
#[test]
fn an_event_whose_timestamp_is_not_a_time_is_unsupported_rather_than_emitted() {
    for (name, ts) in [("zero-ts.bin", 0), ("negative-ts.bin", -1)] {
        let path = write(
            name,
            &[
                process(1, 4991),
                datum("FileObject", vec![("uuid", uuid(2))]),
                event("EVENT_WRITE", 1, 2, ts, Some("/tmp/vUgefal")),
            ],
        );
        let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
        let results: Vec<_> = src.events().collect();
        assert_eq!(results.len(), 1);
        assert_eq!(
            unsupported_reason(&results[0]),
            "EVENT_WRITE with a timestamp of zero or less",
            "ts {ts}"
        );
    }
}

#[test]
fn a_bookkeeping_event_is_unsupported() {
    let path = write(
        "open.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_OPEN", 1, 2, 3000, Some("/tmp/x")),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let results: Vec<_> = src.events().collect();
    assert!(unsupported_reason(&results[0]).contains("EVENT_OPEN on File"));
}

#[test]
fn entity_records_do_not_themselves_produce_events() {
    let path = write(
        "entities-only.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    assert_eq!(src.events().count(), 0);
    assert_eq!(src.index_counts().entities, 2);
}

#[test]
fn every_emitted_event_satisfies_the_models_direction_table() {
    let path = write(
        "chain.bin",
        &[
            datum(
                "NetFlowObject",
                vec![
                    ("uuid", uuid(10)),
                    ("localAddress", Value::String("10.0.0.5".into())),
                    ("localPort", Value::Long(1)),
                    ("remoteAddress", Value::String("81.49.200.166".into())),
                    ("remotePort", Value::Long(80)),
                ],
            ),
            process(11, 4721),
            process(12, 4988),
            datum("FileObject", vec![("uuid", uuid(13))]),
            event("EVENT_RECVFROM", 11, 10, 1000, None),
            event("EVENT_FORK", 11, 12, 2000, None),
            event("EVENT_WRITE", 12, 13, 3000, Some("/tmp/vUgefal")),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let events: Vec<_> = src.events().map(|r| r.expect("mapped")).collect();
    assert_eq!(events.len(), 3);
    for e in &events {
        assert_eq!(
            e.validate(),
            Ok(()),
            "{:?} violates the direction table",
            e.kind
        );
    }
}

fn unsupported_reason(r: &Result<aetia_model::Event, SourceError>) -> &str {
    match r {
        Err(SourceError::UnsupportedRecord { kind, .. }) => kind,
        other => panic!("expected UnsupportedRecord, got {other:?}"),
    }
}

#[test]
fn a_fork_runs_from_the_parent_to_the_child() {
    let path = write(
        "fork-direction.bin",
        &[
            process(1, 100),
            process(2, 200),
            event("EVENT_FORK", 1, 2, 10, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let e = src.events().next().unwrap().expect("mapped");
    assert_eq!(e.kind, EdgeKind::Spawn);
    assert_eq!(e.src.id, EntityId(1), "parent is the source");
    assert_eq!(e.dst.id, EntityId(2), "child is the destination");
}

#[test]
fn a_pipe_write_maps_from_the_process_to_the_pipe() {
    let path = write(
        "pipe_write.bin",
        &[
            process(1, 4991),
            datum("UnnamedPipeObject", vec![("uuid", uuid(2))]),
            event("EVENT_WRITE", 1, 2, 3000, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let results: Vec<_> = src.events().collect();
    assert_eq!(results.len(), 1);
    let e = results[0].as_ref().expect("the pipe write maps");
    assert_eq!(e.kind, EdgeKind::PipeWrite);
    assert_eq!(e.src.id, EntityId(1), "the process is the source");
    assert_eq!(e.dst.id, EntityId(2), "the pipe is the destination");
    assert_eq!(e.dst.kind, NodeKind::Pipe);
    e.validate().expect("endpoints satisfy the direction table");
}

#[test]
fn a_pipe_read_reverses_the_direction() {
    let path = write(
        "pipe_read.bin",
        &[
            process(1, 4991),
            datum("UnnamedPipeObject", vec![("uuid", uuid(2))]),
            event("EVENT_READ", 1, 2, 3000, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let results: Vec<_> = src.events().collect();
    let e = results[0].as_ref().expect("the pipe read maps");
    assert_eq!(e.kind, EdgeKind::PipeRead);
    assert_eq!(e.src.id, EntityId(2), "the pipe is the source");
    assert_eq!(e.dst.id, EntityId(1), "the process is the destination");
}

#[test]
fn creating_a_pipe_is_still_an_accounted_gap() {
    let path = write(
        "pipe_create.bin",
        &[
            process(1, 4991),
            datum("UnnamedPipeObject", vec![("uuid", uuid(2))]),
            event("EVENT_CREATE_OBJECT", 1, 2, 3000, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let results: Vec<_> = src.events().collect();
    assert!(
        unsupported_reason(&results[0]).contains("EVENT_CREATE_OBJECT on Pipe"),
        "{:?}",
        results[0]
    );
}

#[test]
fn endpoints_matching_neither_orientation_are_unsupported() {
    // A Write needs (Process, File); a file "writing" to a file fits neither way.
    let path = write(
        "neither.bin",
        &[
            datum("FileObject", vec![("uuid", uuid(1))]),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_WRITE", 1, 2, 10, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let results: Vec<_> = src.events().collect();
    assert!(unsupported_reason(&results[0]).contains("from File to File"));
}

#[test]
fn runs_as_places_the_subject_on_the_destination_side() {
    let path = write(
        "runsas.bin",
        &[
            process(1, 100),
            datum(
                "Principal",
                vec![
                    ("uuid", uuid(2)),
                    ("userId", Value::String("0".into())),
                    ("username", Value::String("root".into())),
                ],
            ),
            event("EVENT_CHANGE_PRINCIPAL", 1, 2, 10, None),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let e = src.events().next().unwrap().expect("mapped");
    assert_eq!(e.kind, EdgeKind::RunsAs);
    assert_eq!(e.src.id, EntityId(2), "the user is the source");
    assert_eq!(
        e.dst.id,
        EntityId(1),
        "the process (subject) is the destination"
    );
}

#[test]
fn a_path_is_not_attached_to_a_non_file_object() {
    let path = write(
        "path-nonfile.bin",
        &[
            process(1, 100),
            datum(
                "NetFlowObject",
                vec![
                    ("uuid", uuid(3)),
                    ("remoteAddress", Value::String("1.2.3.4".into())),
                ],
            ),
            event("EVENT_WRITE", 1, 3, 10, Some("/bogus")),
        ],
    );
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let e = src.events().next().unwrap().expect("mapped");
    assert_eq!(e.dst.attrs.path, None);
}

#[test]
fn the_source_exposes_why_entity_records_were_unsupported() {
    let path = write(
        "the_source_exposes_why_entity_records_were_unsupported",
        &[
            datum("FileObject", vec![("uuid", uuid(1))]),
            datum("SrcSinkObject", vec![("uuid", uuid(2))]),
            datum("FileObject", vec![]),
        ],
    );
    let source = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let reasons = source.index_unsupported_reasons();
    assert_eq!(source.index_counts().unsupported, 2);
    assert_eq!(reasons.get("SrcSinkObject"), Some(&1));
    assert_eq!(reasons.get("FileObject with an undecodable uuid"), Some(&1));
}

/// `open_limited` bounds both passes to the same first N records.
#[test]
fn a_limit_bounds_both_passes_to_the_same_prefix() {
    let path = write(
        "limit.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_WRITE", 1, 2, 4000, None),
            event("EVENT_WRITE", 1, 2, 5000, None),
        ],
    );
    let mut src =
        CadetsSource::open_limited(std::slice::from_ref(&path), None, Some(3)).expect("open");
    let c = src.index_counts();
    assert_eq!((c.records, c.entities, c.cut_short), (3, 2, true));
    assert_eq!(
        src.events().count(),
        1,
        "pass two stops at record 3 as well"
    );

    let src = CadetsSource::open_limited(std::slice::from_ref(&path), None, Some(4)).expect("open");
    assert!(!src.index_counts().cut_short, "nothing is left unread");
}

/// An event with either endpoint omitted (CDM18 allows null on both).
fn event_missing(ty: &str, subject: Option<u8>, object: Option<u8>, ts: i64) -> Value {
    let mut fields = vec![
        ("uuid", uuid(200)),
        ("type", Value::String(ty.into())),
        ("timestampNanos", Value::Long(ts)),
    ];
    if let Some(s) = subject {
        fields.push(("subject", uuid(s)));
    }
    if let Some(o) = object {
        fields.push(("predicateObject", uuid(o)));
    }
    datum("Event", fields)
}

fn dropped(name: &str, records: &[Value]) -> (String, Vec<Attribution>) {
    let path = write(name, records);
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let results: Vec<_> = src.events().collect();
    assert_eq!(results.len(), 1);
    match results.into_iter().next().unwrap() {
        Err(SourceError::UnsupportedRecord { kind, touched }) => (kind, touched),
        other => panic!("expected UnsupportedRecord, got {other:?}"),
    }
}

fn att(n: u8, severed: Severed) -> Attribution {
    Attribution {
        entity: EntityId(n as u128),
        severed,
    }
}

/// The hoisted lookup's reason for existing: with no subject, the object is
/// still known and still lost an edge.
#[test]
fn a_drop_without_a_subject_attributes_the_object_alone() {
    let (kind, touched) = dropped(
        "att-no-subject.bin",
        &[
            datum("FileObject", vec![("uuid", uuid(2))]),
            event_missing("EVENT_WRITE", None, Some(2), 4000),
        ],
    );
    assert_eq!(kind, "EVENT_WRITE without a subject");
    assert_eq!(touched, vec![att(2, Severed::Inbound)]);
}

#[test]
fn a_drop_without_a_predicate_object_attributes_the_subject_alone() {
    let (kind, touched) = dropped(
        "att-no-object.bin",
        &[
            process(1, 4991),
            event_missing("EVENT_WRITE", Some(1), None, 4000),
        ],
    );
    assert_eq!(kind, "EVENT_WRITE without a predicate object");
    assert_eq!(touched, vec![att(1, Severed::Outbound)]);
}

#[test]
fn a_drop_with_neither_endpoint_attributes_nothing_and_blames_the_subject() {
    let (kind, touched) = dropped(
        "att-neither.bin",
        &[event_missing("EVENT_WRITE", None, None, 4000)],
    );
    assert_eq!(kind, "EVENT_WRITE without a subject");
    assert!(touched.is_empty());
}

#[test]
fn a_drop_on_an_undefined_object_attributes_both_ends_once_each() {
    let (kind, touched) = dropped(
        "att-undefined.bin",
        &[process(1, 4991), event("EVENT_WRITE", 1, 77, 4000, None)],
    );
    assert_eq!(kind, "EVENT_WRITE whose object was never defined");
    assert_eq!(
        touched,
        vec![att(1, Severed::Outbound), att(77, Severed::Inbound)]
    );
}

/// Both ends are resolved and `edge_for` succeeded, so the sides are the
/// directional ones, not the conservative `Both`.
#[test]
fn a_non_positive_timestamp_drop_attributes_directional_sides() {
    let (kind, touched) = dropped(
        "att-ts.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_WRITE", 1, 2, 0, None),
        ],
    );
    assert_eq!(kind, "EVENT_WRITE with a timestamp of zero or less");
    assert_eq!(
        touched,
        vec![att(1, Severed::Outbound), att(2, Severed::Inbound)]
    );
}

/// The GAP class. `EVENT_OPEN` describes access, not influence, so this
/// adapter deliberately has no edge for it — the drop lost nothing and marks
/// nothing. It is still counted and still names its reason: a bookkeeping gap
/// that marked its endpoints would make nearly every terminal on a real trace
/// a severed frontier.
#[test]
fn a_bookkeeping_drop_is_reported_but_attributes_nothing() {
    let (kind, touched) = dropped(
        "att-bookkeeping.bin",
        &[
            process(1, 4991),
            datum("FileObject", vec![("uuid", uuid(2))]),
            event("EVENT_OPEN", 1, 2, 3000, Some("/tmp/x")),
        ],
    );
    assert_eq!(kind, "EVENT_OPEN on File");
    assert!(touched.is_empty(), "{touched:?}");
}

/// Same rule at the missing-endpoint site: the class of the event decides,
/// not which field was absent.
#[test]
fn a_bookkeeping_drop_with_one_endpoint_attributes_nothing_either() {
    let (kind, touched) = dropped(
        "att-bookkeeping-no-object.bin",
        &[
            process(1, 4991),
            event_missing("EVENT_CLOSE", Some(1), None, 3000),
        ],
    );
    assert_eq!(kind, "EVENT_CLOSE without a predicate object");
    assert!(touched.is_empty(), "{touched:?}");
}

/// The DAMAGE-adjacent half of the same arm, and the reason the arm still
/// attributes: `EVENT_WRITE` IS influence, so a write onto an object kind this
/// model has no edge for lost a real causal edge. Both ends are marked, on the
/// sides a write runs.
#[test]
fn a_modelled_flow_on_an_unrepresentable_object_kind_attributes_both_ends() {
    let (kind, touched) = dropped(
        "att-unrepresentable-kind.bin",
        &[
            process(1, 4991),
            process(2, 4992),
            event("EVENT_WRITE", 1, 2, 4000, None),
        ],
    );
    assert_eq!(kind, "EVENT_WRITE on Process");
    assert_eq!(
        touched,
        vec![att(1, Severed::Outbound), att(2, Severed::Inbound)]
    );
}

/// A created pipe has no edge, but loses nothing: the fork edge already carries
/// the link between the processes sharing it. The drop is still reported under
/// its reason, so it still reaches the unsupported tally, and marks neither end.
///
/// The exclusion is for a pipe no process can reach by name, which CDM18's only
/// pipe-like object, `UnnamedPipeObject`, always is. The CDM20 twin,
/// `a_created_named_pipe_on_cdm20_severs_both_ends` in `tests/cdm20.rs`,
/// asserts the opposite for the same event type and node kind.
#[test]
fn a_dropped_pipe_creation_is_counted_but_severs_neither_end() {
    let (kind, touched) = dropped(
        "att-pipe-create.bin",
        &[
            process(1, 4991),
            datum("UnnamedPipeObject", vec![("uuid", uuid(2))]),
            event("EVENT_CREATE_OBJECT", 1, 2, 3000, None),
        ],
    );
    assert_eq!(kind, "EVENT_CREATE_OBJECT on Pipe");
    assert!(touched.is_empty(), "{touched:?}");
}

/// The sibling: executing the same pipe has no edge either, and that one is a
/// real flow this model cannot hold, so both ends are still marked.
#[test]
fn a_dropped_execute_on_a_pipe_still_severs_both_ends() {
    let (kind, touched) = dropped(
        "att-pipe-execute.bin",
        &[
            process(1, 4991),
            datum("UnnamedPipeObject", vec![("uuid", uuid(2))]),
            event("EVENT_EXECUTE", 1, 2, 3000, None),
        ],
    );
    assert_eq!(kind, "EVENT_EXECUTE on Pipe");
    assert_eq!(
        touched,
        vec![att(1, Severed::Inbound), att(2, Severed::Outbound)]
    );
}

fn tmp(test: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("aetia-cadets-multi").join(test);
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

#[test]
fn an_event_in_the_second_file_resolves_an_entity_from_the_first() {
    let d = tmp("an_event_in_the_second_file_resolves_an_entity_from_the_first");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let mut s = CadetsSource::open(&paths, None).expect("open");

    let events: Vec<_> = s.events().collect();
    let ok = events.iter().filter(|e| e.is_ok()).count();
    assert_eq!(ok, 4, "the cross-file event must map, not drop: {events:?}");
    assert_eq!(
        s.index_counts().records,
        9,
        "both files are indexed as one trace"
    );
}

#[test]
fn ordinals_continue_across_a_file_boundary() {
    let d = tmp("ordinals_continue_across_a_file_boundary");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let mut s = CadetsSource::open(&paths, None).expect("open");

    let last = s.events().filter_map(Result::ok).last().expect("an event");
    assert_eq!(
        last.source_offset, 8,
        "the second file's first record continues the first file's 8"
    );
}

#[test]
fn one_input_reads_exactly_as_before() {
    let d = tmp("one_input_reads_exactly_as_before");
    let single = aetia_fixtures::wget_drop_trace(&d).expect("fixture");
    let mut s = CadetsSource::open(std::slice::from_ref(&single), None).expect("open");
    assert_eq!(s.index_counts().records, 9);
    assert_eq!(s.events().filter(Result::is_ok).count(), 4);
}

#[test]
fn a_limit_bounds_the_trace_not_each_file() {
    let d = tmp("a_limit_bounds_the_trace_not_each_file");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    // The cut leaves 8 records in the first file; a limit of 8 therefore
    // consumes it exactly and must leave nothing for the second.
    let s = CadetsSource::open_limited(&paths, None, Some(8)).expect("open");
    assert_eq!(s.index_counts().records, 8, "the bound is over the trace");
    assert_eq!(
        s.input_record_counts(),
        &[8, 0],
        "the second input is reached with nothing left and records zero"
    );
}

#[test]
fn a_decode_error_in_the_second_file_truncates_the_whole_read() {
    let d = tmp("a_decode_error_in_the_second_file_truncates_the_whole_read");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    // Cut the last byte of the SECOND file: its final record cannot decode.
    let mut bytes = std::fs::read(&paths[1]).expect("read");
    bytes.pop();
    std::fs::write(&paths[1], bytes).expect("truncate");

    let mut s = CadetsSource::open(&paths, None).expect("partial index is Ok");
    assert!(
        s.index_counts().truncated,
        "one stream, one truncation flag"
    );
    assert_eq!(
        s.input_record_counts(),
        &[8, 1],
        "the first file survives; the damaged record is counted in the second"
    );

    // Pass two sees the same damage, in trace coordinates: the failed record
    // is the first of file 2, so ordinal 8, not file-local 0.
    let items: Vec<_> = s.events().collect();
    match items.last().expect("an item") {
        Err(SourceError::Malformed { offset, reason }) => {
            assert_eq!(*offset, 8, "trace-global, not file-local");
            assert!(reason.contains("ordinal 8"), "text agrees: {reason}");
        }
        other => panic!("the final item must be the decode error: {other:?}"),
    }
    assert_eq!(items.iter().filter(|i| i.is_ok()).count(), 3);
}

#[test]
fn a_limited_read_spanning_two_files_emits_the_events_inside_the_limit() {
    let d = tmp("a_limited_read_spanning_two_files_emits_the_events_inside_the_limit");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    // 9 records: a limit of 9 spans both files and drops nothing.
    let mut s = CadetsSource::open_limited(&paths, None, Some(9)).expect("open");
    assert_eq!(s.input_record_counts(), &[8, 1]);
    let events: Vec<_> = s.events().collect();
    assert_eq!(events.iter().filter(|e| e.is_ok()).count(), 4);

    // A limit of 8 stops at the file boundary: the file-2 write is not read.
    let mut s = CadetsSource::open_limited(&paths, None, Some(8)).expect("open");
    let offsets: Vec<_> = s
        .events()
        .filter_map(Result::ok)
        .map(|e| e.source_offset)
        .collect();
    assert_eq!(offsets, vec![5, 6, 7], "pass two honours the same bound");
}

#[test]
fn files_passed_out_of_order_are_detected() {
    let d = tmp("files_passed_out_of_order_are_detected");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let reversed = vec![paths[1].clone(), paths[0].clone()];

    let s = CadetsSource::open(&reversed, None).expect("open");
    assert_eq!(
        s.index_counts().out_of_order,
        Some((0, 1)),
        "the second file begins before the first one ends"
    );
}

#[test]
fn files_in_order_are_not_flagged() {
    let d = tmp("files_in_order_are_not_flagged");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let s = CadetsSource::open(&paths, None).expect("open");
    assert_eq!(s.index_counts().out_of_order, None);
}

#[test]
fn the_first_overlap_is_kept_when_several_exist() {
    let d = tmp("the_first_overlap_is_kept_when_several_exist");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    // [late, early, early]: input 1 begins (1000) before input 0 ends (4000),
    // and input 2 begins (1000) before input 1 ends (3000). Two overlaps,
    // at (0, 1) and (1, 2); only the first is reported.
    let stream = vec![paths[1].clone(), paths[0].clone(), paths[0].clone()];

    let s = CadetsSource::open(&stream, None).expect("open");
    assert_eq!(
        s.index_counts().out_of_order,
        Some((0, 1)),
        "the first overlap is kept; a later one does not replace it"
    );
}

/// A path on an event whose object is a socket is dropped -- a NetFlowObject
/// has no path slot. The path is a valid string, so the read succeeds and the
/// drop happens afterwards, at the `kind == File` check. That drop reaches no
/// counter, and this test pins it: nothing failed to convert, so
/// `values_dropped` stays zero.
#[test]
fn a_non_file_object_path_is_dropped_without_counting_a_loss() {
    let path = write(
        "exempt-path.bin",
        &[
            process(1, 4991),
            datum(
                "NetFlowObject",
                vec![
                    ("uuid", uuid(2)),
                    ("localAddress", Value::String("127.0.0.1".into())),
                ],
            ),
            event("EVENT_WRITE", 1, 2, 4000, Some("/tmp/not-a-file")),
        ],
    );

    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let events: Vec<_> = src.events().collect();
    assert_eq!(events.len(), 1);
    let e = events[0].as_ref().expect("mapped");
    assert_eq!(e.dst.kind, NodeKind::NetworkEndpoint);
    assert_eq!(
        e.dst.attrs.path, None,
        "a socket has no path slot, so the value is dropped"
    );

    let f = src.fidelity().expect("CADETS declares its accounting");
    assert_eq!(
        f.values_dropped, 0,
        "nothing failed to convert, so nothing was a dropped value"
    );
}

/// `process`, with a command line.
fn process_running(n: u8, cmdline: &str) -> Value {
    datum(
        "Subject",
        vec![
            ("uuid", uuid(n)),
            ("type", Value::String("SUBJECT_PROCESS".into())),
            ("cid", Value::Long(7)),
            ("startTimestampNanos", Value::Long(1)),
            ("cmdLine", Value::String(cmdline.into())),
        ],
    )
}

/// Copying a command line into every event of its process made the cost of a
/// file the square of its size.
#[test]
fn a_long_command_line_is_carried_by_the_first_event_only() {
    let file = || datum("FileObject", vec![("uuid", uuid(2))]);
    let write_at = |ts| event("EVENT_WRITE", 1, 2, ts, Some("/tmp/a"));
    for (name, len, repeated) in [("short.bin", 4_000, true), ("long.bin", 5_000, false)] {
        let cmdline = "x".repeat(len);
        let path = write(
            name,
            &[
                process_running(1, &cmdline),
                file(),
                // Unusable, so it must not be the one that carries the text.
                write_at(0),
                write_at(10),
                write_at(11),
            ],
        );
        let mut src = CadetsSource::open(&[path], None).expect("open");
        for pass in 0..2 {
            let e: Vec<_> = src.events().filter_map(Result::ok).collect();
            assert_eq!(e.len(), 2, "{name}, pass {pass}");
            assert_eq!(e[0].src.attrs.cmdline.as_ref(), Some(&cmdline), "{name}");
            assert_eq!(e[1].src.attrs.cmdline.is_some(), repeated, "{name}");
            assert_eq!((e[1].src.id, e[1].src.kind), (e[0].src.id, e[0].src.kind));
            // The object's text is short, so it is whole both times.
            assert_eq!(e[1].dst.attrs.path.as_deref(), Some("/tmp/a"));
        }
    }
}

/// Written with the codec a compressing tool would use.
fn write_deflated(name: &str, records: &[Value]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("aetia-deflated-{name}"));
    let schema = schema();
    let mut w = apache_avro::Writer::builder()
        .schema(&schema)
        .writer(std::fs::File::create(&path).expect("create"))
        .codec(apache_avro::Codec::Deflate(Default::default()))
        .block_size(1 << 20)
        .build()
        .expect("writer");
    for r in records {
        w.append_value_ref(r).expect("append");
    }
    w.flush().expect("flush");
    path
}

#[test]
fn a_compressed_trace_reads_the_same_as_a_plain_one() {
    let mut records = vec![
        process_running(1, "sh -c id"),
        datum("FileObject", vec![("uuid", uuid(2))]),
    ];
    records.extend((1..500).map(|ts| event("EVENT_WRITE", 1, 2, ts, Some("/var/log/messages"))));
    let read = |p| {
        let mut s = CadetsSource::open(&[p], None).expect("open");
        s.events().map(|e| e.expect("mapped")).collect::<Vec<_>>()
    };
    let (plain, deflated) = (
        write("plain.bin", &records),
        write_deflated("honest", &records),
    );
    let size = |p: &std::path::Path| std::fs::metadata(p).expect("written").len();
    assert!(size(&deflated) * 5 < size(&plain), "it did compress");
    assert_eq!(read(plain), read(deflated));
}

#[test]
fn a_compressed_trace_built_to_expand_is_refused() {
    let long = "x".repeat(200_000);
    let command = [process_running(1, &long)];
    // The same through a path, which reaches the graph from the event.
    let path = [
        process(1, 7),
        datum("FileObject", vec![("uuid", uuid(2))]),
        event("EVENT_WRITE", 1, 2, 10, Some(&long)),
    ];
    for (name, records) in [("command", &command[..]), ("path", &path[..])] {
        let p = write_deflated(name, records);
        let e = CadetsSource::open(&[p], None).err().expect("refused");
        assert!(e.to_string().contains("built to expand"), "{name}: {e}");
        // Uncompressed, the same records are only long.
        let p = write(&format!("{name}-plain.bin"), records);
        assert!(CadetsSource::open(&[p], None).is_ok(), "{name}");
    }
}

/// One record repeated compresses as well as one letter does, and every copy
/// of an event leaves an edge.
#[test]
fn a_compressed_trace_that_repeats_one_event_is_refused() {
    let mut records = vec![process(1, 7), datum("FileObject", vec![("uuid", uuid(2))])];
    // Copies of one value: a record is a map here, and two maps built alike
    // still encode in different orders.
    records.extend(vec![event("EVENT_WRITE", 1, 2, 10, None); 50_000]);
    let path = write_deflated("same-event", &records);
    let e = CadetsSource::open(&[path], None).err().expect("refused");
    assert!(e.to_string().contains("built to expand"), "{e}");
}

#[test]
fn a_path_repeated_by_many_events_is_counted_once() {
    let long = "x".repeat(2_000);
    let mut records = vec![process(1, 7), datum("FileObject", vec![("uuid", uuid(2))])];
    records.extend((1..400).map(|ts| event("EVENT_WRITE", 1, 2, ts, Some(&long))));
    let p = write_deflated("repeated", &records);
    let size = std::fs::metadata(&p).expect("written").len();
    assert!(size * 16 < 400 * 2_000, "counting each would refuse it");
    assert!(CadetsSource::open(&[p], None).is_ok());
}

fn file_object(n: u8, ty: &str) -> Value {
    datum(
        "FileObject",
        vec![("uuid", uuid(n)), ("type", Value::String(ty.into()))],
    )
}

const SOCKET: &str = "FILE_OBJECT_UNIX_SOCKET";

/// A unix socket keeps the name its events give it, which is the only name it
/// has: neither release's `FileObject` carries a path field. It was a `File`
/// node until format 14, so the two places that attach a path -- pass two, on
/// the endpoint of an edge, and pass one, for an object no edge names -- both
/// had to learn the second kind or every socket in E3 would have lost its name.
#[test]
fn a_unix_socket_keeps_the_name_its_events_give_it() {
    let mut s = CadetsSource::open(
        &[write(
            "socket_named",
            &[
                process(1, 100),
                file_object(2, SOCKET),
                file_object(3, SOCKET),
                event("EVENT_CREATE_OBJECT", 1, 2, 1000, Some("/var/run/app.sock")),
                // The name of the second arrives on an event that is no edge
                // (`EVENT_CLOSE` is bookkeeping), so it can only reach the
                // node by the route pass one keeps for exactly that.
                event("EVENT_CLOSE", 1, 3, 2000, Some("/var/run/other.sock")),
                event("EVENT_READ", 1, 3, 3000, None),
            ],
        )],
        None,
    )
    .expect("opens");

    let named: Vec<(NodeKind, Option<String>)> = s
        .events()
        .filter_map(Result::ok)
        .map(|e| {
            let socket = if e.src.kind == NodeKind::Process {
                &e.dst
            } else {
                &e.src
            };
            (socket.kind, socket.attrs.path.clone())
        })
        .collect();
    assert_eq!(
        named,
        [
            (NodeKind::UnixSocket, Some("/var/run/app.sock".to_string())),
            (
                NodeKind::UnixSocket,
                Some("/var/run/other.sock".to_string())
            ),
        ],
        "one named on its own edge, one by pass one"
    );
}

/// The edges of a trace as their ends, and what the source says is cut off.
#[allow(clippy::type_complexity)]
fn edges_and_severed(
    name: &str,
    records: &[Value],
) -> (Vec<(EdgeKind, u128, u128)>, Vec<(u128, Severed)>) {
    let path = write(name, records);
    let mut src = CadetsSource::open(std::slice::from_ref(&path), None).expect("open");
    let edges = src
        .events()
        .filter_map(Result::ok)
        .map(|e| {
            e.validate().expect("an edge the graph accepts");
            (e.kind, e.src.id.0, e.dst.id.0)
        })
        .collect();
    let mut severed: Vec<_> = src
        .severed()
        .map(|(a, reason)| {
            assert!(reason.contains("unix socket"), "{reason}");
            (a.entity.0, a.severed)
        })
        .collect();
    severed.sort_unstable_by_key(|s| s.0);
    (edges, severed)
}

/// What is read from a socket came from its other side, which no record names.
/// What its reader opened or wrote is on its way out, so leading it into the
/// same node would explain the read by the reader.
#[test]
fn what_is_read_from_a_unix_socket_is_not_explained_by_what_was_written_to_it() {
    use EdgeKind::{SocketCreate, SocketRead, SocketWrite};
    let (edges, severed) = edges_and_severed(
        "socket_both_ways.bin",
        &[
            process(1, 100),
            // Before the socket is defined, which a trace is free to do.
            event("EVENT_CREATE_OBJECT", 1, 2, 1000, None),
            file_object(2, SOCKET),
            event("EVENT_WRITE", 1, 2, 2000, None),
            event("EVENT_READ", 1, 2, 3000, None),
        ],
    );
    let out = edges[0].2;
    assert_ne!(out, 2, "what goes in is not what comes out");
    assert_eq!(
        edges,
        [
            (SocketCreate, 1, out),
            (SocketWrite, 1, out),
            (SocketRead, 2, 1),
        ]
    );
    let mut want = vec![(2, Severed::Inbound), (out, Severed::Outbound)];
    want.sort_unstable_by_key(|s| s.0);
    assert_eq!(severed, want);
}

/// One used a single way is a single node, under the UUID the log gives it.
#[test]
fn a_unix_socket_used_one_way_is_cut_off_on_the_side_it_was_used() {
    use EdgeKind::{SocketCreate, SocketRead, SocketWrite};
    let (edges, severed) = edges_and_severed(
        "socket_one_way.bin",
        &[
            process(1, 100),
            file_object(2, SOCKET),
            file_object(3, SOCKET),
            // Opened and never used: nothing went missing.
            file_object(4, SOCKET),
            event("EVENT_READ", 1, 2, 1000, None),
            event("EVENT_CREATE_OBJECT", 1, 3, 2000, None),
            event("EVENT_WRITE", 1, 3, 3000, None),
            event("EVENT_CREATE_OBJECT", 1, 4, 4000, None),
            // Not a time, so it is no edge and no use of the socket either.
            event("EVENT_READ", 1, 4, 0, None),
        ],
    );
    assert_eq!(
        edges,
        [
            (SocketRead, 2, 1),
            (SocketCreate, 1, 3),
            (SocketWrite, 1, 3),
            (SocketCreate, 1, 4),
        ]
    );
    assert_eq!(severed, [(2, Severed::Inbound), (3, Severed::Outbound)]);
}

/// What is written to any other file is what is read from it.
#[test]
fn a_file_that_is_not_a_unix_socket_is_never_cut_off() {
    use EdgeKind::{Read, Write};
    let (edges, severed) = edges_and_severed(
        "not_a_socket.bin",
        &[
            process(1, 100),
            file_object(2, "FILE_OBJECT_FILE"),
            file_object(3, "FILE_OBJECT_NAMED_PIPE"),
            datum("FileObject", vec![("uuid", uuid(4))]),
            // The first record for a UUID is the one that counts.
            file_object(2, SOCKET),
            event("EVENT_WRITE", 1, 2, 1000, None),
            event("EVENT_READ", 1, 2, 2000, None),
            event("EVENT_WRITE", 1, 3, 3000, None),
            event("EVENT_READ", 1, 3, 4000, None),
            event("EVENT_READ", 1, 4, 5000, None),
        ],
    );
    assert_eq!(
        edges,
        [
            (Write, 1, 2),
            (Read, 2, 1),
            (Write, 1, 3),
            (Read, 3, 1),
            (Read, 4, 1)
        ]
    );
    assert_eq!(severed, []);
}

/// The call that makes a pair names both, so what is sent on one is received on
/// the other and nothing is missing.
#[test]
fn what_is_sent_on_one_of_a_pair_of_sockets_is_received_on_the_other() {
    use EdgeKind::{SocketCreate, SocketRead, SocketWrite};
    let pair = |a, b, ts| {
        let mut fields = vec![
            ("uuid", uuid(200)),
            ("type", Value::String("EVENT_CREATE_OBJECT".into())),
            ("subject", uuid(1)),
            ("predicateObject", uuid(a)),
            ("predicateObject2", uuid(b)),
            ("timestampNanos", Value::Long(ts)),
        ];
        fields.push(("name", Value::String("aue_socketpair".into())));
        datum("Event", fields)
    };
    let (edges, severed) = edges_and_severed(
        "socket_pair.bin",
        &[
            process(1, 100),
            process(2, 200),
            file_object(3, SOCKET),
            file_object(4, SOCKET),
            file_object(5, SOCKET),
            file_object(6, SOCKET),
            pair(3, 4, 1000),
            pair(5, 6, 1100),
            event("EVENT_SENDTO", 1, 3, 2000, None),
            event("EVENT_RECVFROM", 2, 4, 3000, None),
            event("EVENT_SENDMSG", 2, 4, 4000, None),
            event("EVENT_RECVMSG", 1, 3, 5000, None),
            event("EVENT_WRITE", 1, 3, 6000, None),
        ],
    );
    assert_eq!(
        edges,
        [
            // Each is still created under the name the log gives it.
            (SocketCreate, 1, 3),
            (SocketCreate, 1, 5),
            (SocketWrite, 1, 4),
            (SocketRead, 4, 2),
            (SocketWrite, 2, 3),
            (SocketRead, 3, 1),
            (SocketWrite, 1, 4),
        ]
    );
    assert_eq!(severed, []);
}

/// Pass two must read what pass one read. The files are read twice, and a read
/// that falls short the second time gives a graph with entities and without
/// their events, which nothing else in the result would show.
/// Every input is opened before any is read.
///
/// Pass one opens them in order, so a trace whose last file is not a container
/// was read to the end of the one before it first. On the 24-file E5 trace a
/// file that could not be opened cost 924 seconds of reading before the
/// refusal; the Sysmon adapter has always opened every path up front.
#[test]
fn an_input_that_cannot_be_opened_is_refused_before_any_is_read() {
    let d = tmp("open_check");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let bad = d.join("not-a-container.bin");
    std::fs::write(&bad, b"not an avro container at all").expect("write");
    let all = [paths[0].clone(), paths[1].clone(), bad.clone()];

    let Err(err) = CadetsSource::open(&all, None) else {
        panic!("a file that is not a container must be refused");
    };
    let name = bad.file_name().unwrap().to_string_lossy().into_owned();
    let said = err.to_string();
    assert!(said.contains(&name), "it names the file: {said}");
}

/// A limit that would have stopped before reaching it does not hide it: the
/// list is what the build was given, and a file in it that cannot be opened is
/// a defect in the arguments rather than in the part that was read.
#[test]
fn a_limit_that_stops_early_still_refuses_an_input_that_cannot_be_opened() {
    let d = tmp("open_check_limit");
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let bad = d.join("not-a-container.bin");
    std::fs::write(&bad, b"not an avro container at all").expect("write");
    let all = [paths[0].clone(), bad.clone()];

    let Err(err) = CadetsSource::open_limited(&all, None, Some(1)) else {
        panic!("a file that is not a container must be refused, limit or not");
    };
    let name = bad.file_name().unwrap().to_string_lossy().into_owned();
    let said = err.to_string();
    assert!(said.contains(&name), "it names the file: {said}");
}

fn second_read(test: &str, change: impl Fn(&std::path::Path)) -> (Vec<EntityId>, String) {
    let d = tmp(test);
    let paths = aetia_fixtures::split_trace(&d).expect("fixture");
    let mut s = CadetsSource::open(&paths, None).expect("open");
    assert_eq!(s.input_record_counts(), &[8, 1]);
    change(&paths[0]);
    let mut items: Vec<_> = s.events().collect();
    let last = items.pop().expect("an item");
    let Err(SourceError::Io(reason)) = last else {
        panic!("the read must end in an io error and not go on: {last:?}");
    };
    let name = paths[0].file_name().unwrap().to_string_lossy().into_owned();
    assert!(reason.contains(&name), "it names the file: {reason}");
    let read = items.into_iter().map(|e| e.expect("mapped").dst.id);
    (read.collect(), reason)
}

#[test]
fn a_file_cut_short_between_the_passes_is_an_io_error() {
    let (_, reason) = second_read("cut_between_passes", |p| {
        let mut bytes = std::fs::read(p).expect("read");
        bytes.truncate(bytes.len() - 20);
        std::fs::write(p, bytes).expect("cut");
    });
    assert!(reason.contains("got 8 records"), "{reason}");
    assert!(!reason.contains("reading stops here"), "{reason}");
}

#[test]
fn a_file_removed_between_the_passes_is_an_io_error() {
    let (read, reason) = second_read("removed_between_passes", |p| {
        std::fs::remove_file(p).expect("remove");
    });
    assert!(read.is_empty());
    assert!(reason.contains("and 0 the second"), "{reason}");
}

/// The same with no decode error to go by: the file is sound, and shorter.
#[test]
fn a_file_with_fewer_records_the_second_time_is_an_io_error() {
    let (read, reason) = second_read("fewer_between_passes", |p| {
        write_ocf(p, &[process(1, 4991)], &schema()).expect("write");
    });
    assert!(read.is_empty());
    assert!(reason.contains("and 1 the second"), "{reason}");
}
