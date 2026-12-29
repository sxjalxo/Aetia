//! The adapter over whole `.evtx` files: container, templates, typed values,
//! JSON, mapping. The unit tests start from JSON written by hand, so they
//! cannot see a field whose name or type the parser renders differently.

use std::path::PathBuf;

use aetia_fixtures::sysmon::{write_evtx, write_forwarded_evtx, Field, Record, SYSMON};
use aetia_model::{Attribution, EdgeKind, Event, Severed, Source, SourceError};
use aetia_sysmon::SysmonSource;

use Field::{Bool, Guid, Repeated, Text, U16, U32};

const CHILD: [u8; 16] = [
    0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
];
const PARENT: [u8; 16] = [2; 16];
/// 2026-01-01T00:00:00Z.
const DAY: u64 = 1_767_225_600;

fn log(name: &str, records: &[Record]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aetia-sysmon-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(format!("{name}.evtx"));
    write_evtx(&path, records).expect("write");
    path
}

fn record<'a>(event_id: u16, data: Vec<(&'a str, Field<'a>)>) -> Record<'a> {
    Record {
        program: Some(SYSMON),
        event_id,
        system_time: DAY + 9,
        computer: None,
        data,
    }
}

fn create() -> Record<'static> {
    record(
        1,
        vec![
            ("UtcTime", Text("2026-01-01 00:00:00.000")),
            ("ProcessGuid", Guid(CHILD)),
            ("ProcessId", U32(4321)),
            ("Image", Text("C:\\Windows\\System32\\cmd.exe")),
            ("CommandLine", Text("cmd.exe /c \"echo é\"")),
            ("User", Text("CORP\\alice")),
            ("ParentProcessGuid", Guid(PARENT)),
            ("ParentProcessId", U32(900)),
            ("ParentImage", Text("C:\\Windows\\explorer.exe")),
        ],
    )
}

fn connection(initiated: bool) -> Record<'static> {
    record(
        3,
        vec![
            ("UtcTime", Text("2026-01-01 00:00:01.500")),
            ("ProcessGuid", Guid(CHILD)),
            ("ProcessId", U32(4321)),
            ("Initiated", Bool(initiated)),
            ("SourceIp", Text("10.0.0.7")),
            ("SourcePort", U16(50_000)),
            ("DestinationIp", Text("10.0.0.9")),
            ("DestinationPort", U16(443)),
        ],
    )
}

fn file_create(path: &str) -> Record<'_> {
    record(
        11,
        vec![
            ("UtcTime", Text("2026-01-01 00:00:02.000")),
            ("ProcessGuid", Guid(CHILD)),
            ("ProcessId", U32(4321)),
            ("TargetFilename", Text(path)),
        ],
    )
}

fn events(s: &mut SysmonSource) -> Vec<Event> {
    s.events().map(|e| e.expect("mapped")).collect()
}

#[test]
fn a_written_log_becomes_the_graph_its_records_describe() {
    let path = log(
        "whole",
        &[
            create(),
            connection(true),
            connection(false),
            file_create("C:\\x"),
        ],
    );
    let mut s = SysmonSource::new(&[path]).expect("opens");
    assert_eq!(
        (s.input_counts()[0].records, s.input_counts()[0].unreadable),
        (4, 0)
    );
    let e = events(&mut s);
    let kinds: Vec<_> = e.iter().map(|e| (e.kind, e.source_offset)).collect();
    assert_eq!(
        kinds,
        [
            (EdgeKind::Spawn, 1),
            (EdgeKind::Exec, 1),
            (EdgeKind::RunsAs, 1),
            (EdgeKind::Connect, 2),
            (EdgeKind::Accept, 3),
            (EdgeKind::Create, 4),
        ],
        "the offset is the record's own number"
    );

    let child = &e[0].dst;
    assert_eq!(child.attrs.pid, Some(4321));
    assert_eq!(child.attrs.ppid, Some(900));
    assert_eq!(
        child.attrs.cmdline.as_deref(),
        Some("cmd.exe /c \"echo é\"")
    );
    assert_eq!(e[0].ts.0, DAY as i64 * 1_000_000_000);
    // A GUID is stored as bytes and is the same process in every record.
    for other in [&e[3].src, &e[4].dst, &e[5].src] {
        assert_eq!(other.id, child.id);
    }
    assert_ne!(e[0].src.id, child.id);

    // Outbound, the peer is the destination; inbound, it is the source.
    let peer = |i: usize| if i == 3 { &e[3].dst } else { &e[4].src };
    assert_eq!(peer(3).attrs.remote_addr.as_deref(), Some("10.0.0.9"));
    assert_eq!(peer(3).attrs.remote_port, Some(443));
    assert_eq!(peer(4).attrs.remote_addr.as_deref(), Some("10.0.0.7"));
    assert_eq!(peer(4).attrs.remote_port, Some(50_000));

    let f = s.fidelity().expect("declared");
    assert_eq!(
        (f.values_dropped, f.assumed_records, f.weakly_keyed_entities),
        (0, 0, 0)
    );
}

#[test]
fn a_log_forwarded_from_two_machines_keeps_their_files_apart() {
    let from = |computer, r: Record<'static>| Record {
        computer: Some(computer),
        ..r
    };
    let path = log(
        "forwarded",
        &[
            from("PC1", file_create("C:\\x")),
            from("PC2", file_create("C:\\x")),
        ],
    );
    let e = events(&mut SysmonSource::new(&[path]).expect("opens"));
    assert_eq!(e[0].dst.attrs.path, e[1].dst.attrs.path);
    assert_ne!(e[0].dst.id, e[1].dst.id);
    let host = |e: &Event| e.dst.attrs.host.as_deref().map(str::to_string);
    assert_eq!(
        (host(&e[0]).as_deref(), host(&e[1]).as_deref()),
        (Some("PC1"), Some("PC2"))
    );
    // The process too, whose key does not hold the machine.
    let by = |e: &Event| e.src.attrs.host.as_deref().map(str::to_string);
    assert_eq!(
        (by(&e[0]).as_deref(), by(&e[1]).as_deref()),
        (Some("PC1"), Some("PC2"))
    );
}

/// Every program numbers its events for itself, so another's event 1 is no
/// process creation, and lacking what one has is not damage.
#[test]
fn a_record_of_another_program_is_unsupported_whatever_its_number() {
    let by = |program, r: Record<'static>| Record {
        program: Some(program),
        ..r
    };
    let path = log(
        "programs",
        &[
            by("Microsoft-Windows-Kernel-General", record(1, vec![])),
            by("Other", create()),
            by("microsoft-windows-sysmon", file_create("C:\\x")),
            Record {
                program: None,
                ..file_create("C:\\y")
            },
            by("a\u{1}b", record(1, vec![])),
        ],
    );
    let mut s = SysmonSource::new(&[path]).expect("opens");
    let (mut paths, mut kinds) = (Vec::new(), Vec::new());
    for e in s.events() {
        match e {
            Ok(e) => paths.push(e.dst.attrs.path.expect("a file")),
            Err(SourceError::UnsupportedRecord { kind, touched }) => {
                assert!(touched.is_empty());
                kinds.push(kind);
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(paths, ["C:\\x", "C:\\y"]);
    assert_eq!(
        kinds,
        [
            "an event of Microsoft-Windows-Kernel-General",
            "an event of Other",
            "an event of another program",
        ]
    );
}

#[test]
fn a_file_with_no_sysmon_record_is_refused_and_says_what_it_holds() {
    let by = |program| Record {
        program: Some(program),
        ..record(1, vec![])
    };
    let sysmon = log("of-sysmon", &[create()]);
    let other = log("of-others", &[by("B"), by("A"), by("B")]);
    // Beside a good one too: it was given by mistake.
    for paths in [vec![other.clone()], vec![sysmon, other]] {
        let err = SysmonSource::new(&paths).err().expect("refused");
        let err = err.to_string();
        assert!(err.contains("of-others.evtx"), "{err}");
        assert!(
            err.ends_with("holds no Sysmon event. Events in it: 3, from: A, B"),
            "{err}"
        );
    }
    let names: Vec<String> = (10..30).map(|i| format!("P{i}")).collect();
    let many: Vec<Record> = names.iter().map(|n| by(n)).collect();
    let err = SysmonSource::new(&[log("of-many", &many)]).err();
    let err = err.expect("refused").to_string();
    assert!(
        err.contains("P10, P11") && err.ends_with("P19 and more"),
        "{err}"
    );
}

/// The machine that others forward to stores each record as the text it was
/// sent, so nothing in its log has the type it had at its source.
#[test]
fn a_log_holding_records_as_text_gives_the_events_of_the_typed_one() {
    let typed = [connection(true), connection(false), file_create("C:\\x")];
    let guid = "{11223344-5566-7788-99AA-BBCCDDEEFF01}";
    let connection = |initiated| {
        record(
            3,
            vec![
                ("UtcTime", Text("2026-01-01 00:00:01.500")),
                ("ProcessGuid", Text(guid)),
                ("ProcessId", Text("4321")),
                ("Initiated", Text(initiated)),
                ("SourceIp", Text("10.0.0.7")),
                ("SourcePort", Text("50000")),
                ("DestinationIp", Text("10.0.0.9")),
                ("DestinationPort", Text("443")),
            ],
        )
    };
    let file = record(
        11,
        vec![
            ("UtcTime", Text("2026-01-01 00:00:02.000")),
            ("ProcessGuid", Text(guid)),
            ("ProcessId", Text("4321")),
            ("TargetFilename", Text("C:\\x")),
        ],
    );
    let typed = log("typed", &typed);
    let text = typed.with_file_name("text.evtx");
    write_forwarded_evtx(&text, &[connection("true"), connection("false"), file]).expect("write");
    let read = |p: PathBuf| {
        let mut s = SysmonSource::new(&[p]).expect("opens");
        (events(&mut s), s.fidelity())
    };
    let (want, got) = (read(typed), read(text));
    assert_eq!(want.0.len(), 3);
    assert_eq!(format!("{got:?}"), format!("{want:?}"));
}

#[test]
fn a_process_with_a_guid_of_zeros_is_severed_both_ways() {
    let mut orphan = create();
    orphan.data[6].1 = Guid([0; 16]);
    let mut s = SysmonSource::new(&[log("orphan", &[orphan])]).expect("opens");
    for pass in 0..2 {
        let e = events(&mut s);
        let got: Vec<_> = s.severed().collect();
        let side = Attribution {
            entity: e[0].src.id,
            severed: Severed::Both,
        };
        assert_eq!(
            got,
            [(side, "a process whose GUID the log does not give")],
            "pass {pass}"
        );
    }
    let f = s.fidelity().expect("declared");
    assert_eq!(
        (f.values_dropped, f.assumed_records, f.weakly_keyed_entities),
        (0, 0, 0)
    );

    let mut s = SysmonSource::new(&[log("known", &[create()])]).expect("opens");
    events(&mut s);
    assert_eq!(s.severed().count(), 0);
}

#[test]
fn the_records_own_system_time_stands_in_for_a_missing_utc_time() {
    let mut r = file_create("C:\\x");
    r.data.remove(0);
    let mut s = SysmonSource::new(&[log("system-time", &[r])]).expect("opens");
    let e = events(&mut s);
    assert_eq!(e[0].ts.0, (DAY as i64 + 9) * 1_000_000_000);
    assert_eq!(s.fidelity().expect("declared").assumed_records, 1);
}

#[test]
fn a_log_of_many_chunks_is_read_to_its_end() {
    let paths: Vec<String> = (0..2_000).map(|i| format!("C:\\files\\{i}")).collect();
    let records: Vec<_> = paths.iter().map(|p| file_create(p)).collect();
    let path = log("many", &records);
    let len = std::fs::metadata(&path).expect("written").len();
    assert!(len > 4096 + 3 * 65_536, "several chunks, got {len} bytes");
    let mut s = SysmonSource::new(&[path]).expect("opens");
    let e = events(&mut s);
    assert_eq!(e.len(), 2_000);
    for (i, e) in e.iter().enumerate() {
        assert_eq!(e.source_offset, i as u64 + 1);
        assert_eq!(e.dst.attrs.path.as_ref(), Some(&paths[i]));
    }
}

/// Every value of a real record takes up its own bytes in the file. A template
/// that writes one value out hundreds of times does not, and a megabyte of such
/// records used to need a gigabyte.
#[test]
fn a_record_that_expands_past_what_its_file_could_hold_is_refused_alone() {
    let long = "x".repeat(20_000);
    let mut bomb = file_create("C:\\x");
    bomb.data[3].1 = Repeated(&long, 200);
    let records = [file_create("C:\\before"), bomb, file_create("C:\\after")];
    let mut s = SysmonSource::new(&[log("bomb", &records)]).expect("opens");
    let got: Vec<_> = s.events().collect();
    assert_eq!(got.len(), 3);
    assert!(got[0].is_ok() && got[2].is_ok());
    match &got[1] {
        Err(SourceError::Malformed { offset: 2, reason }) => {
            assert!(reason.contains("times the size of its file"), "{reason}");
        }
        // Not printed: accepted, it holds four megabytes.
        other => panic!("record 2 was not refused, ok: {}", other.is_ok()),
    }
}

/// The densest honest log: chunks filled with the longest values there are, in
/// a script that takes three bytes a character in UTF-8 and two on disk.
#[test]
fn a_log_full_of_long_values_is_not_mistaken_for_one_that_expands() {
    let paths: Vec<String> = (0..8)
        .map(|i| format!("C:\\{i}{}", "漢".repeat(30_000)))
        .collect();
    let records: Vec<_> = paths.iter().map(|p| file_create(p)).collect();
    let mut s = SysmonSource::new(&[log("dense", &records)]).expect("opens");
    assert_eq!(events(&mut s).len(), 8);
}
