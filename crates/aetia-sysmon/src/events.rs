//! Maps Sysmon records, as `reader` yields them, to graph events.
//!
//! Records arrive with `separate_json_attributes(true)`, so an element's
//! attributes sit in a sibling `<Name>_attributes` key and `EventID` is a bare
//! number. Field names for events 1, 3, 5 and 11 are confirmed (spec 5.1).
//! File delete (23, 26) is not mapped: its field names are unconfirmed, and a
//! wrong name reads absent without firing any counter.

use aetia_model::{EdgeKind, EntityId, EntityRef, Event, NodeAttrs, NodeKind, Timestamp};
use serde_json::Value;
use std::sync::Arc;

use crate::entity::{is_name, Identities, Role};

/// What one record became.
#[derive(Debug)]
pub enum Mapped {
    Events(Vec<Event>),
    /// An event id this adapter does not map. Includes event 5: a process
    /// terminating is a lifetime fact the model's edge-shaped `Event` cannot
    /// carry, so it is recognised and declared unrepresentable rather than
    /// vanishing.
    Unsupported {
        event_id: u64,
    },
    /// A record of another program, with its name unless that is unfit to
    /// print. Its number and fields mean something else.
    Foreign {
        program: Option<String>,
    },
    /// A record that cannot be mapped: a required field is absent or the
    /// record has no usable time. Nothing is guessed in its place.
    Malformed {
        reason: String,
    },
}

fn malformed(reason: impl Into<String>) -> Mapped {
    Mapped::Malformed {
        reason: reason.into(),
    }
}

/// A number of the record's header. It is text in the log of a machine that
/// others forward to, as every value there is.
fn header_number(r: &Value, name: &str) -> Option<u64> {
    number(r.pointer("/Event/System")?, name)?.ok()
}

/// What Sysmon calls itself in `System/Provider`.
const SYSMON: &str = "Microsoft-Windows-Sysmon";

/// The program that wrote the record, if that is not Sysmon. Windows always
/// names one, so a record without is taken for Sysmon's.
pub(crate) fn other_program(r: &Value) -> Option<&str> {
    r.pointer("/Event/System/Provider_attributes/Name")?
        .as_str()
        .filter(|p| !p.eq_ignore_ascii_case(SYSMON))
}

/// `program` as a line of the report can hold it.
pub(crate) fn printable(program: &str) -> Option<String> {
    let fit = !program.is_empty() && is_name(program);
    fit.then(|| program.to_string())
}

pub(crate) fn event_id(r: &Value) -> Option<u64> {
    header_number(r, "EventID")
}

/// The number the machine that recorded it gave the record, so in a forwarded
/// log two machines can use one number.
pub(crate) fn record_id(r: &Value) -> u64 {
    header_number(r, "EventRecordID").unwrap_or(0)
}

/// `YYYY-MM-DD HH:MM:SS[.f]` (Sysmon's `UtcTime`) or the `T`/`Z` form of
/// `SystemTime`, as nanoseconds since the Unix epoch.
pub(crate) fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches('Z');
    let (date, time) = s.split_once([' ', 'T'])?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    // No year outside these four digits fits in 64-bit nanoseconds, and the
    // arithmetic below overflows on one large enough.
    if d.next().is_some() || !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=dim).contains(&day) {
        return None;
    }
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.split(':');
    let h: i64 = t.next()?.parse().ok()?;
    let m: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    if t.next().is_some()
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=59).contains(&sec)
    {
        return None;
    }
    if frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut nanos: i64 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    for _ in frac.len()..9 {
        nanos *= 10;
    }
    // Days from civil (Hinnant), proleptic Gregorian.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days.checked_mul(86_400)?
        .checked_add(h * 3600 + m * 60 + sec)?
        .checked_mul(1_000_000_000)?
        .checked_add(nanos)
}

/// A string field, absent if missing, empty or not a string.
fn text<'a>(data: &'a Value, name: &str) -> Option<&'a str> {
    data.get(name)?.as_str().filter(|s| !s.is_empty())
}

fn required<'a>(data: &'a Value, name: &str, event: u64) -> Result<&'a str, Mapped> {
    text(data, name).ok_or_else(|| malformed(format!("event {event} has no {name}")))
}

/// A number that Sysmon may write as a JSON number or as a string. `None`
/// when absent; `Some(Err)` when present and not a `T`.
fn number<T: TryFrom<u64>>(data: &Value, name: &str) -> Option<Result<T, ()>> {
    let v = data.get(name)?;
    let n = match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    };
    Some(n.and_then(|n| T::try_from(n).ok()).ok_or(()))
}

/// A numeric field, counting an unusable one as a dropped value.
fn counted_number<T: TryFrom<u64>>(data: &Value, name: &str, ids: &mut Identities) -> Option<T> {
    match number::<T>(data, name)? {
        Ok(v) => Some(v),
        Err(()) => {
            ids.note_dropped();
            None
        }
    }
}

/// The event time: `UtcTime` if usable. If it is present and unusable that is
/// a dropped value; either way `SystemTime` stands in and the record is
/// counted as assumed.
fn event_time(r: &Value, data: &Value, ids: &mut Identities) -> Option<Timestamp> {
    if let Some(s) = data.get("UtcTime").and_then(Value::as_str) {
        if let Some(t) = parse_time(s) {
            return Some(Timestamp(t));
        }
        ids.note_dropped();
    }
    let t = r
        .pointer("/Event/System/TimeCreated_attributes/SystemTime")
        .and_then(Value::as_str)
        .and_then(parse_time)?;
    ids.note_assumption();
    Some(Timestamp(t))
}

/// The machine that recorded this, which in a forwarded log is not the one that
/// holds it. Read once the required fields and the time are accepted, so that a
/// record refused for them counts nothing. A mapped record can still be refused
/// by the text budget in `source.rs`, after its name was read.
fn computer(r: &Value, ids: &mut Identities) -> Option<Arc<str>> {
    let name = r
        .pointer("/Event/System/Computer")
        .and_then(Value::as_str)?;
    ids.host(name)
}

fn process_ref(
    host: &Option<Arc<str>>,
    id: EntityId,
    pid: Option<u32>,
    image: Option<&str>,
) -> EntityRef {
    let mut e = EntityRef::new(id, NodeKind::Process);
    e.attrs.host = host.clone();
    e.attrs.pid = pid;
    e.attrs.exe_path = image.map(str::to_owned);
    e
}

pub fn map_record(r: &Value, ids: &mut Identities) -> Mapped {
    if let Some(program) = other_program(r) {
        return Mapped::Foreign {
            program: printable(program),
        };
    }
    let Some(id) = event_id(r) else {
        return malformed("record has no numeric EventID");
    };
    if !matches!(id, 1 | 2 | 3 | 11) {
        return Mapped::Unsupported { event_id: id };
    }
    let Some(data) = r.pointer("/Event/EventData").filter(|d| d.is_object()) else {
        return malformed(format!("event {id} has no EventData"));
    };
    let offset = record_id(r);
    let result = match id {
        1 => map_create(r, data, offset, ids),
        3 => map_connect(r, data, offset, ids),
        // A change of a file's creation time is the act CDM reports as
        // `EVENT_MODIFY_FILE_ATTRIBUTES` and auditd as `utimes`. Sysmon
        // reports only the times, writes the record for the reason it is
        // worth having -- a program hiding when a file arrived -- and gives
        // the same two fields event 11 gives.
        2 => map_file_act(r, data, offset, ids, 2, EdgeKind::ChangeAttributes),
        _ => map_file_act(r, data, offset, ids, 11, EdgeKind::Create),
    };
    result.unwrap_or_else(|m| m)
}

/// `Initiated` as Sysmon writes it: a bool or the string `true`/`false`.
/// Anything else is unrecognised, and no direction is guessed.
fn initiated(data: &Value) -> Option<bool> {
    match data.get("Initiated")? {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s == "true" => Some(true),
        Value::String(s) if s == "false" => Some(false),
        _ => None,
    }
}

fn map_create(
    r: &Value,
    data: &Value,
    offset: u64,
    ids: &mut Identities,
) -> Result<Mapped, Mapped> {
    let guid = required(data, "ProcessGuid", 1)?;
    let parent_guid = required(data, "ParentProcessGuid", 1)?;
    let image = required(data, "Image", 1)?;
    let user = required(data, "User", 1)?;
    // Required fields first: a record that is refused must not also have
    // bumped a counter.
    let ts = event_time(r, data, ids)
        .ok_or_else(|| malformed("event 1 has no usable UtcTime or SystemTime"))?;
    let host = computer(r, ids);
    let pid = counted_number::<u32>(data, "ProcessId", ids);
    let ppid = counted_number::<u32>(data, "ParentProcessId", ids);

    let id = ids.process_at(guid, host.as_deref(), ts, offset, Role::Process, pid);
    let mut child = process_ref(&host, id, pid, Some(image));
    child.attrs.cmdline = text(data, "CommandLine").map(str::to_owned);
    child.attrs.ppid = ppid;
    child.attrs.start_ts = Some(ts);
    let id = ids.process_at(parent_guid, host.as_deref(), ts, offset, Role::Parent, ppid);
    let parent = process_ref(&host, id, ppid, text(data, "ParentImage"));
    let mut file = EntityRef::new(Identities::file(host.as_deref(), image), NodeKind::File);
    file.attrs.path = Some(image.to_owned());
    file.attrs.host = host.clone();
    let mut who = EntityRef::new(Identities::user(host.as_deref(), user), NodeKind::User);
    who.attrs.username = Some(user.to_owned());
    who.attrs.host = host.clone();

    let ev = |kind, src: EntityRef, dst: EntityRef| Event {
        ts,
        kind,
        src,
        dst,
        source_offset: offset,
    };
    Ok(Mapped::Events(vec![
        ev(EdgeKind::Spawn, parent, child.clone()),
        ev(EdgeKind::Exec, file, child.clone()),
        ev(EdgeKind::RunsAs, who, child),
    ]))
}

fn map_connect(
    r: &Value,
    data: &Value,
    offset: u64,
    ids: &mut Identities,
) -> Result<Mapped, Mapped> {
    let guid = required(data, "ProcessGuid", 3)?;
    let outbound = initiated(data).ok_or_else(|| {
        malformed("event 3 has no recognisable Initiated, so its direction is unknown")
    })?;
    // The peer of what comes in is the Source for TCP, and the Destination for
    // UDP, where Sysmon writes the receiver's own end as the Source.
    let udp = text(data, "Protocol").is_some_and(|p| p.eq_ignore_ascii_case("udp"));
    let (addr_field, port_field) = if outbound || udp {
        ("DestinationIp", "DestinationPort")
    } else {
        ("SourceIp", "SourcePort")
    };
    let addr = required(data, addr_field, 3)?;
    let ts = event_time(r, data, ids)
        .ok_or_else(|| malformed("event 3 has no usable UtcTime or SystemTime"))?;
    let host = computer(r, ids);
    let pid = counted_number::<u32>(data, "ProcessId", ids);
    let port = counted_number::<u16>(data, port_field, ids);

    let id = ids.process_at(guid, host.as_deref(), ts, offset, Role::Process, pid);
    let proc = process_ref(&host, id, pid, text(data, "Image"));
    let mut ep = EntityRef::new(
        ids.endpoint(host.as_deref(), addr, port),
        NodeKind::NetworkEndpoint,
    );
    ep.attrs = NodeAttrs {
        remote_addr: Some(addr.to_owned()),
        remote_port: port,
        host: host.clone(),
        ..NodeAttrs::default()
    };
    let (kind, src, dst) = if outbound {
        (EdgeKind::Connect, proc, ep)
    } else {
        (EdgeKind::Accept, ep, proc)
    };
    Ok(Mapped::Events(vec![Event {
        ts,
        kind,
        src,
        dst,
        source_offset: offset,
    }]))
}

fn map_file_act(
    r: &Value,
    data: &Value,
    offset: u64,
    ids: &mut Identities,
    id: u64,
    kind: EdgeKind,
) -> Result<Mapped, Mapped> {
    let guid = required(data, "ProcessGuid", id)?;
    let target = required(data, "TargetFilename", id)?;
    let ts = event_time(r, data, ids)
        .ok_or_else(|| malformed(format!("event {id} has no usable UtcTime or SystemTime")))?;
    let host = computer(r, ids);
    let pid = counted_number::<u32>(data, "ProcessId", ids);

    let id = ids.process_at(guid, host.as_deref(), ts, offset, Role::Process, pid);
    let proc = process_ref(&host, id, pid, text(data, "Image"));
    let mut file = EntityRef::new(Identities::file(host.as_deref(), target), NodeKind::File);
    file.attrs.path = Some(target.to_owned());
    file.attrs.host = host.clone();
    Ok(Mapped::Events(vec![Event {
        ts,
        kind,
        src: proc,
        dst: file,
        source_offset: offset,
    }]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::{EdgeKind, Event};

    fn record(event_id: u64, data: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "Event": {
                "System": { "EventID": event_id, "TimeCreated_attributes": { "SystemTime": "2026-01-01T00:00:00Z" } },
                "EventData": data
            }
        })
    }

    fn mapped_events(r: &serde_json::Value, ids: &mut Identities) -> Vec<Event> {
        match map_record(r, ids) {
            Mapped::Events(e) => e,
            other => panic!("expected events, got {other:?}"),
        }
    }

    const GUID: &str = "{aaaaaaaa-0000-0000-0000-000000000001}";
    const PARENT: &str = "{aaaaaaaa-0000-0000-0000-000000000002}";

    fn create(guid: &str, pid: u64) -> serde_json::Value {
        record(
            1,
            serde_json::json!({
                "UtcTime": "2026-01-01 00:00:00.000",
                "ProcessGuid": guid,
                "ProcessId": pid,
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "cmd.exe /c whoami",
                "User": "CORP\\alice",
                "ParentProcessGuid": PARENT,
                "ParentProcessId": 900,
                "ParentImage": "C:\\Windows\\explorer.exe"
            }),
        )
    }

    fn connect(port: serde_json::Value) -> serde_json::Value {
        record(
            3,
            serde_json::json!({
                "UtcTime": "2026-01-01 00:00:01.500",
                "ProcessGuid": GUID,
                "ProcessId": 1000,
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "Initiated": true,
                "DestinationIp": "10.0.0.9",
                "DestinationPort": port
            }),
        )
    }

    #[test]
    fn a_process_create_spawns_execs_and_runs_as() {
        let mut ids = Identities::new();
        let evs = mapped_events(&create(GUID, 1000), &mut ids);
        let kinds: Vec<_> = evs.iter().map(|e| e.kind).collect();
        assert!(
            kinds.contains(&EdgeKind::Spawn),
            "parent to child: {kinds:?}"
        );
        assert!(
            kinds.contains(&EdgeKind::Exec),
            "image to process: {kinds:?}"
        );
        assert!(
            kinds.contains(&EdgeKind::RunsAs),
            "user to process: {kinds:?}"
        );
        assert_eq!(evs.len(), 3);
        for e in &evs {
            e.validate().expect("endpoint kinds match the edge kind");
            assert_eq!(e.ts.0, 1_767_225_600_000_000_000);
        }
        let spawn = evs.iter().find(|e| e.kind == EdgeKind::Spawn).unwrap();
        assert_eq!(spawn.dst.attrs.pid, Some(1000));
        assert_eq!(
            spawn.dst.attrs.cmdline.as_deref(),
            Some("cmd.exe /c whoami")
        );
        assert_eq!(
            spawn.dst.attrs.exe_path.as_deref(),
            Some("C:\\Windows\\System32\\cmd.exe")
        );
        assert_eq!(spawn.src.attrs.pid, Some(900));
        let runs_as = evs.iter().find(|e| e.kind == EdgeKind::RunsAs).unwrap();
        assert_eq!(runs_as.src.attrs.username.as_deref(), Some("CORP\\alice"));
    }

    #[test]
    fn the_event_id_is_read_from_a_separated_attribute_record() {
        // `EventID` is an element with attributes in real output; with
        // attributes merged it becomes an object, not a number.
        let r = serde_json::json!({ "Event": { "System": { "EventID": 5 }}});
        assert_eq!(event_id(&r), Some(5));
        let merged = serde_json::json!({ "Event": { "System": { "EventID": { "#text": 5 } }}});
        assert_eq!(
            event_id(&merged),
            None,
            "a merged-attribute shape is not read"
        );
    }

    #[test]
    fn a_connect_runs_from_the_process_to_the_endpoint() {
        let mut ids = Identities::new();
        let evs = mapped_events(&connect(serde_json::json!(443)), &mut ids);
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.kind, EdgeKind::Connect);
        e.validate().expect("process to endpoint");
        assert_eq!(e.dst.attrs.remote_addr.as_deref(), Some("10.0.0.9"));
        assert_eq!(e.dst.attrs.remote_port, Some(443));
        assert_eq!(e.ts.0, 1_767_225_601_500_000_000);
        assert_eq!(ids.values_dropped(), 0);
    }

    #[test]
    fn a_process_terminate_emits_no_edge_counts_no_drop_and_is_declared_unsupported() {
        let r = record(
            5,
            serde_json::json!({
                "UtcTime": "2026-01-01 00:00:05.000",
                "ProcessGuid": GUID,
                "ProcessId": 1000,
                "Image": "C:\\Windows\\System32\\cmd.exe"
            }),
        );
        let mut ids = Identities::new();
        // Recognised and unrepresentable: the accounting stays closed.
        match map_record(&r, &mut ids) {
            Mapped::Unsupported { event_id } => assert_eq!(event_id, 5),
            other => panic!("a terminate has no edge to give, got {other:?}"),
        }
        assert_eq!(ids.values_dropped(), 0, "nothing was lost");
        assert_eq!(ids.assumed_records(), 0);
    }

    fn inbound(initiated: serde_json::Value) -> serde_json::Value {
        record(
            3,
            serde_json::json!({
                "UtcTime": "2026-01-01 00:00:01.000",
                "ProcessGuid": GUID,
                "ProcessId": 1000,
                "Image": "C:\\x.exe",
                "Initiated": initiated,
                "SourceIp": "192.0.2.7",
                "SourcePort": 51000,
                "DestinationIp": "10.0.0.9",
                "DestinationPort": 445
            }),
        )
    }

    /// Windows Event Forwarding sends a record as text, so in the collector's
    /// log no value has a type.
    #[test]
    fn a_forwarded_record_has_its_numbers_as_text() {
        for (id, edges) in [("1", 3), ("3", 1)] {
            let mut r = if id == "1" {
                create(GUID, 1000)
            } else {
                inbound(serde_json::json!("false"))
            };
            r["Event"]["System"]["EventID"] = serde_json::json!(id);
            r["Event"]["System"]["EventRecordID"] = serde_json::json!("84");
            r["Event"]["EventData"]["ProcessId"] = serde_json::json!("1000");
            let evs = mapped_events(&r, &mut Identities::new());
            assert_eq!(evs.len(), edges);
            assert!(evs.iter().all(|e| e.source_offset == 84));
        }
        for id in ["", "x", "-1", "3.0"] {
            let mut r = inbound(serde_json::json!("false"));
            r["Event"]["System"]["EventID"] = serde_json::json!(id);
            let got = map_record(&r, &mut Identities::new());
            assert!(matches!(got, Mapped::Malformed { .. }), "{id:?}: {got:?}");
        }
    }

    #[test]
    fn an_inbound_connection_is_an_accept_from_the_peer_to_the_process() {
        for flag in [serde_json::json!(false), serde_json::json!("false")] {
            let mut ids = Identities::new();
            let evs = mapped_events(&inbound(flag), &mut ids);
            assert_eq!(evs.len(), 1);
            let e = &evs[0];
            assert_eq!(e.kind, EdgeKind::Accept);
            e.validate().expect("endpoint to process");
            assert_eq!(e.src.attrs.remote_addr.as_deref(), Some("192.0.2.7"));
            assert_eq!(e.src.attrs.remote_port, Some(51000));
        }
        for flag in [serde_json::json!(true), serde_json::json!("true")] {
            let mut ids = Identities::new();
            let evs = mapped_events(&inbound(flag), &mut ids);
            assert_eq!(evs[0].kind, EdgeKind::Connect);
            assert_eq!(evs[0].dst.attrs.remote_addr.as_deref(), Some("10.0.0.9"));
        }
    }

    /// In every such record of three real machines the Source is the receiver's
    /// own end: its address, or the group or broadcast address it was sent to.
    #[test]
    fn an_inbound_datagram_is_an_accept_from_its_destination_fields() {
        for protocol in ["udp", "UDP"] {
            let mut r = inbound(serde_json::json!("false"));
            let d = &mut r["Event"]["EventData"];
            d["Protocol"] = serde_json::json!(protocol);
            d["SourceIp"] = serde_json::json!("224.0.0.252");
            d["SourcePort"] = serde_json::json!(5355);
            let evs = mapped_events(&r, &mut Identities::new());
            assert_eq!(evs[0].kind, EdgeKind::Accept);
            assert_eq!(evs[0].src.attrs.remote_addr.as_deref(), Some("10.0.0.9"));
            assert_eq!(evs[0].src.attrs.remote_port, Some(445));
        }
    }

    #[test]
    fn only_an_inbound_datagram_is_read_that_way() {
        for (protocol, flag, peer) in [
            ("tcp", "false", "192.0.2.7"),
            ("tcp", "true", "10.0.0.9"),
            ("udp", "true", "10.0.0.9"),
            ("-", "false", "192.0.2.7"),
        ] {
            let mut r = inbound(serde_json::json!(flag));
            r["Event"]["EventData"]["Protocol"] = serde_json::json!(protocol);
            let evs = mapped_events(&r, &mut Identities::new());
            let end = if flag == "true" {
                &evs[0].dst
            } else {
                &evs[0].src
            };
            assert_eq!(
                end.attrs.remote_addr.as_deref(),
                Some(peer),
                "{protocol} {flag}"
            );
        }
    }

    #[test]
    fn a_connection_with_no_recognisable_direction_is_refused_and_counts_nothing() {
        for flag in [serde_json::json!("maybe"), serde_json::json!(1)] {
            let mut ids = Identities::new();
            assert!(matches!(
                map_record(&inbound(flag), &mut ids),
                Mapped::Malformed { .. }
            ));
            assert_eq!(ids.values_dropped(), 0);
        }
        let mut r = inbound(serde_json::json!(true));
        r["Event"]["EventData"]
            .as_object_mut()
            .unwrap()
            .remove("Initiated");
        let mut ids = Identities::new();
        assert!(matches!(map_record(&r, &mut ids), Mapped::Malformed { .. }));
    }

    #[test]
    fn a_refused_record_bumps_no_counter() {
        let mut r = create(GUID, 1000);
        let d = r["Event"]["EventData"].as_object_mut().unwrap();
        d.insert("UtcTime".into(), serde_json::json!("garbage"));
        d.insert("ProcessId".into(), serde_json::json!(-5));
        d.remove("Image");
        let mut ids = Identities::new();
        assert!(matches!(map_record(&r, &mut ids), Mapped::Malformed { .. }));
        assert_eq!(ids.values_dropped(), 0);
        assert_eq!(ids.assumed_records(), 0);
    }

    #[test]
    fn two_casings_of_a_path_or_user_are_one_entity_and_the_spelling_is_kept() {
        assert_eq!(
            Identities::file(None, "C:\\Windows\\System32\\cmd.exe"),
            Identities::file(None, "c:\\windows\\system32\\CMD.EXE")
        );
        assert_eq!(
            Identities::user(None, "CORP\\Alice"),
            Identities::user(None, "corp\\alice")
        );
        let mut r = create(GUID, 1000);
        r["Event"]["EventData"]["Image"] = serde_json::json!("C:\\Windows\\System32\\CMD.EXE");
        let mut ids = Identities::new();
        let evs = mapped_events(&r, &mut ids);
        let exec = evs.iter().find(|e| e.kind == EdgeKind::Exec).unwrap();
        assert_eq!(
            exec.src.attrs.path.as_deref(),
            Some("C:\\Windows\\System32\\CMD.EXE")
        );
        let plain = mapped_events(&create(GUID, 1000), &mut Identities::new());
        let plain_exec = plain.iter().find(|e| e.kind == EdgeKind::Exec).unwrap();
        assert_eq!(exec.src.id, plain_exec.src.id);
    }

    #[test]
    fn an_endpoint_without_a_port_never_merges_with_a_port_keyed_one() {
        let mut ids = Identities::new();
        let none = ids.endpoint(None, "10.0.0.9", None);
        for p in [0u16, 80, 443, u16::MAX] {
            assert_ne!(none, ids.endpoint(None, "10.0.0.9", Some(p)));
        }
    }

    #[test]
    fn an_absent_port_is_weak_but_nothing_was_dropped() {
        let mut r = connect(serde_json::json!(1));
        r["Event"]["EventData"]
            .as_object_mut()
            .unwrap()
            .remove("DestinationPort");
        let mut ids = Identities::new();
        let evs = mapped_events(&r, &mut ids);
        assert_eq!(evs.len(), 1);
        assert_eq!(ids.values_dropped(), 0, "nothing was read and discarded");
        assert_eq!(ids.weakly_keyed_entities(), 1);
    }

    #[test]
    fn every_process_entity_is_keyed_on_its_guid_so_none_is_weakly_keyed() {
        let mut ids = Identities::new();
        let a = mapped_events(&create(GUID, 1000), &mut ids);
        let b = mapped_events(&create(GUID, 4242), &mut ids);
        assert_eq!(ids.weakly_keyed_entities(), 0, "a GUID needs no heuristic");
        // Same GUID, different pid: ONE node. A pid fallback would make two.
        assert_eq!(a[0].dst.id, b[0].dst.id);
        // Same pid, different GUID: two nodes.
        let c = mapped_events(
            &create("{aaaaaaaa-0000-0000-0000-0000000000ff}", 1000),
            &mut ids,
        );
        assert_ne!(a[0].dst.id, c[0].dst.id);
    }

    #[test]
    fn a_file_and_a_user_of_the_same_text_are_different_entities() {
        assert_ne!(
            Identities::file(None, "alice"),
            Identities::user(None, "alice")
        );
    }

    #[test]
    fn a_port_outside_u16_is_counted_as_a_dropped_value_and_the_edge_survives() {
        let mut ids = Identities::new();
        let evs = mapped_events(&connect(serde_json::json!(70000)), &mut ids);
        assert_eq!(ids.values_dropped(), 1);
        assert_eq!(
            evs.len(),
            1,
            "the connection happened; only the port is lost"
        );
        assert_eq!(evs[0].dst.attrs.remote_port, None);
        assert_eq!(
            ids.weakly_keyed_entities(),
            1,
            "an endpoint without its port is a weaker key"
        );
        // The same unusable value on a second record counts again, and the
        // weakly keyed endpoint is still one entity.
        let _ = mapped_events(&connect(serde_json::json!("not a port")), &mut ids);
        assert_eq!(ids.values_dropped(), 2);
        assert_eq!(ids.weakly_keyed_entities(), 1);
    }

    #[test]
    fn an_unparseable_utctime_is_dropped_and_the_assumed_system_time_is_declared() {
        let mut r = create(GUID, 1000);
        r["Event"]["EventData"]["UtcTime"] = serde_json::json!("yesterday");
        let mut ids = Identities::new();
        let evs = mapped_events(&r, &mut ids);
        assert_eq!(evs.len(), 3);
        assert_eq!(ids.values_dropped(), 1);
        assert_eq!(ids.assumed_records(), 1, "SystemTime stood in for UtcTime");
    }

    #[test]
    fn a_record_missing_a_required_field_is_malformed_not_silently_thinned() {
        let mut r = create(GUID, 1000);
        r["Event"]["EventData"]
            .as_object_mut()
            .unwrap()
            .remove("Image");
        let mut ids = Identities::new();
        match map_record(&r, &mut ids) {
            Mapped::Malformed { reason } => assert!(reason.contains("Image"), "{reason}"),
            other => panic!("{other:?}"),
        }
    }

    fn file_create(target: serde_json::Value) -> serde_json::Value {
        record(
            11,
            serde_json::json!({
                "UtcTime": "2026-01-01 00:00:02.250",
                "ProcessGuid": GUID,
                "ProcessId": 1000,
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "TargetFilename": target
            }),
        )
    }

    /// Event 2 is the one act of the three this adapter can read: Windows has
    /// no signal, and Sysmon reports no change of a file's mode or owner. It
    /// is written when a program sets a file's creation time back, which is
    /// what the graph is then able to say about that file.
    #[test]
    fn a_change_of_a_file_creation_time_runs_from_the_process_to_the_file() {
        let mut ids = Identities::new();
        let r = record(
            2,
            serde_json::json!({
                "UtcTime": "2026-01-01 00:00:02.250",
                "ProcessGuid": GUID,
                "ProcessId": 1000,
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "TargetFilename": "C:\\Users\\alice\\a.txt",
                "CreationUtcTime": "2019-01-01 00:00:00.000",
                "PreviousCreationUtcTime": "2026-01-01 00:00:01.000"
            }),
        );
        let evs = mapped_events(&r, &mut ids);
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.kind, EdgeKind::ChangeAttributes);
        e.validate().expect("process to file");
        assert_eq!(e.src.id, Identities::process(GUID));
        assert_eq!(e.dst.id, Identities::file(None, "C:\\Users\\alice\\a.txt"));
        // The same file as an event 11 of that name, so a graph holding both
        // says the process that made it also hid when it arrived.
        let c = &mapped_events(
            &file_create(serde_json::json!("C:\\Users\\alice\\a.txt")),
            &mut ids,
        )[0];
        assert_eq!(c.dst.id, e.dst.id);
        assert_eq!(c.kind, EdgeKind::Create);
    }

    /// A field event 2 needs and the record does not give is named by its own
    /// id, not by event 11's.
    #[test]
    fn a_malformed_event_two_is_named_by_its_own_id() {
        let mut r = record(
            2,
            serde_json::json!({
                "UtcTime": "2026-01-01 00:00:02.250",
                "ProcessId": 1000,
                "TargetFilename": "C:\\a.txt"
            }),
        );
        r["Event"]["EventData"]
            .as_object_mut()
            .unwrap()
            .remove("ProcessGuid");
        match map_record(&r, &mut Identities::new()) {
            Mapped::Malformed { reason } => {
                assert!(reason.contains("event 2"), "{reason}");
                assert!(reason.contains("ProcessGuid"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_create_runs_from_the_process_to_the_file() {
        let mut ids = Identities::new();
        let r = file_create(serde_json::json!("C:\\Users\\alice\\a.txt"));
        let evs = mapped_events(&r, &mut ids);
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.kind, EdgeKind::Create);
        e.validate().expect("process to file");
        assert_eq!(e.src.id, Identities::process(GUID));
        assert_eq!(e.src.attrs.pid, Some(1000));
        assert_eq!(e.dst.id, Identities::file(None, "C:\\Users\\alice\\a.txt"));
        assert_eq!(e.dst.attrs.path.as_deref(), Some("C:\\Users\\alice\\a.txt"));
        assert_eq!(e.ts.0, 1_767_225_602_250_000_000);
        assert_eq!(ids.values_dropped(), 0);
        assert_eq!(ids.assumed_records(), 0);
    }

    #[test]
    fn a_file_create_without_a_target_is_refused_and_counts_nothing() {
        for bad in [serde_json::Value::Null, serde_json::json!("")] {
            let mut r = file_create(bad);
            let d = r["Event"]["EventData"].as_object_mut().unwrap();
            // Every counter-bumping input is present and unusable, so a
            // mapper that converted before checking would count them.
            d.insert("UtcTime".into(), serde_json::json!("garbage"));
            d.insert("ProcessId".into(), serde_json::json!(-5));
            let mut ids = Identities::new();
            match map_record(&r, &mut ids) {
                Mapped::Malformed { reason } => {
                    assert!(reason.contains("TargetFilename"), "{reason}")
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(ids.values_dropped(), 0);
            assert_eq!(ids.assumed_records(), 0);
        }
        let mut r = file_create(serde_json::json!("x"));
        r["Event"]["EventData"]
            .as_object_mut()
            .unwrap()
            .remove("TargetFilename");
        let mut ids = Identities::new();
        match map_record(&r, &mut ids) {
            Mapped::Malformed { reason } => {
                assert!(reason.contains("TargetFilename"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(ids.values_dropped(), 0);
        assert_eq!(ids.assumed_records(), 0);
    }

    #[test]
    fn two_casings_of_a_created_path_are_one_file_and_the_spelling_is_kept() {
        let mut ids = Identities::new();
        let a = mapped_events(
            &file_create(serde_json::json!("C:\\Temp\\Payload.EXE")),
            &mut ids,
        );
        let b = mapped_events(
            &file_create(serde_json::json!("c:\\temp\\payload.exe")),
            &mut ids,
        );
        assert_eq!(a[0].dst.id, b[0].dst.id);
        assert_eq!(
            a[0].dst.attrs.path.as_deref(),
            Some("C:\\Temp\\Payload.EXE")
        );
        assert_eq!(
            b[0].dst.attrs.path.as_deref(),
            Some("c:\\temp\\payload.exe")
        );
    }

    #[test]
    fn an_unmapped_event_id_is_unsupported() {
        let mut ids = Identities::new();
        // 23 and 26 (file delete) are cut on purpose: their field names are
        // unconfirmed, so a guessed arm would fail silently. Pin the refusal.
        for id in [7u64, 23, 26] {
            match map_record(&record(id, serde_json::json!({})), &mut ids) {
                Mapped::Unsupported { event_id } => assert_eq!(event_id, id),
                other => panic!("{other:?}"),
            }
        }
    }

    fn on(computer: &str, mut r: serde_json::Value) -> serde_json::Value {
        r["Event"]["System"]["Computer"] = serde_json::json!(computer);
        r
    }

    fn connection() -> serde_json::Value {
        connect(serde_json::json!(443))
    }

    /// Every entity of a process start and a connection, as (kind, id, host).
    fn entities(
        records: [serde_json::Value; 2],
        ids: &mut Identities,
    ) -> Vec<(NodeKind, u128, Option<String>)> {
        let events = records.iter().flat_map(|r| mapped_events(r, ids));
        events
            .flat_map(|e| [e.src, e.dst])
            .map(|e| (e.kind, e.id.0, e.attrs.host.as_deref().map(str::to_string)))
            .collect()
    }

    #[test]
    fn two_machines_share_no_file_user_or_endpoint() {
        let ids = &mut Identities::new();
        let one = entities([on("PC1", create(GUID, 1)), on("PC1", connection())], ids);
        let two = entities([on("PC2", create(GUID, 1)), on("PC2", connection())], ids);
        for (a, b) in one.iter().zip(&two) {
            // A GUID is unique across machines, so it is the key on its own.
            assert_eq!(a.1 == b.1, a.0 == NodeKind::Process, "{a:?} {b:?}");
            assert_eq!((a.2.as_deref(), b.2.as_deref()), (Some("PC1"), Some("PC2")));
        }
    }

    #[test]
    fn one_machine_spelled_two_ways_is_one_host() {
        let ids = &mut Identities::new();
        let one = entities([on("PC1", create(GUID, 1)), on("PC1", connection())], ids);
        let two = entities([on("pc1", create(GUID, 1)), on("pc1", connection())], ids);
        assert_eq!(one, two);
    }

    #[test]
    fn a_record_that_names_no_machine_keeps_the_identity_it_had() {
        // Fixed here, so that a change to the key without a machine is seen.
        let ids = &mut Identities::new();
        let bare = entities([create(GUID, 1), connection()], ids);
        let empty = entities([on("", create(GUID, 1)), on("", connection())], ids);
        assert_eq!(bare, empty);
        assert!(bare.iter().all(|e| e.2.is_none()));
        assert_eq!(ids.values_dropped(), 0);
        let file = bare.iter().find(|e| e.0 == NodeKind::File).unwrap();
        assert_eq!(file.1, 0x7034_cc07_679f_1b6e_93dc_ee80_f7cc_1511);
    }

    #[test]
    fn a_machine_name_too_long_to_be_one_is_dropped_and_counted() {
        let ids = &mut Identities::new();
        let long = "x".repeat(256);
        let got = entities([on(&long, create(GUID, 1)), on(&long, connection())], ids);
        assert!(got.iter().all(|e| e.2.is_none()));
        assert_eq!(ids.values_dropped(), 2, "one per record");
    }

    #[test]
    fn a_machine_name_with_a_control_character_is_dropped_and_counted() {
        let ids = &mut Identities::new();
        let forged = "PC1\nPC2";
        let got = entities([on(forged, create(GUID, 1)), on(forged, connection())], ids);
        assert!(got.iter().all(|e| e.2.is_none()));
        assert_eq!(ids.values_dropped(), 2, "one per record");
    }

    #[test]
    fn a_machine_name_is_folded_to_one_case_in_the_key_itself() {
        // Called directly: through one `Identities` the first spelling is the
        // one every later record is given.
        let (upper, lower) = (Some("PC1"), Some("pc1"));
        assert_eq!(
            Identities::file(upper, "C:\\x"),
            Identities::file(lower, "C:\\x")
        );
        assert_eq!(
            Identities::user(upper, "CORP\\a"),
            Identities::user(lower, "CORP\\a")
        );
        let ids = &mut Identities::new();
        for port in [Some(443), None] {
            assert_eq!(
                ids.endpoint(upper, "10.0.0.9", port),
                ids.endpoint(lower, "10.0.0.9", port),
                "{port:?}"
            );
        }
    }

    #[test]
    fn a_machine_name_of_the_longest_length_is_kept() {
        let ids = &mut Identities::new();
        let long = "x".repeat(255);
        let got = entities([on(&long, create(GUID, 1)), on(&long, connection())], ids);
        assert!(got.iter().all(|e| e.2.as_deref() == Some(long.as_str())));
        assert_eq!(ids.values_dropped(), 0);
    }

    #[test]
    fn a_record_without_a_usable_time_drops_no_machine_name() {
        let file = file_create(serde_json::json!("C:\\x"));
        for mut r in [create(GUID, 1), connection(), file] {
            // Removed, not spoiled: an unusable `UtcTime` is itself a drop.
            r["Event"]["EventData"]
                .as_object_mut()
                .unwrap()
                .remove("UtcTime");
            r["Event"]["System"]
                .as_object_mut()
                .unwrap()
                .remove("TimeCreated_attributes");
            let r = on(&"x".repeat(256), r);
            let ids = &mut Identities::new();
            assert!(matches!(map_record(&r, ids), Mapped::Malformed { .. }));
            assert_eq!(ids.values_dropped(), 0, "event {:?}", event_id(&r));
        }
    }

    #[test]
    fn a_refused_record_drops_no_machine_name() {
        let ids = &mut Identities::new();
        let mut r = on(&"x".repeat(256), create(GUID, 1));
        r["Event"]["EventData"]
            .as_object_mut()
            .unwrap()
            .remove("User");
        assert!(matches!(map_record(&r, ids), Mapped::Malformed { .. }));
        assert_eq!(ids.values_dropped(), 0);
    }

    const NIL: &str = "{00000000-0000-0000-0000-000000000000}";

    /// A process start whose own and parent GUIDs and parent pid are these.
    fn started(guid: &str, parent: &str, ppid: u64) -> serde_json::Value {
        let mut r = create(guid, 1000);
        r["Event"]["EventData"]["ParentProcessGuid"] = serde_json::json!(parent);
        r["Event"]["EventData"]["ParentProcessId"] = serde_json::json!(ppid);
        r
    }

    fn numbered(n: u64, mut r: serde_json::Value) -> serde_json::Value {
        r["Event"]["System"]["EventRecordID"] = serde_json::json!(n);
        r
    }

    /// The parent and the child of a process start.
    fn pair(r: &serde_json::Value, ids: &mut Identities) -> (EntityRef, EntityRef) {
        let spawn = mapped_events(r, ids).remove(0);
        (spawn.src, spawn.dst)
    }

    #[test]
    fn two_unknown_parents_are_two_processes() {
        let ids = &mut Identities::new();
        let (a, _) = pair(&numbered(1, started(GUID, NIL, 836)), ids);
        let (b, _) = pair(&numbered(2, started(GUID, NIL, 1216)), ids);
        assert_ne!(a.id, b.id);
        assert_eq!((a.attrs.pid, b.attrs.pid), (Some(836), Some(1216)));
        assert_eq!(
            a.attrs.exe_path.as_deref(),
            Some("C:\\Windows\\explorer.exe")
        );
    }

    #[test]
    fn an_unknown_parent_is_not_its_unknown_child() {
        let ids = &mut Identities::new();
        let evs = mapped_events(&started(NIL, NIL, 900), ids);
        assert_eq!(evs.len(), 3);
        let child = evs[0].dst.id;
        assert_ne!(evs[0].src.id, child);
        assert_eq!((evs[1].dst.id, evs[2].dst.id), (child, child));
        assert_eq!(ids.values_dropped(), 0);
        assert_eq!(ids.assumed_records(), 0);
        assert_eq!(ids.weakly_keyed_entities(), 0, "nothing merges");
    }

    #[test]
    fn an_unknown_process_of_a_connection_or_a_file_is_one_of_its_own() {
        let ids = &mut Identities::new();
        let mut c = connection();
        c["Event"]["EventData"]["ProcessGuid"] = serde_json::json!(NIL);
        let mut f = file_create(serde_json::json!("C:\\x"));
        f["Event"]["EventData"]["ProcessGuid"] = serde_json::json!(NIL);
        let mut got = vec![Identities::process(NIL)];
        for (n, r) in [(1, c.clone()), (2, c), (3, f.clone()), (4, f)] {
            let id = mapped_events(&numbered(n, r), ids)[0].src.id;
            assert!(!got.contains(&id), "record {n}");
            got.push(id);
        }
    }

    #[test]
    fn an_unknown_process_keeps_its_identity_on_its_own_machine_only() {
        let ids = &mut Identities::new();
        let r = on("PC1", started(NIL, NIL, 900));
        let (first, again) = (pair(&r, ids), pair(&r, ids));
        assert_eq!((first.0.id, first.1.id), (again.0.id, again.1.id));
        let elsewhere = pair(&on("PC2", started(NIL, NIL, 900)), ids);
        assert_ne!(first.0.id, elsewhere.0.id);
        assert_ne!(first.1.id, elsewhere.1.id);
    }

    #[test]
    fn unknown_processes_without_a_record_number_are_told_apart_by_pid() {
        let ids = &mut Identities::new();
        let mut none = started(GUID, NIL, 0);
        none["Event"]["EventData"]
            .as_object_mut()
            .unwrap()
            .remove("ParentProcessId");
        let mut got = Vec::new();
        for r in [
            started(GUID, NIL, 836),
            started(GUID, NIL, 1216),
            started(GUID, NIL, 0),
            none,
        ] {
            assert_eq!(record_id(&r), 0, "no record number");
            let id = pair(&r, ids).0.id;
            assert_eq!(pair(&r, ids).0.id, id, "the same record again");
            assert!(!got.contains(&id), "{r}");
            got.push(id);
        }
    }

    #[test]
    fn a_guid_with_no_digit_identifies_nobody() {
        let ids = &mut Identities::new();
        for nil in ["-", "{}", "{--}"] {
            let (parent, _) = pair(&started(GUID, nil, 900), ids);
            assert_ne!(parent.id, Identities::process(nil), "{nil}");
        }
    }

    #[test]
    fn only_a_guid_of_zeros_identifies_nobody() {
        let ids = &mut Identities::new();
        for nil in [
            NIL,
            "00000000-0000-0000-0000-000000000000",
            "00000000000000000000000000000000",
        ] {
            let (parent, _) = pair(&started(GUID, nil, 900), ids);
            assert_ne!(parent.id, Identities::process(nil), "{nil}");
        }
        for known in [
            "{00000000-0000-0000-0000-000000000001}",
            "{10000000-0000-0000-0000-000000000000}",
        ] {
            let (parent, _) = pair(&started(GUID, known, 900), ids);
            assert_eq!(parent.id, Identities::process(known), "{known}");
        }
    }

    #[test]
    fn times_parse_to_nanoseconds_since_the_epoch() {
        assert_eq!(parse_time("1970-01-01 00:00:00.000"), Some(0));
        assert_eq!(
            parse_time("2024-02-29T12:00:00.5Z"),
            Some(1_709_208_000_500_000_000)
        );
        assert_eq!(parse_time("2026-02-30 00:00:00.000"), None);
        assert_eq!(parse_time("2026-01-01 24:00:00.000"), None);
        assert_eq!(parse_time(""), None);
    }

    #[test]
    fn a_negative_hour_minute_or_second_is_not_a_time() {
        assert_eq!(parse_time("2026-01-01 -1:00:00.000"), None);
        assert_eq!(parse_time("2026-01-01 00:-1:00.000"), None);
        assert_eq!(parse_time("2026-01-01 00:00:-1.000"), None);
        assert!(parse_time("2026-01-01 00:00:00.000").is_some());
    }

    #[test]
    fn a_year_too_large_for_the_arithmetic_is_not_a_time() {
        // Unchecked, this one wraps to midnight on 2019-04-16.
        assert_eq!(parse_time("252527349277667565-01-01 00:00:00"), None);
        assert_eq!(parse_time("9223372036854775807-12-31 00:00:00"), None);
        assert_eq!(parse_time("-9223372036854775808-01-01 00:00:00"), None);
        // Four digits, and still outside 64-bit nanoseconds.
        assert_eq!(parse_time("9999-12-31 23:59:59"), None);
        assert_eq!(parse_time("0001-01-01 00:00:00"), None);
        assert!(parse_time("2262-04-11 00:00:00").is_some());
    }
}
