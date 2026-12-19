//! Maps Sysmon records, as `reader` yields them, to graph events.
//!
//! Records arrive with `separate_json_attributes(true)`, so an element's
//! attributes sit in a sibling `<Name>_attributes` key and `EventID` is a bare
//! number. Field names for events 1, 3 and 5 are confirmed (spec 5.1); events
//! 11, 23 and 26 are not mapped here.

use aetia_model::{EdgeKind, EntityRef, Event, NodeAttrs, NodeKind, Timestamp};
use serde_json::Value;

use crate::entity::Identities;

/// What one record became.
#[derive(Debug)]
pub enum Mapped {
    Events(Vec<Event>),
    /// A process ended. A fact about a lifetime, not a relation, so it has no
    /// edge and is NOT a drop; it carries when, for the node's extent.
    Lifetime {
        process: aetia_model::EntityId,
        ts: Timestamp,
    },
    /// An event id this adapter does not map.
    Unsupported {
        event_id: u64,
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

pub(crate) fn event_id(r: &Value) -> Option<u64> {
    r.pointer("/Event/System/EventID")?.as_u64()
}

pub(crate) fn record_id(r: &Value) -> u64 {
    r.pointer("/Event/System/EventRecordID")
        .and_then(Value::as_u64)
        .unwrap_or(0)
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
    if d.next().is_some() || !(1..=12).contains(&month) {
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
    if t.next().is_some() || h > 23 || m > 59 || sec > 59 {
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

fn process_ref(guid: &str, pid: Option<u32>, image: Option<&str>) -> EntityRef {
    let mut e = EntityRef::new(Identities::process(guid), NodeKind::Process);
    e.attrs.pid = pid;
    e.attrs.exe_path = image.map(str::to_owned);
    e
}

pub fn map_record(r: &Value, ids: &mut Identities) -> Mapped {
    let Some(id) = event_id(r) else {
        return malformed("record has no numeric EventID");
    };
    if !matches!(id, 1 | 3 | 5) {
        return Mapped::Unsupported { event_id: id };
    }
    let Some(data) = r.pointer("/Event/EventData").filter(|d| d.is_object()) else {
        return malformed(format!("event {id} has no EventData"));
    };
    let Some(ts) = event_time(r, data, ids) else {
        return malformed(format!("event {id} has no usable UtcTime or SystemTime"));
    };
    let offset = record_id(r);
    let result = match id {
        1 => map_create(data, ts, offset, ids),
        3 => map_connect(data, ts, offset, ids),
        _ => map_terminate(data, ts),
    };
    result.unwrap_or_else(|m| m)
}

fn map_create(
    data: &Value,
    ts: Timestamp,
    offset: u64,
    ids: &mut Identities,
) -> Result<Mapped, Mapped> {
    let guid = required(data, "ProcessGuid", 1)?;
    let parent_guid = required(data, "ParentProcessGuid", 1)?;
    let image = required(data, "Image", 1)?;
    let user = required(data, "User", 1)?;
    let pid = counted_number::<u32>(data, "ProcessId", ids);
    let ppid = counted_number::<u32>(data, "ParentProcessId", ids);

    let mut child = process_ref(guid, pid, Some(image));
    child.attrs.cmdline = text(data, "CommandLine").map(str::to_owned);
    child.attrs.ppid = ppid;
    child.attrs.start_ts = Some(ts);
    let parent = process_ref(parent_guid, ppid, text(data, "ParentImage"));
    let mut file = EntityRef::new(Identities::file(image), NodeKind::File);
    file.attrs.path = Some(image.to_owned());
    let mut who = EntityRef::new(Identities::user(user), NodeKind::User);
    who.attrs.username = Some(user.to_owned());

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
    data: &Value,
    ts: Timestamp,
    offset: u64,
    ids: &mut Identities,
) -> Result<Mapped, Mapped> {
    let guid = required(data, "ProcessGuid", 3)?;
    let addr = required(data, "DestinationIp", 3)?;
    let pid = counted_number::<u32>(data, "ProcessId", ids);
    let port = counted_number::<u16>(data, "DestinationPort", ids);

    let proc = process_ref(guid, pid, text(data, "Image"));
    let mut ep = EntityRef::new(ids.endpoint(addr, port), NodeKind::NetworkEndpoint);
    ep.attrs = NodeAttrs {
        remote_addr: Some(addr.to_owned()),
        remote_port: port,
        ..NodeAttrs::default()
    };
    Ok(Mapped::Events(vec![Event {
        ts,
        kind: EdgeKind::Connect,
        src: proc,
        dst: ep,
        source_offset: offset,
    }]))
}

fn map_terminate(data: &Value, ts: Timestamp) -> Result<Mapped, Mapped> {
    let guid = required(data, "ProcessGuid", 5)?;
    Ok(Mapped::Lifetime {
        process: Identities::process(guid),
        ts,
    })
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
            Mapped::Lifetime { .. } => Vec::new(),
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
    fn a_process_terminate_emits_no_edge_and_counts_no_drop() {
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
        let evs = mapped_events(&r, &mut ids);
        assert!(
            evs.is_empty(),
            "a terminate is a lifetime fact, not a relation: {evs:?}"
        );
        assert_eq!(
            ids.values_dropped(),
            0,
            "nothing was lost, so nothing may be counted as lost"
        );
        match map_record(&r, &mut ids) {
            Mapped::Lifetime { ts, .. } => assert_eq!(ts.0, 1_767_225_605_000_000_000),
            other => panic!("a terminate is a lifetime fact, got {other:?}"),
        }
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
        assert_ne!(Identities::file("alice"), Identities::user("alice"));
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

    #[test]
    fn an_event_id_this_task_does_not_map_is_unsupported() {
        let mut ids = Identities::new();
        match map_record(&record(11, serde_json::json!({})), &mut ids) {
            Mapped::Unsupported { event_id } => assert_eq!(event_id, 11),
            other => panic!("{other:?}"),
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
}
