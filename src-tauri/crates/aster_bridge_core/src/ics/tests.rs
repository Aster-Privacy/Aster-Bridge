//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use serde_json::{json, Map, Value};

use super::tz::set_test_host;
use super::*;

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(o) => o,
        _ => panic!("object expected"),
    }
}

fn timed_blob() -> Map<String, Value> {
    object(json!({
        "id": "row-1",
        "uid": "evt-1@example.com",
        "title": "Team, sync; notes",
        "description": "line one\nline two",
        "location": "Room 1",
        "starts_at": "2026-03-02T15:00:00.000Z",
        "ends_at": "2026-03-02T16:00:00.000Z",
        "is_all_day": false,
        "status": "tentative",
        "attendees": [
            {"email": "ann@example.com", "display_name": "Ann, B", "response": "accepted", "is_organizer": true},
            {"email": "bob@example.com", "display_name": null, "response": "needs_action", "is_organizer": false},
            {"email": "BOB@example.com", "display_name": null, "response": "declined", "is_organizer": false}
        ],
        "tags": ["work", "Work", "home"],
        "reminder_minutes": 30,
        "availability": "free",
        "visibility": "private",
        "conference_url": "https://meet.example.com/abc",
        "sequence": 3,
        "organizer_email": "ann@example.com",
        "recurrence": null,
        "recurrence_exceptions": [],
        "color": "#AABBCC",
        "event_kind": "default"
    }))
}

fn recurring_blob() -> Map<String, Value> {
    object(json!({
        "id": "row-2",
        "uid": "series-1",
        "title": "Standup",
        "description": "",
        "location": "",
        "starts_at": "2026-03-02T08:00:00.000Z",
        "ends_at": "2026-03-02T08:30:00.000Z",
        "is_all_day": false,
        "status": "confirmed",
        "attendees": [],
        "tags": [],
        "reminder_minutes": null,
        "availability": "busy",
        "visibility": "default",
        "conference_url": "",
        "sequence": 0,
        "organizer_email": null,
        "recurrence": {
            "frequency": "weekly",
            "interval": 1,
            "by_weekday": [1, 3],
            "count": 10,
            "until": null,
            "time_zone": "Europe/Berlin"
        },
        "recurrence_exceptions": ["2026-03-04T08:00:00.000Z", "2026-03-09T08:00:00.000Z"]
    }))
}

fn override_blob() -> Map<String, Value> {
    let mut o = recurring_blob();
    o.insert("id".into(), json!("row-3"));
    o.insert("title".into(), json!("Standup moved"));
    o.insert("starts_at".into(), json!("2026-03-09T10:00:00.000Z"));
    o.insert("ends_at".into(), json!("2026-03-09T10:30:00.000Z"));
    o.insert("recurrence".into(), Value::Null);
    o.insert("recurrence_exceptions".into(), json!([]));
    o.insert("recurrence_id".into(), json!("2026-03-09T08:00:00.000Z"));
    o
}

fn wrap(inner: &str) -> String {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n{inner}END:VCALENDAR\r\n")
}

fn event(inner: &str) -> String {
    wrap(&format!(
        "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z\r\nSUMMARY:x\r\n{inner}END:VEVENT\r\n"
    ))
}

fn unfold(text: &str) -> String {
    text.replace("\r\n ", "")
}

fn render_one(blob: &Map<String, Value>) -> String {
    let rendered = render_resource(&[blob], None, &[(1_767_225_600_000, 1_767_312_000_000)]).expect("render");
    rendered.to_string()
}

fn reimport(text: &str) -> Vec<Map<String, Value>> {
    let resource = parse_resource(text.as_bytes()).expect("parse");
    resource
        .components
        .iter()
        .map(|c| merge_component(None, c).expect("merge"))
        .collect()
}

#[test]
fn timed_event_round_trips() {
    let blob = timed_blob();
    let text = render_one(&blob);
    assert!(text.ends_with("END:VCALENDAR\r\n"));
    assert!(text.split("\r\n").all(|l| l.len() <= 75));
    let flat = unfold(&text);
    assert!(flat.contains("SUMMARY:Team\\, sync\\; notes\r\n"));
    assert!(flat.contains("DTSTART:20260302T150000Z\r\n"));
    assert!(flat.contains("STATUS:TENTATIVE\r\n"));
    assert!(flat.contains("TRANSP:TRANSPARENT\r\n"));
    assert!(flat.contains("CLASS:PRIVATE\r\n"));
    assert!(!flat.contains("CONFERENCE"));
    assert_eq!(flat.matches("\r\nURL:https://meet.example.com/abc\r\n").count(), 1);
    assert!(flat.contains("ATTENDEE;CN=\"Ann, B\";PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:ann@example.com\r\n"));
    assert!(flat.contains("CATEGORIES:work,home\r\n"));
    assert!(flat.contains("TRIGGER:-PT30M\r\n"));
    assert!(flat.contains("DTSTAMP:20260102T000000Z\r\n"));
    assert!(flat.contains("CREATED:20260101T000000Z\r\n"));
    assert_eq!(flat.matches("ATTENDEE").count(), 2);
    let back = reimport(&text);
    assert_eq!(back.len(), 1);
    let merged = &back[0];
    for key in [
        "uid",
        "title",
        "description",
        "location",
        "starts_at",
        "ends_at",
        "is_all_day",
        "status",
        "reminder_minutes",
        "availability",
        "visibility",
        "conference_url",
        "sequence",
        "organizer_email",
        "color",
        "event_kind",
    ] {
        let expected = match key {
            "color" => json!("#aabbcc"),
            _ => blob[key].clone(),
        };
        assert_eq!(merged[key], expected, "{key}");
    }
    assert_eq!(merged["tags"], json!(["work", "home"]));
    assert_eq!(merged["attendees"][0]["email"], json!("ann@example.com"));
    assert_eq!(merged["attendees"][0]["is_organizer"], json!(true));
    assert_eq!(merged["attendees"][1]["response"], json!("needs_action"));
    assert_eq!(render_one(merged), text);
}

#[test]
fn rendering_is_deterministic() {
    let blob = recurring_blob();
    let first = render_resource(&[&blob], None, &[(1, 2)]).expect("render");
    let second = render_resource(&[&blob], None, &[(1, 2)]).expect("render");
    assert_eq!(*first, *second);
}

#[test]
fn all_day_event_round_trips() {
    let mut blob = timed_blob();
    blob.insert("is_all_day".into(), json!(true));
    blob.insert("starts_at".into(), json!("2026-05-01T00:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-05-02T23:59:59.999Z"));
    let text = render_one(&blob);
    let flat = unfold(&text);
    assert!(flat.contains("DTSTART;VALUE=DATE:20260501\r\n"));
    assert!(flat.contains("DTEND;VALUE=DATE:20260503\r\n"));
    let back = reimport(&text);
    assert_eq!(back[0]["starts_at"], json!("2026-05-01T00:00:00.000Z"));
    assert_eq!(back[0]["ends_at"], json!("2026-05-02T23:59:59.999Z"));
    assert_eq!(back[0]["is_all_day"], json!(true));
}

#[test]
fn recurrence_ids_match_by_instant() {
    let with = |id: Value, all_day: bool| object(json!({"recurrence_id": id, "is_all_day": all_day}));
    let timed = with(json!("2026-12-01T09:00:00.123Z"), false);
    assert!(recurrence_matches(&timed, Some("2026-12-01T09:00:00.000Z")));
    assert!(recurrence_matches(&timed, Some("2026-12-01T09:00:00.999Z")));
    assert!(!recurrence_matches(&timed, Some("2026-12-01T09:00:01.000Z")));
    assert!(!recurrence_matches(&timed, Some("2026-12-02T09:00:00.000Z")));
    assert!(!recurrence_matches(&timed, None));
    assert!(!recurrence_matches(&timed, Some("not a date")));
    assert!(!recurrence_matches(&timed, Some("")));
    let plain = with(json!("2026-12-01T09:00:00Z"), false);
    assert!(recurrence_matches(&plain, Some("2026-12-01T09:00:00.000Z")));
    let master = object(json!({"is_all_day": false}));
    assert!(recurrence_matches(&master, None));
    assert!(recurrence_matches(&master, Some("  ")));
    assert!(!recurrence_matches(&master, Some("2026-12-01T09:00:00.000Z")));
    let blank = with(json!("   "), false);
    assert!(recurrence_matches(&blank, None));
    let garbage = with(json!("opaque-id"), false);
    assert!(recurrence_matches(&garbage, Some("opaque-id")));
    assert!(!recurrence_matches(&garbage, Some("other-id")));
    let number = with(json!(42), false);
    assert!(recurrence_matches(&number, None));
    let timed_midnight = with(json!("2026-12-01T00:00:00.000Z"), false);
    assert!(!recurrence_matches(&timed_midnight, Some("2026-12-01T18:00:00.000Z")));
}

#[test]
fn all_day_recurrence_ids_match_by_event_date() {
    set_test_host(Some(chrono_tz::America::New_York));
    let web = object(json!({"recurrence_id": "2026-12-01T05:00:00.000Z", "is_all_day": true}));
    let other_hour = object(json!({"recurrence_id": "2026-12-01T20:00:00.000Z", "is_all_day": true}));
    let next_day = object(json!({"recurrence_id": "2026-12-02T05:00:00.000Z", "is_all_day": true}));
    let midnight_utc = object(json!({"recurrence_id": "2026-12-01T00:00:00.000Z", "is_all_day": true}));
    let host_midnight = "2026-12-01T05:00:00.000Z";
    let results = (
        recurrence_matches(&web, Some(host_midnight)),
        recurrence_matches(&other_hour, Some(host_midnight)),
        recurrence_matches(&next_day, Some(host_midnight)),
        recurrence_matches(&midnight_utc, Some("2026-11-30T05:00:00.000Z")),
        recurrence_matches(&midnight_utc, Some(host_midnight)),
    );
    set_test_host(None);
    assert_eq!(results, (true, false, false, false, true));
}

#[test]
fn rendered_all_day_recurrence_ids_round_trip_to_a_match() {
    set_test_host(Some(chrono_tz::Asia::Tokyo));
    let mut master = timed_blob();
    master.insert("is_all_day".into(), json!(true));
    master.insert("starts_at".into(), json!("2026-12-01T00:00:00.000Z"));
    master.insert("ends_at".into(), json!("2026-12-01T23:59:59.999Z"));
    master.insert("recurrence".into(), json!({"frequency": "daily", "interval": 1}));
    let mut instance = master.clone();
    instance.remove("recurrence");
    instance.insert("recurrence_id".into(), json!("2026-12-03T00:00:00.000Z"));
    instance.insert("starts_at".into(), json!("2026-12-03T00:00:00.000Z"));
    instance.insert("ends_at".into(), json!("2026-12-03T23:59:59.999Z"));
    instance.insert("title".into(), json!("moved"));
    let text = render_resource(&[&master, &instance], None, &[]).map(|t| t.to_string());
    let parsed = text.as_ref().ok().and_then(|t| parse_resource(t.as_bytes()).ok());
    let incoming = parsed
        .as_ref()
        .and_then(|r| r.components.iter().find_map(|c| c.recurrence_id.clone()));
    let matched = incoming.as_deref().map(|id| recurrence_matches(&instance, Some(id)));
    set_test_host(None);
    assert!(text.is_ok());
    assert_eq!(matched, Some(true), "{incoming:?}");
}

#[test]
fn all_day_dates_follow_host_zone() {
    set_test_host(Some(chrono_tz::America::New_York));
    let mut blob = timed_blob();
    blob.insert("is_all_day".into(), json!(true));
    blob.insert("starts_at".into(), json!("2026-05-01T04:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-05-02T03:59:59.999Z"));
    let text = render_one(&blob);
    let flat = unfold(&text);
    set_test_host(None);
    assert!(flat.contains("DTSTART;VALUE=DATE:20260501\r\n"));
    assert!(flat.contains("DTEND;VALUE=DATE:20260502\r\n"));
}

#[test]
fn recurring_series_with_override_round_trips() {
    let master = recurring_blob();
    let moved = override_blob();
    let text = render_resource(&[&moved, &master], None, &[(10, 20), (10, 20)])
        .expect("render")
        .to_string();
    let flat = unfold(&text);
    assert!(flat.contains("BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"));
    assert!(flat.contains("DTSTART;TZID=Europe/Berlin:20260302T090000\r\n"));
    assert!(flat.contains("RRULE:"));
    assert!(flat.contains("EXDATE;TZID=Europe/Berlin:20260304T090000\r\n"));
    assert_eq!(flat.matches("20260309T090000\r\n").count(), 1);
    assert!(flat.contains("RECURRENCE-ID;TZID=Europe/Berlin:20260309T090000\r\n"));
    assert!(flat.contains("DTSTART;TZID=Europe/Berlin:20260309T110000\r\n"));
    let master_at = flat.find("SUMMARY:Standup\r\n").expect("master");
    let override_at = flat.find("SUMMARY:Standup moved\r\n").expect("override");
    assert!(master_at < override_at);
    let resource = parse_resource(text.as_bytes()).expect("parse");
    assert_eq!(resource.uid, "series-1");
    assert_eq!(resource.components.len(), 2);
    let master_component = resource
        .components
        .iter()
        .find(|c| c.recurrence_id.is_none())
        .expect("master component");
    let merged = merge_component(Some(&master), master_component).expect("merge");
    assert_eq!(merged["recurrence"]["frequency"], json!("weekly"));
    assert_eq!(merged["recurrence"]["count"], json!(10));
    assert_eq!(merged["recurrence"]["time_zone"], json!("Europe/Berlin"));
    assert_eq!(merged["recurrence"]["by_weekday"], json!([1, 3]));
    assert_eq!(
        merged["recurrence_exceptions"],
        json!(["2026-03-04T08:00:00.000Z", "2026-03-09T08:00:00.000Z"])
    );
    let override_component = resource
        .components
        .iter()
        .find(|c| c.recurrence_id.is_some())
        .expect("override component");
    let merged = merge_component(Some(&moved), override_component).expect("merge");
    assert_eq!(merged["recurrence_id"], json!("2026-03-09T08:00:00.000Z"));
    assert_eq!(merged["starts_at"], json!("2026-03-09T10:00:00.000Z"));
    assert_eq!(merged["recurrence"], Value::Null);
}

#[test]
fn extra_dates_render_as_rdate() {
    let mut blob = recurring_blob();
    blob["recurrence"]["extra_dates"] = json!(["2026-03-20T08:00:00.000Z"]);
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("RDATE;TZID=Europe/Berlin:20260320T090000\r\n"));
    let back = reimport(&render_one(&blob));
    assert_eq!(back[0]["recurrence"]["extra_dates"], json!(["2026-03-20T08:00:00.000Z"]));
}

#[test]
fn unknown_properties_survive_a_round_trip() {
    let text = wrap(concat!(
        "X-WR-CALNAME:Mine\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:keep-1\r\n",
        "DTSTAMP:20260101T000000Z\r\n",
        "DTSTART:20260301T100000Z\r\n",
        "DTEND:20260301T110000Z\r\n",
        "SUMMARY:Keep\r\n",
        "X-CUSTOM;FOO=bar:value\r\n",
        "ORGANIZER;CN=Org:mailto:org@example.com\r\n",
        "ATTENDEE;CN=Pat;PARTSTAT=TENTATIVE;RSVP=TRUE:mailto:pat@example.com\r\n",
        "BEGIN:VALARM\r\n",
        "ACTION:DISPLAY\r\n",
        "TRIGGER:-PT15M\r\n",
        "DESCRIPTION:Keep\r\n",
        "END:VALARM\r\n",
        "BEGIN:VALARM\r\n",
        "ACTION:AUDIO\r\n",
        "TRIGGER:-PT5M\r\n",
        "END:VALARM\r\n",
        "END:VEVENT\r\n"
    ));
    let back = reimport(&text);
    assert_eq!(back[0]["reminder_minutes"], json!(15));
    assert_eq!(back[0]["attendees"][0]["response"], json!("tentative"));
    let flat = unfold(&render_one(&back[0]));
    assert!(flat.contains("X-WR-CALNAME:Mine\r\n"));
    assert!(flat.contains("X-CUSTOM;FOO=bar:value\r\n"));
    assert!(flat.contains("ORGANIZER;CN=Org:mailto:org@example.com\r\n"));
    assert!(flat.contains("ATTENDEE;CN=Pat;PARTSTAT=TENTATIVE;RSVP=TRUE:mailto:pat@example.com\r\n"));
    assert!(flat.contains("BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n"));
    assert_eq!(flat.matches("BEGIN:VALARM").count(), 2);
    let again = reimport(&render_one(&back[0]));
    assert_eq!(again[0]["ics_extra"], back[0]["ics_extra"]);
}

#[test]
fn missing_aster_fields_keep_existing_values() {
    let mut existing = timed_blob();
    existing.insert("color".into(), json!("#112233"));
    let component = parse_component(&event("")).expect("component");
    let merged = merge_component(Some(&existing), &component).expect("merge");
    assert_eq!(merged["color"], json!("#112233"));
    assert_eq!(merged["uid"], json!("evt-1@example.com"));
    assert_eq!(merged["id"], json!("row-1"));
    assert_eq!(merged["description"], json!(""));
    assert_eq!(merged["sequence"], json!(3));
    assert_eq!(merged["status"], json!("confirmed"));
    let fresh = merge_component(None, &component).expect("merge");
    assert_eq!(fresh["color"], Value::Null);
    assert_eq!(fresh["event_kind"], json!("default"));
    assert_eq!(fresh["uid"], json!("u1"));
}

#[test]
fn reminder_triggers_match_the_web_export() {
    for (minutes, trigger) in [(0, "PT0S"), (45, "-PT45M"), (120, "-PT2H"), (2880, "-P2D"), (40_320, "-P28D")] {
        let mut blob = timed_blob();
        blob.insert("reminder_minutes".into(), json!(minutes));
        let flat = unfold(&render_one(&blob));
        assert!(flat.contains(&format!("TRIGGER:{trigger}\r\n")), "{minutes}");
        let back = reimport(&render_one(&blob));
        assert_eq!(back[0]["reminder_minutes"], json!(minutes));
    }
}

#[test]
fn uid_override_and_null_uid() {
    let mut blob = timed_blob();
    blob.insert("uid".into(), Value::Null);
    assert_eq!(render_resource(&[&blob], None, &[]).err(), Some(IcsError::ValidCalendarData));
    let text = render_resource(&[&blob], Some("row-1@aster.calendar"), &[]).expect("render");
    assert!(text.contains("UID:row-1@aster.calendar\r\n"));
    let text = render_resource(&[&blob], Some("odd;uid"), &[]).expect("render");
    assert!(text.contains("UID:odd;uid\r\n"));
    assert_eq!(render_resource(&[&blob], Some("bad\u{1}uid"), &[]).err(), Some(IcsError::ValidCalendarData));
    assert_eq!(render_resource(&[], None, &[]).err(), Some(IcsError::ValidCalendarData));
    let master = recurring_blob();
    assert_eq!(
        render_resource(&[&master, &master], None, &[]).err(),
        Some(IcsError::ValidObjectResource)
    );
}

#[test]
fn invalid_extra_lines_are_dropped() {
    let mut blob = timed_blob();
    blob.insert(
        "ics_extra".into(),
        json!({
            "v": 1,
            "props": ["X-OK:1", "DTSTART:20200101T000000Z", "BAD LINE", "X-CTL:a\u{0001}b", "METHOD:REQUEST"],
            "components": [
                ["BEGIN:X-THING", "X-A:1", "END:X-THING"],
                ["BEGIN:VEVENT", "UID:nested", "END:VEVENT"],
                ["BEGIN:X-OPEN", "X-A:1"]
            ],
            "calendar_props": ["X-WR-CALNAME:Ok", "METHOD:PUBLISH", "VERSION:3.0"]
        }),
    );
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("X-OK:1\r\n"));
    assert!(flat.contains("BEGIN:X-THING\r\nX-A:1\r\nEND:X-THING\r\n"));
    assert!(flat.contains("X-WR-CALNAME:Ok\r\n"));
    assert!(!flat.contains("DTSTART:20200101"));
    assert!(!flat.contains("BAD LINE"));
    assert!(!flat.contains("X-CTL"));
    assert!(!flat.contains("METHOD"));
    assert!(!flat.contains("UID:nested"));
    assert!(!flat.contains("X-OPEN"));
    assert!(!flat.contains("VERSION:3.0"));
    assert!(parse_resource(flat.as_bytes()).is_ok());
}

#[test]
fn index_reads_blob_metadata() {
    let mut blob = timed_blob();
    blob.insert("dav_name".into(), json!("evt-1.ics"));
    blob.insert("trashed_at".into(), json!("2026-03-03T00:00:00.000Z"));
    let entry = index(&blob).expect("index");
    assert_eq!(entry.uid.as_deref(), Some("evt-1@example.com"));
    assert_eq!(entry.dav_name.as_deref(), Some("evt-1.ics"));
    assert!(entry.trashed);
    assert!(!entry.recurring);
    assert!(!entry.is_task);
    let mut task = timed_blob();
    task.insert("event_kind".into(), json!("task"));
    task.insert("dav_name".into(), json!("../x.ics"));
    let entry = index(&task).expect("index");
    assert!(entry.is_task);
    assert_eq!(entry.dav_name, None);
    let entry = index(&recurring_blob()).expect("index");
    assert!(entry.recurring);
    let entry = index(&override_blob()).expect("index");
    assert!(!entry.recurring);
    assert_eq!(entry.recurrence_id.as_deref(), Some("2026-03-09T08:00:00.000Z"));
    let mut broken = timed_blob();
    broken.remove("starts_at");
    assert_eq!(index(&broken).err(), Some(IcsError::ValidCalendarData));
}

#[test]
fn dav_names() {
    for good in ["a.ics", "evt-1@example.com.ics", "A_b+c~d.e.ics"] {
        assert!(valid_dav_name(good), "{good}");
    }
    let long_stem = "a".repeat(256);
    for bad in [
        "",
        ".ics",
        ".hidden.ics",
        "a.ICS",
        "a",
        "a b.ics",
        "a/b.ics",
        "../a.ics",
        "a%20.ics",
        "\u{e9}.ics",
        long_stem.as_str(),
    ] {
        assert!(!valid_dav_name(bad), "{bad}");
    }
    assert!(valid_dav_name(&format!("{}.ics", "a".repeat(255))));
    assert!(!valid_dav_name(&format!("{}.ics", "a".repeat(256))));
}

#[test]
fn caps_are_enforced() {
    let big = vec![b'a'; 524_289];
    assert_eq!(parse_resource(&big).err(), Some(IcsError::MaxResourceSize));
    let lines: String = (0..10_001).map(|i| format!("X-L:{i}\r\n")).collect();
    assert_eq!(parse_resource(event(&lines).as_bytes()).err(), Some(IcsError::MaxResourceSize));
    let attendees: String = (0..201)
        .map(|i| format!("ATTENDEE:mailto:p{i}@example.com\r\n"))
        .collect();
    assert_eq!(parse_resource(event(&attendees).as_bytes()).err(), Some(IcsError::MaxAttendees));
    let exdate_lines = |n: usize| -> String {
        let stamps: Vec<String> = (0..n)
            .map(|i| {
                let year = 2026 + i / 336;
                let month = 1 + (i % 336) / 28;
                let day = 1 + i % 28;
                format!("{year}{month:02}{day:02}T100000Z")
            })
            .collect();
        stamps
            .chunks(10)
            .map(|chunk| format!("EXDATE:{}\r\n", chunk.join(",")))
            .collect()
    };
    let within = format!("RRULE:FREQ=DAILY\r\n{}", exdate_lines(730));
    assert!(parse_resource(event(&within).as_bytes()).is_ok());
    let beyond = format!("RRULE:FREQ=DAILY\r\n{}", exdate_lines(731));
    assert_eq!(parse_resource(event(&beyond).as_bytes()).err(), Some(IcsError::MaxInstances));
    let alarms: String = (0..17)
        .map(|_| "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n")
        .collect();
    assert_eq!(parse_resource(event(&alarms).as_bytes()).err(), Some(IcsError::MaxResourceSize));
    let method = wrap("METHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:u\r\nDTSTART:20260301T100000Z\r\nEND:VEVENT\r\n");
    assert_eq!(parse_resource(method.as_bytes()).map(|r| r.components.len()), Ok(1));
    let todo = wrap("BEGIN:VTODO\r\nUID:t\r\nEND:VTODO\r\n");
    assert_eq!(parse_resource(todo.as_bytes()).err(), Some(IcsError::SupportedComponent));
    assert_eq!(parse_component(&todo).err(), Some(IcsError::SupportedComponent));
    let hourly = event("RRULE:FREQ=HOURLY\r\n");
    assert!(parse_resource(hourly.as_bytes()).is_err());
    let by_hour = event("RRULE:FREQ=DAILY;BYHOUR=9\r\n");
    assert!(parse_resource(by_hour.as_bytes()).is_err());
    let rdate_only = event("RDATE:20260305T100000Z\r\n");
    let merged = reimport(&rdate_only);
    assert_eq!(merged[0]["recurrence"]["count"], json!(1));
    assert_eq!(merged[0]["recurrence"]["extra_dates"], json!(["2026-03-05T10:00:00.000Z"]));
    let early = event("").replace("DTSTART:20260301T100000Z", "DTSTART:18000301T100000Z");
    assert!(parse_resource(early.as_bytes()).is_err());
    let two_uids = wrap(concat!(
        "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20260301T100000Z\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20260301T100000Z\r\nEND:VEVENT\r\n"
    ));
    assert_eq!(parse_resource(two_uids.as_bytes()).err(), Some(IcsError::ValidObjectResource));
    let mut many = timed_blob();
    let list: Vec<Value> = (0..300)
        .map(|i| json!({"email": format!("p{i}@example.com"), "response": "accepted"}))
        .collect();
    many.insert("attendees".into(), Value::Array(list));
    let flat = unfold(&render_one(&many));
    assert_eq!(flat.matches("\r\nATTENDEE").count(), 200);
}

#[test]
fn exception_lists_are_bounded_before_parsing() {
    let repeated = vec!["20260305T100000Z"; 12_000].join(",");
    let merged = reimport(&event(&format!("RRULE:FREQ=DAILY\r\nEXDATE:{repeated}\r\n")));
    assert_eq!(merged[0]["recurrence_exceptions"], json!(["2026-03-05T10:00:00.000Z"]));
    let zone = "BEGIN:VTIMEZONE\r\nTZID:Made/Up\r\nBEGIN:STANDARD\r\nDTSTART:16011104T020000\r\nRRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010311T020000\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n";
    let head = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z\r\n";
    let custom = wrap(&format!("{zone}{head}RRULE:FREQ=DAILY\r\nEXDATE;TZID=Made/Up:20260305T050000\r\nEND:VEVENT\r\n"));
    let merged = reimport(&custom);
    assert_eq!(merged[0]["recurrence_exceptions"], json!(["2026-03-05T10:00:00.000Z"]));
    let single = custom.replace("RRULE:FREQ=DAILY\r\n", "");
    assert!(parse_resource(single.as_bytes()).is_ok());
    let stamps: Vec<String> = (0..730)
        .map(|i| {
            let year = 2027 + i / 336;
            let month = 1 + (i % 336) / 28;
            let day = 1 + i % 28;
            format!("{year}{month:02}{day:02}T100000Z")
        })
        .collect();
    let lines: String = stamps.chunks(10).map(|c| format!("EXDATE:{}\r\n", c.join(","))).collect();
    let moved = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID:20260302T100000Z\r\nDTSTART:20260302T120000Z\r\nDTEND:20260302T130000Z\r\nEND:VEVENT\r\n";
    let full = wrap(&format!("{head}RRULE:FREQ=DAILY\r\n{lines}END:VEVENT\r\n{moved}"));
    let outcome = parse_resource(full.as_bytes())
        .and_then(|r| r.components.iter().map(|c| merge_component(None, c)).collect::<Result<Vec<_>, _>>());
    assert_eq!(outcome.err(), Some(IcsError::MaxInstances));
}

#[test]
fn time_range_single_events() {
    let blob = timed_blob();
    let start = 1_772_463_600_000;
    let end = 1_772_467_200_000;
    assert!(overlaps(&[&blob], Some(start), Some(end)));
    assert!(overlaps(&[&blob], None, None));
    assert!(overlaps(&[&blob], Some(start - 1), Some(start + 1)));
    assert!(!overlaps(&[&blob], Some(end), Some(end + 1000)));
    assert!(!overlaps(&[&blob], Some(start - 1000), Some(start)));
    assert!(overlaps(&[&blob], None, Some(start + 1)));
    assert!(!overlaps(&[&blob], Some(end), None));
    let mut point = timed_blob();
    point.insert("ends_at".into(), json!("2026-03-02T15:00:00.000Z"));
    assert!(overlaps(&[&point], Some(start), Some(start + 1)));
    assert!(!overlaps(&[&point], Some(start - 1000), Some(start)));
    let mut day = timed_blob();
    day.insert("is_all_day".into(), json!(true));
    day.insert("starts_at".into(), json!("2026-03-02T00:00:00.000Z"));
    day.insert("ends_at".into(), json!("2026-03-02T23:59:59.999Z"));
    let next_day = 1_772_496_000_000;
    assert!(overlaps(&[&day], Some(next_day - 1), Some(next_day)));
    assert!(!overlaps(&[&day], Some(next_day), Some(next_day + 1000)));
}

#[test]
fn time_range_recurring_series() {
    let master = recurring_blob();
    let moved = override_blob();
    let hour = 3_600_000;
    let monday_march_16 = 1_773_648_000_000;
    assert!(overlaps(&[&master], Some(monday_march_16), Some(monday_march_16 + hour)));
    let wednesday_march_4 = 1_772_611_200_000;
    assert!(!overlaps(&[&master], Some(wednesday_march_4), Some(wednesday_march_4 + hour)));
    let monday_march_9 = 1_773_043_200_000;
    assert!(!overlaps(&[&master, &moved], Some(monday_march_9), Some(monday_march_9 + hour)));
    assert!(overlaps(&[&master, &moved], Some(monday_march_9 + 2 * hour), Some(monday_march_9 + 3 * hour)));
    let next_year = 1_804_000_000_000;
    assert!(!overlaps(&[&master], Some(next_year), Some(next_year + hour)));
    let mut endless = recurring_blob();
    endless["recurrence"]["count"] = Value::Null;
    assert!(overlaps(&[&endless], Some(next_year), Some(next_year + 7 * 24 * hour)));
    let mut daily = recurring_blob();
    daily["recurrence"] = json!({"frequency": "daily", "interval": 1, "count": null, "until": null});
    daily.insert("recurrence_exceptions".into(), json!([]));
    assert!(overlaps(&[&daily], None, None));
}

#[test]
fn time_range_includes_series_with_period_dates() {
    let body = "BEGIN:VEVENT\r\nUID:p1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260302T100000Z\r\nDTEND:20260302T110000Z\r\nRDATE;VALUE=PERIOD:20260601T100000Z/20260601T110000Z\r\nEND:VEVENT\r\n";
    let resource = parse_resource(wrap(body).as_bytes()).expect("parse");
    let blob = merge_component(None, &resource.components[0]).expect("merge");
    let june_first = 1_780_308_000_000;
    assert!(overlaps(&[&blob], Some(june_first), Some(june_first + 3_600_000)));
    let plain = timed_blob();
    assert!(!overlaps(&[&plain], Some(june_first), Some(june_first + 3_600_000)));
}

#[test]
fn text_matching() {
    let blob = timed_blob();
    assert!(text_match(&[&blob], "SUMMARY", "TEAM", MatchMode::Contains, false));
    assert!(!text_match(&[&blob], "SUMMARY", "TEAM", MatchMode::Contains, true));
    assert!(text_match(&[&blob], "summary", "team, sync; notes", MatchMode::Equals, false));
    assert!(text_match(&[&blob], "LOCATION", "room", MatchMode::StartsWith, false));
    assert!(text_match(&[&blob], "DESCRIPTION", "TWO", MatchMode::EndsWith, false));
    assert!(text_match(&[&blob], "CATEGORIES", "home", MatchMode::Contains, false));
    assert!(text_match(&[&blob], "UID", "evt-1@example.com", MatchMode::Equals, false));
    assert!(!text_match(&[&blob], "X-OTHER", "a", MatchMode::Contains, false));
    assert!(text_match(&[&blob], "X-OTHER", "a", MatchMode::Contains, true));
}

#[test]
fn selection_filters_properties() {
    let text = render_one(&timed_blob());
    let selection = Selection {
        name: "VCALENDAR".into(),
        all_props: false,
        props: vec![SelectedProp { name: "VERSION".into(), novalue: false }],
        all_comps: false,
        comps: vec![Selection {
            name: "VEVENT".into(),
            all_props: false,
            props: vec![
                SelectedProp { name: "UID".into(), novalue: false },
                SelectedProp { name: "summary".into(), novalue: true },
            ],
            all_comps: false,
            comps: Vec::new(),
        }],
    };
    let out = select(&text, &selection).expect("select");
    assert_eq!(
        out.as_str(),
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:evt-1@example.com\r\nSUMMARY:\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let all = Selection {
        name: "VCALENDAR".into(),
        all_props: true,
        all_comps: true,
        ..Selection::default()
    };
    assert_eq!(select(&text, &all).expect("select").as_str(), text);
    let other = Selection { name: "VTODO".into(), ..Selection::default() };
    assert_eq!(select(&text, &other).expect("select").as_str(), "");
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn exercise(bytes: &[u8]) {
    let everything = Selection {
        name: "VCALENDAR".into(),
        all_props: true,
        all_comps: true,
        ..Selection::default()
    };
    if let Ok(resource) = parse_resource(bytes) {
        let mut merged = Vec::new();
        for component in &resource.components {
            if let Ok(blob) = merge_component(None, component) {
                let _ = index(&blob);
                merged.push(blob);
            }
        }
        let refs: Vec<&Map<String, Value>> = merged.iter().collect();
        let _ = overlaps(&refs, Some(1_700_000_000_000), Some(1_900_000_000_000));
        let _ = text_match(&refs, "SUMMARY", "a", MatchMode::Contains, false);
        if let Ok(out) = render_resource(&refs, None, &[]) {
            assert!(parse_resource(out.as_bytes()).is_ok());
            let _ = select(&out, &everything);
        }
    }
    let text = String::from_utf8_lossy(bytes);
    let _ = parse_component(&text);
    let _ = select(&text, &everything);
}

#[test]
fn multibyte_values_in_fixed_width_fields_are_rejected() {
    let rule = event("RRULE:FREQ=WEEKLY;BYDAY=a\u{e9}b\r\n");
    assert!(parse_resource(rule.as_bytes()).is_err());
    exercise(rule.as_bytes());
    let attendee = event("ATTENDEE:mailt\u{e9}ann@example.com\r\n");
    exercise(attendee.as_bytes());
    let zone = wrap(
        "BEGIN:VTIMEZONE\r\nTZID:Custom\r\nBEGIN:STANDARD\r\nDTSTART:16011104T020000\r\nRRULE:FREQ=YEARLY;BYDAY=1\u{e9}U;BYMONTH=11\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Custom:20260301T100000\r\nSUMMARY:x\r\nEND:VEVENT\r\n",
    );
    exercise(zone.as_bytes());
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let alphabet: &[u8] = b"BEGIN:VCALENDAREVTUIDSTRZ0123456789;=,\":\r\n \t\\-TZIDRRULEFREQ";
    for _ in 0..3_000 {
        let len = rng.below(400);
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                if rng.below(4) == 0 {
                    rng.next() as u8
                } else {
                    alphabet[rng.below(alphabet.len())]
                }
            })
            .collect();
        exercise(&bytes);
    }
}

#[test]
fn mutated_documents_never_panic() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let master = recurring_blob();
    let moved = override_blob();
    let seeds = [
        render_one(&timed_blob()).into_bytes(),
        render_resource(&[&master, &moved], None, &[])
            .expect("render")
            .as_bytes()
            .to_vec(),
        event("RRULE:FREQ=MONTHLY;BYDAY=-1FR;BYSETPOS=1\r\nEXDATE:20260401T100000Z\r\n").into_bytes(),
    ];
    let tokens: &[&[u8]] = &[
        b"\r\n",
        b"\r\n ",
        b";",
        b":",
        b"\"",
        b"BEGIN:VEVENT\r\n",
        b"END:VEVENT\r\n",
        b"TZID=Europe/Berlin",
        b"VALUE=DATE",
        b"99991231",
        b"RRULE:FREQ=YEARLY;COUNT=10000\r\n",
        b"\xff\xfe",
    ];
    for _ in 0..1_500 {
        let mut bytes = seeds[rng.below(seeds.len())].clone();
        for _ in 0..1 + rng.below(6) {
            let at = rng.below(bytes.len() + 1);
            match rng.below(3) {
                0 => {
                    let token = tokens[rng.below(tokens.len())];
                    bytes.splice(at..at, token.iter().copied());
                }
                1 => {
                    let end = (at + rng.below(20)).min(bytes.len());
                    bytes.drain(at..end);
                }
                _ => {
                    if at < bytes.len() {
                        bytes[at] = rng.next() as u8;
                    }
                }
            }
        }
        exercise(&bytes);
    }
}

#[test]
fn rendered_blobs_with_hostile_values_stay_valid() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let pieces = ["\r\n", ";", ",", ":", "\\", "\"", "\u{0}", "\u{7f}", "BEGIN:VEVENT", "\u{1f600}", "a", " "];
    for _ in 0..300 {
        let mut text = String::new();
        for _ in 0..rng.below(40) {
            text.push_str(pieces[rng.below(pieces.len())]);
        }
        let mut blob = timed_blob();
        blob.insert("title".into(), json!(text.clone()));
        blob.insert("location".into(), json!(text.clone()));
        blob.insert("tags".into(), json!([text.clone()]));
        blob.insert(
            "attendees".into(),
            json!([{"email": format!("x{text}@example.com"), "display_name": text.clone(), "response": "accepted"}]),
        );
        blob.insert("organizer_email".into(), json!(format!("o{text}@example.com")));
        if let Ok(out) = render_resource(&[&blob], None, &[]) {
            assert!(out.lines().all(|l| l.len() <= 76));
            parse_resource(out.as_bytes()).expect("rendered output parses");
        }
    }
}

#[test]
fn module_has_no_io_or_storage() {
    let sources = [
        include_str!("mod.rs"),
        include_str!("civil.rs"),
        include_str!("lexer.rs"),
        include_str!("limits.rs"),
        include_str!("mapping.rs"),
        include_str!("merge.rs"),
        include_str!("parse.rs"),
        include_str!("rrule.rs"),
        include_str!("select.rs"),
        include_str!("timerange.rs"),
        include_str!("tz.rs"),
        include_str!("windows_zones.rs"),
        include_str!("write.rs"),
    ];
    let banned = [
        ["std", "::fs"].concat(),
        ["temp", "file"].concat(),
        ["rusq", "lite"].concat(),
        ["tok", "io::"].concat(),
        ["trac", "ing::"].concat(),
        ["print", "ln!"].concat(),
        ["unsafe", " "].concat(),
    ];
    for source in sources {
        for word in &banned {
            assert!(!source.contains(word.as_str()), "{word}");
        }
    }
}

fn read_back(out: &str) -> Map<String, Value> {
    let resource = parse_resource(out.as_bytes()).expect("read back");
    let everything = Selection {
        name: "VCALENDAR".into(),
        all_props: true,
        all_comps: true,
        ..Selection::default()
    };
    assert!(select(out, &everything).is_ok());
    merge_component(None, &resource.components[0]).expect("merge")
}

#[test]
fn long_text_fields_read_back_whole() {
    let mut blob = timed_blob();
    blob.insert("title".into(), json!("t\u{e9}".repeat(1_000)));
    blob.insert("description".into(), json!("d\u{e9},;\\n".repeat(5_000)));
    blob.insert("location".into(), json!("l\u{1F600}".repeat(2_000)));
    let out = render_resource(&[&blob], None, &[]).expect("render");
    let merged = read_back(&out);
    assert_eq!(merged.get("title"), blob.get("title"));
    assert_eq!(merged.get("description"), blob.get("description"));
    assert_eq!(merged.get("location"), blob.get("location"));
}

#[test]
fn text_beyond_the_read_caps_is_clamped_on_render() {
    let mut blob = timed_blob();
    blob.insert("title".into(), json!("a".repeat(limits::MAX_TITLE_UNITS + 7)));
    blob.insert("description".into(), json!(",".repeat(limits::MAX_DESCRIPTION_UNITS * 2)));
    blob.insert("location".into(), json!(format!("a{}", "\u{1F600}".repeat(limits::MAX_LOCATION_UNITS))));
    let out = render_resource(&[&blob], None, &[]).expect("render");
    let merged = read_back(&out);
    let units = |key: &str| merged.get(key).and_then(Value::as_str).map(|s| s.encode_utf16().count());
    assert_eq!(units("title"), Some(limits::MAX_TITLE_UNITS));
    assert_eq!(units("description"), Some(limits::MAX_DESCRIPTION_UNITS));
    assert_eq!(units("location"), Some(limits::MAX_LOCATION_UNITS - 1));
    assert!(out.lines().all(|l| l.len() <= 76));
}

#[test]
fn long_attendee_names_are_clamped_on_render() {
    for name in ["\u{e9}".repeat(9000), format!(";X-LONG={}", "q".repeat(2000)), "\u{1F600}".repeat(600)] {
        let mut blob = timed_blob();
        blob.insert(
            "attendees".into(),
            json!([{"email": "ann@example.com", "display_name": name, "response": "accepted"}]),
        );
        let out = render_resource(&[&blob], None, &[]).expect("render");
        let merged = read_back(&out);
        let attendees = merged.get("attendees").and_then(Value::as_array).expect("attendees");
        assert_eq!(attendees.len(), 1);
        let read = attendees[0].get("display_name").and_then(Value::as_str).expect("name");
        assert!(!read.is_empty());
        assert!(read.encode_utf16().count() <= limits::MAX_DISPLAY_NAME_UNITS, "{}", read.len());
        assert!(name.starts_with(read), "{read}");
    }
}

#[test]
fn many_long_members_shrink_text_until_the_resource_reads_back() {
    let mut master = recurring_blob();
    let mut members = vec![];
    for day in 0..12 {
        let mut o = override_blob();
        o.insert("recurrence_id".into(), json!(civil::format_iso(1_772_870_400_000 + day * limits::DAY_MS)));
        o.insert("starts_at".into(), json!(civil::format_iso(1_772_877_600_000 + day * limits::DAY_MS)));
        o.insert("ends_at".into(), json!(civil::format_iso(1_772_879_400_000 + day * limits::DAY_MS)));
        members.push(o);
    }
    let long = |blob: &mut Map<String, Value>| {
        blob.insert("title".into(), json!("a".repeat(70_000)));
        blob.insert("description".into(), json!("\u{e9},".repeat(40_000)));
        blob.insert("location".into(), json!("\u{1F600}".repeat(40_000)));
    };
    long(&mut master);
    members.iter_mut().for_each(long);
    let refs: Vec<&Map<String, Value>> = std::iter::once(&master).chain(members.iter()).collect();
    let out = render_resource(&refs, None, &[]).expect("render");
    assert!(out.len() <= limits::MAX_BODY_BYTES, "{}", out.len());
    let resource = parse_resource(out.as_bytes()).expect("read back");
    assert_eq!(resource.components.len(), 13);
    let everything = Selection {
        name: "VCALENDAR".into(),
        all_props: true,
        all_comps: true,
        ..Selection::default()
    };
    assert!(select(&out, &everything).is_ok());
    for component in &resource.components {
        let merged = merge_component(None, component).expect("merge");
        let title = merged.get("title").and_then(Value::as_str).unwrap_or("");
        assert!(!title.is_empty() && title.chars().all(|c| c == 'a'), "{}", title.len());
        assert!(title.len() < limits::MAX_TITLE_UNITS);
    }
    let single = render_resource(&[&master], None, &[]).expect("render one");
    let merged = read_back(&single);
    let units = |key: &str| merged.get(key).and_then(Value::as_str).map(|s| s.encode_utf16().count());
    assert_eq!(units("title"), Some(limits::MAX_TITLE_UNITS));
}

#[test]
fn a_resource_that_cannot_fit_is_refused_rather_than_served() {
    let mut master = recurring_blob();
    let mut members = vec![];
    let attendees: Vec<Value> = (0..limits::MAX_ATTENDEES)
        .map(|i| json!({"email": format!("{}{i}@example.com", "p".repeat(200)), "display_name": "n".repeat(120), "response": "accepted"}))
        .collect();
    for day in 0..40 {
        let mut o = override_blob();
        o.insert("recurrence_id".into(), json!(civil::format_iso(1_772_870_400_000 + day * limits::DAY_MS)));
        o.insert("starts_at".into(), json!(civil::format_iso(1_772_877_600_000 + day * limits::DAY_MS)));
        o.insert("ends_at".into(), json!(civil::format_iso(1_772_879_400_000 + day * limits::DAY_MS)));
        o.insert("attendees".into(), Value::Array(attendees.clone()));
        members.push(o);
    }
    master.insert("attendees".into(), Value::Array(attendees));
    let refs: Vec<&Map<String, Value>> = std::iter::once(&master).chain(members.iter()).collect();
    assert_eq!(render_resource(&refs, None, &[]).err(), Some(IcsError::MaxResourceSize));
}

#[test]
fn every_written_exdate_reads_back() {
    let mut blob = timed_blob();
    blob.insert("recurrence".into(), json!({"frequency": "daily", "interval": 1}));
    let days: Vec<Value> = (0..limits::MAX_BLOB_EXDATES as i64 + 40)
        .map(|d| json!(civil::format_iso(1_772_463_600_000 + d * limits::DAY_MS)))
        .collect();
    blob.insert("recurrence_exceptions".into(), Value::Array(days));
    let out = render_resource(&[&blob], None, &[]).expect("render");
    let merged = read_back(&out);
    let kept = merged.get("recurrence_exceptions").and_then(Value::as_array).map(Vec::len);
    assert_eq!(kept, Some(limits::MAX_BLOB_EXDATES));
}

#[test]
fn rendered_spans_and_dates_stay_readable() {
    let hosts = [None, Some(chrono_tz::Pacific::Kiritimati), Some(chrono_tz::Pacific::Pago_Pago), Some(chrono_tz::America::New_York)];
    let starts = ["2026-03-09T00:00:00.000Z", "2026-03-02T15:00:00.000Z", "1900-01-01T00:00:00.000Z", "1900-01-02T12:00:00.000Z", "2200-12-29T12:00:00.000Z", "2200-12-31T23:59:59.999Z"];
    let ends = ["2026-03-09T00:00:00.000Z", "2028-06-01T00:00:00.000Z", "2200-12-31T23:59:59.999Z"];
    let mut rendered = 0;
    for host in hosts {
        set_test_host(host);
        for all_day in [false, true] {
            for start in starts {
                for end in ends {
                    for recurring in [false, true] {
                        let mut blob = timed_blob();
                        blob.insert("is_all_day".into(), json!(all_day));
                        blob.insert("starts_at".into(), json!(start));
                        blob.insert("ends_at".into(), json!(end));
                        blob.insert("recurrence_exceptions".into(), json!([start, end, "1899-12-31T00:00:00.000Z"]));
                        if recurring {
                            blob.insert("recurrence".into(), json!({"frequency": "yearly", "interval": 1, "until": "2300-01-01T00:00:00.000Z", "time_zone": "Pacific/Kiritimati"}));
                        }
                        let Ok(out) = render_resource(&[&blob], None, &[]) else { continue };
                        rendered += 1;
                        let back = parse_resource(out.as_bytes());
                        assert!(back.is_ok(), "{host:?} {all_day} {start} {end} {recurring}: {:?}", back.err());
                        let merged = read_back(&out);
                        let span = |key: &str| merged.get(key).and_then(Value::as_str).and_then(rrule::iso_to_ms);
                        let (Some(s), Some(e)) = (span("starts_at"), span("ends_at")) else { panic!("times") };
                        assert!(e - s <= limits::MAX_OCCURRENCE_SPAN_MS);
                    }
                }
            }
        }
    }
    set_test_host(None);
    assert!(rendered >= 64, "{rendered}");
}

#[test]
fn merge_keeps_stored_exception_text() {
    let mut master = recurring_blob();
    let stored = json!(["2026-03-09T08:00:00Z", "2026-03-04T08:00:00.000Z"]);
    master.insert("recurrence_exceptions".into(), stored.clone());
    let text = render_resource(&[&master], None, &[]).expect("render").to_string();
    let resource = parse_resource(text.as_bytes()).expect("parse");
    let merged = merge_component(Some(&master), &resource.components[0]).expect("merge");
    assert_eq!(merged["recurrence_exceptions"], stored);

    let added = text.replace("RRULE:", "EXDATE:20260311T080000Z\r\nRRULE:");
    let resource = parse_resource(added.as_bytes()).expect("parse");
    let merged = merge_component(Some(&master), &resource.components[0]).expect("merge");
    assert_eq!(
        merged["recurrence_exceptions"],
        json!(["2026-03-04T08:00:00.000Z", "2026-03-09T08:00:00Z", "2026-03-11T08:00:00.000Z"])
    );

    let mut flat = text.clone();
    for line in text.split("\r\n").filter(|l| l.starts_with("EXDATE")) {
        flat = flat.replace(&format!("{line}\r\n"), "");
    }
    let resource = parse_resource(flat.as_bytes()).expect("parse");
    let merged = merge_component(Some(&master), &resource.components[0]).expect("merge");
    assert_eq!(merged["recurrence_exceptions"], json!([]));
}

#[test]
fn merge_keeps_stored_all_day_exception_text() {
    set_test_host(Some(chrono_tz::America::New_York));
    let mut master = recurring_blob();
    master.insert("is_all_day".into(), json!(true));
    master.insert("starts_at".into(), json!("2026-03-02T05:00:00.000Z"));
    master.insert("ends_at".into(), json!("2026-03-03T04:59:59.999Z"));
    master.insert("recurrence".into(), json!({"frequency": "daily", "interval": 1}));
    let stored = json!(["2026-03-04T17:00:00.000Z"]);
    master.insert("recurrence_exceptions".into(), stored.clone());
    let text = render_resource(&[&master], None, &[]).map(|t| t.to_string());
    let merged = text
        .as_ref()
        .ok()
        .and_then(|t| parse_resource(t.as_bytes()).ok())
        .and_then(|r| merge_component(Some(&master), &r.components[0]).ok());
    set_test_host(None);
    assert!(text.is_ok());
    assert_eq!(merged.map(|m| m["recurrence_exceptions"].clone()), Some(stored));
}

#[test]
fn blob_zones_render_as_tzid() {
    let mut blob = timed_blob();
    blob.insert("start_time_zone".into(), json!("America/New_York"));
    blob.insert("end_time_zone".into(), json!("Europe/Berlin"));
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("DTSTART;TZID=America/New_York:20260302T100000\r\n"), "{flat}");
    assert!(flat.contains("DTEND;TZID=Europe/Berlin:20260302T170000\r\n"), "{flat}");
    assert!(flat.contains("TZID:America/New_York\r\n"));
    assert!(flat.contains("TZID:Europe/Berlin\r\n"));
    let back = reimport(&render_one(&blob));
    assert_eq!(back[0]["start_time_zone"], json!("America/New_York"));
    assert_eq!(back[0]["end_time_zone"], json!("Europe/Berlin"));
    assert_eq!(back[0]["starts_at"], blob["starts_at"]);
    assert_eq!(back[0]["ends_at"], blob["ends_at"]);
}

#[test]
fn invalid_or_utc_blob_zones_render_as_utc() {
    for zone in ["UTC", "Not/AZone", ""] {
        let mut blob = timed_blob();
        blob.insert("start_time_zone".into(), json!(zone));
        let flat = unfold(&render_one(&blob));
        assert!(flat.contains("DTSTART:20260302T150000Z\r\n"), "{zone}: {flat}");
    }
}

#[test]
fn client_zone_changes_update_the_blob() {
    let text = event("").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART;TZID=Asia/Tokyo:20260301T190000\r\nDTEND;TZID=Asia/Tokyo:20260301T200000",
    );
    let resource = parse_resource(text.as_bytes()).expect("parse");
    let mut existing = timed_blob();
    existing.insert("start_time_zone".into(), json!("America/New_York"));
    existing.insert("end_time_zone".into(), json!("America/New_York"));
    let merged = merge_component(Some(&existing), &resource.components[0]).expect("merge");
    assert_eq!(merged["start_time_zone"], json!("Asia/Tokyo"));
    assert_eq!(merged["end_time_zone"], json!("Asia/Tokyo"));
    assert_eq!(merged["starts_at"], json!("2026-03-01T10:00:00.000Z"));
    let utc = parse_resource(event("").as_bytes()).expect("parse");
    let cleared = merge_component(Some(&existing), &utc.components[0]).expect("merge");
    assert!(cleared.get("start_time_zone").is_none());
    assert!(cleared.get("end_time_zone").is_none());
}

#[test]
fn all_day_events_carry_no_zone() {
    let text = event("").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART;VALUE=DATE:20260301\r\nDTEND;VALUE=DATE:20260302",
    );
    let mut existing = timed_blob();
    existing.insert("start_time_zone".into(), json!("America/New_York"));
    let resource = parse_resource(text.as_bytes()).expect("parse");
    let merged = merge_component(Some(&existing), &resource.components[0]).expect("merge");
    assert_eq!(merged["is_all_day"], json!(true));
    assert!(merged.get("start_time_zone").is_none());
    let mut blob = merged.clone();
    blob.insert("start_time_zone".into(), json!("America/New_York"));
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("DTSTART;VALUE=DATE:20260301\r\n"), "{flat}");
}

#[test]
fn floating_times_take_the_host_zone() {
    set_test_host(Some(chrono_tz::Europe::Paris));
    let text = event("RRULE:FREQ=DAILY;COUNT=3\r\n").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART:20260301T100000\r\nDTEND:20260301T110000",
    );
    let back = reimport(&text);
    set_test_host(None);
    assert_eq!(back[0]["starts_at"], json!("2026-03-01T09:00:00.000Z"));
    assert_eq!(back[0]["start_time_zone"], json!("Europe/Paris"));
    assert_eq!(back[0]["recurrence"]["time_zone"], json!("Europe/Paris"));
}

#[test]
fn utc_rule_zone_wins_over_start_zone() {
    let mut blob = recurring_blob();
    blob["recurrence"]["time_zone"] = json!("UTC");
    blob.insert("start_time_zone".into(), json!("America/New_York"));
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("DTSTART:20260302T080000Z\r\n"), "{flat}");
    assert!(flat.contains("DTEND:20260302T083000Z\r\n"), "{flat}");
    assert!(!flat.contains("TZID=America/New_York"), "{flat}");
}

fn override_section(text: &str) -> String {
    let flat = unfold(text);
    let at = flat.find("RECURRENCE-ID").expect("override");
    let begin = flat[..at].rfind("BEGIN:VEVENT").expect("begin");
    let end = at + flat[at..].find("END:VEVENT").expect("end");
    flat[begin..end].to_string()
}

#[test]
fn overrides_use_their_own_start_zone() {
    let master = recurring_blob();
    let mut moved = override_blob();
    moved.insert("start_time_zone".into(), json!("America/New_York"));
    moved.insert("end_time_zone".into(), json!("America/New_York"));
    let text = render_resource(&[&master, &moved], None, &[]).expect("render").to_string();
    let own = override_section(&text);
    assert!(own.contains("DTSTART;TZID=America/New_York:20260309T060000\r\n"), "{own}");
    assert!(own.contains("DTEND;TZID=America/New_York:20260309T063000\r\n"), "{own}");
    let plain = override_blob();
    let text = render_resource(&[&master, &plain], None, &[]).expect("render").to_string();
    let inherited = override_section(&text);
    assert!(inherited.contains("DTSTART;TZID=Europe/Berlin:20260309T110000\r\n"), "{inherited}");
    assert!(inherited.contains("DTEND;TZID=Europe/Berlin:20260309T113000\r\n"), "{inherited}");
}

#[test]
fn end_zone_does_not_borrow_the_start_zone() {
    let mut blob = timed_blob();
    blob.insert("start_time_zone".into(), json!("America/New_York"));
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("DTSTART;TZID=America/New_York:20260302T100000\r\n"), "{flat}");
    assert!(flat.contains("DTEND:20260302T160000Z\r\n"), "{flat}");
    let mut series = recurring_blob();
    series.insert("end_time_zone".into(), json!("UTC"));
    let flat = unfold(&render_one(&series));
    assert!(flat.contains("DTSTART;TZID=Europe/Berlin:20260302T090000\r\n"), "{flat}");
    assert!(flat.contains("DTEND:20260302T083000Z\r\n"), "{flat}");
    let flat = unfold(&render_one(&recurring_blob()));
    assert!(flat.contains("DTEND;TZID=Europe/Berlin:20260302T093000\r\n"), "{flat}");
}

#[test]
fn repeated_hour_times_keep_their_instant() {
    let mut blob = timed_blob();
    blob.insert("starts_at".into(), json!("2026-11-01T05:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-11-01T06:30:00.000Z"));
    blob.insert("start_time_zone".into(), json!("America/New_York"));
    blob.insert("end_time_zone".into(), json!("America/New_York"));
    let text = render_one(&blob);
    let flat = unfold(&text);
    assert!(flat.contains("DTSTART;TZID=America/New_York:20261101T010000\r\n"), "{flat}");
    assert!(flat.contains("DTEND:20261101T063000Z\r\n"), "{flat}");
    let back = reimport(&text);
    assert_eq!(back[0]["starts_at"], blob["starts_at"]);
    assert_eq!(back[0]["ends_at"], blob["ends_at"]);
}

#[test]
fn repeated_hour_series_keep_their_duration() {
    let mut blob = recurring_blob();
    blob.insert("starts_at".into(), json!("2026-11-01T06:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-11-01T06:30:00.000Z"));
    blob["recurrence"]["time_zone"] = json!("America/New_York");
    let text = render_one(&blob);
    let flat = unfold(&text);
    assert!(flat.contains("DTSTART;TZID=America/New_York:20261101T010000\r\n"), "{flat}");
    assert!(flat.contains("DTEND;TZID=America/New_York:20261101T013000\r\n"), "{flat}");
}

#[test]
fn unchanged_utc_times_keep_the_stored_zone() {
    let mut existing = timed_blob();
    existing.insert("start_time_zone".into(), json!("America/New_York"));
    existing.insert("end_time_zone".into(), json!("America/New_York"));
    let text = event("").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART:20260302T150000Z\r\nDTEND:20260302T170000Z",
    );
    let resource = parse_resource(text.as_bytes()).expect("parse");
    let merged = merge_component(Some(&existing), &resource.components[0]).expect("merge");
    assert_eq!(merged["start_time_zone"], json!("America/New_York"));
    assert!(merged.get("end_time_zone").is_none());
}

#[test]
fn repeated_hours_east_of_utc_take_the_first_instant() {
    let mut blob = timed_blob();
    blob.insert("starts_at".into(), json!("2026-10-25T00:30:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-10-25T01:30:00.000Z"));
    blob.insert("start_time_zone".into(), json!("Europe/Berlin"));
    blob.insert("end_time_zone".into(), json!("Europe/Berlin"));
    let text = render_one(&blob);
    let flat = unfold(&text);
    assert!(flat.contains("DTSTART;TZID=Europe/Berlin:20261025T023000\r\n"), "{flat}");
    assert!(flat.contains("DTEND:20261025T013000Z\r\n"), "{flat}");
    let back = reimport(&text);
    assert_eq!(back[0]["starts_at"], blob["starts_at"]);
    assert_eq!(back[0]["ends_at"], blob["ends_at"]);
    let put = event("").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART;TZID=Europe/Berlin:20261025T023000\r\nDTEND;TZID=Europe/Berlin:20261025T040000",
    );
    assert_ne!(put, event(""));
    let resource = parse_resource(put.as_bytes()).expect("parse");
    let merged = merge_component(None, &resource.components[0]).expect("merge");
    assert_eq!(merged["starts_at"], json!("2026-10-25T00:30:00.000Z"));
    assert_eq!(merged["ends_at"], json!("2026-10-25T03:00:00.000Z"));
}

#[test]
fn unused_zones_are_not_declared() {
    let mut blob = timed_blob();
    blob.insert("starts_at".into(), json!("2026-11-01T06:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-11-01T06:30:00.000Z"));
    blob.insert("start_time_zone".into(), json!("America/New_York"));
    blob.insert("end_time_zone".into(), json!("America/New_York"));
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("DTSTART:20261101T060000Z\r\n"), "{flat}");
    assert!(!flat.contains("BEGIN:VTIMEZONE"), "{flat}");
}

#[test]
fn repeated_hour_extra_dates_render_as_utc() {
    let mut blob = recurring_blob();
    blob["recurrence"]["time_zone"] = json!("America/New_York");
    blob["recurrence"]["extra_dates"] = json!(["2026-11-01T06:30:00.000Z"]);
    let text = render_one(&blob);
    let flat = unfold(&text);
    assert!(flat.contains("RDATE:20261101T063000Z\r\n"), "{flat}");
}

#[test]
fn date_only_until_uses_the_event_zone() {
    set_test_host(Some(chrono_tz::Europe::Berlin));
    let text = event("RRULE:FREQ=DAILY;UNTIL=20260110\r\n").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART;TZID=America/Los_Angeles:20260105T180000\r\nDTEND;TZID=America/Los_Angeles:20260105T190000",
    );
    let back = reimport(&text);
    let last_seen = overlaps(&[&back[0]], Some(1_768_095_000_000), Some(1_768_098_600_000));
    set_test_host(None);
    assert_eq!(back[0]["recurrence"]["until"], json!("2026-01-11T07:59:59.999Z"));
    assert!(last_seen);
}

#[test]
fn all_day_series_expand_in_the_local_zone() {
    set_test_host(Some(chrono_tz::Europe::Berlin));
    let mut master = recurring_blob();
    master.insert("is_all_day".into(), json!(true));
    master.insert("starts_at".into(), json!("2026-01-04T23:00:00.000Z"));
    master.insert("ends_at".into(), json!("2026-01-05T22:59:59.999Z"));
    master.insert(
        "recurrence".into(),
        json!({"frequency": "weekly", "interval": 1, "time_zone": "America/Los_Angeles"}),
    );
    let mut moved = master.clone();
    moved.remove("recurrence");
    moved.insert("recurrence_id".into(), json!("2026-01-11T23:00:00.000Z"));
    moved.insert("starts_at".into(), json!("2026-01-19T23:00:00.000Z"));
    moved.insert("ends_at".into(), json!("2026-01-20T22:59:59.999Z"));
    let alone = overlaps(&[&master], Some(1_768_172_400_000), Some(1_768_176_000_000));
    let replaced = overlaps(&[&master, &moved], Some(1_768_172_400_000), Some(1_768_176_000_000));
    set_test_host(None);
    assert!(alone);
    assert!(!replaced);
}

#[test]
fn a_one_day_event_stays_one_day_when_the_next_midnight_is_skipped() {
    set_test_host(Some(chrono_tz::America::Santiago));
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:day@test\r\nDTSTAMP:20260901T000000Z\r\nDTSTART;VALUE=DATE:20260905\r\nDTEND;VALUE=DATE:20260906\r\nSUMMARY:Day\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let back = reimport(text);
    set_test_host(None);
    assert_eq!(back[0]["starts_at"], json!("2026-09-05T04:00:00.000Z"));
    assert_eq!(back[0]["ends_at"], json!("2026-09-06T03:59:59.999Z"));
}

#[test]
fn all_day_instances_cover_a_long_day() {
    set_test_host(Some(chrono_tz::America::New_York));
    let mut master = recurring_blob();
    master.insert("is_all_day".into(), json!(true));
    master.insert("starts_at".into(), json!("2026-10-25T04:00:00.000Z"));
    master.insert("ends_at".into(), json!("2026-10-26T03:59:59.999Z"));
    master.insert("recurrence".into(), json!({"frequency": "weekly", "interval": 1}));
    let hit = overlaps(&[&master], Some(1_793_593_800_000), Some(1_793_595_000_000));
    set_test_host(None);
    assert!(hit);
}

#[test]
fn acknowledged_alarms_keep_their_reminder() {
    let text = event(
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Reminder\r\nX-WR-ALARMUID:5D3C\r\nX-APPLE-DEFAULT-ALARM:FALSE\r\nACKNOWLEDGED:20261201T100000Z\r\nEND:VALARM\r\n",
    );
    let back = reimport(&text);
    assert_eq!(back[0]["reminder_minutes"], json!(15));
    let flat = unfold(&render_one(&back[0]));
    assert_eq!(flat.matches("BEGIN:VALARM").count(), 1, "{flat}");
    assert!(flat.contains("X-WR-ALARMUID:5D3C\r\n"), "{flat}");
    assert!(flat.contains("ACKNOWLEDGED:20261201T100000Z\r\n"), "{flat}");
    assert!(flat.contains("DESCRIPTION:Reminder\r\n"), "{flat}");
}

#[test]
fn changed_reminders_replace_the_stored_alarm() {
    let text = event(
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Reminder\r\nX-WR-ALARMUID:5D3C\r\nEND:VALARM\r\n",
    );
    let mut back = reimport(&text);
    back[0].insert("reminder_minutes".into(), json!(45));
    let flat = unfold(&render_one(&back[0]));
    assert_eq!(flat.matches("BEGIN:VALARM").count(), 1, "{flat}");
    assert!(flat.contains("TRIGGER:-PT45M\r\n"), "{flat}");
    assert!(!flat.contains("X-WR-ALARMUID"), "{flat}");
    assert!(!flat.contains("TRIGGER:-PT15M"), "{flat}");
}

#[test]
fn audio_alarms_become_the_reminder() {
    let text = event("BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT5M\r\nX-SOUND:Chime\r\nEND:VALARM\r\n");
    let back = reimport(&text);
    assert_eq!(back[0]["reminder_minutes"], json!(5));
    let flat = unfold(&render_one(&back[0]));
    assert_eq!(flat.matches("BEGIN:VALARM").count(), 1, "{flat}");
    assert!(
        flat.contains("BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT5M\r\nX-SOUND:Chime\r\nEND:VALARM\r\n"),
        "{flat}"
    );
}

#[test]
fn conference_lines_keep_their_params() {
    let text = event(
        "CONFERENCE;VALUE=URI;FEATURE=VIDEO;LABEL=Join:https://meet.example.com/x\r\nURL:https://meet.example.com/x\r\n",
    );
    let mut back = reimport(&text);
    assert_eq!(back[0]["conference_url"], json!("https://meet.example.com/x"));
    let flat = unfold(&render_one(&back[0]));
    assert!(
        flat.contains("CONFERENCE;VALUE=URI;FEATURE=VIDEO;LABEL=Join:https://meet.example.com/x\r\n"),
        "{flat}"
    );
    assert!(!flat.contains("\r\nURL:"), "{flat}");
    assert_eq!(flat.matches("CONFERENCE").count(), 1, "{flat}");
    back[0].insert("conference_url".into(), json!("https://meet.example.com/y"));
    let changed = unfold(&render_one(&back[0]));
    assert!(changed.contains("CONFERENCE;VALUE=URI:https://meet.example.com/y\r\n"), "{changed}");
    assert!(!changed.contains("meet.example.com/x"), "{changed}");
    assert!(!changed.contains("\r\nURL:"), "{changed}");
}

#[test]
fn url_conference_links_render_one_url() {
    let back = reimport(&event("URL:https://meet.example.com/x\r\n"));
    assert_eq!(back[0]["conference_url"], json!("https://meet.example.com/x"));
    let flat = unfold(&render_one(&back[0]));
    assert_eq!(flat.matches("\r\nURL:").count(), 1, "{flat}");
    assert!(flat.contains("\r\nURL:https://meet.example.com/x\r\n"), "{flat}");
    assert!(!flat.contains("CONFERENCE"), "{flat}");
}

#[test]
fn other_urls_stay_beside_the_conference_link() {
    let text = event("CONFERENCE;VALUE=URI:https://meet.example.com/x\r\nURL:https://example.com/page\r\n");
    let back = reimport(&text);
    assert_eq!(back[0]["conference_url"], json!("https://meet.example.com/x"));
    let flat = unfold(&render_one(&back[0]));
    assert!(flat.contains("CONFERENCE;VALUE=URI:https://meet.example.com/x\r\n"), "{flat}");
    assert!(flat.contains("\r\nURL:https://example.com/page\r\n"), "{flat}");
    assert_eq!(flat.matches("\r\nURL:").count(), 1, "{flat}");
    let two_urls = event("URL:https://meet.example.com/x\r\nURL:https://example.com/page\r\n");
    let flat = unfold(&render_one(&reimport(&two_urls)[0]));
    assert_eq!(flat.matches("\r\nURL:").count(), 1, "{flat}");
    assert!(flat.contains("\r\nURL:https://example.com/page\r\n"), "{flat}");
    assert!(flat.contains("CONFERENCE;VALUE=URI:https://meet.example.com/x\r\n"), "{flat}");
}

fn browser_all_day(starts_at: &str, ends_at: &str, zone: &str) -> Map<String, Value> {
    let mut blob = timed_blob();
    blob.insert("is_all_day".into(), json!(true));
    blob.insert("starts_at".into(), json!(starts_at));
    blob.insert("ends_at".into(), json!(ends_at));
    blob.insert("start_time_zone".into(), json!(zone));
    blob.insert("end_time_zone".into(), json!(zone));
    blob
}

#[test]
fn all_day_new_york_browser_on_a_berlin_host() {
    set_test_host(Some(chrono_tz::Europe::Berlin));
    let blob = browser_all_day("2026-05-01T04:00:00.000Z", "2026-05-02T03:59:59.999Z", "America/New_York");
    let flat = unfold(&render_one(&blob));
    let back = reimport(&flat);
    set_test_host(None);
    assert!(flat.contains("DTSTART;VALUE=DATE:20260501\r\n"), "{flat}");
    assert!(flat.contains("DTEND;VALUE=DATE:20260502\r\n"), "{flat}");
    assert_eq!(back[0]["starts_at"], json!("2026-04-30T22:00:00.000Z"));
}

#[test]
fn all_day_berlin_browser_on_a_new_york_host() {
    set_test_host(Some(chrono_tz::America::New_York));
    let blob = browser_all_day("2026-04-30T22:00:00.000Z", "2026-05-01T21:59:59.999Z", "Europe/Berlin");
    let flat = unfold(&render_one(&blob));
    let back = reimport(&flat);
    set_test_host(None);
    assert!(flat.contains("DTSTART;VALUE=DATE:20260501\r\n"), "{flat}");
    assert!(flat.contains("DTEND;VALUE=DATE:20260502\r\n"), "{flat}");
    assert_eq!(back[0]["starts_at"], json!("2026-05-01T04:00:00.000Z"));
}

#[test]
fn multi_day_all_day_events_keep_their_length() {
    set_test_host(Some(chrono_tz::America::New_York));
    let blob = browser_all_day("2026-04-30T22:00:00.000Z", "2026-05-03T21:59:59.999Z", "Europe/Berlin");
    let flat = unfold(&render_one(&blob));
    set_test_host(None);
    assert!(flat.contains("DTSTART;VALUE=DATE:20260501\r\n"), "{flat}");
    assert!(flat.contains("DTEND;VALUE=DATE:20260504\r\n"), "{flat}");
}

#[test]
fn all_day_dates_without_a_zone_fall_back_to_the_utc_date() {
    set_test_host(Some(chrono_tz::America::New_York));
    let mut blob = timed_blob();
    blob.insert("is_all_day".into(), json!(true));
    blob.insert("starts_at".into(), json!("2026-04-30T15:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-05-01T14:59:59.999Z"));
    let flat = unfold(&render_one(&blob));
    set_test_host(None);
    assert!(flat.contains("DTSTART;VALUE=DATE:20260501\r\n"), "{flat}");
    assert!(flat.contains("DTEND;VALUE=DATE:20260502\r\n"), "{flat}");
}

#[test]
fn recurring_all_day_series_use_the_browser_dates() {
    set_test_host(Some(chrono_tz::America::New_York));
    let mut master = browser_all_day("2026-04-30T22:00:00.000Z", "2026-05-01T21:59:59.999Z", "Europe/Berlin");
    master.insert(
        "recurrence".into(),
        json!({"frequency": "weekly", "interval": 1, "count": 4, "until": null, "time_zone": "Europe/Berlin"}),
    );
    master.insert("recurrence_exceptions".into(), json!(["2026-05-07T22:00:00.000Z"]));
    let mut moved = master.clone();
    moved.insert("recurrence".into(), Value::Null);
    moved.insert("recurrence_exceptions".into(), json!([]));
    moved.insert("recurrence_id".into(), json!("2026-05-14T22:00:00.000Z"));
    moved.insert("starts_at".into(), json!("2026-05-15T22:00:00.000Z"));
    moved.insert("ends_at".into(), json!("2026-05-16T21:59:59.999Z"));
    moved.insert("title".into(), json!("moved"));
    let text = render_resource(&[&master, &moved], None, &[]).map(|t| t.to_string());
    set_test_host(None);
    let flat = unfold(&text.expect("render"));
    assert!(flat.contains("DTSTART;VALUE=DATE:20260501\r\n"), "{flat}");
    assert!(flat.contains("DTEND;VALUE=DATE:20260502\r\n"), "{flat}");
    assert!(flat.contains("COUNT=4"), "{flat}");
    assert!(flat.contains("EXDATE;VALUE=DATE:20260508\r\n"), "{flat}");
    assert!(flat.contains("RECURRENCE-ID;VALUE=DATE:20260515\r\n"), "{flat}");
    assert!(flat.contains("DTSTART;VALUE=DATE:20260516\r\n"), "{flat}");
    assert!(flat.contains("DTEND;VALUE=DATE:20260517\r\n"), "{flat}");
}

#[test]
fn starts_outside_the_rule_round_trip() {
    let mut blob = recurring_blob();
    blob.insert("starts_at".into(), json!("2026-03-03T08:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-03-03T08:30:00.000Z"));
    blob.insert(
        "recurrence".into(),
        json!({"frequency": "weekly", "interval": 1, "by_weekday": [1], "count": 3, "until": null, "time_zone": "Europe/Berlin"}),
    );
    blob.insert("recurrence_exceptions".into(), json!([]));
    let flat = unfold(&render_one(&blob));
    assert!(flat.contains("COUNT=4"), "{flat}");
    assert!(flat.contains("EXDATE;TZID=Europe/Berlin:20260303T090000\r\n"), "{flat}");
    let back = reimport(&flat);
    assert_eq!(back[0]["recurrence"]["count"], json!(3));
    assert_eq!(back[0]["recurrence_exceptions"], json!([]));
    let extra = back[0]["recurrence"]
        .get("extra_dates")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(extra, 0);
    assert!(unfold(&render_one(&back[0])).contains("EXDATE;TZID=Europe/Berlin:20260303T090000\r\n"));
}

#[test]
fn unproduced_starts_become_extra_dates() {
    let back = reimport(&event("RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=3\r\n"));
    assert_eq!(back[0]["recurrence"]["count"], json!(2));
    assert_eq!(back[0]["recurrence"]["extra_dates"], json!(["2026-03-01T10:00:00.000Z"]));
    assert_eq!(back[0]["recurrence_exceptions"], json!([]));
    let flat = unfold(&render_one(&back[0]));
    assert!(flat.contains("COUNT=3"), "{flat}");
    assert!(!flat.contains("EXDATE"), "{flat}");
    let again = reimport(&flat);
    assert_eq!(again[0]["recurrence"]["count"], json!(2));
    assert_eq!(again[0]["recurrence"]["extra_dates"], json!(["2026-03-01T10:00:00.000Z"]));
}

#[test]
fn a_date_recurrence_id_on_a_timed_series_is_refused() {
    let head = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEND:VEVENT\r\n";
    let dated = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID;VALUE=DATE:20260302\r\nDTSTART:20260302T120000Z\r\nDTEND:20260302T130000Z\r\nEND:VEVENT\r\n";
    let timed = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID:20260302T100000Z\r\nDTSTART:20260302T120000Z\r\nDTEND:20260302T130000Z\r\nEND:VEVENT\r\n";
    assert_eq!(
        parse_resource(wrap(&format!("{head}{dated}")).as_bytes()).err(),
        Some(IcsError::ValidCalendarData)
    );
    assert_eq!(
        parse_resource(wrap(&format!("{dated}{head}")).as_bytes()).err(),
        Some(IcsError::ValidCalendarData)
    );
    assert!(parse_resource(wrap(&format!("{head}{timed}")).as_bytes()).is_ok());
    let all_day = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;VALUE=DATE:20260301\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEND:VEVENT\r\n";
    let moved = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID;VALUE=DATE:20260302\r\nDTSTART;VALUE=DATE:20260303\r\nEND:VEVENT\r\n";
    assert!(parse_resource(wrap(&format!("{all_day}{moved}")).as_bytes()).is_ok());
}

#[test]
fn shedding_large_unknown_properties_keeps_the_reminder_alarm() {
    let big = "a".repeat(7_000);
    let text = event(&format!(
        "X-BIG-A:{big}\r\nX-BIG-B:{big}\r\nX-BIG-C:{big}\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Remember\r\nEND:VALARM\r\n"
    ));
    let back = reimport(&text);
    assert_eq!(back[0]["reminder_minutes"], json!(15));
    let flat = unfold(&render_one(&back[0]));
    assert!(flat.contains("DESCRIPTION:Remember\r\n"), "{flat}");
    assert!(flat.matches("X-BIG-").count() < 3, "{flat}");
}

#[test]
fn date_exdates_on_timed_series_use_the_start_time() {
    set_test_host(Some(chrono_tz::America::New_York));
    let text = event("RRULE:FREQ=DAILY;COUNT=5\r\nEXDATE;VALUE=DATE:20260304\r\n").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART;TZID=Europe/Berlin:20260302T090000\r\nDTEND;TZID=Europe/Berlin:20260302T100000",
    );
    let back = reimport(&text);
    set_test_host(None);
    assert_eq!(back[0]["recurrence_exceptions"], json!(["2026-03-04T08:00:00.000Z"]));
}

#[test]
fn date_rdates_on_timed_series_use_the_start_time() {
    set_test_host(Some(chrono_tz::America::New_York));
    let text = event("RRULE:FREQ=DAILY;COUNT=5\r\nRDATE;VALUE=DATE:20260320\r\n").replace(
        "DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z",
        "DTSTART;TZID=Europe/Berlin:20260302T090000\r\nDTEND;TZID=Europe/Berlin:20260302T100000",
    );
    let back = reimport(&text);
    set_test_host(None);
    assert_eq!(back[0]["recurrence"]["extra_dates"], json!(["2026-03-20T08:00:00.000Z"]));
}

fn daily_master() -> Map<String, Value> {
    let mut master = recurring_blob();
    master.insert(
        "recurrence".into(),
        json!({"frequency": "daily", "interval": 1, "by_weekday": [], "count": null, "until": null, "time_zone": "UTC"}),
    );
    master.insert("recurrence_exceptions".into(), json!([]));
    master
}

fn daily_override(master: &Map<String, Value>, index: usize, recurrence_id: &str, starts_at: &str, ends_at: &str) -> Map<String, Value> {
    let mut moved = master.clone();
    moved.insert("id".into(), json!(format!("row-o{index}")));
    moved.insert("recurrence".into(), Value::Null);
    moved.insert("recurrence_id".into(), json!(recurrence_id));
    moved.insert("starts_at".into(), json!(starts_at));
    moved.insert("ends_at".into(), json!(ends_at));
    moved
}

#[test]
fn large_series_round_trips() {
    let zones = [
        "Europe/Berlin", "Europe/Paris", "Europe/London", "Europe/Madrid", "Europe/Rome", "Europe/Athens",
        "Europe/Helsinki", "Europe/Moscow", "Asia/Tokyo", "Asia/Seoul", "Asia/Shanghai", "Asia/Kolkata",
        "Asia/Dubai", "Asia/Singapore", "Australia/Sydney", "Australia/Perth", "Pacific/Auckland",
        "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "America/Sao_Paulo",
        "America/Mexico_City", "Africa/Cairo", "Africa/Johannesburg",
    ];
    let master = daily_master();
    let overrides: Vec<Map<String, Value>> = (0..60)
        .map(|i| {
            let (month, day) = if i < 30 { (3, 2 + i) } else { (4, i - 29) };
            let mut moved = daily_override(
                &master,
                i,
                &format!("2026-{month:02}-{day:02}T08:00:00.000Z"),
                &format!("2026-{month:02}-{day:02}T10:00:00.000Z"),
                &format!("2026-{month:02}-{day:02}T10:30:00.000Z"),
            );
            moved.insert("start_time_zone".into(), json!(zones[i % zones.len()]));
            moved.insert("end_time_zone".into(), json!(zones[i % zones.len()]));
            moved
        })
        .collect();
    let mut members: Vec<&Map<String, Value>> = vec![&master];
    members.extend(overrides.iter());
    let text = render_resource(&members, None, &[]).expect("render").to_string();
    assert_eq!(text.matches("BEGIN:VEVENT\r\n").count(), 61);
    assert!(text.matches("BEGIN:VTIMEZONE\r\n").count() > 16);
    let merged = reimport(&text);
    assert_eq!(merged.len(), 61);
    let mut ids: Vec<String> = merged
        .iter()
        .filter_map(|m| m.get("recurrence_id").and_then(Value::as_str).map(str::to_string))
        .collect();
    ids.sort();
    let mut expected: Vec<String> = overrides
        .iter()
        .map(|o| o["recurrence_id"].as_str().unwrap_or("").to_string())
        .collect();
    expected.sort();
    assert_eq!(ids, expected);
}

#[test]
fn series_beyond_component_cap_is_refused() {
    let master = daily_master();
    let overrides: Vec<Map<String, Value>> = (0..super::limits::MAX_VEVENTS)
        .map(|i| {
            let year = 2026 + i / 336;
            let month = 1 + (i % 336) / 28;
            let day = 1 + i % 28;
            daily_override(
                &master,
                i,
                &format!("{year}-{month:02}-{day:02}T08:00:00.000Z"),
                &format!("{year}-{month:02}-{day:02}T09:00:00.000Z"),
                &format!("{year}-{month:02}-{day:02}T09:30:00.000Z"),
            )
        })
        .collect();
    let mut members: Vec<&Map<String, Value>> = vec![&master];
    members.extend(overrides.iter());
    assert_eq!(render_resource(&members, None, &[]).err(), Some(IcsError::MaxResourceSize));
}

fn clamp_blob(starts_at: &str, ends_at: &str, frequency: &str) -> Map<String, Value> {
    let mut blob = timed_blob();
    blob.insert("starts_at".into(), json!(starts_at));
    blob.insert("ends_at".into(), json!(ends_at));
    blob.insert(
        "recurrence".into(),
        json!({"frequency": frequency, "interval": 1, "by_weekday": [], "count": 6, "until": null, "time_zone": "UTC"}),
    );
    blob
}

#[test]
fn month_end_rules_render_as_clamped() {
    let monthly = clamp_blob("2026-01-31T10:00:00.000Z", "2026-01-31T11:00:00.000Z", "monthly");
    let flat = unfold(&render_one(&monthly));
    assert!(flat.contains("RRULE:FREQ=MONTHLY;BYMONTHDAY=28,29,30,31;BYSETPOS=-1;COUNT=6\r\n"), "{flat}");
    let back = reimport(&flat);
    assert_eq!(back[0]["recurrence"]["frequency"], json!("monthly"));
    assert_eq!(back[0]["recurrence"]["count"], json!(6));
    assert!(back[0]["recurrence"].get("by_month_day").is_none());
    assert!(back[0]["recurrence"].get("by_set_pos").is_none());
    assert!(back[0]["recurrence"].get("by_month").is_none());
    let yearly = clamp_blob("2028-02-29T10:00:00.000Z", "2028-02-29T11:00:00.000Z", "yearly");
    let flat = unfold(&render_one(&yearly));
    assert!(flat.contains("RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=28,29;BYSETPOS=-1;COUNT=6\r\n"), "{flat}");
    let back = reimport(&flat);
    assert_eq!(back[0]["recurrence"]["frequency"], json!("yearly"));
    assert!(back[0]["recurrence"].get("by_month_day").is_none());
    assert!(back[0]["recurrence"].get("by_set_pos").is_none());
    assert!(back[0]["recurrence"].get("by_month").is_none());
    let early = clamp_blob("2026-01-15T10:00:00.000Z", "2026-01-15T11:00:00.000Z", "monthly");
    assert!(unfold(&render_one(&early)).contains("RRULE:FREQ=MONTHLY;COUNT=6\r\n"));
}

#[test]
fn last_day_rule_maps_to_month_end_series() {
    let text = event("RRULE:FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3\r\n")
        .replace("DTSTART:20260301T100000Z", "DTSTART:20260131T100000Z")
        .replace("DTEND:20260301T110000Z", "DTEND:20260131T110000Z");
    let back = reimport(&text);
    assert_eq!(back[0]["recurrence"]["frequency"], json!("monthly"));
    assert!(back[0]["recurrence"].get("by_month_day").is_none());
    let thirtieth = event("RRULE:FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3\r\n")
        .replace("DTSTART:20260301T100000Z", "DTSTART:20260430T100000Z")
        .replace("DTEND:20260301T110000Z", "DTEND:20260430T110000Z");
    let back = reimport(&thirtieth);
    assert_eq!(back[0]["recurrence"]["by_month_day"], json!([-1]));
}

#[test]
fn all_day_dates_keep_stored_instant() {
    set_test_host(Some(chrono_tz::America::New_York));
    let mut blob = timed_blob();
    blob.insert("is_all_day".into(), json!(true));
    blob.insert("starts_at".into(), json!("2026-05-01T07:00:00.000Z"));
    blob.insert("ends_at".into(), json!("2026-05-02T06:59:59.999Z"));
    let text = render_one(&blob);
    let same = parse_resource(text.as_bytes()).and_then(|r| merge_component(Some(&blob), &r.components[0]));
    let moved_text = unfold(&text).replace("DTSTART;VALUE=DATE:20260501\r\n", "DTSTART;VALUE=DATE:20260502\r\n");
    let moved = parse_resource(moved_text.as_bytes()).and_then(|r| merge_component(Some(&blob), &r.components[0]));
    set_test_host(None);
    assert!(unfold(&text).contains("DTSTART;VALUE=DATE:20260501\r\n"));
    let same = same.expect("merge");
    assert_eq!(same["starts_at"], json!("2026-05-01T07:00:00.000Z"));
    assert_eq!(same["ends_at"], json!("2026-05-02T06:59:59.999Z"));
    let moved = moved.expect("merge");
    assert_eq!(moved["starts_at"], json!("2026-05-02T04:00:00.000Z"));
    assert_eq!(moved["ends_at"], json!("2026-05-03T03:59:59.999Z"));
}

#[test]
fn long_titles_keep_the_reminder_on_read_back() {
    let mut blob = timed_blob();
    blob.insert("title".into(), json!(",".repeat(limits::MAX_TITLE_UNITS)));
    blob.insert("reminder_minutes".into(), json!(30));
    let out = render_resource(&[&blob], None, &[]).expect("render");
    let merged = read_back(&out);
    assert_eq!(merged["reminder_minutes"], json!(30));
    let again = render_resource(&[&merged], None, &[]).expect("render again");
    assert_eq!(read_back(&again)["reminder_minutes"], json!(30));
}

#[test]
fn lenient_inputs_are_accepted() {
    let escaped = reimport(&event("DESCRIPTION:a\\:b \\x end\\\r\n"));
    assert_eq!(escaped[0]["description"], json!("a:b x end\\"));
    let uid = reimport(&event("").replace("UID:u1\r\n", "UID:a;b\r\n"));
    assert_eq!(uid[0]["uid"], json!("a;b"));
    let published = wrap("METHOD:PUBLISH\r\nBEGIN:VEVENT\r\nUID:u\r\nDTSTART:20260301T100000Z\r\nEND:VEVENT\r\n");
    assert_eq!(reimport(&published).len(), 1);
}

#[test]
fn repeated_time_zones_cannot_inflate_a_resource() {
    let zone = |pad: usize| -> String {
        let filler: String = (0..pad).map(|i| format!("X-PAD-{i}:{}\r\n", "z".repeat(1_000))).collect();
        format!(
            "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n{filler}BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
        )
    };
    let series = |pad: usize| -> String {
        let mut inner = zone(pad);
        inner.push_str("BEGIN:VEVENT\r\nUID:u1\r\nDTSTART;TZID=Europe/Berlin:20260301T100000\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n");
        for day in 2..=60 {
            let month = 3 + (day - 1) / 28;
            let dom = 1 + (day - 1) % 28;
            inner.push_str(&format!(
                "BEGIN:VEVENT\r\nUID:u1\r\nRECURRENCE-ID;TZID=Europe/Berlin:2026{month:02}{dom:02}T100000\r\nDTSTART;TZID=Europe/Berlin:2026{month:02}{dom:02}T110000\r\nEND:VEVENT\r\n"
            ));
        }
        wrap(&inner)
    };
    let small = series(0);
    assert_eq!(parse_resource(small.as_bytes()).map(|r| r.components.len()), Ok(60));
    let padded = series(400);
    assert!(padded.len() < 524_288);
    assert_eq!(parse_resource(padded.as_bytes()).err(), Some(IcsError::MaxResourceSize));
}

#[test]
fn oversized_unknown_properties_are_dropped_not_rejected() {
    let html = format!("X-ALT-DESC;FMTTYPE=text/html:<html>{}</html>\r\n", "p".repeat(9_000));
    let back = reimport(&event(&format!("{html}X-KEEP:yes\r\n")));
    let flat = unfold(&render_one(&back[0]));
    assert!(!flat.contains("X-ALT-DESC"), "{flat}");
    assert!(flat.contains("X-KEEP:yes\r\n"), "{flat}");
    let many: String = (0..40).map(|i| format!("X-NOTE-{i}:{}\r\n", "n".repeat(1_000))).collect();
    let back = reimport(&event(&format!("{many}X-SMALL:1\r\n")));
    let flat = unfold(&render_one(&back[0]));
    assert!(flat.contains("X-SMALL:1\r\n"), "{flat}");
    assert!(flat.matches("X-NOTE-").count() < 40, "{flat}");
}

fn all_day_text(inner: &str) -> String {
    wrap(&format!("BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\n{inner}SUMMARY:x\r\nEND:VEVENT\r\n"))
}

#[test]
fn an_all_day_event_without_an_end_lasts_one_day_when_the_clocks_change() {
    let mut wrong = Vec::new();
    for (host, day, next) in [
        (chrono_tz::Europe::Berlin, "20260329", "20260330"),
        (chrono_tz::Europe::Berlin, "20261025", "20261026"),
        (chrono_tz::America::New_York, "20260308", "20260309"),
        (chrono_tz::America::New_York, "20261101", "20261102"),
        (chrono_tz::Europe::Berlin, "20260610", "20260611"),
    ] {
        for length in ["", "DURATION:P1D\r\n"] {
            set_test_host(Some(host));
            let events = reimport(&all_day_text(&format!("DTSTART;VALUE=DATE:{day}\r\n{length}")));
            let text = render_one(&events[0]);
            set_test_host(None);
            if !text.contains(&format!("DTEND;VALUE=DATE:{next}")) {
                wrong.push(format!("{host} {day} {length}: {text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn days_in_a_duration_follow_the_calendar_and_hours_are_exact() {
    let mut wrong = Vec::new();
    for (start, length, end) in [
        ("TZID=Europe/Berlin:20260328T120000", "P1D", "2026-03-29T10:00:00.000Z"),
        ("TZID=Europe/Berlin:20260328T120000", "PT24H", "2026-03-29T11:00:00.000Z"),
        ("TZID=Europe/Berlin:20260328T120000", "P1DT2H", "2026-03-29T12:00:00.000Z"),
        ("TZID=Europe/Berlin:20261024T120000", "P1D", "2026-10-25T11:00:00.000Z"),
        ("TZID=Europe/Berlin:20261024T120000", "P1W", "2026-10-31T11:00:00.000Z"),
        ("TZID=Europe/Berlin:20260328T013000", "P1DT1H", "2026-03-29T01:30:00.000Z"),
        ("VALUE=DATE-TIME:20260328T120000Z", "P1D", "2026-03-29T12:00:00.000Z"),
    ] {
        let events = reimport(&all_day_text(&format!("DTSTART;{start}\r\nDURATION:{length}\r\n")));
        if events[0]["ends_at"] != end {
            wrong.push(format!("{start} {length} {end}: {}", events[0]["ends_at"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_all_day_series_keeps_its_last_day_when_it_ends_at_midnight_utc() {
    let mut wrong = Vec::new();
    for host in [chrono_tz::America::New_York, chrono_tz::Europe::Berlin, chrono_tz::UTC] {
        for until in ["20260108T000000Z", "20260108"] {
            set_test_host(Some(host));
            let file = format!("DTSTART;VALUE=DATE:20260105\r\nDTEND;VALUE=DATE:20260106\r\nRRULE:FREQ=DAILY;UNTIL={until}\r\n");
            let events = reimport(&all_day_text(&file));
            let text = render_one(&events[0]);
            let shown = occurrences(&[&events[0]], 1_767_225_600_000, 1_769_904_000_000).found.len();
            set_test_host(None);
            if shown != 4 || !text.contains("UNTIL=20260108") {
                wrong.push(format!("{host} {until}: {shown} {text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_long_formatted_copy_of_the_description_is_accepted() {
    let copy = "%3Cp%3EBring soup%3C/p%3E".repeat(400);
    let text = event(&format!("DESCRIPTION;ALTREP=\"data:text/html,{copy}\":Bring soup\r\n"));
    let merged = reimport(&text);
    assert_eq!(merged[0]["description"], json!("Bring soup"));
}

#[test]
fn a_guest_with_a_long_extra_detail_keeps_every_detail() {
    let long = "a".repeat(10_000);
    let text = event(&format!("ATTENDEE;CN=Pat;CUTYPE=ROOM;RSVP=TRUE;X-NOTE={long}:mailto:pat@example.com\r\n"));
    let flat = unfold(&render_one(&reimport(&text)[0]));
    let guest = flat.lines().find(|line| line.starts_with("ATTENDEE")).expect("guest");
    for part in ["CUTYPE=ROOM", "RSVP=TRUE", &format!("X-NOTE={long}")] {
        assert!(guest.contains(part), "{}", &part[..part.len().min(20)]);
    }
}
