//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use aster_bridge_core::ics::{merge_component, overlaps, parse_resource, render_resource, select, text_match, MatchMode, SelectedProp, Selection};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        let i = self.below(items.len());
        items[i].clone()
    }
}


const BASES: &[&str] = &[
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:rt-a\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\nSUMMARY:Plan\r\nDESCRIPTION:Notes\r\nLOCATION:Room\r\nURL:https://meet.example/x\r\nORGANIZER;CN=Olga:mailto:olga@example.com\r\nATTENDEE;CN=Bob;PARTSTAT=ACCEPTED:mailto:bob@example.com\r\nCATEGORIES:work,home\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Plan\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:rt-b\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Europe/Berlin:20260105T100000\r\nDTEND;TZID=Europe/Berlin:20260105T110000\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,WE\r\nEXDATE;TZID=Europe/Berlin:20260107T100000\r\nSUMMARY:Standup\r\nX-FOO;A=b:c\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:rt-b\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID;TZID=Europe/Berlin:20260112T100000\r\nDTSTART;TZID=Europe/Berlin:20260112T120000\r\nDTEND;TZID=Europe/Berlin:20260112T130000\r\nSUMMARY:Moved\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:rt-c\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;VALUE=DATE:20260105\r\nDTEND;VALUE=DATE:20260106\r\nRRULE:FREQ=YEARLY\r\nSUMMARY:Birthday\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
];

fn blobs_of(body: &str) -> Option<Vec<Map<String, Value>>> {
    let resource = parse_resource(body.as_bytes()).ok()?;
    let mut out = Vec::new();
    for c in resource.components.iter() {
        out.push(merge_component(None, c).ok()?);
    }
    Some(out)
}

fn hostile_strings() -> Vec<String> {
    vec![
        "\u{fffe}".into(),
        "x\u{ffff}y".into(),
        "a\u{0}b".into(),
        "a\r\nBEGIN:VTODO\r\nEND:VTODO".into(),
        "line\rcr".into(),
        "\u{7f}\u{1b}[31m".into(),
        "\u{85}\u{2028}\u{feff}".into(),
        "\\;,:\"<>&]]>".into(),
        "\u{e9}".repeat(9000),
        "\u{1F600}".repeat(3000),
        "a".repeat(70_000),
        String::new(),
        " ".into(),
        "o@example.com\u{fffe}".into(),
        "x@y.z\r\nATTENDEE:mailto:evil@x.y".into(),
        "https://meet.example/\u{fffe}".into(),
        "https://meet.example/\u{ffff}?a=\"b\"&c=<d>".into(),
        "Europe/Berlin".into(),
        "W. Europe Standard Time".into(),
        "+275760-09-13T00:00:00.000Z".into(),
        "1900-01-01T00:00:00.000Z".into(),
        "2200-12-31T23:59:59.999Z".into(),
        "2026-01-05T10:00:00.000Z".into(),
        "2026-02-30T00:00:00Z".into(),
        ";X-A=\"\u{fffe}\"".into(),
        ";CN=a;X-Y=\"b\u{ffff}\"".into(),
        format!(";X-LONG={}", "q".repeat(2000)),
        "X-INJ:\u{fffe}".into(),
        "daily".into(),
        "weekly".into(),
        "monthly".into(),
        "yearly".into(),
        "task".into(),
        "free".into(),
        "private".into(),
        "accepted".into(),
    ]
}

fn hostile_numbers() -> Vec<Value> {
    vec![json!(0), json!(-1), json!(1e300), json!(-1e300), json!(1.5), json!(9007199254740993u64), json!(i64::MAX), json!(366), json!(100000)]
}

fn mutate(value: &mut Value, rng: &mut Rng, strings: &[String], numbers: &[Value], path: &str, log: &mut Vec<String>) {
    if value.is_number() {
        if rng.below(3) == 0 {
            let i = rng.below(numbers.len());
            *value = numbers[i].clone();
            log.push(format!("{path}=N{i}"));
        }
        return;
    }
    match value {
        Value::String(s) => {
            if rng.below(3) == 0 {
                let i = rng.below(strings.len());
                *s = strings[i].clone();
                log.push(format!("{path}=S{i}"));
            }
        }
        Value::Array(items) => {
            for (k, item) in items.iter_mut().enumerate() {
                mutate(item, rng, strings, numbers, &format!("{path}[{k}]"), log);
            }
            if rng.below(5) == 0 {
                let i = rng.below(strings.len());
                items.push(Value::String(strings[i].clone()));
                log.push(format!("{path}+=S{i}"));
            }
        }
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                if let Some(v) = map.get_mut(&k) {
                    mutate(v, rng, strings, numbers, &format!("{path}.{k}"), log);
                }
            }
        }
        _ => {}
    }
}

const ADD_KEYS: &[&str] = &[
    "title", "description", "location", "conference_url", "organizer_email", "status", "availability", "visibility", "uid", "recurrence_id", "event_kind", "dav_name",
];

const FREQS: &[&str] = &["daily", "weekly", "monthly", "yearly", "hourly", "minutely", "secondly"];

fn add_fields(blob: &mut Map<String, Value>, rng: &mut Rng, strings: &[String], log: &mut Vec<String>) {
    let numbers = hostile_numbers();
    for key in ADD_KEYS {
        if rng.below(6) == 0 {
            let i = rng.below(strings.len());
            blob.insert(key.to_string(), Value::String(strings[i].clone()));
            log.push(format!("+{key}=S{i}"));
        }
    }
    if rng.below(4) == 0 {
        let a = rng.below(strings.len());
        let b = rng.below(strings.len());
        blob.insert(
            "attendees".into(),
            json!([{ "email": strings[a], "display_name": strings[b], "response": "accepted" }, { "email": "c@example.com", "display_name": strings[b] }]),
        );
        log.push(format!("+attendees=S{a}/S{b}"));
    }
    if rng.below(4) == 0 {
        let n = rng.below(20);
        let mut tags = Vec::new();
        for _ in 0..n {
            let i = rng.below(strings.len());
            tags.push(Value::String(strings[i].clone()));
        }
        blob.insert("tags".into(), Value::Array(tags));
        log.push("+tags".into());
    }
    if rng.below(5) == 0 {
        let n = 400 + rng.below(400);
        let list: Vec<Value> = (0..n).map(|d| Value::String(format!("{}-{:02}-{:02}T10:00:00.000Z", 2026 + d / 336, 1 + d % 12, 1 + d / 12 % 28))).collect();
        blob.insert("recurrence_exceptions".into(), Value::Array(list));
        log.push(format!("+exdates={n}"));
    }
    if rng.below(5) == 0 {
        let freq = rng.pick(FREQS);
        let tz = rng.pick(strings);
        let interval = rng.pick(&numbers);
        let count = rng.pick(&numbers);
        let wd = rng.pick(&numbers);
        let ws = rng.pick(strings);
        blob.insert("recurrence".into(), json!({ "frequency": freq, "interval": interval, "count": count, "time_zone": tz, "by_weekday": [wd, "MO", ws] }));
        log.push(format!("+recurrence={freq}"));
    }
}

fn forbidden(c: char) -> bool {
    ((c as u32) < 0x20 && !matches!(c, '\t' | '\r' | '\n')) || c == '\u{7f}' || c == '\u{fffe}' || c == '\u{ffff}'
}

fn all_selection() -> Selection {
    Selection { name: "VCALENDAR".into(), all_props: true, props: vec![], all_comps: true, comps: vec![] }
}

fn event_selection() -> Selection {
    Selection {
        name: "VCALENDAR".into(),
        all_props: true,
        props: vec![],
        all_comps: false,
        comps: vec![Selection {
            name: "VEVENT".into(),
            all_props: false,
            props: vec![
                SelectedProp { name: "SUMMARY".into(), novalue: false },
                SelectedProp { name: "UID".into(), novalue: false },
                SelectedProp { name: "DTSTART".into(), novalue: false },
            ],
            all_comps: false,
            comps: vec![],
        }],
    }
}

fn render_one(blob: &Map<String, Value>) -> String {
    render_resource(&[blob], None, &[]).expect("render").as_str().to_string()
}

fn accepted_back(ics: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if let Err(e) = parse_resource(ics.as_bytes()) {
        problems.push(format!("reparse-{e:?}"));
    }
    for sel in [all_selection(), event_selection()] {
        if let Err(e) = select(ics, &sel) {
            problems.push(format!("select-{e:?}"));
        }
    }
    problems
}

#[test]
fn long_text_round_trips() {
    let base = blobs_of(BASES[0]).expect("base parses");
    let mut blob = base[0].clone();
    blob.insert("description".into(), Value::String("d".repeat(9000)));
    blob.insert("title".into(), Value::String("t".repeat(900)));
    blob.insert("location".into(), Value::String("l".repeat(1500)));
    let ics = render_one(&blob);
    let problems = accepted_back(&ics);
    assert!(problems.is_empty(), "rendered long text is refused on read back: {problems:?}");
    let back = blobs_of(&ics).expect("read back");
    assert_eq!(back[0].get("description"), blob.get("description"));
    assert_eq!(back[0].get("title"), blob.get("title"));
    assert_eq!(back[0].get("location"), blob.get("location"));
}

#[test]
fn widest_text_round_trips() {
    let base = blobs_of(BASES[0]).expect("base parses");
    let mut blob = base[0].clone();
    blob.insert("description".into(), Value::String("\u{e9}".repeat(65_000)));
    blob.insert("title".into(), Value::String(",".repeat(30_000)));
    blob.insert("location".into(), Value::String("\u{1F600}".repeat(32_000)));
    let ics = render_one(&blob);
    let problems = accepted_back(&ics);
    assert!(problems.is_empty(), "rendered wide text is refused on read back: {problems:?}");
    let back = blobs_of(&ics).expect("read back");
    assert_eq!(back[0].get("description"), blob.get("description"));
    assert_eq!(back[0].get("title"), blob.get("title"));
    assert_eq!(back[0].get("location"), blob.get("location"));
}

#[test]
fn many_exdates_round_trip() {
    let base = blobs_of(BASES[2]).expect("base parses");
    let mut blob = base[0].clone();
    blob.insert("recurrence".into(), json!({ "frequency": "daily", "interval": 1 }));
    let list: Vec<Value> = (0..730).map(|d| Value::String(format!("{}T00:00:00.000Z", chrono_day(d)))).collect();
    blob.insert("recurrence_exceptions".into(), Value::Array(list));
    let ics = render_one(&blob);
    let exdates = ics.matches("EXDATE").count();
    let problems = accepted_back(&ics);
    assert!(problems.is_empty(), "rendered {exdates} EXDATE lines are refused on read back: {problems:?}");
    let back = blobs_of(&ics).expect("read back");
    assert_eq!(back[0].get("recurrence_exceptions").and_then(Value::as_array).map(Vec::len), Some(730));
}

fn chrono_day(d: i64) -> String {
    let base = 20457i64 + d;
    let (y, m, day) = civil_from_days(base);
    format!("{y:04}-{m:02}-{day:02}")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[test]
fn rendered_hostile_blob_reparses() {
    let strings = hostile_strings();
    let numbers = hostile_numbers();
    let bases: Vec<Vec<Map<String, Value>>> = BASES.iter().filter_map(|b| blobs_of(b)).collect();
    assert_eq!(bases.len(), BASES.len(), "a base did not parse");
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let mut failures: Vec<String> = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut rendered_ok = 0usize;
    let started = Instant::now();
    for iter in 0..3000 {
        let mut members = rng.pick(&bases);
        let mut log = Vec::new();
        for (m, blob) in members.iter_mut().enumerate() {
            let mut v = Value::Object(std::mem::take(blob));
            mutate(&mut v, &mut rng, &strings, &numbers, &format!("m{m}"), &mut log);
            let Value::Object(mut map) = v else { unreachable!() };
            add_fields(&mut map, &mut rng, &strings, &mut log);
            *blob = map;
        }
        let refs: Vec<&Map<String, Value>> = members.iter().collect();
        let t = Instant::now();
        let rendered = catch_unwind(AssertUnwindSafe(|| render_resource(&refs, None, &[]).map(|s| s.as_str().to_string())));
        let took = t.elapsed();
        assert!(took.as_millis() < 3000, "render took {took:?} {log:?}");
        let rendered = match rendered {
            Err(_) => {
                failures.push(format!("iter {iter}: render PANIC {log:?}"));
                continue;
            }
            Ok(r) => r,
        };
        let t = Instant::now();
        if catch_unwind(AssertUnwindSafe(|| overlaps(&refs, None, None))).is_err() {
            failures.push(format!("iter {iter}: overlaps PANIC {log:?}"));
        }
        if catch_unwind(AssertUnwindSafe(|| overlaps(&refs, Some(1_767_225_600_000), Some(1_798_761_600_000)))).is_err() {
            failures.push(format!("iter {iter}: overlaps range PANIC {log:?}"));
        }
        assert!(t.elapsed().as_millis() < 3000, "overlaps took {:?} {log:?}", t.elapsed());
        for prop in ["SUMMARY", "DESCRIPTION", "LOCATION", "CATEGORIES", "UID", "ATTENDEE"] {
            for needle in ["a", "\u{e9}", "\u{1F600}", ""] {
                for mode in [MatchMode::Contains, MatchMode::Equals, MatchMode::StartsWith, MatchMode::EndsWith] {
                    if catch_unwind(AssertUnwindSafe(|| text_match(&refs, prop, needle, mode, false))).is_err() {
                        failures.push(format!("iter {iter}: text_match PANIC {prop} {needle:?} {log:?}"));
                    }
                }
            }
        }
        let Ok(ics) = rendered else { continue };
        rendered_ok += 1;
        let mut kind = Vec::new();
        if ics.split("\r\n").any(|l| l.len() > 75) {
            kind.push("long-line".to_string());
        }
        if ics.chars().any(forbidden) {
            kind.push("forbidden-char".to_string());
        }
        match catch_unwind(AssertUnwindSafe(|| accepted_back(&ics))) {
            Err(_) => kind.push("reparse-PANIC".into()),
            Ok(p) => kind.extend(p),
        }
        if !kind.is_empty() {
            kind.dedup();
            let key = kind.join("+");
            let c = counts.entry(key.clone()).or_default();
            *c += 1;
            if *c <= 3 {
                failures.push(format!("iter {iter}: {key} mutations={log:?}"));
            }
        }
    }
    eprintln!("rendered_ok={rendered_ok} elapsed={:?}", started.elapsed());
    assert!(failures.is_empty(), "rendered output not accepted back ({counts:?}):\n{}", failures.join("\n"));
}
