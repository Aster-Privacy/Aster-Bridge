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
use std::collections::BTreeSet;

use base64::Engine;
use chrono_tz::Tz;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::civil::{
    civil_from_days, date_wall, day_number, format_basic_date, format_basic_utc, format_basic_wall, wall_to_ms,
};
use super::lexer::{
    escape_text, has_bad_control, is_name_byte, is_xml_noncharacter, parse_content_line, push_folded, quote_param_value,
    split_lines, ContentLine,
};
use super::limits::{
    DAY_MS, MAX_ATTENDEES, MAX_BLOB_EXDATES, MAX_COMPONENTS, MAX_COUNT, MAX_DESCRIPTION_UNITS, MAX_DISPLAY_NAME_UNITS,
    MAX_EMAIL_UNITS, MAX_EXTRA_LINE_BYTES,
    MAX_LOCATION_UNITS, MAX_NAME_BYTES, MAX_OCCURRENCE_SPAN_MS, MAX_PROPS_PER_COMPONENT, MAX_REMINDER_MINUTES, MAX_TAGS,
    MAX_TAG_UNITS, MAX_TEXT_FIELD_UNITS, MAX_TITLE_UNITS, MAX_UID_BYTES, MAX_VALARMS, MAX_VEVENTS, MAX_YEAR, MIN_YEAR, PRODID,
};
use super::mapping::{
    format_params, normalize_aster, safe_http_url, trigger_minutes, truncate_units, utf16_len, ASTER_FIELDS,
    CALENDAR_REGENERATED, REGENERATED_PROPS,
};
use super::parse::parse_tree;
use super::rrule::{
    clamped_rule, exception_key, iso_to_ms, normalize_iso_list, rule_from_blob, rule_produces_start, rule_to_rrule,
    series_zone, Rule,
};
use super::tz::{all_day_date, all_day_tz, host_zone, render_vtimezone, valid_time_zone, Zone};
use super::{IcsError, IndexEntry};

const MAX_DAV_NAME_BYTES: usize = 260;
const MAX_DAV_STEM_BYTES: usize = 255;
const MAX_SEQUENCE: i64 = 999_999_999;
const TIMEZONE_LEAD_MS: i64 = 365 * DAY_MS;
const TIMEZONE_TAIL_MS: i64 = 2 * 365 * DAY_MS;
const EXTRA_EXCLUDED: &[&str] = &["STATUS", "VERSION", "PRODID", "METHOD", "CALSCALE"];
const BLOCKED_CHILDREN: &[&str] = &[
    "VCALENDAR",
    "VEVENT",
    "VTODO",
    "VJOURNAL",
    "VFREEBUSY",
    "VTIMEZONE",
    "VAVAILABILITY",
    "STANDARD",
    "DAYLIGHT",
];

pub(crate) fn valid_dav_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_DAV_NAME_BYTES || name.starts_with('.') {
        return false;
    }
    let Some(stem) = name.strip_suffix(".ics") else {
        return false;
    };
    !stem.is_empty()
        && stem.len() <= MAX_DAV_STEM_BYTES
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'~' | b'-'))
}

pub(crate) fn normalize_identifier(value: Option<&Value>) -> Option<String> {
    let raw = value?.as_str()?;
    let cleaned: String = raw.chars().filter(|c| (*c as u32) >= 0x20).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(truncate_units(trimmed, MAX_UID_BYTES))
}

pub(crate) fn recurrence_matches(stored: &Map<String, Value>, incoming: Option<&str>) -> bool {
    let stored_id = normalize_identifier(stored.get("recurrence_id"));
    let incoming = incoming.map(str::trim).filter(|id| !id.is_empty());
    let (stored_id, incoming) = match (stored_id.as_deref(), incoming) {
        (None, None) => return true,
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    if stored_id == incoming {
        return true;
    }
    let (Some(stored_ms), Some(incoming_ms)) = (iso_to_ms(stored_id), iso_to_ms(incoming)) else {
        return false;
    };
    if stored_ms.div_euclid(1_000) == incoming_ms.div_euclid(1_000) {
        return true;
    }
    stored.get("is_all_day") == Some(&Value::Bool(true)) && all_day_key(stored_ms) == all_day_key(incoming_ms)
}

fn all_day_key(ms: i64) -> String {
    format_basic_date(&all_day_date(ms, None))
}

pub(crate) fn occurrence_key(ms: i64, all_day: bool) -> String {
    if all_day {
        all_day_key(ms)
    } else {
        ms.div_euclid(1_000).to_string()
    }
}

pub(crate) fn string_field<'a>(blob: &'a Map<String, Value>, key: &str) -> &'a str {
    blob.get(key).and_then(Value::as_str).unwrap_or("")
}

fn instant(blob: &Map<String, Value>, key: &str) -> Result<i64, IcsError> {
    blob.get(key)
        .and_then(Value::as_str)
        .and_then(iso_to_ms)
        .ok_or(IcsError::ValidCalendarData)
}

pub(crate) fn is_task(blob: &Map<String, Value>) -> bool {
    if string_field(blob, "event_kind") == "task" {
        return true;
    }
    normalize_aster(blob, false)
        .get("task_meta")
        .is_some_and(|v| !v.is_null())
}

pub(crate) fn blob_rule(blob: &Map<String, Value>) -> Option<Rule> {
    blob.get("recurrence").and_then(rule_from_blob)
}

pub(crate) fn index(blob: &Map<String, Value>) -> Result<IndexEntry, IcsError> {
    let starts_ms = instant(blob, "starts_at")?;
    let ends_ms = instant(blob, "ends_at")?.max(starts_ms);
    let recurrence_id = normalize_identifier(blob.get("recurrence_id"));
    let recurring = recurrence_id.is_none() && blob_rule(blob).is_some();
    Ok(IndexEntry {
        uid: normalize_identifier(blob.get("uid")),
        recurrence_id,
        is_task: is_task(blob),
        dav_name: blob
            .get("dav_name")
            .and_then(Value::as_str)
            .filter(|n| valid_dav_name(n))
            .map(str::to_string),
        starts_ms,
        ends_ms,
        recurring,
        trashed: blob
            .get("trashed_at")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
    })
}

struct Member<'a> {
    blob: &'a Map<String, Value>,
    created_ms: i64,
    updated_ms: i64,
    recurrence_ms: Option<i64>,
    starts_ms: i64,
    ends_ms: i64,
    all_day: bool,
    rule: Option<Rule>,
}

pub(crate) fn min_ms() -> i64 {
    wall_to_ms(&date_wall(i64::from(MIN_YEAR), 1, 1))
}

pub(crate) fn max_ms() -> i64 {
    wall_to_ms(&date_wall(i64::from(MAX_YEAR) + 1, 1, 1)) - 1
}

pub(crate) fn render_floor_ms() -> i64 {
    min_ms() + DAY_MS
}

pub(crate) fn render_ceiling_ms() -> i64 {
    max_ms() - 2 * DAY_MS
}

fn renderable(ms: i64) -> bool {
    (render_floor_ms()..=render_ceiling_ms()).contains(&ms)
}

fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= MAX_UID_BYTES
        && !uid.chars().any(|c| c.is_control() || is_xml_noncharacter(c))
}

fn build_member<'a>(blob: &'a Map<String, Value>, stamps: Option<&(i64, i64)>) -> Result<Member<'a>, IcsError> {
    let starts_ms = instant(blob, "starts_at")?;
    if !renderable(starts_ms) {
        return Err(IcsError::ValidCalendarData);
    }
    let ends_ms = instant(blob, "ends_at")?
        .max(starts_ms)
        .min(starts_ms.saturating_add(MAX_OCCURRENCE_SPAN_MS))
        .min(render_ceiling_ms());
    let fallback = blob
        .get("rev_at")
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite() && *n >= 0.0 && *n < 1e15)
        .map(|n| n.floor() as i64)
        .unwrap_or(starts_ms);
    let (created_ms, updated_ms) = stamps.copied().unwrap_or((fallback, fallback));
    let recurrence_ms = match normalize_identifier(blob.get("recurrence_id")) {
        Some(id) => Some(iso_to_ms(&id).filter(|ms| renderable(*ms)).ok_or(IcsError::ValidCalendarData)?),
        None => None,
    };
    Ok(Member {
        blob,
        created_ms,
        updated_ms,
        recurrence_ms,
        starts_ms,
        ends_ms,
        all_day: blob.get("is_all_day") == Some(&Value::Bool(true)),
        rule: if recurrence_ms.is_none() { blob_rule(blob) } else { None },
    })
}

fn stamp_text(ms: i64) -> String {
    format_basic_utc(ms.clamp(min_ms(), max_ms()))
}

#[derive(Clone, Copy)]
enum Form {
    Date(Tz),
    Utc,
    Zoned(Tz),
}

impl Form {
    fn params(&self) -> String {
        match self {
            Form::Date(_) => ";VALUE=DATE".to_string(),
            Form::Utc => String::new(),
            Form::Zoned(tz) => format!(";TZID={}", tz.name()),
        }
    }

    fn value(&self, ms: i64) -> String {
        match self {
            Form::Date(tz) => format_basic_date(&all_day_date(ms, Some(*tz))),
            Form::Utc => format_basic_utc(ms),
            Form::Zoned(tz) => format_basic_wall(&Zone::Named(*tz).wall_of(ms)),
        }
    }
}

fn zone_form(name: Option<&str>) -> Option<Form> {
    let tz = valid_time_zone(name?.trim())?;
    if tz == Tz::UTC {
        Some(Form::Utc)
    } else {
        Some(Form::Zoned(tz))
    }
}

fn rule_form(rule: Option<&Rule>) -> Option<Form> {
    zone_form(rule?.time_zone.as_deref())
}

fn blob_form(member: &Member, key: &str) -> Option<Form> {
    zone_form(member.blob.get(key)?.as_str())
}

fn all_day_form(member: &Member, master_rule: Option<&Rule>) -> Form {
    let hint = [
        member.rule.as_ref().and_then(|r| r.time_zone.as_deref()),
        master_rule.and_then(|r| r.time_zone.as_deref()),
        member.blob.get("start_time_zone").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .find_map(|name| valid_time_zone(name.trim()));
    Form::Date(all_day_tz(member.starts_ms, hint))
}

fn form_of(member: &Member, master_rule: Option<&Rule>) -> Form {
    if member.all_day {
        return all_day_form(member, master_rule);
    }
    rule_form(member.rule.as_ref())
        .or_else(|| blob_form(member, "start_time_zone"))
        .or_else(|| rule_form(master_rule))
        .unwrap_or(Form::Utc)
}

fn end_form_of(member: &Member, master_rule: Option<&Rule>) -> Form {
    if member.all_day {
        return all_day_form(member, master_rule);
    }
    blob_form(member, "end_time_zone")
        .or_else(|| rule_form(member.rule.as_ref()))
        .or_else(|| rule_form(master_rule))
        .unwrap_or(Form::Utc)
}

fn wall_shift(form: Form, ms: i64) -> i64 {
    match form {
        Form::Zoned(tz) => {
            let zone = Zone::Named(tz);
            zone.instant_of(&zone.wall_of(ms)) - ms
        }
        _ => 0,
    }
}

fn event_forms(member: &Member, master_rule: Option<&Rule>) -> (Form, Form, i64) {
    let zoned_start = form_of(member, master_rule);
    let start = if member.rule.is_some() { zoned_start } else { exact_form(zoned_start, member.starts_ms) };
    let end_ms = if member.all_day {
        all_day_end_exclusive(member, zoned_start)
    } else if member.rule.is_some() {
        member.ends_ms.saturating_add(wall_shift(zoned_start, member.starts_ms))
    } else {
        member.ends_ms
    };
    (start, exact_form(end_form_of(member, master_rule), end_ms), end_ms)
}

fn exact_form(form: Form, ms: i64) -> Form {
    if wall_shift(form, ms).abs() < 1_000 {
        form
    } else {
        Form::Utc
    }
}

fn recurrence_form(all_day: bool, master_form: Option<Form>, ms: i64) -> Form {
    match master_form {
        Some(Form::Zoned(tz)) => exact_form(Form::Zoned(tz), ms),
        Some(Form::Utc) => Form::Utc,
        Some(Form::Date(tz)) if all_day => Form::Date(tz),
        _ if all_day => Form::Date(all_day_tz(ms, None)),
        _ => Form::Utc,
    }
}

fn all_day_end_exclusive(member: &Member, form: Form) -> i64 {
    let tz = match form {
        Form::Date(tz) => tz,
        _ => all_day_tz(member.starts_ms, None),
    };
    all_day_exclusive_ms(member.starts_ms, member.ends_ms, tz)
}

pub(crate) fn all_day_last_key(starts_ms: i64, ends_ms: i64) -> String {
    let tz = all_day_tz(starts_ms, None);
    let exclusive = all_day_exclusive_ms(starts_ms, ends_ms.max(starts_ms), tz);
    format_basic_date(&all_day_date(exclusive - 1, Some(tz)))
}

fn all_day_exclusive_ms(starts_ms: i64, ends_ms: i64, tz: Tz) -> i64 {
    let zone = Zone::Named(tz);
    let host = host_zone();
    let first = all_day_date(starts_ms, Some(tz));
    let start_day = day_number(first.year, first.month, first.day);
    let longest = MAX_OCCURRENCE_SPAN_MS / DAY_MS;
    let days = (ends_ms.saturating_sub(starts_ms).max(0) + DAY_MS / 2) / DAY_MS;
    let mut end_day = start_day + days.clamp(1, longest);
    let day_wall = |day: i64| {
        let (y, m, d) = civil_from_days(day);
        date_wall(y, m, d)
    };
    let too_long = |day: i64| {
        let (a, b) = (day_wall(start_day), day_wall(day));
        zone.instant_of(&b) - zone.instant_of(&a) > MAX_OCCURRENCE_SPAN_MS
            || host.instant_of(&b) - host.instant_of(&a) > MAX_OCCURRENCE_SPAN_MS
    };
    while end_day > start_day + 1 && too_long(end_day) {
        end_day -= 1;
    }
    zone.instant_of(&day_wall(end_day))
}

pub(crate) fn extra_object(blob: &Map<String, Value>) -> Option<&Map<String, Value>> {
    let o = blob.get("ics_extra")?.as_object()?;
    if o.get("v").and_then(Value::as_i64) == Some(1) {
        Some(o)
    } else {
        None
    }
}

fn extra_strings<'a>(extra: Option<&'a Map<String, Value>>, key: &str) -> Vec<&'a str> {
    extra
        .and_then(|o| o.get(key))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn checked_line(raw: &str) -> Option<ContentLine> {
    if raw.is_empty() || raw.len() > MAX_EXTRA_LINE_BYTES || has_bad_control(raw) {
        return None;
    }
    let line = parse_content_line(raw).ok()?;
    if line.name.is_empty() || line.name.len() > MAX_NAME_BYTES || !line.name.bytes().all(is_name_byte) {
        return None;
    }
    Some(line)
}

fn clean_params(stored: Option<&str>, drop: &[&str]) -> String {
    let Some(stored) = stored.filter(|s| s.starts_with(';')) else {
        return String::new();
    };
    let Some(line) = checked_line(&format!("X-P{stored}:x")) else {
        return String::new();
    };
    let kept: Vec<_> = line
        .params
        .iter()
        .filter(|p| !drop.contains(&p.name.as_str()))
        .cloned()
        .collect();
    format_params(&kept)
}

fn clean_email(email: &str) -> String {
    email
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect()
}

fn valid_email(email: &str) -> bool {
    let cleaned = clean_email(email);
    cleaned.contains('@') && utf16_len(&cleaned) <= MAX_EMAIL_UNITS
}

fn partstat(response: &str) -> &'static str {
    match response {
        "accepted" => "ACCEPTED",
        "declined" => "DECLINED",
        "tentative" => "TENTATIVE",
        _ => "NEEDS-ACTION",
    }
}

pub(crate) fn reminder_trigger(minutes: i64) -> String {
    let minutes = minutes.clamp(0, MAX_REMINDER_MINUTES);
    if minutes == 0 {
        "PT0S".to_string()
    } else if minutes % 1440 == 0 {
        format!("-P{}D", minutes / 1440)
    } else if minutes % 60 == 0 {
        format!("-PT{}H", minutes / 60)
    } else {
        format!("-PT{minutes}M")
    }
}

fn reminder_minutes(blob: &Map<String, Value>) -> Option<i64> {
    let n = blob.get("reminder_minutes")?.as_f64()?;
    if !n.is_finite() {
        return Some(0);
    }
    Some(n.trunc().clamp(0.0, MAX_REMINDER_MINUTES as f64) as i64)
}

pub(crate) fn normalized_tags(blob: &Map<String, Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in blob.get("tags").and_then(Value::as_array).into_iter().flatten() {
        let Some(text) = raw.as_str() else {
            continue;
        };
        let tag = truncate_units(text.trim(), MAX_TAG_UNITS);
        if tag.is_empty() || !seen.insert(tag.to_lowercase()) {
            continue;
        }
        out.push(tag);
        if out.len() >= MAX_TAGS {
            break;
        }
    }
    out
}

pub(crate) fn normalized_sequence(blob: &Map<String, Value>) -> i64 {
    blob.get("sequence")
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite() && *n >= 0.0)
        .map(|n| n.floor().min(MAX_SEQUENCE as f64) as i64)
        .unwrap_or(0)
}

fn aster_fields_line(blob: &Map<String, Value>) -> String {
    let json = Zeroizing::new(Value::Object(normalize_aster(blob, false)).to_string());
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
    format!("{ASTER_FIELDS}:{encoded}")
}

struct Event<'a> {
    out: &'a mut String,
    props: usize,
}

impl Event<'_> {
    fn push(&mut self, line: &str) {
        push_folded(self.out, line);
        self.props += 1;
    }
}

fn valid_component(lines: &[&str]) -> Option<String> {
    let (first, rest) = lines.split_first()?;
    let (last, middle) = rest.split_last()?;
    let begin = checked_line(first)?;
    let end = checked_line(last)?;
    if begin.name != "BEGIN" || end.name != "END" || !begin.params.is_empty() || !end.params.is_empty() {
        return None;
    }
    let name = begin.value.trim().to_ascii_uppercase();
    if name.is_empty() || name.len() > MAX_NAME_BYTES || !name.bytes().all(is_name_byte) {
        return None;
    }
    if end.value.trim().to_ascii_uppercase() != name || BLOCKED_CHILDREN.contains(&name.as_str()) {
        return None;
    }
    if middle.len() > MAX_PROPS_PER_COMPONENT {
        return None;
    }
    for raw in middle {
        let line = checked_line(raw)?;
        if line.name == "BEGIN" || line.name == "END" {
            return None;
        }
    }
    Some(name)
}

fn stored_reminder_alarm(extra: Option<&Map<String, Value>>, minutes: i64) -> Option<Vec<&str>> {
    let lines = extra_strings(extra, "reminder_alarm");
    if valid_component(&lines).as_deref() != Some("VALARM") {
        return None;
    }
    let mut triggers = lines.iter().filter_map(|raw| checked_line(raw)).filter(|line| line.name == "TRIGGER");
    let trigger = match (triggers.next(), triggers.next()) {
        (Some(t), None) => t,
        _ => return None,
    };
    if trigger_minutes(&trigger) == Some(minutes) {
        Some(lines)
    } else {
        None
    }
}

fn push_conference(event: &mut Event, extra: Option<&Map<String, Value>>, url: &str) {
    let stored = extra
        .and_then(|o| o.get("conference_line"))
        .and_then(Value::as_str)
        .and_then(|raw| checked_line(raw).map(|line| (raw, line)))
        .filter(|(_, line)| line.name == "CONFERENCE");
    if let Some((raw, line)) = &stored {
        if safe_http_url(&line.value).as_deref() == Some(url) {
            event.push(raw);
            return;
        }
    }
    let extra_url = extra_strings(extra, "props")
        .into_iter()
        .filter_map(checked_line)
        .any(|line| line.name == "URL");
    if stored.is_some() || extra_url {
        event.push(&format!("CONFERENCE;VALUE=URI:{url}"));
    } else {
        event.push(&format!("URL:{url}"));
    }
}

fn push_extra_props(event: &mut Event, extra: Option<&Map<String, Value>>, has_organizer: bool) {
    for raw in extra_strings(extra, "props") {
        if event.props >= MAX_PROPS_PER_COMPONENT {
            break;
        }
        let Some(line) = checked_line(raw) else {
            continue;
        };
        let name = line.name.as_str();
        if REGENERATED_PROPS.contains(&name) || EXTRA_EXCLUDED.contains(&name) {
            continue;
        }
        if name == "RDATE" && line.param_upper("VALUE").as_deref() != Some("PERIOD") {
            continue;
        }
        if name == "ORGANIZER" && has_organizer {
            continue;
        }
        event.push(raw);
    }
}

fn push_extra_components(out: &mut String, extra: Option<&Map<String, Value>>, mut alarms: usize) {
    let mut count = alarms;
    let Some(items) = extra.and_then(|o| o.get("components")).and_then(Value::as_array) else {
        return;
    };
    for item in items {
        if count >= MAX_COMPONENTS {
            break;
        }
        let Some(array) = item.as_array() else {
            continue;
        };
        let lines: Vec<&str> = array.iter().filter_map(Value::as_str).collect();
        if lines.len() != array.len() {
            continue;
        }
        let Some(name) = valid_component(&lines) else {
            continue;
        };
        if name == "VALARM" {
            if alarms >= MAX_VALARMS {
                continue;
            }
            alarms += 1;
        }
        for line in &lines {
            push_folded(out, line);
        }
        count += 1;
    }
}

fn push_list(event: &mut Event, name: &str, form: Form, values: &[i64]) {
    let mut keys: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for ms in values {
        let value = form.value(*ms);
        if seen.insert(value.clone()) {
            keys.push(value);
        }
    }
    if keys.is_empty() {
        return;
    }
    event.push(&format!("{name}{}:{}", form.params(), keys.join(",")));
}

const RENDER_TEXT_STEPS: [usize; 5] = [MAX_TEXT_FIELD_UNITS, 8_192, 1_024, 128, 0];
const WHOLE_TEXT_STEPS: [usize; 1] = [MAX_TEXT_FIELD_UNITS];

fn render_event(
    out: &mut String,
    uid: &str,
    member: &Member,
    master_rule: Option<&Rule>,
    master_form: Option<Form>,
    override_ms: &[i64],
    text_units: usize,
) {
    let blob = member.blob;
    let (form, end_form, end_ms) = event_forms(member, master_rule);
    let extra = extra_object(blob);
    push_folded(out, "BEGIN:VEVENT");
    let mut event = Event { out, props: 0 };
    event.push(&format!("UID:{uid}"));
    event.push(&format!("DTSTAMP:{}", stamp_text(member.updated_ms)));
    event.push(&format!("CREATED:{}", stamp_text(member.created_ms)));
    event.push(&format!("LAST-MODIFIED:{}", stamp_text(member.updated_ms)));
    event.push(&format!("SEQUENCE:{}", normalized_sequence(blob)));
    event.push(&format!("DTSTART{}:{}", form.params(), form.value(member.starts_ms)));
    event.push(&format!("DTEND{}:{}", end_form.params(), end_form.value(end_ms)));
    if let Some(ms) = member.recurrence_ms {
        let id_form = recurrence_form(member.all_day, master_form, ms);
        event.push(&format!("RECURRENCE-ID{}:{}", id_form.params(), id_form.value(ms)));
    }
    if let Some(rule) = &member.rule {
        let hint = match form {
            Form::Date(tz) => Some(tz),
            _ => None,
        };
        let zone = match hint {
            Some(tz) if member.all_day => Zone::Named(tz),
            _ => series_zone(rule, member.starts_ms, member.all_day),
        };
        let produced = rule_produces_start(rule, member.starts_ms, member.all_day);
        let counted;
        let emitted = if produced {
            rule
        } else {
            counted = Rule { count: rule.count.map(|c| c.saturating_add(1).min(MAX_COUNT)), ..rule.clone() };
            &counted
        };
        let rrule = match clamped_rule(emitted, &zone.wall_of(member.starts_ms)) {
            Some(clamped) => rule_to_rrule(&clamped, member.all_day, hint),
            None => rule_to_rrule(emitted, member.all_day, hint),
        };
        event.push(&format!("RRULE:{rrule}"));
        let skip: BTreeSet<String> = override_ms
            .iter()
            .map(|ms| exception_key(*ms, member.all_day, &zone))
            .collect();
        let mut exdates: Vec<i64> = normalize_iso_list(blob.get("recurrence_exceptions"), MAX_BLOB_EXDATES)
            .iter()
            .filter_map(|e| iso_to_ms(e))
            .filter(|ms| renderable(*ms) && !skip.contains(&exception_key(*ms, member.all_day, &zone)))
            .collect();
        let start_key = exception_key(member.starts_ms, member.all_day, &zone);
        let start_is_extra = rule
            .extra_dates
            .iter()
            .filter_map(|e| iso_to_ms(e))
            .any(|ms| exception_key(ms, member.all_day, &zone) == start_key);
        if !produced && !start_is_extra && !skip.contains(&start_key) {
            exdates.insert(0, member.starts_ms);
        }
        push_list(&mut event, "EXDATE", form, &exdates);
        let rdates: Vec<i64> = rule.extra_dates.iter().filter_map(|e| iso_to_ms(e)).filter(|ms| renderable(*ms)).collect();
        let rdate_form = if rdates.iter().any(|ms| wall_shift(form, *ms).abs() >= 1_000) { Form::Utc } else { form };
        push_list(&mut event, "RDATE", rdate_form, &rdates);
    }
    let title = truncate_units(string_field(blob, "title"), MAX_TITLE_UNITS.min(text_units));
    event.push(&format!("SUMMARY:{}", escape_text(&title)));
    let description = truncate_units(string_field(blob, "description"), MAX_DESCRIPTION_UNITS.min(text_units));
    if !description.is_empty() {
        event.push(&format!("DESCRIPTION:{}", escape_text(&description)));
    }
    let location = truncate_units(string_field(blob, "location"), MAX_LOCATION_UNITS.min(text_units));
    if !location.is_empty() {
        event.push(&format!("LOCATION:{}", escape_text(&location)));
    }
    let status = match string_field(blob, "status") {
        "tentative" => "TENTATIVE",
        "cancelled" => "CANCELLED",
        _ => "CONFIRMED",
    };
    event.push(&format!("STATUS:{status}"));
    let transp = if string_field(blob, "availability") == "free" { "TRANSPARENT" } else { "OPAQUE" };
    event.push(&format!("TRANSP:{transp}"));
    match string_field(blob, "visibility") {
        "public" => event.push("CLASS:PUBLIC"),
        "private" => event.push("CLASS:PRIVATE"),
        _ => {}
    }
    if let Some(url) = safe_http_url(string_field(blob, "conference_url")) {
        push_conference(&mut event, extra, &url);
    }
    let organizer = truncate_units(string_field(blob, "organizer_email").trim(), MAX_EMAIL_UNITS);
    let has_organizer = valid_email(&organizer);
    if has_organizer {
        let params = clean_params(extra.and_then(|o| o.get("organizer_params")).and_then(Value::as_str), &[]);
        event.push(&format!("ORGANIZER{params}:mailto:{}", clean_email(&organizer)));
    }
    let attendee_params = extra.and_then(|o| o.get("attendee_params")).and_then(Value::as_object);
    let mut seen = BTreeSet::new();
    let mut attendees = 0;
    for raw in blob.get("attendees").and_then(Value::as_array).into_iter().flatten() {
        if attendees >= MAX_ATTENDEES {
            break;
        }
        let Some(o) = raw.as_object() else {
            continue;
        };
        let email = truncate_units(o.get("email").and_then(Value::as_str).unwrap_or("").trim(), MAX_EMAIL_UNITS);
        if !valid_email(&email) || !seen.insert(email.to_lowercase()) {
            continue;
        }
        let chair = o.get("is_organizer") == Some(&Value::Bool(true));
        let name = o
            .get("display_name")
            .and_then(Value::as_str)
            .map(|n| quote_param_value(&truncate_units(n.trim(), MAX_DISPLAY_NAME_UNITS)))
            .filter(|n| !n.is_empty() && n != "\"\"")
            .map(|n| format!(";CN={n}"))
            .unwrap_or_default();
        let role = if chair { ";ROLE=CHAIR" } else { "" };
        let drop: &[&str] = if chair { &["CN", "PARTSTAT", "ROLE"] } else { &["CN", "PARTSTAT"] };
        let stored = attendee_params
            .and_then(|p| p.get(&email.to_lowercase()))
            .and_then(Value::as_str);
        let params = clean_params(stored, drop);
        let response = o.get("response").and_then(Value::as_str).unwrap_or("");
        event.push(&format!(
            "ATTENDEE{name};PARTSTAT={}{role}{params}:mailto:{}",
            partstat(response),
            clean_email(&email)
        ));
        attendees += 1;
    }
    let tags = normalized_tags(blob);
    if !tags.is_empty() {
        let escaped: Vec<String> = tags.iter().map(|t| escape_text(t)).collect();
        event.push(&format!("CATEGORIES:{}", escaped.join(",")));
    }
    event.push(&aster_fields_line(blob));
    push_extra_props(&mut event, extra, has_organizer);
    let out = event.out;
    let mut alarms = 0;
    if let Some(minutes) = reminder_minutes(blob) {
        if let Some(lines) = stored_reminder_alarm(extra, minutes) {
            for line in &lines {
                push_folded(out, line);
            }
        } else {
            push_folded(out, "BEGIN:VALARM");
            push_folded(out, "ACTION:DISPLAY");
            push_folded(out, &format!("DESCRIPTION:{}", escape_text(&title)));
            push_folded(out, &format!("TRIGGER:{}", reminder_trigger(minutes)));
            push_folded(out, "END:VALARM");
        }
        alarms = 1;
    }
    push_extra_components(out, extra, alarms);
    push_folded(out, "END:VEVENT");
}

fn timezone_window(members: &[&Member]) -> (i64, i64) {
    let earliest = members.iter().map(|m| m.starts_ms).min().unwrap_or(0);
    let mut latest = members.iter().map(|m| m.ends_ms).max().unwrap_or(earliest);
    for member in members {
        if let Some(end) = member.rule.as_ref().and_then(|r| r.rough_end_ms(member.starts_ms)) {
            latest = latest.max(end);
        }
    }
    let updated = members.iter().map(|m| m.updated_ms).max().unwrap_or(earliest);
    latest = latest.max(updated.saturating_add(TIMEZONE_TAIL_MS));
    let from = earliest.saturating_sub(TIMEZONE_LEAD_MS).clamp(min_ms(), max_ms());
    let to = latest.clamp(min_ms(), max_ms()).max(from);
    (from, to)
}

pub(crate) fn render_resource(
    members: &[&Map<String, Value>],
    uid_override: Option<&str>,
    stamps: &[(i64, i64)],
) -> Result<Zeroizing<String>, IcsError> {
    render_with_steps(members, uid_override, stamps, &RENDER_TEXT_STEPS, false)
}

pub(crate) fn check_resource(
    members: &[&Map<String, Value>],
    uid_override: Option<&str>,
    stamps: &[(i64, i64)],
) -> Result<(), IcsError> {
    render_with_steps(members, uid_override, stamps, &WHOLE_TEXT_STEPS, true).map(|_| ())
}

fn render_with_steps(
    members: &[&Map<String, Value>],
    uid_override: Option<&str>,
    stamps: &[(i64, i64)],
    steps: &[usize],
    strict: bool,
) -> Result<Zeroizing<String>, IcsError> {
    if members.is_empty() {
        return Err(IcsError::ValidCalendarData);
    }
    let mut master: Option<Member> = None;
    let mut overrides: Vec<Member> = Vec::new();
    for (position, blob) in members.iter().enumerate() {
        let member = build_member(blob, stamps.get(position))?;
        if member.recurrence_ms.is_some() {
            overrides.push(member);
        } else if master.is_some() {
            return Err(IcsError::ValidObjectResource);
        } else {
            master = Some(member);
        }
    }
    overrides.sort_by_key(|m| m.recurrence_ms);
    overrides.dedup_by_key(|m| m.recurrence_ms);
    let uid = match uid_override {
        Some(uid) => uid.to_string(),
        None => master
            .iter()
            .chain(overrides.iter())
            .find_map(|m| normalize_identifier(m.blob.get("uid")))
            .ok_or(IcsError::ValidCalendarData)?,
    };
    if !valid_uid(&uid) {
        return Err(IcsError::ValidCalendarData);
    }
    let master_rule = master.as_ref().and_then(|m| m.rule.as_ref());
    let all: Vec<&Member> = master.iter().chain(overrides.iter()).collect();
    if all.len() > MAX_VEVENTS {
        return Err(IcsError::MaxResourceSize);
    }
    let master_form = master.as_ref().map(|m| event_forms(m, None).0);
    let mut zones: Vec<Tz> = Vec::new();
    for member in &all {
        let (start, end, _) = event_forms(member, master_rule);
        for form in [start, end] {
            if let Form::Zoned(tz) = form {
                if !zones.contains(&tz) {
                    zones.push(tz);
                }
            }
        }
    }
    zones.sort_by_key(|tz| tz.name());
    let mut head = Zeroizing::new(String::new());
    push_folded(&mut head, "BEGIN:VCALENDAR");
    push_folded(&mut head, "VERSION:2.0");
    push_folded(&mut head, &format!("PRODID:{PRODID}"));
    push_folded(&mut head, "CALSCALE:GREGORIAN");
    if let Some(master) = &master {
        for raw in extra_strings(extra_object(master.blob), "calendar_props") {
            let Some(line) = checked_line(raw) else {
                continue;
            };
            if CALENDAR_REGENERATED.contains(&line.name.as_str()) {
                continue;
            }
            push_folded(&mut head, raw);
        }
    }
    if !zones.is_empty() {
        let (from, to) = timezone_window(&all);
        for tz in &zones {
            render_vtimezone(&mut head, *tz, from, to);
        }
    }
    let override_ms: Vec<i64> = overrides.iter().filter_map(|m| m.recurrence_ms).collect();
    for &text_units in steps {
        let mut out = Zeroizing::new(head.as_str().to_owned());
        if let Some(master) = &master {
            render_event(&mut out, &uid, master, None, None, &override_ms, text_units);
        }
        for member in &overrides {
            render_event(&mut out, &uid, member, master_rule, master_form, &[], text_units);
        }
        push_folded(&mut out, "END:VCALENDAR");
        let checked = if strict { parse_tree(out.as_bytes()).map(|_| ()) } else { split_lines(out.as_bytes()).map(|_| ()) };
        match checked {
            Err(IcsError::MaxResourceSize) => continue,
            Err(error) if strict => return Err(error),
            _ => return Ok(out),
        }
    }
    Err(IcsError::MaxResourceSize)
}
