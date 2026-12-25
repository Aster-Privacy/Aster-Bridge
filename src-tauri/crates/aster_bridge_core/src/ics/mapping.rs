//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use base64::Engine;
use chrono_tz::Tz;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::civil::{
    civil_from_days, date_wall, day_number, digits, format_iso, valid_wall, wall_from_ms, wall_to_ms, Wall,
};
use super::lexer::{parse_content_line, quote_param_value, split_text_list, unescape_text, ContentLine};
use super::limits::{
    DAY_MS, MAX_ASTER_FIELDS_BYTES, MAX_ATTENDEES, MAX_ATTENDEE_PARAMS_JSON_BYTES, MAX_CONFERENCE_URL_UNITS,
    MAX_DESCRIPTION_UNITS, MAX_DISPLAY_NAME_UNITS, MAX_EMAIL_UNITS, MAX_EXTRA_DATES, MAX_EXTRA_ENTRIES,
    MAX_BLOB_EXDATES, MAX_COMPONENT_BODIES_BYTES, MAX_EXTRA_JSON_BYTES, MAX_EXTRA_LINE_BYTES, MAX_LOCATION_UNITS, MAX_OCCURRENCE_SPAN_MS,
    MAX_REMINDER_MINUTES, MAX_TAGS, MAX_TAG_UNITS, MAX_TITLE_UNITS, MAX_UID_BYTES, MAX_YEAR, MIN_YEAR, PRODID,
};
use super::parse::{parse_tree, Node};
use super::rrule::{iso_to_ms, normalize_iso, parse_rrule, rule_produces_start, unclamp_rule, Rule};
use super::tz::{fixed_offset_name, host_zone, match_iana, resolve_named, CustomZone, Zone};
use super::{Component, IcsError, Resource};

pub(crate) const OVERRIDE_ID: &str = "X-ASTER-OVERRIDE-ID";
pub(crate) const ASTER_FIELDS: &str = "X-ASTER-FIELDS";

pub(crate) const REGENERATED_PROPS: &[&str] = &[
    "BEGIN",
    "END",
    "UID",
    "DTSTAMP",
    "CREATED",
    "LAST-MODIFIED",
    "SEQUENCE",
    "DTSTART",
    "DTEND",
    "DURATION",
    "RECURRENCE-ID",
    "RRULE",
    "EXRULE",
    "EXDATE",
    "SUMMARY",
    "DESCRIPTION",
    "LOCATION",
    "TRANSP",
    "CLASS",
    ASTER_FIELDS,
    OVERRIDE_ID,
];

pub(crate) const CALENDAR_REGENERATED: &[&str] = &["BEGIN", "END", "VERSION", "PRODID", "CALSCALE", "METHOD"];

pub(crate) const ASTER_KEYS: &[&str] = &[
    "color",
    "event_kind",
    "is_completed",
    "working_location",
    "guests_can_modify",
    "guests_can_invite",
    "guests_can_see_guests",
    "task_meta",
];

#[derive(Default)]
pub(crate) struct Extra {
    pub props: Vec<String>,
    pub components: Vec<Vec<String>>,
    pub reminder_alarm: Vec<String>,
    pub conference_line: Option<String>,
    pub calendar_props: Vec<String>,
    pub attendee_params: Map<String, Value>,
    pub organizer_params: Option<String>,
}

pub(crate) struct Fields {
    pub uid: String,
    pub recurrence_id: Option<String>,
    pub recurrence_id_date: bool,
    pub title: String,
    pub description: String,
    pub location: String,
    pub starts_ms: i64,
    pub ends_ms: i64,
    pub all_day: bool,
    pub start_zone: Option<String>,
    pub end_zone: Option<String>,
    pub status: Option<&'static str>,
    pub attendees: Vec<Value>,
    pub tags: Vec<String>,
    pub reminder_minutes: Option<i64>,
    pub availability: &'static str,
    pub visibility: &'static str,
    pub conference_url: String,
    pub rule: Option<Rule>,
    pub exceptions: Vec<String>,
    pub sequence: i64,
    pub organizer_email: Option<String>,
    pub aster: Option<Map<String, Value>>,
    pub extra: Extra,
}

pub(crate) struct Ctx {
    zones: BTreeMap<String, (Zone, Option<usize>)>,
    pub calendar_props: Vec<String>,
}

pub(crate) fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

pub(crate) fn truncate_units(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut units = 0;
    for c in text.chars() {
        units += c.len_utf16();
        if units > max {
            break;
        }
        out.push(c);
    }
    out
}

fn year_check(year: i64) -> Result<(), IcsError> {
    if year < i64::from(MIN_YEAR) {
        return Err(IcsError::MinDateTime);
    }
    if year > i64::from(MAX_YEAR) {
        return Err(IcsError::MaxDateTime);
    }
    Ok(())
}

pub(crate) fn build_ctx(root: &Node) -> Result<Ctx, IcsError> {
    let mut zones = BTreeMap::new();
    for (index, child) in root.children.iter().enumerate() {
        if child.name != "VTIMEZONE" {
            continue;
        }
        let mut ids = child.all("TZID");
        let tzid = match (ids.next(), ids.next()) {
            (Some(line), None) => line.value.trim().to_string(),
            _ => return Err(IcsError::ValidCalendarData),
        };
        if tzid.is_empty() || zones.contains_key(&tzid) {
            return Err(IcsError::ValidCalendarData);
        }
        let zone = match resolve_named(&tzid) {
            Some(tz) => Zone::Named(tz),
            None => {
                let custom = CustomZone::from_node(child)?;
                match custom
                    .single_offset()
                    .and_then(fixed_offset_name)
                    .or_else(|| match_iana(&custom))
                {
                    Some(tz) => Zone::Named(tz),
                    None => Zone::Custom(Arc::new(custom)),
                }
            }
        };
        zones.insert(tzid, (zone, Some(index)));
    }
    let mut calendar_props = Vec::new();
    for prop in &root.props {
        match prop.name.as_str() {
            "VERSION" => {
                if prop.value.trim() != "2.0" {
                    return Err(IcsError::ValidCalendarData);
                }
            }
            "PRODID" => {}
            "CALSCALE" => {
                if !prop.value.trim().eq_ignore_ascii_case("GREGORIAN") {
                    return Err(IcsError::ValidCalendarData);
                }
            }
            "METHOD" => {}
            _ => {
                if prop.raw.len() <= MAX_EXTRA_LINE_BYTES {
                    calendar_props.push(prop.raw.clone());
                }
            }
        }
    }
    Ok(Ctx { zones, calendar_props })
}

impl Ctx {
    fn zone_for(&self, tzid: &str) -> Result<Zone, IcsError> {
        let key = tzid.trim();
        if let Some((zone, _)) = self.zones.get(key) {
            return Ok(zone.clone());
        }
        resolve_named(key).map(Zone::Named).ok_or(IcsError::ValidCalendarData)
    }

    fn vtimezone_index(&self, tzid: &str) -> Option<usize> {
        self.zones.get(tzid.trim()).and_then(|(_, i)| *i)
    }
}

pub(crate) struct Stamp {
    pub ms: i64,
    pub date: bool,
    pub zone: Option<Zone>,
    pub utc: bool,
}

pub(crate) fn parse_stamp_value(value: &str, date_only: bool, zone: Option<&Zone>) -> Result<(i64, bool, bool), IcsError> {
    let b = value.trim().as_bytes();
    let digit = |s: &[u8]| digits(s).ok_or(IcsError::ValidCalendarData);
    if b.len() < 8 {
        return Err(IcsError::ValidCalendarData);
    }
    let year = digit(&b[0..4])?;
    let mut wall = date_wall(year, digit(&b[4..6])?, digit(&b[6..8])?);
    if b.len() == 8 {
        if !valid_wall(&wall) {
            return Err(IcsError::ValidCalendarData);
        }
        year_check(year)?;
        return Ok((host_zone().instant_of(&wall), true, false));
    }
    if date_only || !(b.len() == 15 || b.len() == 16) || b[8] != b'T' {
        return Err(IcsError::ValidCalendarData);
    }
    wall.hour = digit(&b[9..11])?;
    wall.minute = digit(&b[11..13])?;
    wall.second = digit(&b[13..15])?;
    if !valid_wall(&wall) {
        return Err(IcsError::ValidCalendarData);
    }
    year_check(year)?;
    if b.len() == 16 {
        if b[15] != b'Z' {
            return Err(IcsError::ValidCalendarData);
        }
        return Ok((wall_to_ms(&wall), false, true));
    }
    let ms = match zone {
        Some(zone) => zone.instant_of(&wall),
        None => host_zone().instant_of(&wall),
    };
    Ok((ms, false, false))
}

fn value_kind(line: &ContentLine) -> Result<Option<bool>, IcsError> {
    match line.param_upper("VALUE").as_deref() {
        None => Ok(None),
        Some("DATE") => Ok(Some(true)),
        Some("DATE-TIME") => Ok(Some(false)),
        Some(_) => Err(IcsError::ValidCalendarData),
    }
}

fn stamp_zone_name(stamp: &Stamp) -> Option<String> {
    if stamp.date || stamp.utc {
        return None;
    }
    let zone = stamp.zone.clone().unwrap_or_else(host_zone);
    zone.name().filter(|name| *name != Tz::UTC.name()).map(str::to_string)
}

pub(crate) fn parse_stamp(line: &ContentLine, ctx: &Ctx) -> Result<Stamp, IcsError> {
    let kind = value_kind(line)?;
    let zone = match line.param("TZID") {
        Some(tzid) => Some(ctx.zone_for(tzid)?),
        None => None,
    };
    let (ms, date, utc) = parse_stamp_value(&line.value, kind == Some(true), zone.as_ref())?;
    if kind == Some(false) && date {
        return Err(IcsError::ValidCalendarData);
    }
    Ok(Stamp {
        ms,
        date,
        zone: if date || utc { None } else { zone },
        utc,
    })
}

fn stamp_list(
    line: &ContentLine,
    ctx: &Ctx,
    out: &mut Vec<String>,
    seen: &mut BTreeSet<(String, bool, String)>,
    limit: usize,
    anchor: Option<(&Zone, &Wall)>,
) -> Result<(), IcsError> {
    let kind = value_kind(line)?;
    let zone = match line.param("TZID") {
        Some(tzid) => Some(ctx.zone_for(tzid)?),
        None => None,
    };
    let tzid = line.param("TZID").unwrap_or_default().to_string();
    for part in line.value.split(',') {
        if !seen.insert((tzid.clone(), kind == Some(true), part.to_string())) {
            continue;
        }
        if seen.len() > limit.saturating_mul(2) {
            return Err(IcsError::MaxInstances);
        }
        let (ms, date, _) = parse_stamp_value(part, kind == Some(true), zone.as_ref())?;
        if kind == Some(false) && date {
            return Err(IcsError::ValidCalendarData);
        }
        let ms = match anchor {
            Some((series_zone, time)) if date => {
                let day = host_zone().wall_of(ms);
                series_zone.instant_of(&Wall {
                    year: day.year,
                    month: day.month,
                    day: day.day,
                    hour: time.hour,
                    minute: time.minute,
                    second: time.second,
                    millisecond: time.millisecond,
                })
            }
            _ => ms,
        };
        let iso = format_iso(ms);
        if !out.contains(&iso) {
            if out.len() >= limit {
                return Err(IcsError::MaxInstances);
            }
            out.push(iso);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Length {
    days: i64,
    ms: i64,
}

fn parse_duration(value: &str) -> Option<i64> {
    parse_length(value).map(|length| length.days * DAY_MS + length.ms)
}

fn zone_of(start: &Stamp) -> Zone {
    match start.utc {
        true => Zone::Named(Tz::UTC),
        false => start.zone.clone().unwrap_or_else(host_zone),
    }
}

fn end_after(start: &Stamp, length: Length) -> i64 {
    if length.days == 0 {
        return start.ms.saturating_add(length.ms);
    }
    let zone = zone_of(start);
    let wall = wall_to_ms(&zone.wall_of(start.ms)).saturating_add(length.days * DAY_MS);
    zone.instant_of(&wall_from_ms(wall)).saturating_add(length.ms)
}

fn parse_length(value: &str) -> Option<Length> {
    let b = value.trim().as_bytes();
    let mut i = 0;
    let mut sign = 1;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        if b[i] == b'-' {
            sign = -1;
        }
        i += 1;
    }
    if i >= b.len() || b[i] != b'P' {
        return None;
    }
    i += 1;
    let (mut days, mut ms) = (0_i64, 0_i64);
    let mut in_time = false;
    let mut last_rank = 0;
    while i < b.len() {
        if b[i] == b'T' {
            if in_time {
                return None;
            }
            in_time = true;
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i >= b.len() {
            return None;
        }
        let n = digits(&b[start..i])?;
        let (rank, unit) = match (in_time, b[i]) {
            (false, b'W') => (1, 7),
            (false, b'D') => (2, 1),
            (true, b'H') => (3, 3_600_000),
            (true, b'M') => (4, 60_000),
            (true, b'S') => (5, 1_000),
            _ => return None,
        };
        if rank <= last_rank {
            return None;
        }
        last_rank = rank;
        let part = if in_time { &mut ms } else { &mut days };
        *part = part.saturating_add(n.saturating_mul(unit));
        i += 1;
    }
    if days.saturating_mul(DAY_MS).saturating_add(ms) > MAX_OCCURRENCE_SPAN_MS {
        return None;
    }
    Some(Length { days: sign * days, ms: sign * ms })
}

fn single_slot<'a>(slot: &mut Option<&'a ContentLine>, line: &'a ContentLine) -> Result<(), IcsError> {
    if slot.is_some() {
        return Err(IcsError::ValidCalendarData);
    }
    *slot = Some(line);
    Ok(())
}

fn text_value(line: &ContentLine, max_units: usize) -> Result<String, IcsError> {
    let text = unescape_text(&line.value)?;
    if utf16_len(&text) > max_units {
        return Err(IcsError::MaxResourceSize);
    }
    Ok(text)
}

pub(crate) fn parse_mailto(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.len() < 7 || !trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"mailto:") {
        return None;
    }
    let email = trimmed[7..].trim();
    if email.is_empty()
        || !email.contains('@')
        || email.chars().any(|c| c.is_control() || c.is_whitespace())
        || utf16_len(email) > MAX_EMAIL_UNITS
    {
        return None;
    }
    Some(email.to_string())
}

pub(crate) fn lower_domain(email: &str) -> String {
    match email.rsplit_once('@') {
        Some((local, domain)) => format!("{local}@{}", domain.to_lowercase()),
        None => email.to_string(),
    }
}

pub(crate) fn format_params(params: &[super::lexer::Param]) -> String {
    let mut out = String::new();
    for param in params {
        out.push(';');
        out.push_str(&param.name);
        out.push('=');
        let values: Vec<String> = param.values.iter().map(|v| quote_param_value(v)).collect();
        out.push_str(&values.join(","));
    }
    out
}

pub(crate) fn safe_http_url(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) || utf16_len(trimmed) > MAX_CONFERENCE_URL_UNITS {
        return None;
    }
    Some(trimmed.to_string())
}

fn alarm_minutes(alarm: &Node, action: &str) -> Option<i64> {
    if !alarm.children.is_empty() {
        return None;
    }
    let allowed = ["ACTION", "TRIGGER", "DESCRIPTION", "UID", "ACKNOWLEDGED", "RELATED-TO", "ATTACH"];
    if alarm
        .props
        .iter()
        .any(|p| !allowed.contains(&p.name.as_str()) && !p.name.starts_with("X-"))
    {
        return None;
    }
    let mut actions = alarm.all("ACTION");
    match (actions.next(), actions.next()) {
        (Some(a), None) if a.value.trim().eq_ignore_ascii_case(action) => {}
        _ => return None,
    }
    let mut triggers = alarm.all("TRIGGER");
    let trigger = match (triggers.next(), triggers.next()) {
        (Some(t), None) => t,
        _ => return None,
    };
    trigger_minutes(trigger)
}

pub(crate) fn trigger_minutes(trigger: &ContentLine) -> Option<i64> {
    if trigger.params.iter().any(|p| match p.name.as_str() {
        "VALUE" => !p.values.iter().all(|v| v.eq_ignore_ascii_case("DURATION")),
        "RELATED" => !p.values.iter().all(|v| v.eq_ignore_ascii_case("START")),
        _ => true,
    }) {
        return None;
    }
    let offset = parse_duration(&trigger.value)?;
    if offset > 0 || offset % 60_000 != 0 {
        return None;
    }
    let minutes = -offset / 60_000;
    if minutes > MAX_REMINDER_MINUTES {
        return None;
    }
    Some(minutes)
}

pub(crate) fn decode_aster_fields(value: &str) -> Result<Option<Map<String, Value>>, IcsError> {
    let trimmed = value.trim();
    if trimmed.len() > MAX_ASTER_FIELDS_BYTES * 2 {
        return Err(IcsError::MaxResourceSize);
    }
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed) else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    if bytes.len() > MAX_ASTER_FIELDS_BYTES {
        return Err(IcsError::MaxResourceSize);
    }
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(o)) => Ok(Some(normalize_aster(&o, true))),
        _ => Ok(None),
    }
}

fn bounded_string(value: Option<&Value>, max: usize) -> Option<Value> {
    value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && utf16_len(s) <= max)
        .map(|s| Value::from(s.to_string()))
}

fn normalize_task_meta(value: Option<&Value>) -> Value {
    let Some(o) = value.and_then(Value::as_object) else {
        return Value::Null;
    };
    let key = bounded_string(o.get("key"), 128);
    let list_id = bounded_string(o.get("list_id"), 128);
    let (Some(key), Some(list_id)) = (key, list_id) else {
        return Value::Null;
    };
    let mut out = Map::new();
    out.insert("key".into(), key);
    out.insert("list_id".into(), list_id);
    out.insert("parent_id".into(), bounded_string(o.get("parent_id"), 128).unwrap_or(Value::Null));
    out.insert(
        "position".into(),
        o.get("position")
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite())
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::from(0)),
    );
    out.insert("starred".into(), Value::Bool(o.get("starred").and_then(Value::as_bool).unwrap_or(false)));
    out.insert("has_date".into(), Value::Bool(o.get("has_date") != Some(&Value::Bool(false))));
    out.insert(
        "completed_at".into(),
        o.get("completed_at")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 64 && iso_to_ms(s).is_some())
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    out.insert("source_ref".into(), bounded_string(o.get("source_ref"), 512).unwrap_or(Value::Null));
    Value::Object(out)
}

fn normalize_aster_value(key: &str, value: Option<&Value>) -> Value {
    match key {
        "color" => value
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .filter(|s| s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit()))
            .map(Value::from)
            .unwrap_or(Value::Null),
        "event_kind" => Value::from(
            value
                .and_then(Value::as_str)
                .filter(|s| matches!(*s, "out_of_office" | "focus_time" | "task" | "working_location" | "default"))
                .unwrap_or("default"),
        ),
        "working_location" => value
            .and_then(Value::as_str)
            .filter(|s| matches!(*s, "home" | "office" | "other"))
            .map(Value::from)
            .unwrap_or(Value::Null),
        "is_completed" | "guests_can_modify" => Value::Bool(value.and_then(Value::as_bool).unwrap_or(false)),
        "guests_can_invite" | "guests_can_see_guests" => Value::Bool(value.and_then(Value::as_bool).unwrap_or(true)),
        "task_meta" => normalize_task_meta(value),
        _ => Value::Null,
    }
}

pub(crate) fn normalize_aster(source: &Map<String, Value>, only_present: bool) -> Map<String, Value> {
    let mut out = Map::new();
    for key in ASTER_KEYS {
        if only_present && !source.contains_key(*key) {
            continue;
        }
        out.insert((*key).to_string(), normalize_aster_value(key, source.get(*key)));
    }
    out
}

pub(crate) fn aster_default(key: &str) -> Value {
    normalize_aster_value(key, None)
}

fn push_extra_line(extra: &mut Extra, line: &ContentLine) -> Result<(), IcsError> {
    if line.raw.len() <= MAX_EXTRA_LINE_BYTES {
        extra.props.push(line.raw.clone());
    }
    Ok(())
}

fn extra_entries(extra: &Extra) -> usize {
    extra.props.len()
        + extra.components.iter().map(Vec::len).sum::<usize>()
        + extra.reminder_alarm.len()
        + usize::from(extra.conference_line.is_some())
        + extra.calendar_props.len()
}

fn shed_extra(extra: &mut Extra) {
    if check_extra(extra).is_ok() {
        return;
    }
    let mut entries = extra_entries(extra);
    let mut size = Zeroizing::new(extra_json_core(extra).to_string()).len();
    for list in [&mut extra.props, &mut extra.calendar_props] {
        let mut order: Vec<usize> = (0..list.len()).collect();
        order.sort_by_key(|&i| std::cmp::Reverse(list[i].len()));
        let mut dropped = BTreeSet::new();
        for i in order {
            if size <= MAX_EXTRA_JSON_BYTES && entries <= MAX_EXTRA_ENTRIES {
                break;
            }
            let encoded = Zeroizing::new(Value::String(list[i].clone()).to_string());
            size = size.saturating_sub(encoded.len() + 1);
            entries = entries.saturating_sub(1);
            dropped.insert(i);
        }
        let mut index = 0;
        list.retain(|_| {
            let keep = !dropped.contains(&index);
            index += 1;
            keep
        });
    }
}

fn add_categories(line: &ContentLine, tags: &mut Vec<String>, leftovers: &mut Vec<String>) -> Result<(), IcsError> {
    for part in split_text_list(&line.value) {
        let text = unescape_text(part)?;
        let tag = text.trim();
        if tag.is_empty() {
            continue;
        }
        let lower = tag.to_lowercase();
        if tags.iter().any(|t| t.to_lowercase() == lower) {
            continue;
        }
        if tags.len() < MAX_TAGS && utf16_len(tag) <= MAX_TAG_UNITS {
            tags.push(tag.to_string());
        } else {
            leftovers.push(tag.to_string());
        }
    }
    Ok(())
}

pub(crate) fn check_extra(extra: &Extra) -> Result<(), IcsError> {
    if extra_entries(extra) > MAX_EXTRA_ENTRIES {
        return Err(IcsError::MaxResourceSize);
    }
    let json = extra_json_core(extra).to_string();
    let json = Zeroizing::new(json);
    if json.len() > MAX_EXTRA_JSON_BYTES {
        return Err(IcsError::MaxResourceSize);
    }
    let params = Zeroizing::new(Value::Object(extra.attendee_params.clone()).to_string());
    if params.len() > MAX_ATTENDEE_PARAMS_JSON_BYTES {
        return Err(IcsError::MaxResourceSize);
    }
    Ok(())
}

fn string_array(items: &[String]) -> Value {
    Value::Array(items.iter().cloned().map(Value::from).collect())
}

fn extra_json_core(extra: &Extra) -> Value {
    let mut o = Map::new();
    o.insert("v".into(), Value::from(1));
    if !extra.props.is_empty() {
        o.insert("props".into(), string_array(&extra.props));
    }
    if !extra.components.is_empty() {
        o.insert(
            "components".into(),
            Value::Array(extra.components.iter().map(|c| string_array(c)).collect()),
        );
    }
    if !extra.reminder_alarm.is_empty() {
        o.insert("reminder_alarm".into(), string_array(&extra.reminder_alarm));
    }
    if let Some(line) = &extra.conference_line {
        o.insert("conference_line".into(), Value::from(line.clone()));
    }
    if !extra.calendar_props.is_empty() {
        o.insert("calendar_props".into(), string_array(&extra.calendar_props));
    }
    if let Some(params) = &extra.organizer_params {
        o.insert("organizer_params".into(), Value::from(params.clone()));
    }
    Value::Object(o)
}

pub(crate) fn extra_to_json(extra: &Extra) -> Value {
    let mut value = extra_json_core(extra);
    if !extra.attendee_params.is_empty() {
        if let Value::Object(o) = &mut value {
            o.insert("attendee_params".into(), Value::Object(extra.attendee_params.clone()));
        }
    }
    match &value {
        Value::Object(o) if o.len() > 1 => value,
        _ => Value::Null,
    }
}

fn response_of(partstat: Option<String>) -> &'static str {
    match partstat.as_deref() {
        Some("ACCEPTED") => "accepted",
        Some("DECLINED") => "declined",
        Some("TENTATIVE") => "tentative",
        _ => "needs_action",
    }
}

fn add_attendee(
    line: &ContentLine,
    attendees: &mut Vec<Value>,
    seen: &mut BTreeSet<String>,
    extra: &mut Extra,
) -> Result<(), IcsError> {
    let Some(email) = parse_mailto(&line.value) else {
        return push_extra_line(extra, line);
    };
    let key = email.to_lowercase();
    if !seen.insert(key.clone()) {
        return Ok(());
    }
    if attendees.len() >= MAX_ATTENDEES {
        return Err(IcsError::MaxAttendees);
    }
    let chair = line.param_upper("ROLE").as_deref() == Some("CHAIR");
    let display_name = line
        .param("CN")
        .map(|cn| truncate_units(cn.trim(), MAX_DISPLAY_NAME_UNITS))
        .filter(|cn| !cn.is_empty());
    let kept: Vec<super::lexer::Param> = line
        .params
        .iter()
        .filter(|p| p.name != "CN" && p.name != "PARTSTAT" && !(p.name == "ROLE" && chair))
        .cloned()
        .collect();
    if !kept.is_empty() {
        extra.attendee_params.insert(key, Value::from(format_params(&kept)));
    }
    let mut o = Map::new();
    o.insert("email".into(), Value::from(email));
    o.insert("display_name".into(), display_name.map(Value::from).unwrap_or(Value::Null));
    o.insert("response".into(), Value::from(response_of(line.param_upper("PARTSTAT"))));
    o.insert("is_organizer".into(), Value::Bool(chair));
    attendees.push(Value::Object(o));
    Ok(())
}

pub(crate) fn vevent_fields(event: &Node, ctx: &Ctx) -> Result<Fields, IcsError> {
    let mut extra = Extra {
        calendar_props: ctx.calendar_props.clone(),
        ..Extra::default()
    };
    let mut uid: Option<&ContentLine> = None;
    let mut dtstart: Option<&ContentLine> = None;
    let mut dtend: Option<&ContentLine> = None;
    let mut duration: Option<&ContentLine> = None;
    let mut recurrence_id: Option<&ContentLine> = None;
    let mut sequence: Option<&ContentLine> = None;
    let mut summary: Option<&ContentLine> = None;
    let mut description: Option<&ContentLine> = None;
    let mut location: Option<&ContentLine> = None;
    let mut rrules: Vec<&ContentLine> = Vec::new();
    let mut exdates: Vec<&ContentLine> = Vec::new();
    let mut rdates: Vec<&ContentLine> = Vec::new();
    let mut status = None;
    let mut availability = "busy";
    let mut visibility = "default";
    let mut conference_url = String::new();
    let mut organizer_email = None;
    let mut attendees = Vec::new();
    let mut seen = BTreeSet::new();
    let mut tags = Vec::new();
    let mut leftovers = Vec::new();
    let mut aster = None;
    let mut override_ids = Vec::new();
    let mut seen_status = false;
    let mut seen_transp = false;
    let mut seen_class = false;
    let mut url_lines: Vec<&ContentLine> = Vec::new();
    let mut conference_lines: Vec<&ContentLine> = Vec::new();
    for line in &event.props {
        match line.name.as_str() {
            "UID" => single_slot(&mut uid, line)?,
            "DTSTART" => single_slot(&mut dtstart, line)?,
            "DTEND" => single_slot(&mut dtend, line)?,
            "DURATION" => single_slot(&mut duration, line)?,
            "RECURRENCE-ID" => single_slot(&mut recurrence_id, line)?,
            "SEQUENCE" => single_slot(&mut sequence, line)?,
            "SUMMARY" => single_slot(&mut summary, line)?,
            "DESCRIPTION" => single_slot(&mut description, line)?,
            "LOCATION" => single_slot(&mut location, line)?,
            "DTSTAMP" | "CREATED" | "LAST-MODIFIED" => {}
            "RRULE" => rrules.push(line),
            "EXRULE" => return Err(IcsError::ValidObjectResource),
            "EXDATE" => exdates.push(line),
            "RDATE" => {
                if line.param_upper("VALUE").as_deref() == Some("PERIOD") {
                    push_extra_line(&mut extra, line)?;
                } else {
                    rdates.push(line);
                }
            }
            "STATUS" => {
                let mapped = match line.value.trim().to_ascii_uppercase().as_str() {
                    "TENTATIVE" => Some("tentative"),
                    "CONFIRMED" => Some("confirmed"),
                    "CANCELLED" => Some("cancelled"),
                    _ => None,
                };
                if let (Some(value), false) = (mapped, seen_status) {
                    status = Some(value);
                    seen_status = true;
                }
            }
            "TRANSP" => {
                if !seen_transp {
                    seen_transp = true;
                    if line.value.trim().eq_ignore_ascii_case("TRANSPARENT") {
                        availability = "free";
                    }
                }
            }
            "CLASS" => {
                if !seen_class {
                    seen_class = true;
                    visibility = match line.value.trim().to_ascii_uppercase().as_str() {
                        "PUBLIC" => "public",
                        "PRIVATE" | "CONFIDENTIAL" => "private",
                        _ => "default",
                    };
                }
            }
            "URL" => url_lines.push(line),
            "CONFERENCE" => conference_lines.push(line),
            "ORGANIZER" => match parse_mailto(&line.value) {
                Some(email) if organizer_email.is_none() => {
                    organizer_email = Some(lower_domain(&email));
                    if !line.params.is_empty() {
                        extra.organizer_params = Some(format_params(&line.params));
                    }
                }
                _ => push_extra_line(&mut extra, line)?,
            },
            "ATTENDEE" => add_attendee(line, &mut attendees, &mut seen, &mut extra)?,
            "CATEGORIES" => add_categories(line, &mut tags, &mut leftovers)?,
            ASTER_FIELDS => {
                if let Some(fields) = decode_aster_fields(&line.value)? {
                    aster = Some(fields);
                }
            }
            OVERRIDE_ID => {
                if let Some(iso) = normalize_iso(&line.value) {
                    override_ids.push(iso);
                }
            }
            _ => push_extra_line(&mut extra, line)?,
        }
    }
    let conference_source = conference_lines
        .iter()
        .find_map(|line| safe_http_url(&line.value).map(|url| (url, Some(*line))))
        .or_else(|| url_lines.iter().find_map(|line| safe_http_url(&line.value).map(|url| (url, None))));
    if let Some((url, source)) = conference_source {
        conference_url = url;
        if let Some(line) = source {
            if line.raw.len() <= MAX_EXTRA_LINE_BYTES {
                extra.conference_line = Some(line.raw.clone());
            }
        }
    }
    for line in conference_lines.iter().chain(url_lines.iter()) {
        if conference_url.is_empty() || safe_http_url(&line.value).as_deref() != Some(conference_url.as_str()) {
            push_extra_line(&mut extra, line)?;
        }
    }
    if !leftovers.is_empty() {
        let escaped: Vec<String> = leftovers.iter().map(|t| super::lexer::escape_text(t)).collect();
        let raw = format!("CATEGORIES:{}", escaped.join(","));
        if raw.len() <= MAX_EXTRA_LINE_BYTES {
            extra.props.push(raw);
        }
    }
    let uid = match uid {
        Some(line) => {
            let value = line.value.trim();
            if value.is_empty() {
                return Err(IcsError::ValidObjectResource);
            }
            if value.len() > MAX_UID_BYTES {
                return Err(IcsError::MaxResourceSize);
            }
            if value.chars().any(char::is_control) {
                return Err(IcsError::ValidCalendarData);
            }
            value.to_string()
        }
        None => return Err(IcsError::ValidObjectResource),
    };
    let Some(dtstart) = dtstart else {
        return Err(IcsError::ValidCalendarData);
    };
    if dtend.is_some() && duration.is_some() {
        return Err(IcsError::ValidCalendarData);
    }
    let start = parse_stamp(dtstart, ctx)?;
    let all_day = start.date;
    let start_zone = stamp_zone_name(&start);
    let mut end_zone = start_zone.clone();
    let end_exclusive = match (dtend, duration) {
        (Some(line), _) => {
            let end = parse_stamp(line, ctx)?;
            if end.date != all_day {
                return Err(IcsError::ValidCalendarData);
            }
            end_zone = stamp_zone_name(&end);
            end.ms
        }
        (None, Some(line)) => {
            let length = parse_length(&line.value).ok_or(IcsError::ValidCalendarData)?;
            if length.days < 0 || length.ms < 0 {
                return Err(IcsError::ValidCalendarData);
            }
            end_after(&start, length)
        }
        (None, None) => end_after(&start, Length { days: i64::from(all_day), ms: 0 }),
    };
    if end_exclusive < start.ms || end_exclusive - start.ms > MAX_OCCURRENCE_SPAN_MS {
        return Err(IcsError::ValidCalendarData);
    }
    let ends_ms = if all_day {
        let host = host_zone();
        let sw = host.wall_of(start.ms);
        let ew = host.wall_of(end_exclusive);
        let start_day = day_number(sw.year, sw.month, sw.day);
        let mut end_day = day_number(ew.year, ew.month, ew.day);
        let day_start = host.instant_of(&Wall { hour: 0, minute: 0, second: 0, millisecond: 0, ..ew });
        if end_exclusive != day_start && (ew.hour > 0 || ew.minute > 0 || ew.second > 0 || ew.millisecond > 0) {
            end_day += 1;
        }
        if end_day <= start_day {
            end_day = start_day + 1;
        }
        let (y, m, d) = civil_from_days(end_day - 1);
        host.instant_of(&Wall {
            year: y,
            month: m,
            day: d,
            hour: 23,
            minute: 59,
            second: 59,
            millisecond: 999,
        })
    } else {
        end_exclusive
    };
    let (recurrence_id, recurrence_id_date) = match recurrence_id {
        Some(line) => {
            if line.param_upper("RANGE").is_some() {
                return Err(IcsError::ValidObjectResource);
            }
            let stamp = parse_stamp(line, ctx)?;
            (Some(format_iso(stamp.ms)), stamp.date)
        }
        None => (None, false),
    };
    let sequence = match sequence {
        Some(line) => {
            let text = line.value.trim();
            if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IcsError::ValidCalendarData);
            }
            digits(text.as_bytes()).ok_or(IcsError::ValidCalendarData)?
        }
        None => 0,
    };
    let mut rule = None;
    let mut exceptions = Vec::new();
    if recurrence_id.is_none() {
        if rrules.len() > 1 {
            return Err(IcsError::ValidObjectResource);
        }
        let mut extra_dates = Vec::new();
        let series_zone = zone_of(&start);
        let start_wall = series_zone.wall_of(start.ms);
        let anchor = if all_day { None } else { Some((&series_zone, &start_wall)) };
        if !rrules.is_empty() || !rdates.is_empty() {
            let mut seen = BTreeSet::new();
            for line in &rdates {
                stamp_list(line, ctx, &mut extra_dates, &mut seen, MAX_EXTRA_DATES, anchor)?;
            }
            let mut seen = BTreeSet::new();
            for line in &exdates {
                stamp_list(line, ctx, &mut exceptions, &mut seen, MAX_BLOB_EXDATES, anchor)?;
            }
        }
        let rrule_text = match rrules.first() {
            Some(line) => Some(line.value.as_str()),
            None if !extra_dates.is_empty() => Some("FREQ=DAILY;COUNT=1"),
            None => None,
        };
        if let Some(text) = rrule_text {
            let zone = series_zone;
            let mut parsed = match all_day {
                true => parse_rrule(&text.replace("T000000Z", ""), &zone)?,
                false => parse_rrule(text, &zone)?,
            };
            unclamp_rule(&mut parsed, &zone.wall_of(start.ms));
            parsed.time_zone = if all_day {
                None
            } else if start.utc {
                Some(Tz::UTC.name().to_string())
            } else {
                match &start.zone {
                    None => host_zone().name().map(str::to_string),
                    Some(Zone::Named(tz)) => Some(tz.name().to_string()),
                    Some(Zone::Custom(_)) => return Err(IcsError::ValidCalendarData),
                }
            };
            if !rule_produces_start(&parsed, start.ms, all_day) {
                let before = exceptions.len();
                exceptions.retain(|e| iso_to_ms(e) != Some(start.ms));
                let excluded = exceptions.len() != before;
                let listed = extra_dates.iter().any(|e| iso_to_ms(e) == Some(start.ms));
                if !excluded && !listed {
                    if extra_dates.len() >= MAX_EXTRA_DATES {
                        return Err(IcsError::MaxInstances);
                    }
                    extra_dates.push(format_iso(start.ms));
                }
                match parsed.count {
                    Some(count) if count > 1 => parsed.count = Some(count - 1),
                    Some(_) => {
                        parsed.count = None;
                        parsed.until = Some(format_iso(start.ms - 1));
                    }
                    None => {}
                }
            }
            extra_dates.sort();
            parsed.extra_dates = extra_dates;
            rule = Some(parsed);
        } else {
            exceptions.clear();
        }
    }
    for id in override_ids {
        if rule.is_some() && !exceptions.contains(&id) {
            if exceptions.len() >= MAX_BLOB_EXDATES {
                return Err(IcsError::MaxInstances);
            }
            exceptions.push(id);
        }
    }
    let mut reminder_minutes = None;
    let reminder_index = ["DISPLAY", "AUDIO"].iter().find_map(|action| {
        event.children.iter().enumerate().find_map(|(i, child)| {
            if child.name != "VALARM" {
                return None;
            }
            alarm_minutes(child, action).map(|minutes| (i, minutes))
        })
    });
    for (i, child) in event.children.iter().enumerate() {
        let mut lines = Vec::new();
        child.raw_lines(&mut lines);
        let oversized = lines.iter().any(|l| l.len() > MAX_EXTRA_LINE_BYTES);
        match reminder_index {
            Some((index, minutes)) if index == i => {
                reminder_minutes = Some(minutes);
                if !oversized {
                    extra.reminder_alarm = lines;
                }
            }
            _ if oversized => return Err(IcsError::MaxResourceSize),
            _ => extra.components.push(lines),
        }
    }
    shed_extra(&mut extra);
    if check_extra(&extra).is_err() && !extra.reminder_alarm.is_empty() {
        extra.reminder_alarm.clear();
        shed_extra(&mut extra);
    }
    check_extra(&extra)?;
    Ok(Fields {
        uid,
        recurrence_id,
        recurrence_id_date,
        title: match summary {
            Some(line) => text_value(line, MAX_TITLE_UNITS)?,
            None => String::new(),
        },
        description: match description {
            Some(line) => text_value(line, MAX_DESCRIPTION_UNITS)?,
            None => String::new(),
        },
        location: match location {
            Some(line) => text_value(line, MAX_LOCATION_UNITS)?,
            None => String::new(),
        },
        starts_ms: start.ms,
        ends_ms,
        all_day,
        start_zone,
        end_zone,
        status,
        attendees,
        tags,
        reminder_minutes,
        availability,
        visibility,
        conference_url,
        rule,
        exceptions,
        sequence,
        organizer_email,
        aster,
        extra,
    })
}

fn referenced_tzids(node: &Node, out: &mut BTreeSet<String>) {
    for prop in &node.props {
        if let Some(tzid) = prop.param("TZID") {
            out.insert(tzid.trim().to_string());
        }
    }
    for child in &node.children {
        referenced_tzids(child, out);
    }
}

fn component_body(root: &Node, ctx: &Ctx, event: &Node, override_ids: &[String]) -> Result<Zeroizing<String>, IcsError> {
    let mut out = Zeroizing::new(String::new());
    super::lexer::push_folded(&mut out, "BEGIN:VCALENDAR");
    super::lexer::push_folded(&mut out, "VERSION:2.0");
    super::lexer::push_folded(&mut out, &format!("PRODID:{PRODID}"));
    for raw in &ctx.calendar_props {
        super::lexer::push_folded(&mut out, raw);
    }
    let mut tzids = BTreeSet::new();
    referenced_tzids(event, &mut tzids);
    for tzid in &tzids {
        if let Some(index) = ctx.vtimezone_index(tzid) {
            if let Some(node) = root.children.get(index) {
                node.write_raw(&mut out);
            }
        }
    }
    let mut copy = event.clone();
    copy.props.retain(|p| p.name != OVERRIDE_ID);
    for id in override_ids {
        copy.props.push(parse_content_line(&format!("{OVERRIDE_ID}:{id}"))?);
    }
    copy.write_raw(&mut out);
    super::lexer::push_folded(&mut out, "END:VCALENDAR");
    Ok(out)
}

pub(crate) fn parse_resource(body: &[u8]) -> Result<Resource, IcsError> {
    let mut root = parse_tree(body)?;
    for child in &mut root.children {
        if child.name == "VEVENT" {
            child.props.retain(|p| p.name != OVERRIDE_ID);
        } else if child.name != "VTIMEZONE" {
            return Err(IcsError::SupportedComponent);
        }
    }
    let ctx = build_ctx(&root)?;
    let mut uid: Option<String> = None;
    let mut master: Option<usize> = None;
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut parsed: Vec<(usize, Option<String>)> = Vec::new();
    let mut timed_master = false;
    let mut date_override = false;
    for (index, child) in root.children.iter().enumerate() {
        if child.name != "VEVENT" {
            continue;
        }
        let fields = vevent_fields(child, &ctx)?;
        match &uid {
            Some(existing) if *existing != fields.uid => return Err(IcsError::ValidObjectResource),
            Some(_) => {}
            None => uid = Some(fields.uid.clone()),
        }
        match &fields.recurrence_id {
            None => {
                if master.replace(index).is_some() {
                    return Err(IcsError::ValidObjectResource);
                }
                timed_master = !fields.all_day;
            }
            Some(id) => {
                if !ids.insert(id.clone()) {
                    return Err(IcsError::ValidObjectResource);
                }
                date_override |= fields.recurrence_id_date;
            }
        }
        parsed.push((index, fields.recurrence_id.clone()));
    }
    let Some(uid) = uid else {
        return Err(IcsError::ValidCalendarData);
    };
    if timed_master && date_override {
        return Err(IcsError::ValidCalendarData);
    }
    let override_ids: Vec<String> = ids.into_iter().collect();
    let mut components = Vec::with_capacity(parsed.len());
    let mut total = 0usize;
    for (index, recurrence_id) in parsed {
        let event = &root.children[index];
        let injected: &[String] = if recurrence_id.is_none() { &override_ids } else { &[] };
        let body = component_body(&root, &ctx, event, injected)?;
        total = total.saturating_add(body.len());
        if total > MAX_COMPONENT_BODIES_BYTES {
            return Err(IcsError::MaxResourceSize);
        }
        components.push(Component {
            uid: uid.clone(),
            recurrence_id,
            body,
        });
    }
    Ok(Resource { uid, components })
}

pub(crate) fn single_event(body: &str) -> Result<(Node, Ctx), IcsError> {
    let root = parse_tree(body.as_bytes())?;
    let ctx = build_ctx(&root)?;
    if root.children.iter().any(|c| c.name != "VEVENT" && c.name != "VTIMEZONE") {
        return Err(IcsError::SupportedComponent);
    }
    let mut events = root.children.iter().filter(|c| c.name == "VEVENT");
    let event = match (events.next(), events.next()) {
        (Some(event), None) => event.clone(),
        _ => return Err(IcsError::ValidObjectResource),
    };
    Ok((event, ctx))
}

pub(crate) fn parse_component(body: &str) -> Result<Component, IcsError> {
    let (event, ctx) = single_event(body)?;
    let fields = vevent_fields(&event, &ctx)?;
    Ok(Component {
        uid: fields.uid,
        recurrence_id: fields.recurrence_id,
        body: Zeroizing::new(body.to_string()),
    })
}
