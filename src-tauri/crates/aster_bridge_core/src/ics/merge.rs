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
use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value};

use super::civil::format_iso;
use super::limits::MAX_BLOB_EXDATES;
use super::mapping::{aster_default, extra_to_json, single_event, vevent_fields, ASTER_KEYS};
use super::rrule::{iso_to_ms, normalize_iso_list, rule_to_json};
use super::write::{all_day_last_key, normalize_identifier, normalized_sequence, occurrence_key};
use super::{Component, IcsError};

fn previous_responses(existing: Option<&Map<String, Value>>) -> BTreeMap<String, (String, Value)> {
    let mut out = BTreeMap::new();
    let items = existing
        .and_then(|e| e.get("attendees"))
        .and_then(Value::as_array);
    for item in items.into_iter().flatten() {
        let Some(o) = item.as_object() else {
            continue;
        };
        let Some(email) = o.get("email").and_then(Value::as_str) else {
            continue;
        };
        let Some(at) = o.get("responded_at").filter(|v| v.is_string()) else {
            continue;
        };
        let response = o.get("response").and_then(Value::as_str).unwrap_or("").to_string();
        out.entry(email.trim().to_lowercase()).or_insert((response, at.clone()));
    }
    out
}

fn with_responses(attendees: Vec<Value>, previous: &BTreeMap<String, (String, Value)>) -> Vec<Value> {
    attendees
        .into_iter()
        .map(|mut item| {
            if let Value::Object(o) = &mut item {
                let email = o.get("email").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let response = o.get("response").and_then(Value::as_str).unwrap_or("").to_string();
                if let Some((old_response, at)) = previous.get(&email) {
                    if *old_response == response {
                        o.insert("responded_at".into(), at.clone());
                    }
                }
            }
            item
        })
        .collect()
}

fn optional_string(value: Option<String>) -> Value {
    value.map(Value::from).unwrap_or(Value::Null)
}

fn kept_exceptions(existing: Option<&Map<String, Value>>, fresh: Vec<String>, all_day: bool) -> Vec<Value> {
    let stored: Vec<&str> = existing
        .and_then(|e| e.get("recurrence_exceptions"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, text) in stored.iter().enumerate().rev() {
        if let Some(ms) = iso_to_ms(text) {
            by_key.entry(occurrence_key(ms, all_day)).or_default().push(index);
        }
    }
    let mut used = 0;
    let mut out = Vec::with_capacity(fresh.len());
    for value in fresh {
        let hit = iso_to_ms(&value)
            .and_then(|ms| by_key.get_mut(&occurrence_key(ms, all_day)))
            .and_then(Vec::pop);
        match hit {
            Some(index) => {
                used += 1;
                out.push(Value::from(stored[index]));
            }
            None => out.push(Value::from(value)),
        }
    }
    if used == stored.len() && out.len() == stored.len() {
        return stored.into_iter().map(Value::from).collect();
    }
    out
}

pub(crate) fn merge_component(
    existing: Option<&Map<String, Value>>,
    component: &Component,
) -> Result<Map<String, Value>, IcsError> {
    let (event, ctx) = single_event(&component.body)?;
    let fields = vevent_fields(&event, &ctx)?;
    let mut blob = existing.cloned().unwrap_or_default();
    let stored_ms = |key: &str| existing.and_then(|e| e.get(key)).and_then(Value::as_str).and_then(iso_to_ms);
    let same_start = stored_ms("starts_at").is_some_and(|ms| (ms - fields.starts_ms).abs() < 1_000);
    let same_end = stored_ms("ends_at").is_some_and(|ms| (ms - fields.ends_ms).abs() < 1_000);
    let stored_all_day = existing.is_some_and(|e| e.get("is_all_day") == Some(&Value::Bool(true)));
    let stored_start = stored_ms("starts_at").filter(|_| fields.all_day && stored_all_day);
    let keep_start = stored_start.is_some_and(|ms| occurrence_key(ms, true) == occurrence_key(fields.starts_ms, true));
    let keep_end = match (stored_start, stored_ms("ends_at")) {
        (Some(start), Some(end)) => all_day_last_key(start, end) == occurrence_key(fields.ends_ms, true),
        _ => false,
    };
    let previous = previous_responses(existing);
    if existing.is_none() || normalize_identifier(blob.get("uid")).is_none() {
        blob.insert("uid".into(), Value::from(fields.uid.clone()));
    }
    blob.insert("title".into(), Value::from(fields.title));
    blob.insert("description".into(), Value::from(fields.description));
    blob.insert("location".into(), Value::from(fields.location));
    if !keep_start {
        blob.insert("starts_at".into(), Value::from(format_iso(fields.starts_ms)));
    }
    if !keep_end {
        blob.insert("ends_at".into(), Value::from(format_iso(fields.ends_ms)));
    }
    blob.insert("is_all_day".into(), Value::Bool(fields.all_day));
    for (key, zone, same) in [
        ("start_time_zone", fields.start_zone, same_start),
        ("end_time_zone", fields.end_zone, same_end),
    ] {
        match zone {
            Some(name) => {
                blob.insert(key.into(), Value::from(name));
            }
            None if same && !fields.all_day => {}
            None => {
                blob.remove(key);
            }
        }
    }
    blob.insert("status".into(), Value::from(fields.status.unwrap_or("confirmed")));
    blob.insert(
        "attendees".into(),
        Value::Array(with_responses(fields.attendees, &previous)),
    );
    blob.insert(
        "tags".into(),
        Value::Array(fields.tags.into_iter().map(Value::from).collect()),
    );
    blob.insert(
        "reminder_minutes".into(),
        fields.reminder_minutes.map(Value::from).unwrap_or(Value::Null),
    );
    blob.insert("availability".into(), Value::from(fields.availability));
    blob.insert("visibility".into(), Value::from(fields.visibility));
    blob.insert("conference_url".into(), Value::from(fields.conference_url));
    match &fields.rule {
        Some(rule) => {
            blob.insert("recurrence".into(), rule_to_json(rule));
            let list = Value::Array(fields.exceptions.iter().cloned().map(Value::from).collect());
            let exceptions = normalize_iso_list(Some(&list), MAX_BLOB_EXDATES);
            blob.insert(
                "recurrence_exceptions".into(),
                Value::Array(kept_exceptions(existing, exceptions, fields.all_day)),
            );
        }
        None => {
            blob.insert("recurrence".into(), Value::Null);
            blob.insert("recurrence_exceptions".into(), Value::Array(Vec::new()));
        }
    }
    blob.insert("recurrence_id".into(), optional_string(fields.recurrence_id));
    let sequence = normalized_sequence(&blob).max(fields.sequence);
    blob.insert("sequence".into(), Value::from(sequence));
    blob.insert("organizer_email".into(), optional_string(fields.organizer_email));
    match fields.aster {
        Some(aster) => {
            for (key, value) in aster {
                blob.insert(key, value);
            }
        }
        None if existing.is_none() => {
            for key in ASTER_KEYS {
                blob.insert((*key).to_string(), aster_default(key));
            }
        }
        None => {}
    }
    match extra_to_json(&fields.extra) {
        Value::Null => {
            blob.remove("ics_extra");
        }
        value => {
            blob.insert("ics_extra".into(), value);
        }
    }
    Ok(blob)
}
