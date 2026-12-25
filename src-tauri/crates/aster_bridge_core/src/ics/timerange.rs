//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::limits::{MAX_BLOB_EXDATES, MAX_WINDOW_RESULTS};
use super::rrule::{
    displayed_starts, exception_key, iso_to_ms, normalize_iso_list, occurrence_span_ms, occurrence_starts,
    series_zone, Budget, Series,
};
use super::write::{blob_rule, extra_object, max_ms, min_ms, normalize_identifier};

struct Span {
    starts_ms: i64,
    ends_ms: i64,
    all_day: bool,
}

fn span_of(blob: &Map<String, Value>) -> Option<Span> {
    let starts_ms = blob.get("starts_at").and_then(Value::as_str).and_then(iso_to_ms)?;
    let ends_ms = blob
        .get("ends_at")
        .and_then(Value::as_str)
        .and_then(iso_to_ms)?
        .max(starts_ms);
    Some(Span {
        starts_ms,
        ends_ms,
        all_day: blob.get("is_all_day") == Some(&Value::Bool(true)),
    })
}

pub(crate) fn has_period_dates(blob: &Map<String, Value>) -> bool {
    extra_object(blob)
        .and_then(|o| o.get("props"))
        .and_then(Value::as_array)
        .is_some_and(|props| {
            props
                .iter()
                .filter_map(Value::as_str)
                .any(|raw| raw.get(..6).is_some_and(|head| head.eq_ignore_ascii_case("RDATE;")))
        })
}

fn instance_overlaps(start: i64, end: i64, all_day: bool, range_start: i64, range_end: i64) -> bool {
    let end = if all_day { end.saturating_add(1) } else { end };
    if end > start {
        start < range_end && end > range_start
    } else {
        start >= range_start && start < range_end
    }
}

pub(crate) fn overlaps(members: &[&Map<String, Value>], start_ms: Option<i64>, end_ms: Option<i64>) -> bool {
    let range_start = start_ms.unwrap_or_else(min_ms);
    let range_end = end_ms.unwrap_or_else(max_ms);
    if range_end <= range_start {
        return false;
    }
    let override_ids: Vec<i64> = members
        .iter()
        .filter_map(|m| normalize_identifier(m.get("recurrence_id")))
        .filter_map(|id| iso_to_ms(&id))
        .collect();
    let mut budget = Budget::new();
    for blob in members {
        let Some(span) = span_of(blob) else {
            continue;
        };
        let is_override = normalize_identifier(blob.get("recurrence_id")).is_some();
        if !is_override && has_period_dates(blob) {
            return true;
        }
        let rule = if is_override { None } else { blob_rule(blob) };
        let Some(rule) = rule else {
            if instance_overlaps(span.starts_ms, span.ends_ms, span.all_day, range_start, range_end) {
                return true;
            }
            continue;
        };
        let zone = series_zone(&rule, span.starts_ms, span.all_day);
        let extra_keys: BTreeSet<String> = override_ids
            .iter()
            .map(|ms| exception_key(*ms, span.all_day, &zone))
            .collect();
        let exceptions = normalize_iso_list(blob.get("recurrence_exceptions"), MAX_BLOB_EXDATES);
        let series = Series {
            start_ms: span.starts_ms,
            end_ms: span.ends_ms,
            all_day: span.all_day,
            rule: &rule,
            exceptions: &exceptions,
        };
        let duration = occurrence_span_ms(span.starts_ms, span.ends_ms, span.all_day);
        let expansion = occurrence_starts(
            &series,
            &extra_keys,
            range_start,
            range_end,
            &mut budget,
            MAX_WINDOW_RESULTS,
        );
        if expansion.capped {
            return true;
        }
        if expansion
            .starts
            .iter()
            .any(|s| instance_overlaps(*s, s.saturating_add(duration), span.all_day, range_start, range_end))
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Occurrence {
    pub member: usize,
    pub starts_ms: i64,
    pub ends_ms: i64,
    pub all_day: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Occurrences {
    pub found: Vec<Occurrence>,
    pub partial: bool,
}

pub(crate) fn occurrences(members: &[&Map<String, Value>], range_start: i64, range_end: i64) -> Occurrences {
    occurrences_within(members, range_start, range_end, &mut Budget::new())
}

pub(crate) fn occurrences_within(
    members: &[&Map<String, Value>],
    range_start: i64,
    range_end: i64,
    budget: &mut Budget,
) -> Occurrences {
    let mut out = Occurrences::default();
    if range_end <= range_start {
        return out;
    }
    let override_ids: Vec<i64> = members
        .iter()
        .filter_map(|m| normalize_identifier(m.get("recurrence_id")))
        .filter_map(|id| iso_to_ms(&id))
        .collect();
    for (member, blob) in members.iter().enumerate() {
        let Some(span) = span_of(blob) else {
            continue;
        };
        let length = span.ends_ms.saturating_sub(span.starts_ms).max(0);
        let mut add = |starts_ms: i64| {
            let ends_ms = starts_ms.saturating_add(length);
            if instance_overlaps(starts_ms, ends_ms, span.all_day, range_start, range_end) {
                out.found.push(Occurrence {
                    member,
                    starts_ms,
                    ends_ms,
                    all_day: span.all_day,
                });
            }
        };
        let is_override = normalize_identifier(blob.get("recurrence_id")).is_some();
        let rule = if is_override { None } else { blob_rule(blob) };
        let Some(rule) = rule else {
            add(span.starts_ms);
            continue;
        };
        let zone = series_zone(&rule, span.starts_ms, span.all_day);
        let extra_keys: BTreeSet<String> = override_ids
            .iter()
            .map(|ms| exception_key(*ms, span.all_day, &zone))
            .collect();
        let exceptions = normalize_iso_list(blob.get("recurrence_exceptions"), MAX_BLOB_EXDATES);
        let series = Series {
            start_ms: span.starts_ms,
            end_ms: span.ends_ms,
            all_day: span.all_day,
            rule: &rule,
            exceptions: &exceptions,
        };
        let expansion = displayed_starts(
            &series,
            &extra_keys,
            range_start,
            range_end,
            budget,
            MAX_WINDOW_RESULTS,
        );
        expansion.starts.iter().for_each(|start| add(*start));
        out.partial |= expansion.capped || has_period_dates(blob);
    }
    out
}
