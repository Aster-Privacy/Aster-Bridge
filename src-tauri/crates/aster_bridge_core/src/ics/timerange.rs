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

use serde_json::{Map, Value};

use super::limits::{MAX_BLOB_EXDATES, MAX_OCCURRENCE_SPAN_MS, MAX_WINDOW_RESULTS};
use super::rrule::{exception_key, iso_to_ms, normalize_iso_list, occurrence_starts, Budget, Series};
use super::tz::host_zone;
use super::write::{blob_rule, max_ms, min_ms, normalize_identifier};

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
    for blob in members {
        let Some(span) = span_of(blob) else {
            continue;
        };
        let is_override = normalize_identifier(blob.get("recurrence_id")).is_some();
        let rule = if is_override { None } else { blob_rule(blob) };
        let Some(rule) = rule else {
            if instance_overlaps(span.starts_ms, span.ends_ms, span.all_day, range_start, range_end) {
                return true;
            }
            continue;
        };
        let zone = if span.all_day { host_zone() } else { rule.zone() };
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
        let duration = (span.ends_ms - span.starts_ms).clamp(0, MAX_OCCURRENCE_SPAN_MS);
        let mut budget = Budget::new();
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
