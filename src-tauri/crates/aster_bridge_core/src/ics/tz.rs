//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::{BTreeSet, VecDeque};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Offset, TimeZone};
use chrono_tz::{OffsetComponents, OffsetName, Tz};

use super::civil::{
    date_wall, days_in_month, digits, format_basic_wall, valid_wall, wall_from_ms, wall_to_ms,
    weekday_of_day, Wall,
};
use super::lexer::{push_folded, ContentLine};
use super::limits::{DAY_MS, MAX_OBSERVANCES, MAX_TZ_TRANSITIONS};
use super::parse::Node;
use super::windows_zones::WINDOWS_TO_IANA;
use super::IcsError;

#[derive(Clone, Debug)]
pub(crate) enum Zone {
    Named(Tz),
    Custom(Arc<CustomZone>),
}

#[derive(Clone, Debug)]
pub(crate) struct CustomZone {
    observances: Vec<Observance>,
    offsets: BTreeSet<i64>,
}

#[derive(Clone, Debug)]
struct Observance {
    start: Wall,
    offset_from: i64,
    offset_to: i64,
    rule: Option<ObservanceRule>,
    rdates: Vec<i64>,
}

#[derive(Clone, Debug)]
struct ObservanceRule {
    month: i64,
    day: ObservanceDay,
    until_ms: Option<i64>,
    last_year: i64,
}

#[derive(Clone, Debug)]
enum ObservanceDay {
    Anchor,
    Ordinal(i64, i64),
    MonthDays(Vec<i64>, Option<i64>),
}

fn system_zone() -> Tz {
    static HOST: OnceLock<Tz> = OnceLock::new();
    *HOST.get_or_init(|| {
        iana_time_zone::get_timezone()
            .ok()
            .and_then(|name| Tz::from_str(&name).ok())
            .unwrap_or(Tz::UTC)
    })
}

#[cfg(test)]
thread_local! {
    static TEST_HOST: std::cell::Cell<Option<Tz>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_test_host(zone: Option<Tz>) {
    TEST_HOST.with(|cell| cell.set(zone));
}

pub(crate) fn host_tz() -> Tz {
    #[cfg(test)]
    {
        if let Some(zone) = TEST_HOST.with(std::cell::Cell::get) {
            return zone;
        }
        Tz::UTC
    }
    #[cfg(not(test))]
    {
        system_zone()
    }
}

#[allow(dead_code)]
fn keep_system_zone_linked() -> Tz {
    system_zone()
}

pub(crate) fn host_zone() -> Zone {
    Zone::Named(host_tz())
}

pub(crate) fn named_offset_ms(tz: Tz, instant_ms: i64) -> i64 {
    match DateTime::from_timestamp_millis(instant_ms) {
        Some(dt) => i64::from(tz.offset_from_utc_datetime(&dt.naive_utc()).fix().local_minus_utc()) * 1_000,
        None => 0,
    }
}

impl Zone {
    pub(crate) fn offset_ms(&self, instant_ms: i64) -> i64 {
        match self {
            Zone::Named(tz) => named_offset_ms(*tz, instant_ms),
            Zone::Custom(custom) => custom.offset_ms(instant_ms),
        }
    }

    pub(crate) fn wall_of(&self, instant_ms: i64) -> Wall {
        wall_from_ms(instant_ms.saturating_add(self.offset_ms(instant_ms)))
    }

    pub(crate) fn instant_of(&self, wall: &Wall) -> i64 {
        let wall_ms = wall_to_ms(wall);
        let before = self.offset_ms(wall_ms.saturating_sub(DAY_MS));
        let after = self.offset_ms(wall_ms.saturating_add(DAY_MS));
        let fits = |offset: i64| self.offset_ms(wall_ms.saturating_sub(offset)) == offset;
        match (fits(before), fits(after)) {
            (true, true) => wall_ms.saturating_sub(before.max(after)),
            (false, true) => wall_ms.saturating_sub(after),
            _ => wall_ms.saturating_sub(before),
        }
    }

    pub(crate) fn name(&self) -> Option<&'static str> {
        match self {
            Zone::Named(tz) => Some(tz.name()),
            Zone::Custom(_) => None,
        }
    }
}

pub(crate) fn valid_time_zone(name: &str) -> Option<Tz> {
    if name.is_empty() {
        return None;
    }
    Tz::from_str(name).ok()
}

pub(crate) fn resolve_named(tzid: &str) -> Option<Tz> {
    let cleaned = tzid.trim().trim_matches('"').trim();
    let cleaned = cleaned.strip_prefix('/').unwrap_or(cleaned);
    if let Some(tz) = valid_time_zone(cleaned) {
        return Some(tz);
    }
    let lowered = cleaned.to_ascii_lowercase();
    if let Some(tz) = WINDOWS_TO_IANA
        .iter()
        .find(|(windows, _)| windows.to_ascii_lowercase() == lowered)
        .and_then(|(_, iana)| Tz::from_str(iana).ok())
    {
        return Some(tz);
    }
    let segments: Vec<&str> = cleaned.split('/').filter(|s| !s.is_empty()).collect();
    for take in [3usize, 2, 1] {
        if segments.len() > take {
            if let Some(tz) = valid_time_zone(&segments[segments.len() - take..].join("/")) {
                return Some(tz);
            }
        }
    }
    None
}

fn at_day_edge(wall: &Wall) -> bool {
    (wall.hour == 0 && wall.minute == 0 && wall.second == 0 && wall.millisecond == 0)
        || (wall.hour == 23 && wall.minute == 59 && wall.second == 59 && wall.millisecond == 999)
}

pub(crate) fn all_day_tz(instant_ms: i64, hint: Option<Tz>) -> Tz {
    if let Some(tz) = hint {
        if at_day_edge(&Zone::Named(tz).wall_of(instant_ms)) {
            return tz;
        }
    }
    let host = host_tz();
    if at_day_edge(&Zone::Named(host).wall_of(instant_ms)) {
        return host;
    }
    Tz::Etc__GMTMinus13
}

pub(crate) fn all_day_date(instant_ms: i64, hint: Option<Tz>) -> Wall {
    let wall = Zone::Named(all_day_tz(instant_ms, hint)).wall_of(instant_ms);
    date_wall(wall.year, wall.month, wall.day)
}

const MATCH_SPAN_MS: i64 = 3 * 365 * DAY_MS;
const MATCH_STEP_MS: i64 = 30 * DAY_MS;
const MATCH_EDGE_MS: i64 = 3_600_000;
const MAX_MATCH_CANDIDATES: usize = 64;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

fn named_transitions(tz: Tz, from_ms: i64, to_ms: i64) -> Vec<i64> {
    let mut out = Vec::new();
    let mut cursor = from_ms;
    let mut state = named_offset_ms(tz, from_ms);
    while cursor < to_ms && out.len() < MAX_TZ_TRANSITIONS {
        let next = cursor.saturating_add(DAY_MS).min(to_ms);
        let probe = named_offset_ms(tz, next);
        if probe != state {
            out.push(find_transition(tz, cursor, next));
            state = probe;
        }
        cursor = next;
    }
    out
}

pub(crate) fn match_iana(custom: &CustomZone) -> Option<Tz> {
    match_iana_from(custom, now_ms().saturating_sub(365 * DAY_MS))
}

pub(crate) fn match_iana_from(custom: &CustomZone, from_ms: i64) -> Option<Tz> {
    let to_ms = from_ms.saturating_add(MATCH_SPAN_MS);
    let samples: Vec<i64> = (0..=MATCH_SPAN_MS / MATCH_STEP_MS)
        .map(|i| from_ms.saturating_add(i * MATCH_STEP_MS))
        .collect();
    let expected: Vec<i64> = samples.iter().map(|t| custom.offset_ms(*t)).collect();
    let standard = expected.iter().copied().min()?;
    let candidates = std::iter::once(host_tz())
        .chain(WINDOWS_TO_IANA.iter().filter_map(|(_, iana)| Tz::from_str(iana).ok()));
    let mut seen: Vec<Tz> = Vec::new();
    let mut checked = 0usize;
    for tz in candidates {
        if seen.contains(&tz) {
            continue;
        }
        seen.push(tz);
        let offsets: Vec<i64> = samples.iter().map(|t| named_offset_ms(tz, *t)).collect();
        if offsets.iter().copied().min() != Some(standard) {
            continue;
        }
        if checked >= MAX_MATCH_CANDIDATES {
            return None;
        }
        checked += 1;
        if offsets != expected {
            continue;
        }
        let agrees = named_transitions(tz, from_ms, to_ms).iter().all(|at| {
            [at.saturating_sub(MATCH_EDGE_MS), at.saturating_add(MATCH_EDGE_MS)]
                .iter()
                .all(|t| custom.offset_ms(*t) == named_offset_ms(tz, *t))
        });
        if agrees {
            return Some(tz);
        }
    }
    None
}

pub(crate) fn fixed_offset_name(offset_ms: i64) -> Option<Tz> {
    if offset_ms == 0 {
        return Some(Tz::UTC);
    }
    if offset_ms % 3_600_000 != 0 {
        return None;
    }
    let hours = offset_ms / 3_600_000;
    if !(-12..=14).contains(&hours) {
        return None;
    }
    let name = if hours > 0 {
        format!("Etc/GMT-{hours}")
    } else {
        format!("Etc/GMT+{}", -hours)
    };
    Tz::from_str(&name).ok()
}

pub(crate) fn parse_utc_offset(value: &str) -> Result<i64, IcsError> {
    let b = value.trim().as_bytes();
    if !(b.len() == 5 || b.len() == 7) || !(b[0] == b'+' || b[0] == b'-') {
        return Err(IcsError::ValidCalendarData);
    }
    let hours = digits(&b[1..3]).ok_or(IcsError::ValidCalendarData)?;
    let minutes = digits(&b[3..5]).ok_or(IcsError::ValidCalendarData)?;
    let seconds = if b.len() == 7 {
        digits(&b[5..7]).ok_or(IcsError::ValidCalendarData)?
    } else {
        0
    };
    if hours > 23 || minutes > 59 || seconds > 59 {
        return Err(IcsError::ValidCalendarData);
    }
    let total = ((hours * 60 + minutes) * 60 + seconds) * 1_000;
    Ok(if b[0] == b'-' { -total } else { total })
}

fn parse_local_stamp(value: &str) -> Result<Wall, IcsError> {
    let b = value.trim().as_bytes();
    if b.len() != 15 || b[8] != b'T' {
        return Err(IcsError::ValidCalendarData);
    }
    let mut w = date_wall(
        digits(&b[0..4]).ok_or(IcsError::ValidCalendarData)?,
        digits(&b[4..6]).ok_or(IcsError::ValidCalendarData)?,
        digits(&b[6..8]).ok_or(IcsError::ValidCalendarData)?,
    );
    w.hour = digits(&b[9..11]).ok_or(IcsError::ValidCalendarData)?;
    w.minute = digits(&b[11..13]).ok_or(IcsError::ValidCalendarData)?;
    w.second = digits(&b[13..15]).ok_or(IcsError::ValidCalendarData)?;
    if !valid_wall(&w) {
        return Err(IcsError::ValidCalendarData);
    }
    Ok(w)
}

fn parse_stamp_utc(value: &str, offset_from: i64) -> Result<i64, IcsError> {
    let v = value.trim();
    if let Some(stripped) = v.strip_suffix('Z') {
        return Ok(wall_to_ms(&parse_local_stamp(stripped)?));
    }
    if v.len() == 8 {
        let mut padded = v.to_string();
        padded.push_str("T000000");
        return Ok(wall_to_ms(&parse_local_stamp(&padded)?) - offset_from);
    }
    Ok(wall_to_ms(&parse_local_stamp(v)?) - offset_from)
}

fn weekday_code(code: &str) -> Option<i64> {
    ["SU", "MO", "TU", "WE", "TH", "FR", "SA"]
        .iter()
        .position(|c| c.eq_ignore_ascii_case(code))
        .map(|p| p as i64)
}

fn parse_observance_rule(value: &str, start: &Wall, offset_from: i64) -> Result<ObservanceRule, IcsError> {
    let mut month = None;
    let mut by_day: Option<(Option<i64>, i64)> = None;
    let mut month_days: Vec<i64> = Vec::new();
    let mut until_ms = None;
    let mut count = None;
    let mut freq_ok = false;
    for chunk in value.split(';') {
        let Some((key, val)) = chunk.split_once('=') else {
            return Err(IcsError::ValidCalendarData);
        };
        let val = val.trim();
        match key.trim().to_ascii_uppercase().as_str() {
            "FREQ" => freq_ok = val.eq_ignore_ascii_case("YEARLY"),
            "INTERVAL" => {
                if val != "1" {
                    return Err(IcsError::ValidCalendarData);
                }
            }
            "BYMONTH" => {
                let m = val.parse::<i64>().map_err(|_| IcsError::ValidCalendarData)?;
                if !(1..=12).contains(&m) {
                    return Err(IcsError::ValidCalendarData);
                }
                month = Some(m);
            }
            "BYDAY" => {
                if val.contains(',') || val.len() < 2 || !val.is_ascii() {
                    return Err(IcsError::ValidCalendarData);
                }
                let (ordinal, code) = val.split_at(val.len() - 2);
                let wd = weekday_code(code).ok_or(IcsError::ValidCalendarData)?;
                let ordinal = if ordinal.is_empty() {
                    None
                } else {
                    let n = ordinal
                        .trim_start_matches('+')
                        .parse::<i64>()
                        .map_err(|_| IcsError::ValidCalendarData)?;
                    if n == 0 || !(-5..=5).contains(&n) {
                        return Err(IcsError::ValidCalendarData);
                    }
                    Some(n)
                };
                by_day = Some((ordinal, wd));
            }
            "BYMONTHDAY" => {
                for part in val.split(',') {
                    let d = part.trim().parse::<i64>().map_err(|_| IcsError::ValidCalendarData)?;
                    if d == 0 || !(-31..=31).contains(&d) {
                        return Err(IcsError::ValidCalendarData);
                    }
                    month_days.push(d);
                }
            }
            "UNTIL" => until_ms = Some(parse_stamp_utc(val, offset_from)?),
            "COUNT" => {
                let c = val.parse::<i64>().map_err(|_| IcsError::ValidCalendarData)?;
                if c < 1 {
                    return Err(IcsError::ValidCalendarData);
                }
                count = Some(c);
            }
            "WKST" => {}
            _ => return Err(IcsError::ValidCalendarData),
        }
    }
    if !freq_ok {
        return Err(IcsError::ValidCalendarData);
    }
    let month = month.unwrap_or(start.month);
    let day = match (by_day, month_days.is_empty()) {
        (Some((Some(n), wd)), true) => ObservanceDay::Ordinal(n, wd),
        (Some((None, wd)), false) => ObservanceDay::MonthDays(month_days, Some(wd)),
        (None, false) => ObservanceDay::MonthDays(month_days, None),
        (None, true) => ObservanceDay::Anchor,
        _ => return Err(IcsError::ValidCalendarData),
    };
    let mut last_year = 2_300;
    if let Some(c) = count {
        last_year = last_year.min(start.year.saturating_add(c - 1));
    }
    if let Some(u) = until_ms {
        last_year = last_year.min(wall_from_ms(u + offset_from).year);
    }
    Ok(ObservanceRule {
        month,
        day,
        until_ms,
        last_year,
    })
}

fn observance_day_in_year(rule: &ObservanceRule, year: i64, anchor_day: i64) -> Option<i64> {
    let length = days_in_month(year, rule.month);
    match &rule.day {
        ObservanceDay::Anchor => Some(anchor_day.min(length)),
        ObservanceDay::Ordinal(n, wd) => {
            let matches: Vec<i64> = (1..=length)
                .filter(|d| weekday_of_day(super::civil::day_number(year, rule.month, *d)) == *wd)
                .collect();
            let index = if *n > 0 { *n - 1 } else { matches.len() as i64 + *n };
            usize::try_from(index).ok().and_then(|i| matches.get(i).copied())
        }
        ObservanceDay::MonthDays(days, wd) => {
            let mut resolved: Vec<i64> = days
                .iter()
                .map(|d| if *d > 0 { *d } else { length + *d + 1 })
                .filter(|d| (1..=length).contains(d))
                .filter(|d| match wd {
                    Some(w) => weekday_of_day(super::civil::day_number(year, rule.month, *d)) == *w,
                    None => true,
                })
                .collect();
            resolved.sort_unstable();
            resolved.first().copied()
        }
    }
}

impl Observance {
    fn onset_utc(&self, wall: &Wall) -> i64 {
        wall_to_ms(wall) - self.offset_from
    }

    fn latest_onset(&self, instant_ms: i64) -> Option<i64> {
        let first = self.onset_utc(&self.start);
        let mut best = if first <= instant_ms { Some(first) } else { None };
        for r in &self.rdates {
            if *r <= instant_ms && best.is_none_or(|b| *r > b) {
                best = Some(*r);
            }
        }
        if let Some(rule) = &self.rule {
            let target_year = wall_from_ms(instant_ms + self.offset_from).year;
            for year in [target_year - 1, target_year, rule.last_year - 1, rule.last_year] {
                if year < self.start.year || year > rule.last_year {
                    continue;
                }
                let Some(day) = observance_day_in_year(rule, year, self.start.day) else {
                    continue;
                };
                let mut wall = self.start;
                wall.year = year;
                wall.month = rule.month;
                wall.day = day;
                let onset = self.onset_utc(&wall);
                if onset < first || onset > instant_ms {
                    continue;
                }
                if rule.until_ms.is_some_and(|u| onset > u) {
                    continue;
                }
                if best.is_none_or(|b| onset > b) {
                    best = Some(onset);
                }
            }
        }
        best
    }
}

impl CustomZone {
    pub(crate) fn from_node(node: &Node) -> Result<CustomZone, IcsError> {
        let mut observances = Vec::new();
        let mut offsets = BTreeSet::new();
        let mut rdate_total = 0usize;
        for child in &node.children {
            if child.name != "STANDARD" && child.name != "DAYLIGHT" {
                continue;
            }
            if observances.len() >= MAX_OBSERVANCES {
                return Err(IcsError::ValidCalendarData);
            }
            let from = parse_utc_offset(&single(child, "TZOFFSETFROM")?.value)?;
            let to = parse_utc_offset(&single(child, "TZOFFSETTO")?.value)?;
            let start = parse_local_stamp(&single(child, "DTSTART")?.value)?;
            let rrules: Vec<&ContentLine> = child.all("RRULE").collect();
            let rule = match rrules.as_slice() {
                [] => None,
                [one] => Some(parse_observance_rule(&one.value, &start, from)?),
                _ => return Err(IcsError::ValidCalendarData),
            };
            let mut rdates = Vec::new();
            for line in child.all("RDATE") {
                if line.param_upper("VALUE").as_deref() == Some("PERIOD") {
                    return Err(IcsError::ValidCalendarData);
                }
                for part in line.value.split(',') {
                    rdate_total += 1;
                    if rdate_total > MAX_TZ_TRANSITIONS {
                        return Err(IcsError::MaxResourceSize);
                    }
                    rdates.push(parse_stamp_utc(part, from)?);
                }
            }
            offsets.insert(from);
            offsets.insert(to);
            observances.push(Observance {
                start,
                offset_from: from,
                offset_to: to,
                rule,
                rdates,
            });
        }
        if observances.is_empty() {
            return Err(IcsError::ValidCalendarData);
        }
        Ok(CustomZone {
            observances,
            offsets,
        })
    }

    pub(crate) fn offset_ms(&self, instant_ms: i64) -> i64 {
        let mut best: Option<(i64, i64)> = None;
        for obs in &self.observances {
            if let Some(onset) = obs.latest_onset(instant_ms) {
                if best.is_none_or(|(b, _)| onset > b) {
                    best = Some((onset, obs.offset_to));
                }
            }
        }
        if let Some((_, offset)) = best {
            return offset;
        }
        self.observances
            .iter()
            .min_by_key(|o| o.onset_utc(&o.start))
            .map(|o| o.offset_from)
            .unwrap_or(0)
    }

    pub(crate) fn single_offset(&self) -> Option<i64> {
        if self.offsets.len() == 1 {
            self.offsets.iter().next().copied()
        } else {
            None
        }
    }
}

fn single<'a>(node: &'a Node, name: &'a str) -> Result<&'a ContentLine, IcsError> {
    let mut it = node.all(name);
    match (it.next(), it.next()) {
        (Some(line), None) => Ok(line),
        _ => Err(IcsError::ValidCalendarData),
    }
}

fn format_offset(offset_ms: i64) -> String {
    let sign = if offset_ms < 0 { '-' } else { '+' };
    let total = offset_ms.abs() / 1_000;
    let (h, m, s) = (total / 3_600, (total / 60) % 60, total % 60);
    if s == 0 {
        format!("{sign}{h:02}{m:02}")
    } else {
        format!("{sign}{h:02}{m:02}{s:02}")
    }
}

fn zone_state(tz: Tz, instant_ms: i64) -> (i64, bool, Option<String>) {
    match DateTime::from_timestamp_millis(instant_ms) {
        Some(dt) => {
            let offset = tz.offset_from_utc_datetime(&dt.naive_utc());
            let abbreviation = offset
                .abbreviation()
                .filter(|a| !a.is_empty() && a.len() <= 16 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-'))
                .map(str::to_string);
            (
                i64::from(offset.fix().local_minus_utc()) * 1_000,
                offset.dst_offset().num_seconds() != 0,
                abbreviation,
            )
        }
        None => (0, false, None),
    }
}

fn find_transition(tz: Tz, low: i64, high: i64) -> i64 {
    let base = zone_state(tz, low).0;
    let (mut lo, mut hi) = (low / 1_000, high / 1_000);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if zone_state(tz, mid * 1_000).0 == base {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi * 1_000
}

pub(crate) fn render_vtimezone(out: &mut String, tz: Tz, from_ms: i64, to_ms: i64, anchor_ms: i64) {
    push_folded(out, "BEGIN:VTIMEZONE");
    push_folded(out, &format!("TZID:{}", tz.name()));
    let step = DAY_MS / 2;
    let mut state = zone_state(tz, from_ms);
    let first = (from_ms, state.0, state.0, state.1, state.2.clone());
    let mut observances: VecDeque<(i64, i64, i64, bool, Option<String>)> = VecDeque::new();
    let mut cursor = from_ms;
    while cursor < to_ms {
        let next = cursor.saturating_add(step).min(to_ms);
        let probe = zone_state(tz, next);
        if probe.0 != state.0 || probe.1 != state.1 {
            let at = if probe.0 != state.0 {
                find_transition(tz, cursor, next)
            } else {
                next
            };
            let after = zone_state(tz, at);
            if observances.len() + 1 >= MAX_OBSERVANCES {
                let front_gap = observances.front().map_or(0, |o| anchor_ms.saturating_sub(o.0).max(0));
                if at.saturating_sub(anchor_ms) > front_gap {
                    break;
                }
                observances.pop_front();
            }
            observances.push_back((at, state.0, after.0, after.1, after.2.clone()));
            state = after;
            cursor = at;
            continue;
        }
        cursor = next;
    }
    for (at, from, to, dst, name) in std::iter::once(first).chain(observances) {
        let kind = if dst { "DAYLIGHT" } else { "STANDARD" };
        push_folded(out, &format!("BEGIN:{kind}"));
        push_folded(out, &format!("DTSTART:{}", format_basic_wall(&wall_from_ms(at + from))));
        push_folded(out, &format!("TZOFFSETFROM:{}", format_offset(from)));
        push_folded(out, &format!("TZOFFSETTO:{}", format_offset(to)));
        if let Some(name) = name {
            push_folded(out, &format!("TZNAME:{name}"));
        }
        push_folded(out, &format!("END:{kind}"));
    }
    push_folded(out, "END:VTIMEZONE");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ics::civil::format_iso;
    use crate::ics::parse::parse_tree;

    #[test]
    fn two_pass_wall_to_utc_matches_dst_rules() {
        let zone = Zone::Named(Tz::America__New_York);
        let mut w = date_wall(2026, 3, 8);
        w.hour = 2;
        w.minute = 30;
        assert_eq!(format_iso(zone.instant_of(&w)), "2026-03-08T07:30:00.000Z");
        w.hour = 1;
        w.day = 1;
        w.month = 11;
        assert_eq!(format_iso(zone.instant_of(&w)), "2026-11-01T05:30:00.000Z");
        w.hour = 12;
        w.month = 7;
        assert_eq!(format_iso(zone.instant_of(&w)), "2026-07-01T16:30:00.000Z");
        let berlin = Zone::Named(Tz::Europe__Berlin);
        let mut b = date_wall(2026, 10, 25);
        b.hour = 2;
        b.minute = 30;
        assert_eq!(format_iso(berlin.instant_of(&b)), "2026-10-25T00:30:00.000Z");
        b.month = 3;
        b.day = 29;
        assert_eq!(format_iso(berlin.instant_of(&b)), "2026-03-29T01:30:00.000Z");
        let tokyo = Zone::Named(Tz::Asia__Tokyo);
        let mut t = date_wall(2026, 6, 1);
        t.hour = 9;
        assert_eq!(format_iso(tokyo.instant_of(&t)), "2026-06-01T00:00:00.000Z");
    }

    #[test]
    fn long_windows_keep_the_recent_transitions() {
        let tz = Tz::America__New_York;
        let mut body = String::from("BEGIN:VCALENDAR
VERSION:2.0
");
        render_vtimezone(
            &mut body,
            tz,
            wall_to_ms(&date_wall(1959, 1, 5)),
            wall_to_ms(&date_wall(2028, 6, 1)),
            wall_to_ms(&date_wall(2026, 6, 1)),
        );
        body.push_str("END:VCALENDAR
");
        let tree = parse_tree(body.as_bytes()).expect("tree");
        assert!(tree.children[0].children.len() <= MAX_OBSERVANCES);
        let zone = CustomZone::from_node(&tree.children[0]).expect("zone");
        for (y, m, d) in [(1959, 2, 1), (2026, 1, 15), (2026, 7, 15), (2027, 12, 1)] {
            let t = wall_to_ms(&date_wall(y, m, d));
            assert_eq!(zone.offset_ms(t), named_offset_ms(tz, t), "{y}-{m}-{d}");
        }
    }

    #[test]
    fn long_future_windows_keep_the_transitions_near_the_anchor() {
        let tz = Tz::America__New_York;
        let mut body = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
        render_vtimezone(
            &mut body,
            tz,
            wall_to_ms(&date_wall(2025, 6, 1)),
            wall_to_ms(&date_wall(2126, 6, 1)),
            wall_to_ms(&date_wall(2026, 6, 1)),
        );
        body.push_str("END:VCALENDAR\r\n");
        let tree = parse_tree(body.as_bytes()).expect("tree");
        assert!(tree.children[0].children.len() <= MAX_OBSERVANCES);
        let zone = CustomZone::from_node(&tree.children[0]).expect("zone");
        for (y, m, d) in [(2025, 12, 15), (2026, 1, 15), (2026, 7, 15), (2040, 1, 15), (2040, 7, 15), (2080, 1, 15)] {
            let t = wall_to_ms(&date_wall(y, m, d));
            assert_eq!(zone.offset_ms(t), named_offset_ms(tz, t), "{y}-{m}-{d}");
        }
    }

    #[test]
    fn windows_names_map_to_iana() {
        assert_eq!(resolve_named("W. Europe Standard Time"), Some(Tz::Europe__Berlin));
        assert_eq!(resolve_named("eastern standard time"), Some(Tz::America__New_York));
        assert_eq!(resolve_named("\"Europe/Paris\""), Some(Tz::Europe__Paris));
        assert_eq!(resolve_named("Mars/Olympus"), None);
        assert!(WINDOWS_TO_IANA.iter().all(|(_, iana)| Tz::from_str(iana).is_ok()));
    }

    #[test]
    fn custom_vtimezone_offsets() {
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Custom\r\nBEGIN:STANDARD\r\nDTSTART:16011104T020000\r\nRRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010311T020000\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let tree = parse_tree(text.as_bytes()).expect("tree");
        let zone = CustomZone::from_node(&tree.children[0]).expect("zone");
        let named = Tz::America__New_York;
        let mut t = wall_to_ms(&date_wall(2020, 1, 1));
        let end = wall_to_ms(&date_wall(2030, 1, 1));
        while t < end {
            assert_eq!(zone.offset_ms(t), named_offset_ms(named, t), "{}", format_iso(t));
            t += 3_600_000 * 7;
        }
        assert!(zone.single_offset().is_none());
    }

    #[test]
    fn generated_vtimezone_round_trips() {
        let tz = Tz::Europe__Berlin;
        let from = wall_to_ms(&date_wall(2025, 1, 1));
        let to = wall_to_ms(&date_wall(2028, 1, 1));
        let mut out = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
        render_vtimezone(&mut out, tz, from, to, from);
        out.push_str("END:VCALENDAR\r\n");
        assert_eq!(out.matches("BEGIN:DAYLIGHT").count(), 3);
        let tree = parse_tree(out.as_bytes()).expect("tree");
        let zone = CustomZone::from_node(&tree.children[0]).expect("zone");
        let mut t = from;
        while t < to {
            assert_eq!(zone.offset_ms(t), named_offset_ms(tz, t), "{}", format_iso(t));
            t += 3_600_000 * 5;
        }
    }

    #[test]
    fn fixed_offsets_map_to_etc_zones() {
        assert_eq!(fixed_offset_name(3_600_000), Some(Tz::Etc__GMTMinus1));
        assert_eq!(fixed_offset_name(-5 * 3_600_000), Some(Tz::Etc__GMTPlus5));
        assert_eq!(fixed_offset_name(1_800_000), None);
        assert_eq!(parse_utc_offset("+0530"), Ok(19_800_000));
        assert!(parse_utc_offset("0530").is_err());
    }

    #[test]
    fn libical_prefixed_tzids_resolve() {
        assert_eq!(
            resolve_named("/freeassociation.sourceforge.net/Tzfile/Europe/London"),
            Some(Tz::Europe__London)
        );
        assert_eq!(
            resolve_named("/mozilla.org/20050126_1/America/New_York"),
            Some(Tz::America__New_York)
        );
        assert_eq!(
            resolve_named("/softwarestudio.org/Olson_20011030_5/America/New_York"),
            Some(Tz::America__New_York)
        );
        assert_eq!(
            resolve_named("/freeassociation.sourceforge.net/Tzfile/America/Argentina/Buenos_Aires"),
            Some(Tz::America__Argentina__Buenos_Aires)
        );
        assert_eq!(resolve_named("/mozilla.org/20050126_1/Mars/Olympus"), None);
    }

    fn eastern_custom(daylight_hour: &str) -> CustomZone {
        let text = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Custom\r\nBEGIN:STANDARD\r\nDTSTART:16011104T{daylight_hour}0000\r\nRRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010311T{daylight_hour}0000\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n");
        let tree = parse_tree(text.as_bytes()).expect("tree");
        CustomZone::from_node(&tree.children[0]).expect("zone")
    }

    #[test]
    fn custom_zones_match_iana_exactly() {
        let from = wall_to_ms(&date_wall(2025, 1, 1));
        assert_eq!(match_iana_from(&eastern_custom("02"), from), Some(Tz::America__New_York));
        assert_eq!(match_iana_from(&eastern_custom("04"), from), None);
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Custom\r\nBEGIN:STANDARD\r\nDTSTART:16011028T030000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010325T020000\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let tree = parse_tree(text.as_bytes()).expect("tree");
        let central = CustomZone::from_node(&tree.children[0]).expect("zone");
        set_test_host(Some(Tz::Europe__Berlin));
        let hosted = match_iana_from(&central, from);
        set_test_host(None);
        assert_eq!(hosted, Some(Tz::Europe__Berlin));
        let any = match_iana_from(&central, from).expect("match");
        let mut t = from;
        while t < from + MATCH_SPAN_MS {
            assert_eq!(named_offset_ms(any, t), central.offset_ms(t), "{}", format_iso(t));
            t += 3_600_000 * 5;
        }
    }

    #[test]
    fn observance_count_is_capped() {
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Many\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let tree = parse_tree(text.as_bytes()).expect("tree");
        let mut node = tree.children[0].clone();
        let observance = node.children[0].clone();
        node.children = vec![observance.clone(); MAX_OBSERVANCES];
        assert!(CustomZone::from_node(&node).is_ok());
        node.children.push(observance);
        assert_eq!(CustomZone::from_node(&node).err(), Some(IcsError::ValidCalendarData));
    }
}
