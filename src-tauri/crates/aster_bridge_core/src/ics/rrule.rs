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
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use chrono_tz::Tz;
use serde_json::{Map, Value};

use super::civil::{
    civil_from_days, date_wall, day_number, days_in_month, format_basic_date, format_basic_utc,
    format_date_key, format_iso, parse_iso, weekday_of_day, IsoTime, Wall,
};
use super::limits::{
    CPU_BUDGET_MS, MAX_CANDIDATES, MAX_COUNT, MAX_EXTRA_DATES, MAX_INTERVAL, MAX_OCCURRENCE_SPAN_MS,
    MAX_PERIODS, MAX_SET_POS, MAX_WINDOW_RESULTS, MAX_YEAR, MIN_YEAR,
};
use super::tz::{all_day_date, all_day_tz, host_zone, valid_time_zone, Zone};
use super::IcsError;

const WEEKDAY_CODES: [&str; 7] = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"];
const DEFAULT_WEEK_START: i64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Freq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

impl Freq {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Freq::Daily => "daily",
            Freq::Weekly => "weekly",
            Freq::Monthly => "monthly",
            Freq::Yearly => "yearly",
        }
    }

    fn from_name(name: &str) -> Option<Freq> {
        match name {
            "daily" => Some(Freq::Daily),
            "weekly" => Some(Freq::Weekly),
            "monthly" => Some(Freq::Monthly),
            "yearly" => Some(Freq::Yearly),
            _ => None,
        }
    }

    fn approx_days(self) -> i64 {
        match self {
            Freq::Daily => 1,
            Freq::Weekly => 7,
            Freq::Monthly => 31,
            Freq::Yearly => 366,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub frequency: Freq,
    pub interval: i64,
    pub by_weekday: Vec<i64>,
    pub by_month_day: Vec<i64>,
    pub by_month: Vec<i64>,
    pub by_set_pos: Vec<i64>,
    pub count: Option<i64>,
    pub until: Option<String>,
    pub week_start: Option<i64>,
    pub extra_dates: Vec<String>,
    pub time_zone: Option<String>,
}

impl Rule {
    pub(crate) fn zone(&self) -> Zone {
        match self.time_zone.as_deref().and_then(valid_time_zone) {
            Some(tz) => Zone::Named(tz),
            None => host_zone(),
        }
    }

    pub(crate) fn until_ms(&self) -> Option<i64> {
        self.until.as_deref().and_then(iso_to_ms)
    }

    pub(crate) fn rough_end_ms(&self, start_ms: i64) -> Option<i64> {
        let until = self.until_ms();
        let counted = self.count.map(|count| {
            let days = count
                .saturating_mul(self.interval)
                .saturating_mul(self.frequency.approx_days());
            start_ms.saturating_add(days.saturating_mul(86_400_000))
        });
        match (until, counted) {
            (Some(u), Some(c)) => Some(u.min(c)),
            (Some(u), None) => Some(u),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }
}

pub(crate) fn iso_to_ms(value: &str) -> Option<i64> {
    match parse_iso(value)? {
        IsoTime::Utc(ms) => Some(ms),
        IsoTime::Floating(wall) => Some(host_zone().instant_of(&wall)),
    }
}

pub(crate) fn normalize_iso(value: &str) -> Option<String> {
    iso_to_ms(value).map(format_iso)
}

fn json_int(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_f64()?;
    if number.is_finite() && number.fract() == 0.0 && number.abs() < 1e15 {
        Some(number as i64)
    } else {
        None
    }
}

fn json_finite(value: Option<&Value>) -> Option<f64> {
    value?.as_f64().filter(|n| n.is_finite())
}

fn clamp_int_list(value: Option<&Value>, min: i64, max: i64, allow_zero: bool) -> Vec<i64> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let set: BTreeSet<i64> = items
        .iter()
        .filter_map(|entry| json_int(Some(entry)))
        .filter(|n| *n >= min && *n <= max && (allow_zero || *n != 0))
        .collect();
    set.into_iter().collect()
}

pub(crate) fn normalize_iso_list(value: Option<&Value>, limit: usize) -> Vec<String> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let set: BTreeSet<String> = items
        .iter()
        .filter_map(Value::as_str)
        .filter_map(normalize_iso)
        .collect();
    set.into_iter().take(limit).collect()
}

pub(crate) fn rule_from_blob(value: &Value) -> Option<Rule> {
    let o = value.as_object()?;
    let frequency = Freq::from_name(o.get("frequency")?.as_str()?)?;
    let interval = json_finite(o.get("interval"))
        .map(|n| (n.floor() as i64).clamp(1, MAX_INTERVAL))
        .unwrap_or(1);
    let by_weekday = if frequency == Freq::Daily {
        Vec::new()
    } else {
        clamp_int_list(o.get("by_weekday"), 0, 6, true)
    };
    let by_month_day = if matches!(frequency, Freq::Monthly | Freq::Yearly) {
        clamp_int_list(o.get("by_month_day"), -31, 31, false)
    } else {
        Vec::new()
    };
    let by_month = if frequency == Freq::Yearly {
        clamp_int_list(o.get("by_month"), 1, 12, false)
    } else {
        Vec::new()
    };
    let by_set_pos = if !by_weekday.is_empty() || !by_month_day.is_empty() || !by_month.is_empty() {
        clamp_int_list(o.get("by_set_pos"), -MAX_SET_POS, MAX_SET_POS, false)
    } else {
        Vec::new()
    };
    let count = json_finite(o.get("count")).map(|n| (n.floor() as i64).clamp(1, MAX_COUNT));
    let until = o
        .get("until")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && iso_to_ms(s).is_some())
        .map(str::to_string);
    let week_start = json_int(o.get("week_start"))
        .filter(|n| (0..=6).contains(n))
        .filter(|n| *n != DEFAULT_WEEK_START);
    let time_zone = o
        .get("time_zone")
        .and_then(Value::as_str)
        .filter(|s| valid_time_zone(s).is_some())
        .map(str::to_string);
    Some(Rule {
        frequency,
        interval,
        by_weekday,
        by_month_day,
        by_month,
        by_set_pos,
        count: if until.is_some() { None } else { count },
        until,
        week_start,
        extra_dates: normalize_iso_list(o.get("extra_dates"), MAX_EXTRA_DATES),
        time_zone,
    })
}

fn int_array(values: &[i64]) -> Value {
    Value::Array(values.iter().map(|v| Value::from(*v)).collect())
}

pub(crate) fn rule_to_json(rule: &Rule) -> Value {
    let mut o = Map::new();
    o.insert("frequency".into(), Value::from(rule.frequency.as_str()));
    o.insert("interval".into(), Value::from(rule.interval));
    o.insert("by_weekday".into(), int_array(&rule.by_weekday));
    o.insert("count".into(), rule.count.map(Value::from).unwrap_or(Value::Null));
    o.insert(
        "until".into(),
        rule.until.clone().map(Value::from).unwrap_or(Value::Null),
    );
    if !rule.by_month_day.is_empty() {
        o.insert("by_month_day".into(), int_array(&rule.by_month_day));
    }
    if !rule.by_month.is_empty() {
        o.insert("by_month".into(), int_array(&rule.by_month));
    }
    if !rule.by_set_pos.is_empty() {
        o.insert("by_set_pos".into(), int_array(&rule.by_set_pos));
    }
    if !rule.extra_dates.is_empty() {
        o.insert(
            "extra_dates".into(),
            Value::Array(rule.extra_dates.iter().cloned().map(Value::from).collect()),
        );
    }
    if let Some(week_start) = rule.week_start {
        o.insert("week_start".into(), Value::from(week_start));
    }
    if let Some(time_zone) = &rule.time_zone {
        o.insert("time_zone".into(), Value::from(time_zone.clone()));
    }
    Value::Object(o)
}

fn join_ints(values: &[i64]) -> String {
    values
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn format_until(until: &str, all_day: bool, hint: Option<Tz>) -> Option<String> {
    let ms = iso_to_ms(until)?.clamp(super::write::render_floor_ms(), super::write::render_ceiling_ms());
    if all_day {
        Some(format_basic_date(&all_day_date(ms, hint)))
    } else {
        Some(format_basic_utc(ms))
    }
}

pub(crate) fn series_zone(rule: &Rule, start_ms: i64, all_day: bool) -> Zone {
    if all_day {
        Zone::Named(all_day_tz(start_ms, rule.time_zone.as_deref().and_then(valid_time_zone)))
    } else {
        rule.zone()
    }
}

pub(crate) fn rule_to_rrule(rule: &Rule, all_day: bool, hint: Option<Tz>) -> String {
    let mut parts = vec![format!("FREQ={}", rule.frequency.as_str().to_ascii_uppercase())];
    if rule.interval > 1 {
        parts.push(format!("INTERVAL={}", rule.interval));
    }
    if !rule.by_month.is_empty() {
        parts.push(format!("BYMONTH={}", join_ints(&rule.by_month)));
    }
    if !rule.by_month_day.is_empty() {
        parts.push(format!("BYMONTHDAY={}", join_ints(&rule.by_month_day)));
    }
    if !rule.by_weekday.is_empty() {
        let days: Vec<&str> = rule
            .by_weekday
            .iter()
            .filter_map(|d| usize::try_from(*d).ok().and_then(|i| WEEKDAY_CODES.get(i)).copied())
            .collect();
        parts.push(format!("BYDAY={}", days.join(",")));
    }
    if !rule.by_set_pos.is_empty() {
        parts.push(format!("BYSETPOS={}", join_ints(&rule.by_set_pos)));
    }
    if let Some(count) = rule.count {
        parts.push(format!("COUNT={count}"));
    }
    if let Some(until) = rule.until.as_deref().and_then(|u| format_until(u, all_day, hint)) {
        parts.push(format!("UNTIL={until}"));
    }
    if let Some(week_start) = rule.week_start {
        if let Some(code) = usize::try_from(week_start).ok().and_then(|i| WEEKDAY_CODES.get(i)) {
            parts.push(format!("WKST={code}"));
        }
    }
    parts.join(";")
}

fn clamp_target(rule: &Rule, start: &Wall) -> Option<(i64, i64)> {
    if !matches!(rule.frequency, Freq::Monthly | Freq::Yearly) || !rule.by_weekday.is_empty() || start.day <= 28 {
        return None;
    }
    let month = match (rule.frequency, rule.by_month.as_slice()) {
        (Freq::Monthly, []) => 0,
        (Freq::Yearly, []) => start.month,
        (Freq::Yearly, [one]) => *one,
        _ => return None,
    };
    let shortest = if month == 0 { 28 } else { days_in_month(2001, month) };
    if shortest >= start.day {
        None
    } else {
        Some((month, shortest))
    }
}

pub(crate) fn clamped_rule(rule: &Rule, start: &Wall) -> Option<Rule> {
    if !rule.by_month_day.is_empty() || !rule.by_set_pos.is_empty() {
        return None;
    }
    let (month, shortest) = clamp_target(rule, start)?;
    let mut out = rule.clone();
    out.by_month_day = (shortest..=start.day).collect();
    out.by_set_pos = vec![-1];
    if month > 0 {
        out.by_month = vec![month];
    }
    Some(out)
}

pub(crate) fn unclamp_rule(rule: &mut Rule, start: &Wall) {
    if rule.frequency == Freq::Yearly && rule.by_month.is_empty() {
        return;
    }
    let Some((month, shortest)) = clamp_target(rule, start) else {
        return;
    };
    let range: Vec<i64> = (shortest..=start.day).collect();
    let ranged = rule.by_month_day == range && rule.by_set_pos == [-1];
    let last = start.day == 31 && rule.by_month_day == [-1] && rule.by_set_pos.is_empty();
    if !ranged && !last {
        return;
    }
    rule.by_month_day.clear();
    rule.by_set_pos.clear();
    if month == start.month {
        rule.by_month.clear();
    }
}

fn strict_int(raw: &str) -> Result<i64, IcsError> {
    let trimmed = raw.trim();
    let (negative, body) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    if body.is_empty() || body.len() > 6 || !body.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IcsError::ValidObjectResource);
    }
    let value: i64 = body.parse().map_err(|_| IcsError::ValidObjectResource)?;
    Ok(if negative { -value } else { value })
}

fn strict_list(raw: &str, min: i64, max: i64) -> Result<Vec<i64>, IcsError> {
    let mut set = BTreeSet::new();
    for part in raw.split(',') {
        let value = strict_int(part)?;
        if value < min || value > max || value == 0 && min < 0 {
            return Err(IcsError::ValidObjectResource);
        }
        set.insert(value);
    }
    Ok(set.into_iter().collect())
}

fn weekday_code(code: &str) -> Result<i64, IcsError> {
    WEEKDAY_CODES
        .iter()
        .position(|c| *c == code)
        .map(|i| i as i64)
        .ok_or(IcsError::ValidObjectResource)
}

type ByDay = (Vec<i64>, Vec<(i64, i64)>);

fn parse_by_day(raw: &str) -> Result<ByDay, IcsError> {
    let mut plain = BTreeSet::new();
    let mut ordinals = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.len() < 2 || !part.is_ascii() {
            return Err(IcsError::ValidObjectResource);
        }
        let (prefix, code) = part.split_at(part.len() - 2);
        let day = weekday_code(code)?;
        if prefix.is_empty() {
            plain.insert(day);
        } else {
            let ordinal = strict_int(prefix)?;
            if ordinal == 0 || ordinal.abs() > 53 {
                return Err(IcsError::ValidObjectResource);
            }
            ordinals.push((ordinal, day));
        }
    }
    Ok((plain.into_iter().collect(), ordinals))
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

pub(crate) fn parse_until(raw: &str, zone: &Zone) -> Result<i64, IcsError> {
    let b = raw.trim().as_bytes();
    let digit = |s: &[u8]| -> Result<i64, IcsError> {
        super::civil::digits(s).ok_or(IcsError::ValidObjectResource)
    };
    if b.len() < 8 {
        return Err(IcsError::ValidObjectResource);
    }
    let year = digit(&b[0..4])?;
    let mut wall = date_wall(year, digit(&b[4..6])?, digit(&b[6..8])?);
    if b.len() == 8 {
        if !super::civil::valid_wall(&wall) {
            return Err(IcsError::ValidObjectResource);
        }
        year_check(year)?;
        wall.hour = 23;
        wall.minute = 59;
        wall.second = 59;
        wall.millisecond = 999;
        return Ok(zone.instant_of(&wall));
    }
    if !(b.len() == 15 || b.len() == 16) || b[8] != b'T' {
        return Err(IcsError::ValidObjectResource);
    }
    wall.hour = digit(&b[9..11])?;
    wall.minute = digit(&b[11..13])?;
    wall.second = digit(&b[13..15])?.min(59);
    if !super::civil::valid_wall(&wall) {
        return Err(IcsError::ValidObjectResource);
    }
    year_check(year)?;
    if b.len() == 16 {
        if b[15] != b'Z' {
            return Err(IcsError::ValidObjectResource);
        }
        return Ok(super::civil::wall_to_ms(&wall));
    }
    Ok(zone.instant_of(&wall))
}

pub(crate) fn parse_rrule(value: &str, zone: &Zone) -> Result<Rule, IcsError> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for part in value.trim().split(';') {
        if part.is_empty() {
            continue;
        }
        let Some((key, val)) = part.split_once('=') else {
            return Err(IcsError::ValidObjectResource);
        };
        let key = key.trim().to_ascii_uppercase();
        if val.trim().is_empty() || seen.insert(key, val.trim().to_ascii_uppercase()).is_some() {
            return Err(IcsError::ValidObjectResource);
        }
    }
    for key in seen.keys() {
        if !matches!(
            key.as_str(),
            "FREQ" | "INTERVAL" | "COUNT" | "UNTIL" | "BYDAY" | "BYMONTHDAY" | "BYMONTH" | "BYSETPOS" | "WKST"
        ) {
            return Err(IcsError::ValidObjectResource);
        }
    }
    let mut frequency = match seen.get("FREQ").map(String::as_str) {
        Some("DAILY") => Freq::Daily,
        Some("WEEKLY") => Freq::Weekly,
        Some("MONTHLY") => Freq::Monthly,
        Some("YEARLY") => Freq::Yearly,
        _ => return Err(IcsError::ValidObjectResource),
    };
    let interval = match seen.get("INTERVAL") {
        Some(raw) => {
            let value = strict_int(raw)?;
            if !(1..=MAX_INTERVAL).contains(&value) {
                return Err(IcsError::ValidObjectResource);
            }
            value
        }
        None => 1,
    };
    if seen.contains_key("COUNT") && seen.contains_key("UNTIL") {
        return Err(IcsError::ValidObjectResource);
    }
    let count = match seen.get("COUNT") {
        Some(raw) => {
            let value = strict_int(raw)?;
            if value < 1 {
                return Err(IcsError::ValidObjectResource);
            }
            if value > MAX_COUNT {
                return Err(IcsError::MaxInstances);
            }
            Some(value)
        }
        None => None,
    };
    let until = match seen.get("UNTIL") {
        Some(raw) => Some(format_iso(parse_until(raw, zone)?)),
        None => None,
    };
    let (plain_days, ordinals) = match seen.get("BYDAY") {
        Some(raw) => parse_by_day(raw)?,
        None => (Vec::new(), Vec::new()),
    };
    let by_month_day = match seen.get("BYMONTHDAY") {
        Some(raw) => strict_list(raw, -31, 31)?,
        None => Vec::new(),
    };
    let by_month = match seen.get("BYMONTH") {
        Some(raw) => strict_list(raw, 1, 12)?,
        None => Vec::new(),
    };
    let mut by_set_pos = match seen.get("BYSETPOS") {
        Some(raw) => strict_list(raw, -MAX_SET_POS, MAX_SET_POS)?,
        None => Vec::new(),
    };
    let week_start = match seen.get("WKST") {
        Some(raw) => Some(weekday_code(raw)?).filter(|d| *d != DEFAULT_WEEK_START),
        None => None,
    };
    let has_by_day = !plain_days.is_empty() || !ordinals.is_empty();
    if !by_set_pos.is_empty() && !has_by_day && by_month_day.is_empty() && by_month.is_empty() {
        return Err(IcsError::ValidObjectResource);
    }
    let mut by_weekday = plain_days.clone();
    match frequency {
        Freq::Daily => {
            if !by_month_day.is_empty() || !by_month.is_empty() || !by_set_pos.is_empty() || !ordinals.is_empty() {
                return Err(IcsError::ValidObjectResource);
            }
            if has_by_day {
                if interval > 1 {
                    return Err(IcsError::ValidObjectResource);
                }
                frequency = Freq::Weekly;
            }
        }
        Freq::Weekly => {
            if !by_month_day.is_empty() || !by_month.is_empty() || !ordinals.is_empty() {
                return Err(IcsError::ValidObjectResource);
            }
        }
        Freq::Monthly | Freq::Yearly => {
            if frequency == Freq::Monthly && !by_month.is_empty() {
                return Err(IcsError::ValidObjectResource);
            }
            if !ordinals.is_empty() {
                let first_day = ordinals[0].1;
                if !plain_days.is_empty()
                    || ordinals.iter().any(|(_, d)| *d != first_day)
                    || !by_set_pos.is_empty()
                    || !by_month_day.is_empty()
                    || (frequency == Freq::Yearly && by_month.len() > 1)
                {
                    return Err(IcsError::ValidObjectResource);
                }
                by_weekday = vec![first_day];
                let set: BTreeSet<i64> = ordinals.iter().map(|(o, _)| *o).collect();
                by_set_pos = set.into_iter().collect();
            }
        }
    }
    Ok(Rule {
        frequency,
        interval,
        by_weekday,
        by_month_day,
        by_month,
        by_set_pos,
        count,
        until,
        week_start,
        extra_dates: Vec::new(),
        time_zone: zone.name().map(str::to_string),
    })
}

pub(crate) struct Budget {
    deadline: Instant,
    ticks: u32,
    spent: bool,
}

impl Budget {
    pub(crate) fn new() -> Budget {
        Budget::with_millis(CPU_BUDGET_MS)
    }

    pub(crate) fn with_millis(millis: u64) -> Budget {
        Budget {
            deadline: Instant::now() + Duration::from_millis(millis),
            ticks: 0,
            spent: false,
        }
    }

    pub(crate) fn spend(&mut self) -> bool {
        if self.spent {
            return false;
        }
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(256) && Instant::now() >= self.deadline {
            self.spent = true;
        }
        !self.spent
    }
}

pub(crate) struct Series<'a> {
    pub start_ms: i64,
    pub end_ms: i64,
    pub all_day: bool,
    pub rule: &'a Rule,
    pub exceptions: &'a [String],
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Expansion {
    pub starts: Vec<i64>,
    pub capped: bool,
}

pub(crate) fn exception_key(instant_ms: i64, all_day: bool, zone: &Zone) -> String {
    if all_day {
        let hint = match zone {
            Zone::Named(tz) => Some(*tz),
            _ => None,
        };
        format_date_key(&all_day_date(instant_ms, hint))
    } else {
        instant_ms.to_string()
    }
}

fn date_of_day(day: i64) -> (i64, i64, i64, i64) {
    let (y, m, d) = civil_from_days(day);
    (y, m, d, weekday_of_day(day))
}

fn week_start_day(day: i64, week_start: i64) -> i64 {
    let weekday = weekday_of_day(day);
    day - (weekday - week_start + 7).rem_euclid(7)
}

fn resolve_month_days(year: i64, month: i64, rule: &Rule, anchor_day: i64, clamp: bool) -> Vec<i64> {
    let length = days_in_month(year, month);
    let weekday_of = |d: i64| weekday_of_day(day_number(year, month, d));
    if !rule.by_month_day.is_empty() {
        let mut days = BTreeSet::new();
        for entry in &rule.by_month_day {
            let resolved = if *entry > 0 { *entry } else { length + entry + 1 };
            if resolved >= 1
                && resolved <= length
                && (rule.by_weekday.is_empty() || rule.by_weekday.contains(&weekday_of(resolved)))
            {
                days.insert(resolved);
            }
        }
        return days.into_iter().collect();
    }
    if !rule.by_weekday.is_empty() {
        return (1..=length)
            .filter(|d| rule.by_weekday.contains(&weekday_of(*d)))
            .collect();
    }
    if anchor_day <= length || clamp {
        vec![anchor_day.min(length)]
    } else {
        Vec::new()
    }
}

fn apply_set_pos(days: Vec<i64>, rule: &Rule) -> Vec<i64> {
    if rule.by_set_pos.is_empty() {
        return days;
    }
    let mut picked = BTreeSet::new();
    let len = days.len() as i64;
    for position in &rule.by_set_pos {
        let index = if *position > 0 { position - 1 } else { len + position };
        if index >= 0 && index < len {
            picked.insert(days[index as usize]);
        }
    }
    picked.into_iter().collect()
}

fn month_parts(month_index: i64) -> (i64, i64) {
    (month_index.div_euclid(12), month_index.rem_euclid(12) + 1)
}

fn period_candidates(index: i64, rule: &Rule, start: &Wall, week_start: i64, clamp: bool) -> Vec<i64> {
    let anchor = day_number(start.year, start.month, start.day);
    match rule.frequency {
        Freq::Daily => {
            let day = anchor + index * rule.interval;
            let (year, month, dom, _) = date_of_day(day);
            if !rule.by_month.is_empty() && !rule.by_month.contains(&month) {
                return Vec::new();
            }
            if !rule.by_month_day.is_empty() {
                let length = days_in_month(year, month);
                let matches = rule
                    .by_month_day
                    .iter()
                    .any(|e| (if *e > 0 { *e } else { length + e + 1 }) == dom);
                if !matches {
                    return Vec::new();
                }
            }
            vec![day]
        }
        Freq::Weekly => {
            let first = week_start_day(anchor, week_start) + index * rule.interval * 7;
            let allowed = if rule.by_weekday.is_empty() {
                vec![weekday_of_day(anchor)]
            } else {
                rule.by_weekday.clone()
            };
            let days = (0..7)
                .map(|o| first + o)
                .filter(|d| allowed.contains(&weekday_of_day(*d)))
                .collect();
            apply_set_pos(days, rule)
        }
        Freq::Monthly => {
            let (year, month) = month_parts(start.year * 12 + (start.month - 1) + index * rule.interval);
            let days = resolve_month_days(year, month, rule, start.day, clamp)
                .into_iter()
                .map(|d| day_number(year, month, d))
                .collect();
            apply_set_pos(days, rule)
        }
        Freq::Yearly => {
            let year = start.year + index * rule.interval;
            let months: Vec<i64> = if !rule.by_month.is_empty() {
                rule.by_month.clone()
            } else if !rule.by_month_day.is_empty() || !rule.by_weekday.is_empty() {
                (1..=12).collect()
            } else {
                vec![start.month]
            };
            let mut days = Vec::new();
            for month in months {
                for d in resolve_month_days(year, month, rule, start.day, clamp) {
                    days.push(day_number(year, month, d));
                }
            }
            apply_set_pos(days, rule)
        }
    }
}

fn clamp_can_differ(rule: &Rule, start: &Wall) -> bool {
    matches!(rule.frequency, Freq::Monthly | Freq::Yearly)
        && rule.by_month_day.is_empty()
        && rule.by_weekday.is_empty()
        && start.day > 28
}

fn period_index_at(target_ms: i64, rule: &Rule, start: &Wall, week_start: i64, zone: &Zone) -> i64 {
    let target = zone.wall_of(target_ms);
    let start_day = day_number(start.year, start.month, start.day);
    let target_day = day_number(target.year, target.month, target.day);
    let index = match rule.frequency {
        Freq::Daily => (target_day - start_day).div_euclid(rule.interval),
        Freq::Weekly => {
            let weeks = (week_start_day(target_day, week_start) - week_start_day(start_day, week_start)) / 7;
            weeks.div_euclid(rule.interval)
        }
        Freq::Monthly => ((target.year - start.year) * 12 + (target.month - start.month)).div_euclid(rule.interval),
        Freq::Yearly => (target.year - start.year).div_euclid(rule.interval),
    };
    (index - 1).max(0)
}

fn period_floor_day(index: i64, rule: &Rule, start: &Wall, week_start: i64) -> i64 {
    let anchor = day_number(start.year, start.month, start.day);
    match rule.frequency {
        Freq::Daily => anchor + index * rule.interval,
        Freq::Weekly => week_start_day(anchor, week_start) + index * rule.interval * 7,
        Freq::Monthly => {
            let (year, month) = month_parts(start.year * 12 + (start.month - 1) + index * rule.interval);
            day_number(year, month, 1)
        }
        Freq::Yearly => day_number(start.year + index * rule.interval, 1, 1),
    }
}

fn period_floor_ms(index: i64, rule: &Rule, start: &Wall, week_start: i64, zone: &Zone) -> i64 {
    let (y, m, d, _) = date_of_day(period_floor_day(index, rule, start, week_start));
    zone.instant_of(&date_wall(y, m, d))
}

const ALL_DAY_SHIFT_MS: i64 = 3_600_000;

pub(crate) fn occurrence_span_ms(start_ms: i64, end_ms: i64, all_day: bool) -> i64 {
    let span = end_ms.saturating_sub(start_ms).clamp(0, MAX_OCCURRENCE_SPAN_MS);
    if all_day {
        span.saturating_add(ALL_DAY_SHIFT_MS)
    } else {
        span
    }
}

pub(crate) fn occurrence_starts(
    series: &Series,
    extra_keys: &BTreeSet<String>,
    range_start_ms: i64,
    range_end_ms: i64,
    budget: &mut Budget,
    limit: usize,
) -> Expansion {
    let rule = series.rule;
    let zone = series_zone(rule, series.start_ms, series.all_day);
    let limit = limit.min(MAX_WINDOW_RESULTS);
    let week_start = rule.week_start.unwrap_or(DEFAULT_WEEK_START);
    let duration_ms = occurrence_span_ms(series.start_ms, series.end_ms, series.all_day);
    let until_ms = rule.until_ms();
    let mut exceptions: BTreeSet<String> = series
        .exceptions
        .iter()
        .filter_map(|e| iso_to_ms(e))
        .map(|ms| exception_key(ms, series.all_day, &zone))
        .collect();
    exceptions.extend(extra_keys.iter().cloned());
    let earliest_visible_ms = range_start_ms.saturating_sub(duration_ms);
    let start = zone.wall_of(series.start_ms);
    let mut emitted: BTreeSet<i64> = BTreeSet::new();
    let push_visible = |instant_ms: i64, emitted: &mut BTreeSet<i64>| {
        if instant_ms.saturating_add(duration_ms) < range_start_ms || instant_ms > range_end_ms {
            return;
        }
        if exceptions.contains(&exception_key(instant_ms, series.all_day, &zone)) {
            return;
        }
        emitted.insert(instant_ms);
    };
    let mut capped = false;
    let passes: &[bool] = if clamp_can_differ(rule, &start) { &[false, true] } else { &[false] };
    for &clamp in passes {
        let mut index = if rule.count.is_none() {
            period_index_at(earliest_visible_ms, rule, &start, week_start, &zone)
        } else {
            0
        };
        let wall_day = |instant_ms: i64| {
            let w = zone.wall_of(instant_ms);
            day_number(w.year, w.month, w.day)
        };
        let fast_after_day = day_number(start.year, start.month, start.day) + 2;
        let fast_before_day = wall_day(earliest_visible_ms) - 2;
        let fast_until_day = until_ms.map(|u| wall_day(u) - 2);
        let range_end_day = wall_day(range_end_ms);
        let mut counted: i64 = 0;
        let mut periods = 0usize;
        let mut candidates_seen = 0usize;
        let mut done = false;
        loop {
            if done {
                break;
            }
            if periods >= MAX_PERIODS || emitted.len() >= limit || candidates_seen >= MAX_CANDIDATES {
                capped = true;
                break;
            }
            periods += 1;
            if !budget.spend() {
                capped = true;
                break;
            }
            let floor_day = period_floor_day(index, rule, &start, week_start);
            if floor_day > range_end_day + 2
                || (floor_day >= range_end_day - 2
                    && period_floor_ms(index, rule, &start, week_start, &zone) > range_end_ms)
            {
                break;
            }
            for day in period_candidates(index, rule, &start, week_start, clamp) {
                candidates_seen += 1;
                if candidates_seen > MAX_CANDIDATES || !budget.spend() {
                    capped = true;
                    done = true;
                    break;
                }
                if let Some(count) = rule.count {
                    if day >= fast_after_day
                        && day <= fast_before_day
                        && fast_until_day.is_none_or(|u| day <= u)
                    {
                        counted += 1;
                        if counted > count {
                            done = true;
                            break;
                        }
                        continue;
                    }
                }
                let (y, m, d, _) = date_of_day(day);
                let instant_ms = if (y, m, d) == (start.year, start.month, start.day) {
                    series.start_ms
                } else {
                    zone.instant_of(&Wall {
                        year: y,
                        month: m,
                        day: d,
                        hour: start.hour,
                        minute: start.minute,
                        second: start.second,
                        millisecond: start.millisecond,
                    })
                };
                if instant_ms < series.start_ms {
                    continue;
                }
                if until_ms.is_some_and(|u| instant_ms > u) {
                    done = true;
                    break;
                }
                counted += 1;
                if rule.count.is_some_and(|c| counted > c) {
                    done = true;
                    break;
                }
                if instant_ms > range_end_ms {
                    done = true;
                    break;
                }
                push_visible(instant_ms, &mut emitted);
            }
            index += 1;
        }
    }
    for extra in &rule.extra_dates {
        if let Some(ms) = iso_to_ms(extra) {
            push_visible(ms, &mut emitted);
        }
    }
    let mut starts: Vec<i64> = emitted.into_iter().collect();
    if starts.len() > limit {
        starts.truncate(limit);
        capped = true;
    }
    Expansion { starts, capped }
}

pub(crate) fn rule_produces_start(rule: &Rule, start_ms: i64, all_day: bool) -> bool {
    let bare = Rule {
        extra_dates: Vec::new(),
        ..rule.clone()
    };
    let series = Series {
        start_ms,
        end_ms: start_ms,
        all_day,
        rule: &bare,
        exceptions: &[],
    };
    occurrence_starts(&series, &BTreeSet::new(), start_ms, start_ms, &mut Budget::new(), 1)
        .starts
        .contains(&start_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ics::civil::wall_to_ms;
    use crate::ics::tz::set_test_host;
    use chrono_tz::Tz;

    fn utc(y: i64, m: i64, d: i64, h: i64, min: i64) -> i64 {
        wall_to_ms(&Wall {
            year: y,
            month: m,
            day: d,
            hour: h,
            minute: min,
            second: 0,
            millisecond: 0,
        })
    }

    fn rule(text: &str, zone: &Zone) -> Rule {
        parse_rrule(text, zone).expect("rule")
    }

    fn expand(rule: &Rule, start_ms: i64, all_day: bool, from: i64, to: i64) -> Expansion {
        let series = Series {
            start_ms,
            end_ms: start_ms + 3_600_000,
            all_day,
            rule,
            exceptions: &[],
        };
        occurrence_starts(&series, &BTreeSet::new(), from, to, &mut Budget::with_millis(5_000), MAX_WINDOW_RESULTS)
    }

    #[test]
    fn parses_and_renders_rules() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=10;WKST=SU", &zone);
        assert_eq!(r.frequency, Freq::Weekly);
        assert_eq!(r.by_weekday, vec![1, 3]);
        assert_eq!(r.week_start, Some(0));
        assert_eq!(rule_to_rrule(&r, false, None), "FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=10;WKST=SU");
        let daily = rule("FREQ=DAILY;BYDAY=MO,TU", &zone);
        assert_eq!(daily.frequency, Freq::Weekly);
        let nth = rule("FREQ=MONTHLY;BYDAY=-1FR", &zone);
        assert_eq!(nth.by_weekday, vec![5]);
        assert_eq!(nth.by_set_pos, vec![-1]);
        let until = rule("FREQ=DAILY;UNTIL=20260110T000000Z", &zone);
        assert_eq!(until.until.as_deref(), Some("2026-01-10T00:00:00.000Z"));
        assert_eq!(rule_to_rrule(&until, false, None), "FREQ=DAILY;UNTIL=20260110T000000Z");
        let json = rule_to_json(&nth);
        let back = rule_from_blob(&json).expect("blob");
        assert_eq!(back.by_set_pos, vec![-1]);
        assert_eq!(back.by_weekday, vec![5]);
    }

    #[test]
    fn rejects_unsupported_rules() {
        let zone = Zone::Named(Tz::UTC);
        for text in [
            "FREQ=HOURLY",
            "FREQ=DAILY;BYHOUR=9",
            "FREQ=YEARLY;BYWEEKNO=1",
            "FREQ=YEARLY;BYYEARDAY=1",
            "FREQ=DAILY;COUNT=2;UNTIL=20260101T000000Z",
            "FREQ=DAILY;FREQ=DAILY",
            "FREQ=WEEKLY;BYDAY=1MO",
            "FREQ=MONTHLY;BYDAY=0MO",
            "FREQ=MONTHLY;BYDAY=1MO,2TU",
            "FREQ=MONTHLY;BYMONTH=2",
            "FREQ=DAILY;INTERVAL=2;BYDAY=MO",
            "FREQ=DAILY;BYSETPOS=1",
            "FREQ=DAILY;INTERVAL=0",
            "FREQ=DAILY;INTERVAL=366",
            "FREQ=DAILY;WKST=XX",
            "FREQ=DAILY;X-NAME=1",
            "FREQ=DAILY;UNTIL=2026",
            "FREQ=MONTHLY;BYDAY=MOX",
        ] {
            assert_eq!(parse_rrule(text, &zone).err(), Some(IcsError::ValidObjectResource), "{text}");
        }
        assert_eq!(parse_rrule("FREQ=DAILY;COUNT=10001", &zone).err(), Some(IcsError::MaxInstances));
        assert_eq!(parse_rrule("FREQ=DAILY;UNTIL=18991231T000000Z", &zone).err(), Some(IcsError::MinDateTime));
        assert_eq!(parse_rrule("FREQ=DAILY;UNTIL=22010101T000000Z", &zone).err(), Some(IcsError::MaxDateTime));
    }

    #[test]
    fn expands_monthly_last_friday_and_31st() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=MONTHLY;BYDAY=FR;BYSETPOS=-1;COUNT=3", &zone);
        let out = expand(&r, utc(2026, 1, 30, 9, 0), false, utc(2026, 1, 1, 0, 0), utc(2027, 1, 1, 0, 0));
        assert_eq!(out.starts, vec![utc(2026, 1, 30, 9, 0), utc(2026, 2, 27, 9, 0), utc(2026, 3, 27, 9, 0)]);
        assert!(!out.capped);
        let r = rule("FREQ=MONTHLY;COUNT=3", &zone);
        let out = expand(&r, utc(2026, 1, 31, 9, 0), false, utc(2026, 1, 1, 0, 0), utc(2027, 1, 1, 0, 0));
        assert_eq!(
            out.starts,
            vec![utc(2026, 1, 31, 9, 0), utc(2026, 2, 28, 9, 0), utc(2026, 3, 31, 9, 0), utc(2026, 5, 31, 9, 0)]
        );
    }

    #[test]
    fn short_month_rules_match_both_readings() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=YEARLY;COUNT=2", &zone);
        let out = expand(&r, utc(2024, 2, 29, 9, 0), false, utc(2024, 1, 1, 0, 0), utc(2030, 1, 1, 0, 0));
        assert_eq!(out.starts, vec![utc(2024, 2, 29, 9, 0), utc(2025, 2, 28, 9, 0), utc(2028, 2, 29, 9, 0)]);
        let r = rule("FREQ=MONTHLY;COUNT=3", &zone);
        let out = expand(&r, utc(2026, 1, 15, 9, 0), false, utc(2026, 1, 1, 0, 0), utc(2027, 1, 1, 0, 0));
        assert_eq!(out.starts, vec![utc(2026, 1, 15, 9, 0), utc(2026, 2, 15, 9, 0), utc(2026, 3, 15, 9, 0)]);
    }

    #[test]
    fn start_outside_the_rule_is_not_an_occurrence() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=WEEKLY;BYDAY=MO;COUNT=2", &zone);
        let out = expand(&r, utc(2026, 1, 6, 9, 0), false, utc(2026, 1, 6, 0, 0), utc(2026, 1, 7, 0, 0));
        assert!(out.starts.is_empty());
        let wide = expand(&r, utc(2026, 1, 6, 9, 0), false, utc(2026, 1, 1, 0, 0), utc(2026, 3, 1, 0, 0));
        assert_eq!(wide.starts, vec![utc(2026, 1, 12, 9, 0), utc(2026, 1, 19, 9, 0)]);
        assert!(!rule_produces_start(&r, utc(2026, 1, 6, 9, 0), false));
        assert!(rule_produces_start(&r, utc(2026, 1, 12, 9, 0), false));
        let mut with_start = r.clone();
        with_start.extra_dates = vec![format_iso(utc(2026, 1, 6, 9, 0))];
        let listed = expand(&with_start, utc(2026, 1, 6, 9, 0), false, utc(2026, 1, 1, 0, 0), utc(2026, 3, 1, 0, 0));
        assert_eq!(listed.starts, vec![utc(2026, 1, 6, 9, 0), utc(2026, 1, 12, 9, 0), utc(2026, 1, 19, 9, 0)]);
        assert!(!rule_produces_start(&with_start, utc(2026, 1, 6, 9, 0), false));
    }

    #[test]
    fn all_day_series_follow_the_browser_date() {
        set_test_host(Some(Tz::Europe__Berlin));
        let new_york = Tz::America__New_York;
        let start = Zone::Named(new_york).instant_of(&date_wall(2026, 1, 5));
        let mut r = rule("FREQ=WEEKLY;COUNT=3", &Zone::Named(new_york));
        assert_eq!(exception_key(start, true, &series_zone(&r, start, true)), "2026-01-05");
        let exceptions = vec![format_iso(start + 7 * DAY)];
        let series = Series {
            start_ms: start,
            end_ms: start + DAY - 1,
            all_day: true,
            rule: &r,
            exceptions: &exceptions,
        };
        let out = occurrence_starts(&series, &BTreeSet::new(), start, start + 30 * DAY, &mut Budget::new(), 100);
        assert_eq!(out.starts, vec![start, start + 14 * DAY]);
        r.time_zone = None;
        let zone = series_zone(&r, start, true);
        assert_eq!(exception_key(start, true, &zone), "2026-01-05");
        assert_eq!(exception_key(start + 7 * DAY, true, &zone), "2026-01-12");
        r.until = Some(format_iso(start + 14 * DAY + DAY - 1));
        r.count = None;
        assert_eq!(rule_to_rrule(&r, true, Some(new_york)), "FREQ=WEEKLY;UNTIL=20260119");
        set_test_host(None);
    }

    #[test]
    fn expands_leap_day_yearly() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29;COUNT=2", &zone);
        let out = expand(&r, utc(2024, 2, 29, 0, 0), false, utc(2024, 1, 1, 0, 0), utc(2033, 1, 1, 0, 0));
        assert_eq!(out.starts, vec![utc(2024, 2, 29, 0, 0), utc(2028, 2, 29, 0, 0)]);
    }

    #[test]
    fn keeps_wall_time_across_dst() {
        let tz: Tz = "America/New_York".parse().expect("tz");
        let zone = Zone::Named(tz);
        let r = rule("FREQ=DAILY;COUNT=3", &zone);
        assert_eq!(r.time_zone.as_deref(), Some("America/New_York"));
        let start = zone.instant_of(&Wall {
            year: 2026,
            month: 3,
            day: 7,
            hour: 9,
            minute: 0,
            second: 0,
            millisecond: 0,
        });
        let out = expand(&r, start, false, start - DAY, start + 10 * DAY);
        assert_eq!(out.starts.len(), 3);
        assert_eq!(out.starts[0], utc(2026, 3, 7, 14, 0));
        assert_eq!(out.starts[1], utc(2026, 3, 8, 13, 0));
        assert_eq!(out.starts[2], utc(2026, 3, 9, 13, 0));
    }

    const DAY: i64 = 86_400_000;

    #[test]
    fn honors_exceptions_and_windows() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=DAILY", &zone);
        let start = utc(2026, 1, 1, 9, 0);
        let exceptions = vec![format_iso(start + DAY)];
        let mut extra = BTreeSet::new();
        extra.insert((start + 2 * DAY).to_string());
        let series = Series {
            start_ms: start,
            end_ms: start + 3_600_000,
            all_day: false,
            rule: &r,
            exceptions: &exceptions,
        };
        let out = occurrence_starts(&series, &extra, start, start + 4 * DAY, &mut Budget::new(), 100);
        assert_eq!(out.starts, vec![start, start + 3 * DAY, start + 4 * DAY]);
        let far = occurrence_starts(&series, &BTreeSet::new(), start + 3_000 * DAY, start + 3_001 * DAY, &mut Budget::new(), 100);
        assert_eq!(far.starts, vec![start + 3_000 * DAY, start + 3_001 * DAY]);
    }

    #[test]
    fn caps_large_windows() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=DAILY", &zone);
        let start = utc(1990, 1, 1, 0, 0);
        let out = expand(&r, start, false, start, utc(2150, 1, 1, 0, 0));
        assert!(out.capped);
        assert_eq!(out.starts.len(), MAX_WINDOW_RESULTS);
        let small = Series {
            start_ms: start,
            end_ms: start,
            all_day: false,
            rule: &r,
            exceptions: &[],
        };
        let limited = occurrence_starts(&small, &BTreeSet::new(), start, start + 100 * DAY, &mut Budget::new(), 5);
        assert!(limited.capped);
        assert_eq!(limited.starts.len(), 5);
    }

    #[test]
    fn all_day_exception_keys_use_dates() {
        let zone = Zone::Named(Tz::UTC);
        let r = rule("FREQ=WEEKLY;COUNT=3", &zone);
        let start = utc(2026, 1, 5, 0, 0);
        let exceptions = vec!["2026-01-12T00:00:00.000Z".to_string()];
        let series = Series {
            start_ms: start,
            end_ms: start + DAY - 1,
            all_day: true,
            rule: &r,
            exceptions: &exceptions,
        };
        let out = occurrence_starts(&series, &BTreeSet::new(), start, start + 30 * DAY, &mut Budget::new(), 100);
        assert_eq!(out.starts, vec![start, start + 14 * DAY]);
        assert_eq!(exception_key(start, true, &zone), "2026-01-05");
    }
}
