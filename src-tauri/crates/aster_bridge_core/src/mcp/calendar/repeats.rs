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
use super::*;
use crate::ics::{Freq, Rule, Zone};

const SHOWN_DATES: usize = 3;
const DATES_MS: u64 = 20;
const WEEKS_A_YEAR: i64 = 52;
const MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November",
    "December",
];

pub(super) fn repeat_line(event: &Event, members: &[&Event], zone: Tz, now: i64) -> Option<String> {
    let rule = event.get("recurrence").and_then(ics::rule_from_blob);
    let has_more_dates = ics::has_period_dates(event);
    let start = ics::iso_to_ms(field(event, "starts_at"))?;
    let Some(rule) = rule else {
        return has_more_dates.then(|| format!("on a custom pattern{}", next_dates(members, start, zone, now)));
    };
    let all_day = event.get("is_all_day").and_then(Value::as_bool).unwrap_or(false);
    let own = ics::series_zone(&rule, start, all_day);
    let is_plain = rule.extra_dates.is_empty() && !has_more_dates;
    let shift = if all_day { Some(0) } else { day_shift(start.max(now * 1000), start, &own, zone) };
    let last_day = rule.until_ms().map(|until| {
        let time = ics::wall_to_ms(&own.wall_of(start)).rem_euclid(DAY_MS);
        let day = (ics::wall_to_ms(&own.wall_of(until)) - time).div_euclid(DAY_MS);
        let last = own.instant_of(&ics::wall_from_ms(day * DAY_MS + time)).max(start);
        if all_day { own.wall_of(last) } else { Zone::Named(zone).wall_of(last) }
    });
    let end = ending(&rule, last_day);
    let words = pattern(&rule, own.wall_of(start).month, shift).filter(|_| is_plain);
    Some(match words {
        Some(words) => format!("{words}{end}"),
        None => {
            let end = if is_plain { end } else { String::new() };
            format!("on a custom pattern{end}{}", next_dates(members, start, zone, now))
        }
    })
}

fn day_shift(from: i64, start: i64, own: &Zone, zone: Tz) -> Option<i64> {
    let time = ics::wall_to_ms(&own.wall_of(start)).rem_euclid(DAY_MS);
    let first = ics::wall_to_ms(&own.wall_of(from)).div_euclid(DAY_MS);
    let mut shifts = (0..=WEEKS_A_YEAR).map(|week| {
        let day = first + 7 * week;
        let moment = own.instant_of(&ics::wall_from_ms(day * DAY_MS + time));
        local(moment, zone).and_utc().timestamp_millis().div_euclid(DAY_MS) - day
    });
    let shift = shifts.next()?;
    shifts.all(|other| other == shift).then_some(shift)
}

fn pattern(rule: &Rule, first_month: i64, shift: Option<i64>) -> Option<String> {
    let (usual, unit) = match rule.frequency {
        Freq::Daily => ("daily", "days"),
        Freq::Weekly => ("weekly", "weeks"),
        Freq::Monthly => ("monthly", "months"),
        Freq::Yearly => ("yearly", "years"),
    };
    let every = match rule.interval {
        1 => usual.to_string(),
        every => format!("every {every} {unit}"),
    };
    let names_its_month = rule.frequency == Freq::Yearly && rule.by_month == [first_month];
    let has_no_days = rule.by_weekday.is_empty() && rule.by_month_day.is_empty() && rule.by_set_pos.is_empty();
    if has_no_days && (rule.by_month.is_empty() || names_its_month) {
        return Some(every);
    }
    let days = match rule.frequency {
        Freq::Daily => None,
        Freq::Weekly => weekdays(rule, shift?),
        Freq::Monthly if rule.by_month.is_empty() => month_days(rule).filter(|_| shift == Some(0)),
        Freq::Monthly => None,
        Freq::Yearly => year_days(rule).filter(|_| shift == Some(0)),
    };
    Some(format!("{every} on {}", days?))
}

fn weekdays(rule: &Rule, shift: i64) -> Option<String> {
    let is_moved_apart = shift != 0 && rule.interval > 1 && rule.by_weekday.len() > 1;
    if !rule.by_set_pos.is_empty() || is_moved_apart {
        return None;
    }
    let mut days: Vec<i64> = rule.by_weekday.iter().map(|day| (day + shift).rem_euclid(7)).collect();
    days.sort_unstable();
    let names: Option<Vec<&str>> = days.into_iter().map(weekday).collect();
    Some(names?.join(", "))
}

fn weekday(day: i64) -> Option<&'static str> {
    WEEKDAYS.get(usize::try_from(day).ok()?).copied()
}

fn placed_weekday(rule: &Rule) -> Option<String> {
    let ([day], [place]) = (rule.by_weekday.as_slice(), rule.by_set_pos.as_slice()) else {
        return None;
    };
    let place = match place {
        1 => "first",
        2 => "second",
        3 => "third",
        4 => "fourth",
        5 => "fifth",
        -1 => "last",
        -2 => "second-to-last",
        _ => return None,
    };
    Some(format!("the {place} {}", weekday(*day)?))
}

fn month_days(rule: &Rule) -> Option<String> {
    if rule.by_month_day.is_empty() {
        return placed_weekday(rule);
    }
    if !rule.by_weekday.is_empty() || !rule.by_set_pos.is_empty() {
        return None;
    }
    match rule.by_month_day.as_slice() {
        [-1] => Some("the last day".to_string()),
        [day] if *day > 0 => Some(format!("day {day}")),
        days if days.iter().all(|day| *day > 0) => {
            let days: Vec<String> = days.iter().map(i64::to_string).collect();
            Some(format!("days {}", days.join(", ")))
        }
        _ => None,
    }
}

fn year_days(rule: &Rule) -> Option<String> {
    let [month] = rule.by_month.as_slice() else {
        return None;
    };
    let month = MONTHS.get(usize::try_from(month - 1).ok()?)?;
    if rule.by_month_day.is_empty() {
        return Some(format!("{} of {month}", placed_weekday(rule)?));
    }
    match (rule.by_month_day.as_slice(), rule.by_weekday.is_empty() && rule.by_set_pos.is_empty()) {
        ([day], true) if *day > 0 => Some(format!("{month} {day}")),
        ([-1], true) => Some(format!("the last day of {month}")),
        _ => None,
    }
}

fn ending(rule: &Rule, last_day: Option<ics::Wall>) -> String {
    let mut end = match rule.count {
        Some(1) => ", 1 time".to_string(),
        Some(count) => format!(", {count} times"),
        None => String::new(),
    };
    if let Some(day) = last_day {
        end.push_str(&format!(", until {:04}-{:02}-{:02}", day.year, day.month, day.day));
    }
    end
}

fn next_dates(members: &[&Event], start: i64, zone: Tz, now: i64) -> String {
    let opens = start.max(now * 1000);
    let mut budget = ics::Budget::with_millis(DATES_MS);
    let dates = ics::occurrences_within(members, opens, opens + MOST_DAYS * DAY_MS, &mut budget);
    if dates.partial {
        return String::new();
    }
    let usual = local(start, zone).time();
    let mut whens: Vec<When> =
        dates.found.iter().map(|date| When::of(date.starts_ms, date.ends_ms, date.all_day)).collect();
    whens.sort_by_key(|when| when.starts(zone));
    let shown: Vec<String> = whens
        .into_iter()
        .take(SHOWN_DATES)
        .map(|when| match when {
            When::Days { first, .. } => first.to_string(),
            When::Times { start, .. } if local(start, zone).time() == usual => local(start, zone).date().to_string(),
            When::Times { start, .. } => local(start, zone).format("%Y-%m-%d %H:%M").to_string(),
        })
        .collect();
    match shown.is_empty() {
        true => String::new(),
        false => format!(", next on {}", shown.join(", ")),
    }
}
