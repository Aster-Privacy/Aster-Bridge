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

use chrono::{Datelike, Duration, NaiveDate, NaiveTime, Weekday};
use chrono_tz::Tz;

use super::{
    attendees, chosen_zone, field, instant, is_hidden, is_sane, local, Allowance, When, DAY_MS, MOST_DAYS, WEEKDAYS,
};
use crate::ics;
use crate::mcp::args::Args;
use crate::mcp::changes::{finished, Desk, Plan};
use crate::mcp::contacts::{explain, tell};
use crate::mcp::mail::Stop;
use crate::mcp::policy::Action;
use crate::mcp::text;

const USUAL_DAYS: i64 = 14;
const DEFAULT_SLOTS: usize = 20;
const MOST_SLOTS: usize = 100;
const MOST_MINUTES: usize = 7 * 24 * 60;
const MINUTE_MS: i64 = 60_000;
const DAY_MINUTES: i64 = 24 * 60;
const WORK_STARTS: i64 = 9 * 60;
const WORK_ENDS: i64 = 17 * 60;

type Span = (i64, i64);

struct Hours {
    days: Vec<Weekday>,
    opens: i64,
    closes: i64,
}

impl Hours {
    fn on(&self, day: NaiveDate, zone: Tz) -> Option<Span> {
        self.days
            .contains(&day.weekday())
            .then(|| (minute_of(day, self.opens, zone), minute_of(day, self.closes, zone)))
    }

    fn shown(&self) -> String {
        let days: Vec<&str> = self
            .days
            .iter()
            .map(|day| WEEKDAYS[day.num_days_from_sunday() as usize])
            .collect();
        format!("{}, {} to {}", days.join(", "), clock(self.opens), clock(self.closes))
    }
}

fn minute_of(day: NaiveDate, minute: i64, zone: Tz) -> i64 {
    instant(day.and_time(NaiveTime::MIN) + Duration::minutes(minute), zone)
}

fn clock(minute: i64) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

fn chosen_minute(args: &mut Args, name: &str, usual: i64) -> Result<i64, Stop> {
    let Some(given) = args.text(name).map_err(Stop::Explain)? else {
        return Ok(usual);
    };
    let minute = given.split_once(':').and_then(|(hour, minute)| {
        let is_plain = |part: &str| part.len() <= 2 && part.bytes().all(|byte| byte.is_ascii_digit());
        let (hour, minute): (i64, i64) = match is_plain(hour) && is_plain(minute) {
            true => (hour.parse().ok()?, minute.parse().ok()?),
            false => return None,
        };
        (minute < 60).then_some(hour * 60 + minute)
    });
    match minute.filter(|minute| *minute <= DAY_MINUTES) {
        Some(minute) => Ok(minute),
        None => explain(format!("\"{name}\" must be a time written as HH:MM, from 00:00 to 24:00.")),
    }
}

fn chosen_days(args: &mut Args) -> Result<Vec<Weekday>, Stop> {
    let given = args.list("days").map_err(Stop::Explain)?;
    if given.is_empty() {
        return Ok(vec![Weekday::Mon, Weekday::Tue, Weekday::Wed, Weekday::Thu, Weekday::Fri]);
    }
    let mut days = Vec::new();
    for name in given {
        match name.parse::<Weekday>() {
            Ok(day) => days.push(day),
            Err(_) => {
                return explain(format!(
                    "\"{}\" isn't a day Aster knows. In \"days\", use names such as Monday.",
                    text::line(&name, 40)
                ));
            }
        }
    }
    days.sort_by_key(Weekday::num_days_from_monday);
    days.dedup();
    Ok(days)
}

fn takes_time(event: &super::Event) -> bool {
    field(event, "status") != "cancelled"
        && field(event, "availability") != "free"
        && field(event, "event_kind") != "working_location"
}

fn is_declined(desk: &Desk<'_>, event: &super::Event) -> bool {
    attendees(event).into_iter().any(|person| {
        field(person, "response") == "declined" && desk.own.holds(&field(person, "email").trim().to_lowercase())
    })
}

fn has_times(event: &super::Event) -> bool {
    ["starts_at", "ends_at"]
        .iter()
        .all(|name| ics::iso_to_ms(field(event, name)).is_some())
}

fn busy_spans(desk: &Desk<'_>, opens: i64, closes: i64, zone: Tz) -> (Vec<Span>, bool) {
    let mut busy = Vec::new();
    let mut is_unsure = desk.calendar.is_incomplete();
    let allowance = Allowance::new();
    for entry in &desk.calendar.events {
        if is_hidden(desk, entry) {
            is_unsure = true;
            continue;
        }
        let members = entry.members();
        let dates = ics::occurrences_within(&members, opens - 2 * DAY_MS, closes + 2 * DAY_MS, &mut allowance.next());
        is_unsure |= dates.partial || members.iter().any(|event| !has_times(event));
        let taken = dates.found.iter().filter(|date| takes_time(members[date.member]) && !is_declined(desk, members[date.member]));
        busy.extend(taken.map(|date| match When::of(date.starts_ms, date.ends_ms, date.all_day) {
            When::Days { first, last } => (minute_of(first, 0, zone), minute_of(last, DAY_MINUTES, zone)),
            When::Times { start, end } => (start, end),
        }));
    }
    busy.retain(|(start, end)| end > start);
    busy.sort_unstable();
    (busy, is_unsure)
}

fn open_spans(windows: impl Iterator<Item = Span>, now: i64) -> Vec<Span> {
    let mut spans: Vec<Span> = Vec::new();
    for (start, end) in windows {
        let start = start.max(now);
        match spans.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ if start < end => spans.push((start, end)),
            _ => {}
        }
    }
    spans
}

fn left_over(open: &[Span], busy: &[Span], length: i64) -> Vec<Span> {
    let mut free = Vec::new();
    let mut keep = |start: i64, end: i64| {
        let start = start + (-start).rem_euclid(MINUTE_MS);
        let end = end - end.rem_euclid(MINUTE_MS);
        if end - start >= length {
            free.push((start, end));
        }
    };
    for &(opens, closes) in open {
        let mut from = opens;
        for &(start, end) in busy.iter().filter(|(start, end)| *start < closes && *end > opens) {
            keep(from, start);
            from = from.max(end);
        }
        keep(from, closes);
    }
    free
}

pub(in crate::mcp) fn find_free_time(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let Some(minutes) = args.number("minutes", 1).map_err(Stop::Explain)? else {
        return explain("\"minutes\" is missing.");
    };
    let from = args.day("from").map_err(Stop::Explain)?;
    let to = args.day("to").map_err(Stop::Explain)?;
    let days = chosen_days(&mut args)?;
    let opens = chosen_minute(&mut args, "day_start", WORK_STARTS)?;
    let closes = chosen_minute(&mut args, "day_end", WORK_ENDS)?;
    let zone = chosen_zone(&mut args)?.unwrap_or_else(ics::host_tz);
    let limit = args.number("limit", 1).map_err(Stop::Explain)?;
    let limit = limit.unwrap_or(DEFAULT_SLOTS).min(MOST_SLOTS);
    finished(args)?;
    if minutes > MOST_MINUTES {
        return explain("\"minutes\" can be up to 10080, which is 7 days.");
    }
    if closes <= opens {
        return explain("\"day_end\" must be after \"day_start\".");
    }
    let now = desk.now * 1000;
    let today = local(now, zone).date();
    let from = from.unwrap_or_else(|| to.map_or(today, |to| today.min(to)));
    let to = to.unwrap_or_else(|| from.checked_add_signed(Duration::days(USUAL_DAYS)).unwrap_or(from));
    if to < from {
        return explain("\"to\" must be the same day as \"from\" or later.");
    }
    if !is_sane(from) || !is_sane(to) || (to - from).num_days() > MOST_DAYS {
        return explain("Those dates are too far apart. Look at up to two years at a time.");
    }

    let hours = Hours { days, opens, closes };
    let windows = from.iter_days().take_while(|day| *day <= to).filter_map(|day| hours.on(day, zone));
    let open = open_spans(windows, now);
    let (busy, is_unsure) = busy_spans(desk, minute_of(from, 0, zone), minute_of(to, DAY_MINUTES, zone), zone);
    let free = left_over(&open, &busy, i64::try_from(minutes).unwrap_or(i64::MAX / MINUTE_MS) * MINUTE_MS);

    let looked = format!("from {from} to {to} ({})", hours.shown());
    let items = free.len().min(limit);
    let mut text = match items {
        0 => format!("No free time of {minutes} minutes or more {looked}."),
        _ => {
            let shown: Vec<String> = free[..items]
                .iter()
                .map(|&(start, end)| {
                    let length = (end - start) / MINUTE_MS;
                    format!("{} ({length} minutes)", When::Times { start, end }.shown(zone))
                })
                .collect();
            format!("Free time of {minutes} minutes or more {looked}:\n{}", shown.join("\n"))
        }
    };
    text.push_str(&format!("\nTimes are in {}.", zone.name()));
    if let Some(&(next, _)) = free.get(items) {
        let next = local(next, zone).date();
        text.push_str(&match next > local(free[0].0, zone).date() {
            true => format!("\nThere is more. To continue, use \"from\": \"{next}\"."),
            false => format!(
                "\nThere is more on {next}. To see it, use a higher \"limit\", up to {MOST_SLOTS}, or a later \
                 \"day_start\"."
            ),
        });
    }
    if is_unsure {
        text.push_str("\nSome events couldn't be checked, so a slot may not be free.");
    }
    Ok(tell(Action::ReadCalendar, text, items))
}
