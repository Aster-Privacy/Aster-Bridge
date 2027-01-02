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
use std::collections::BTreeSet;

use chrono::{NaiveDate, NaiveTime};
use chrono_tz::Tz;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{
    event_id, explain, field, instant, local, moment, moved, not_in_the_second_pass, not_saved, nothing_new, problem, quiet, rezoned,
    title_of, trash_whole, untold, updated, Action, Answer, Args, CalendarStore, Desk, Details, Difference, Edit,
    Entry, Event, Job, Moment, Plan, Preconditions, Preview, Report, Stop, When, DAY_MS,
};
use crate::calendar::cache::derived_name;
use crate::calendar::store::Revision;
use crate::ics::{self, Freq, Rule, Zone};

const MOST_REMOVED_DATES: usize = 730;
const MOST_DATES: usize = 10_000;
const CHECKED_DAYS: i64 = 5 * 366;
const OPEN_THE_APP: &str = "To change it, open Aster Calendar. Nothing changed.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Span {
    One,
    Following,
    Every,
}

pub(super) struct Choice {
    span: Option<Span>,
    date: Option<Moment>,
}

pub(super) struct Dates {
    span: Span,
    date: Option<Date>,
}

#[derive(Clone, Copy)]
pub(super) struct Date {
    pub(super) original: i64,
    changed: Option<usize>,
    pub(super) when: When,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Write {
    revision: Revision,
    is_new_series: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::mcp) struct RevisedEvent {
    calendar: Uuid,
    name: String,
    etag: String,
    writes: Vec<Write>,
    report: Report,
    shown_id: Option<String>,
}

struct Shift {
    from: Zone,
    to: Zone,
    by: i64,
}

impl Choice {
    pub(super) fn read(args: &mut Args) -> Result<Self, Stop> {
        let span = match args.text("applies_to").map_err(Stop::Explain)?.as_deref() {
            None => None,
            Some("one_date") => Some(Span::One),
            Some("following") => Some(Span::Following),
            Some("every_date") => Some(Span::Every),
            Some(_) => return explain("\"applies_to\" must be one_date, following, or every_date."),
        };
        Ok(Self { span, date: moment(args, "date")? })
    }

    pub(super) fn for_event(self, entry: &Entry) -> Result<Option<Dates>, Stop> {
        if !entry.repeats() {
            return match (self.span, self.date) {
                (None | Some(Span::Every), None) => Ok(None),
                _ => explain("This event doesn't repeat, so leave out \"applies_to\" and \"date\"."),
            };
        }
        let Some(span) = self.span else {
            return explain(
                "This event repeats, so nothing changed. Set \"applies_to\" to one_date, following, or every_date. \
                 If the user didn't say which, ask them.",
            );
        };
        if span != Span::Every && self.date.is_none() {
            return explain("\"date\" is missing. Give the date as find_events shows it.");
        }
        let date = self.date.map(|date| find_date(entry, date)).transpose()?;
        Ok(Some(Dates { span, date }))
    }
}

impl Dates {
    fn applies_to(&self) -> &'static str {
        match self.span {
            Span::One => "Only this date",
            Span::Following => "This date and the ones after it",
            Span::Every => "Every date",
        }
    }

    fn needed(&self) -> Result<Date, Stop> {
        match self.date {
            Some(date) => Ok(date),
            None => explain("To change the time of every date, also give the \"date\" that \"start\" is for."),
        }
    }

    fn fields(&self, title: String, changes: &[Difference]) -> Vec<(String, String)> {
        let mut fields = vec![("Event".to_string(), title)];
        if let Some(date) = self.date.filter(|_| self.span != Span::Every) {
            fields.push(("Date".to_string(), date.when.shown(ics::host_tz())));
        }
        fields.extend(changes.iter().map(|change| (change.label.to_string(), change.shown())));
        fields.push(("Applies to".to_string(), self.applies_to().to_string()));
        fields
    }
}

impl Shift {
    fn to(&self, ms: i64) -> i64 {
        self.to.instant_of(&ics::wall_from_ms(wall_ms(&self.from, ms) + self.by))
    }

    fn days(&self, start: i64) -> i64 {
        let wall = wall_ms(&self.from, start);
        (wall + self.by).div_euclid(DAY_MS) - wall.div_euclid(DAY_MS)
    }

    fn until(&self, until: i64, start: i64) -> i64 {
        let wall = wall_ms(&self.from, until);
        if wall.rem_euclid(DAY_MS) < DAY_MS - 60_000 {
            return self.to(until);
        }
        self.to.instant_of(&ics::wall_from_ms(wall + self.days(start) * DAY_MS))
    }
}

fn wall_ms(zone: &Zone, ms: i64) -> i64 {
    ics::wall_to_ms(&zone.wall_of(ms))
}

fn time(event: &Event, name: &str) -> Option<i64> {
    ics::iso_to_ms(field(event, name))
}

fn is_all_day(event: &Event) -> bool {
    event.get("is_all_day").and_then(Value::as_bool).unwrap_or(false)
}

fn rule_of(event: &Event) -> Option<Rule> {
    ics::rule_from_blob(event.get("recurrence")?)
}

fn too_complex<T>() -> Result<T, Stop> {
    explain(format!("Bridge can't change the dates of this event without affecting others. {OPEN_THE_APP}"))
}

fn is_master(event: &Event) -> bool {
    field(event, "recurrence_id").is_empty()
}

pub(super) fn find_date(entry: &Entry, wanted: Moment) -> Result<Date, Stop> {
    let zone = ics::host_tz();
    let members = entry.members();
    let day = match wanted {
        Moment::Day(day) => day,
        wanted => local(wanted.ms(zone), zone).date(),
    };
    let midnight = instant(day.and_time(NaiveTime::MIN), zone);
    let is_wanted = |when: When| match (when, wanted) {
        (When::Days { first, .. }, _) => first == day,
        (When::Times { start, .. }, Moment::Day(day)) => local(start, zone).date() == day,
        (When::Times { start, .. }, wanted) => start.div_euclid(60_000) == wanted.ms(zone).div_euclid(60_000),
    };
    let mut found = Vec::new();
    let dates = ics::occurrences(&members, midnight - 2 * DAY_MS, midnight + 3 * DAY_MS);
    for one in dates.found {
        let when = When::of(one.starts_ms, one.ends_ms, one.all_day);
        if !is_wanted(when) {
            continue;
        }
        let member = members[one.member];
        let date = match is_master(member) {
            true => Some(Date { original: one.starts_ms, changed: None, when }),
            false => time(member, "recurrence_id").map(|original| Date { original, changed: Some(one.member), when }),
        };
        found.extend(date);
    }
    match found.as_slice() {
        [date] => Ok(*date),
        [] if dates.partial => {
            explain(format!("Bridge couldn't work out every date of this event, so nothing was done. {OPEN_THE_APP}"))
        }
        [] => explain(format!(
            "This event has no date on {}. To see its dates, look it up in a range of dates.",
            day.format("%Y-%m-%d")
        )),
        _ => explain("This event is on that day more than once. Give \"date\" with its time, as YYYY-MM-DDTHH:MM."),
    }
}

fn isos(event: &Event, name: &str) -> Vec<Value> {
    event.get(name).and_then(Value::as_array).cloned().unwrap_or_default()
}

fn iso_ms(value: &Value) -> Option<i64> {
    value.as_str().and_then(ics::iso_to_ms)
}

pub(super) fn without_date(mut master: Event, original: i64) -> Result<Event, Stop> {
    let mut removed = isos(&master, "recurrence_exceptions");
    if !removed.iter().any(|one| iso_ms(one) == Some(original)) {
        if removed.len() >= MOST_REMOVED_DATES {
            return explain(format!("This event already has too many changed dates. {OPEN_THE_APP}"));
        }
        removed.push(json!(ics::format_iso(original)));
    }
    master.insert("recurrence_exceptions".to_string(), Value::Array(removed));
    Ok(master)
}

fn zone_of(master: &Event) -> Option<Zone> {
    let rule = rule_of(master)?;
    Some(ics::series_zone(&rule, time(master, "starts_at")?, is_all_day(master)))
}

fn placed(master: &Event, original: i64) -> Option<Event> {
    let (start, end) = (time(master, "starts_at")?, time(master, "ends_at").or_else(|| time(master, "starts_at"))?);
    let end = match is_all_day(master) {
        false => original + (end - start),
        true => {
            let zone = zone_of(master)?;
            let wall = wall_ms(&zone, end) - wall_ms(&zone, start) + wall_ms(&zone, original);
            zone.instant_of(&ics::wall_from_ms(wall))
        }
    };
    let mut event = master.clone();
    event.insert("starts_at".to_string(), json!(ics::format_iso(original)));
    event.insert("ends_at".to_string(), json!(ics::format_iso(end)));
    Some(event)
}

pub(super) fn own_date(master: &Event, original: i64) -> Option<Event> {
    let mut event = placed(master, original)?;
    event.insert("recurrence".to_string(), Value::Null);
    event.insert("recurrence_exceptions".to_string(), json!([]));
    event.insert("recurrence_id".to_string(), json!(ics::format_iso(original)));
    if field(&event, "uid").is_empty() {
        event.remove("dav_name");
    }
    Some(event)
}

fn rule_mut(master: &mut Event) -> Option<&mut Map<String, Value>> {
    master.get_mut("recurrence")?.as_object_mut()
}

fn keep_times(values: &mut Value, keep: impl Fn(i64) -> bool) {
    if let Some(values) = values.as_array_mut() {
        values.retain(|one| iso_ms(one).is_none_or(&keep));
    }
}

fn usual_dates_before(master: &Event, rule: Rule, original: i64) -> Option<i64> {
    let plain = Rule { extra_dates: Vec::new(), ..rule };
    let series = ics::Series {
        start_ms: time(master, "starts_at")?,
        end_ms: time(master, "ends_at").or_else(|| time(master, "starts_at"))?,
        all_day: is_all_day(master),
        rule: &plain,
        exceptions: &[],
    };
    let mut budget = ics::Budget::new();
    let from = series.start_ms - DAY_MS;
    let past = ics::displayed_starts(&series, &BTreeSet::new(), from, original - 1, &mut budget, MOST_DATES);
    i64::try_from(past.starts.len()).ok().filter(|_| !past.capped)
}

fn is_over_before(master: &Event, original: i64) -> Option<bool> {
    let rule = rule_of(master)?;
    if let Some(count) = rule.count {
        return Some(usual_dates_before(master, rule, original)? >= count);
    }
    let until = master.get("recurrence")?.get("until").and_then(iso_ms);
    Some(until.is_some_and(|until| until < original))
}

fn ended_before(master: &Event, original: i64) -> Option<Event> {
    let is_over = is_over_before(master, original)?;
    let mut head = master.clone();
    let rule = rule_mut(&mut head)?;
    if !is_over {
        rule.insert("count".to_string(), Value::Null);
        rule.insert("until".to_string(), json!(ics::format_iso(original - 1)));
    }
    if let Some(extra) = rule.get_mut("extra_dates") {
        keep_times(extra, |ms| ms < original);
    }
    Some(head)
}

fn started_at(master: &Event, original: i64) -> Option<Event> {
    let rule = rule_of(master)?;
    let mut tail = placed(master, original)?;
    if let Some(count) = rule.count {
        let left = count - usual_dates_before(master, rule, original)?;
        rule_mut(&mut tail)?.insert("count".to_string(), json!(left.max(1)));
    }
    if let Some(extra) = rule_mut(&mut tail)?.get_mut("extra_dates") {
        keep_times(extra, |ms| ms > original);
    }
    if let Some(removed) = tail.get_mut("recurrence_exceptions") {
        keep_times(removed, |ms| ms >= original);
    }
    for name in ["recurrence_id", "dav_name", "rev_at"] {
        tail.remove(name);
    }
    tail.insert("sequence".to_string(), json!(0));
    Some(tail)
}

fn shift_times(values: &mut Value, shift: &Shift) {
    for one in values.as_array_mut().into_iter().flatten() {
        if let Some(ms) = iso_ms(one) {
            *one = json!(ics::format_iso(shift.to(ms)));
        }
    }
}

fn new_zone_of(master: &Event, details: &Details, when: When) -> Option<Tz> {
    let zone = details.zone.filter(|_| matches!(when, When::Times { .. }))?;
    let is_same = matches!(zone_of(master), Some(Zone::Named(old)) if old == zone);
    (!is_same).then_some(zone)
}

fn zone_name(zone: &Zone) -> String {
    match zone {
        Zone::Named(zone) => zone.name().to_string(),
        Zone::Custom(_) => "Custom".to_string(),
    }
}

fn move_series(members: &mut [Event], details: &Details, date: Date) -> Result<Option<(Shift, Difference)>, Stop> {
    let after = details.new_when(date.when)?;
    let new_zone = new_zone_of(&members[0], details, after);
    if after == date.when && new_zone.is_none() {
        return Ok(None);
    }
    let (Some(from), Some(start), Some(end)) =
        (zone_of(&members[0]), time(&members[0], "starts_at"), time(&members[0], "ends_at"))
    else {
        return too_complex();
    };
    let to = match (details.zone, after) {
        (Some(zone), When::Times { .. }) => Zone::Named(zone),
        _ => from.clone(),
    };
    not_in_the_second_pass(after, &to)?;
    let (by, longer) = match (date.when, after) {
        (When::Times { start: old, end: old_end }, When::Times { start: new, end: new_end }) => {
            (wall_ms(&to, new) - wall_ms(&from, old), (new_end - new) - (old_end - old))
        }
        (When::Days { first: old, last: old_last }, When::Days { first: new, last: new_last }) => {
            ((new - old).num_days() * DAY_MS, ((new_last - new) - (old_last - old)).num_days() * DAY_MS)
        }
        _ => {
            return explain(format!(
                "Bridge can't switch a repeating event between all day and set times. {OPEN_THE_APP}"
            ))
        }
    };
    let shift = Shift { from, to, by };
    let new_start = shift.to(start);
    let new_end = match after {
        When::Times { .. } => new_start + (end - start) + longer,
        When::Days { .. } => shift.to(end + longer),
    };
    let days = shift.days(start);
    let master = &mut members[0];
    master.insert("starts_at".to_string(), json!(ics::format_iso(new_start)));
    master.insert("ends_at".to_string(), json!(ics::format_iso(new_end)));
    if let Some(removed) = master.get_mut("recurrence_exceptions") {
        shift_times(removed, &shift);
    }
    let zone = details.zone.filter(|_| matches!(after, When::Times { .. }));
    if let Some(zone) = zone {
        master.insert("start_time_zone".to_string(), json!(zone.name()));
        master.insert("end_time_zone".to_string(), json!(zone.name()));
    }
    let Some(rule) = rule_mut(master) else {
        return too_complex();
    };
    if let Some(zone) = zone {
        rule.insert("time_zone".to_string(), json!(zone.name()));
    }
    if let Some(until) = rule.get("until").and_then(iso_ms) {
        rule.insert("until".to_string(), json!(ics::format_iso(shift.until(until, start))));
    }
    if let Some(extra) = rule.get_mut("extra_dates") {
        shift_times(extra, &shift);
    }
    if field(rule, "frequency") == "weekly" {
        if let Some(weekdays) = rule.get_mut("by_weekday").and_then(Value::as_array_mut) {
            for weekday in weekdays.iter_mut() {
                if let Some(day) = weekday.as_i64() {
                    *weekday = json!((day + days).rem_euclid(7));
                }
            }
        }
    }
    for member in members.iter_mut().skip(1) {
        if let Some(original) = time(member, "recurrence_id") {
            member.insert("recurrence_id".to_string(), json!(ics::format_iso(shift.to(original))));
        }
    }
    let change = match new_zone {
        Some(zone) if after == date.when => rezoned(zone_name(&shift.from), zone),
        _ => moved(date.when, after),
    };
    Ok(Some((shift, change)))
}

fn series_starts(members: &[Event], from: i64, to: i64) -> Option<Vec<i64>> {
    let refs: Vec<&Event> = members.iter().collect();
    let dates = ics::occurrences(&refs, from - 3 * DAY_MS, to + 3 * DAY_MS);
    if dates.partial {
        return None;
    }
    let day = |date: NaiveDate| instant(date.and_time(NaiveTime::MIN), chrono_tz::Tz::UTC);
    let mut starts: Vec<i64> = dates
        .found
        .iter()
        .filter(|one| one.member == 0 && one.starts_ms >= from && one.starts_ms < to)
        .map(|one| match When::of(one.starts_ms, one.ends_ms, one.all_day) {
            When::Days { first, .. } => day(first),
            When::Times { start, .. } => start,
        })
        .collect();
    starts.sort_unstable();
    Some(starts)
}

fn same_dates(old: &[Event], new: &[Event], from: i64, shift: Option<&Shift>) -> bool {
    let to = from + CHECKED_DAYS * DAY_MS;
    let at = |ms: i64| shift.map_or(ms, |shift| shift.to(ms));
    let by_day = is_all_day(&old[0]);
    let expected = series_starts(old, from, to).map(|starts| {
        let place = |ms: i64| match shift {
            Some(shift) if by_day => ms + shift.by,
            _ => at(ms),
        };
        starts.into_iter().map(place).collect::<Vec<i64>>()
    });
    expected.is_some() && expected == series_starts(new, at(from), at(to))
}

fn write(before: Option<&Event>, after: Option<Event>) -> Write {
    Write {
        revision: Revision { before: before.cloned(), after },
        is_new_series: false,
    }
}

fn revised(entry: &Entry, writes: Vec<Write>, report: Report, shown_id: Option<String>) -> Job {
    Job::ReviseEvent(RevisedEvent {
        calendar: entry.calendar,
        name: entry.resource.href.clone(),
        etag: entry.resource.etag.clone(),
        writes,
        report,
        shown_id,
    })
}

fn master_first(entry: &Entry) -> (Vec<&Event>, bool) {
    let mut members = entry.members();
    members.sort_by_key(|member| !is_master(member));
    let has_master = members.first().is_some_and(|first| is_master(first));
    (members, has_master)
}

fn starts_the_event(members: &[&Event], date: Date) -> Result<bool, Stop> {
    let Some(start) = time(members[0], "starts_at") else {
        return Ok(false);
    };
    let extra = rule_of(members[0]).map(|rule| rule.extra_dates).unwrap_or_default();
    let first = extra.iter().filter_map(|one| ics::iso_to_ms(one)).fold(start, i64::min);
    let has_earlier = members.iter().filter_map(|member| time(member, "recurrence_id")).any(|one| one < date.original);
    if date.original <= start {
        let is_alone = first >= date.original && !has_earlier && !ics::has_period_dates(members[0]);
        return if is_alone { Ok(true) } else { too_complex() };
    }
    if has_earlier {
        return Ok(false);
    }
    let whole: Vec<Event> = members.iter().map(|member| (*member).clone()).collect();
    Ok(series_starts(&whole, first - DAY_MS, date.original).is_some_and(|earlier| earlier.is_empty()))
}

pub(super) fn change(desk: &Desk<'_>, entry: &Entry, dates: &Dates, details: Details) -> Result<Plan, Stop> {
    let (members, has_master) = master_first(entry);
    match dates.span {
        Span::One => change_one(desk, entry, dates, details),
        Span::Following if !has_master => too_complex(),
        Span::Following if !starts_the_event(&members, dates.needed()?)? => change_following(entry, dates, details),
        _ => change_every(entry, dates, details),
    }
}

fn change_plan(
    entry: &Entry,
    dates: &Dates,
    changes: &[Difference],
    (old_title, title): (String, String),
    (writes, note, shown_id): (Vec<Write>, &str, Option<String>),
) -> Plan {
    let edit = changes.iter().map(|one| one.edit).max().unwrap_or(Edit::Adds);
    let report = updated(entry, &title, changes, note);
    Plan {
        action: Action::ChangeEvent(edit),
        items: 1,
        preview: Preview {
            fields: dates.fields(old_title, changes),
            ..quiet("Change a repeating event".to_string())
        },
        job: revised(entry, writes, report, shown_id),
    }
}

fn change_one(desk: &Desk<'_>, entry: &Entry, dates: &Dates, details: Details) -> Result<Plan, Stop> {
    let date = dates.needed()?;
    let members = entry.members();
    let old = members[date.changed.unwrap_or(0)];
    let mut writes = Vec::new();
    let mut event = match date.changed {
        Some(_) => old.clone(),
        None => {
            let master = entry.base();
            let shares_its_uid = entry.resource.uid_override.is_some() && !field(master, "uid").is_empty();
            if ics::has_period_dates(master) || shares_its_uid {
                return too_complex();
            }
            let Some(event) = own_date(master, date.original) else {
                return too_complex();
            };
            writes.push(write(Some(master), Some(without_date(master.clone(), date.original)?)));
            event
        }
    };
    let old_title = title_of(&event);
    let mut changes = Vec::new();
    if details.moves() {
        changes.extend(details.move_one(&mut event, desk.now)?);
    }
    changes.extend(details.set_texts(std::slice::from_mut(&mut event), 0));
    let title = title_of(&event);
    if changes.is_empty() {
        return Ok(nothing_new());
    }
    let is_apart = date.changed.is_none() && field(&event, "uid").is_empty();
    let (note, id) = match is_apart {
        true => ("\nThe other dates stay the same. This date now has its own ID. To get it, use find_events.", None),
        false => ("\nThe other dates stay the same.", Some(entry.id.clone())),
    };
    writes.push(write(date.changed.map(|_| old), Some(event)));
    Ok(change_plan(entry, dates, &changes, (old_title, title), (writes, note, id)))
}

fn change_all(
    members: &mut [Event],
    dates: &Dates,
    details: Details,
) -> Result<Vec<Difference>, Stop> {
    let mut changes = Vec::new();
    if details.moves() {
        let date = dates.needed()?;
        if date.changed.is_some() {
            return explain(
                "That date already has its own details. To change the time of the other dates too, give a \"date\" that \
                 wasn't changed before.",
            );
        }
        let old = members.to_vec();
        if let Some((shift, change)) = move_series(members, &details, date)? {
            let Some(start) = time(&old[0], "starts_at") else {
                return not_saved();
            };
            if !same_dates(&old, members, start, Some(&shift)) {
                return too_complex();
            }
            changes.push(change);
        }
    }
    changes.extend(details.set_texts(members, 0));
    Ok(changes)
}

const KEPT_DATES: &str = "\nDates that already had their own details kept them.";

fn change_every(entry: &Entry, dates: &Dates, details: Details) -> Result<Plan, Stop> {
    let (members, has_master) = master_first(entry);
    if details.moves() && !has_master {
        return too_complex();
    }
    let mut new: Vec<Event> = members.iter().map(|member| (*member).clone()).collect();
    let old_title = title_of(members[0]);
    let changes = change_all(&mut new, dates, details)?;
    let title = title_of(&new[0]);
    if changes.is_empty() {
        return Ok(nothing_new());
    }
    let writes = members
        .iter()
        .zip(new)
        .filter(|(old, new)| **old != new)
        .map(|(old, new)| write(Some(*old), Some(new)))
        .collect();
    let note = match members.len() {
        1 => "\nThis applies to every date.".to_string(),
        _ => format!("\nThis applies to every date.{KEPT_DATES}"),
    };
    Ok(change_plan(entry, dates, &changes, (old_title, title), (writes, &note, Some(entry.id.clone()))))
}

fn change_following(entry: &Entry, dates: &Dates, details: Details) -> Result<Plan, Stop> {
    let date = dates.needed()?;
    let (members, _) = master_first(entry);
    let master = members[0];
    let (Some(head), Some(tail)) = (ended_before(master, date.original), started_at(master, date.original)) else {
        return too_complex();
    };
    if !keeps_its_day(master, date.original).unwrap_or(false) {
        return too_complex();
    }
    let later: Vec<&Event> = members[1..]
        .iter()
        .filter(|member| time(member, "recurrence_id").is_some_and(|original| original >= date.original))
        .copied()
        .collect();
    let mut new = vec![tail];
    new.extend(later.iter().map(|member| {
        let mut member = (*member).clone();
        member.remove("dav_name");
        member
    }));
    let whole: Vec<Event> = members.iter().map(|member| (*member).clone()).collect();
    if !splits_cleanly(&whole, &head, &new, date.original) {
        return too_complex();
    }
    let old_title = title_of(&new[0]);
    let changes = change_all(&mut new, dates, details)?;
    let title = title_of(&new[0]);
    if changes.is_empty() {
        return Ok(nothing_new());
    }
    let mut writes = vec![write(Some(master), Some(head))];
    let before = std::iter::once(None).chain(later.into_iter().map(Some));
    writes.extend(before.zip(new).map(|(before, after)| Write {
        is_new_series: true,
        ..write(before, Some(after))
    }));
    let note = format!(
        "\nThis date and the ones after it are now their own repeating event.{}",
        if writes.len() > 2 { KEPT_DATES } else { "" }
    );
    Ok(change_plan(entry, dates, &changes, (old_title, title), (writes, &note, None)))
}

fn keeps_its_day(master: &Event, original: i64) -> Option<bool> {
    let rule = rule_of(master)?;
    let has_days = !rule.by_month_day.is_empty() || !rule.by_weekday.is_empty();
    if has_days || matches!(rule.frequency, Freq::Daily | Freq::Weekly) {
        return Some(true);
    }
    let zone = zone_of(master)?;
    Some(zone.wall_of(time(master, "starts_at")?).day == zone.wall_of(original).day)
}

fn splits_cleanly(whole: &[Event], head: &Event, tail: &[Event], original: i64) -> bool {
    let start = time(head, "starts_at");
    start.is_some_and(|start| ends_cleanly(whole, head, start, original)) && same_dates(whole, tail, original, None)
}

fn ends_cleanly(whole: &[Event], head: &Event, from: i64, original: i64) -> bool {
    let mut first = whole.to_vec();
    first[0] = head.clone();
    first.retain(|member| time(member, "recurrence_id").is_none_or(|one| one < original));
    let end = original + CHECKED_DAYS * DAY_MS;
    let earlier = series_starts(whole, from, original);
    earlier.is_some() && earlier == series_starts(&first, from, end)
}

pub(super) fn remove(entry: &Entry, dates: &Dates) -> Result<Plan, Stop> {
    let (members, has_master) = master_first(entry);
    let Some(date) = dates.date.filter(|_| dates.span != Span::Every) else {
        return Ok(trash_whole(entry));
    };
    let is_following = dates.span == Span::Following;
    if is_following && !has_master {
        return too_complex();
    }
    if is_following && starts_the_event(&members, date)? {
        return Ok(trash_whole(entry));
    }
    let mut writes = Vec::new();
    if has_master {
        if ics::has_period_dates(members[0]) {
            return too_complex();
        }
        let after = match is_following {
            true => ended_before(members[0], date.original),
            false => Some(without_date(members[0].clone(), date.original)?),
        };
        let Some(after) = after else {
            return too_complex();
        };
        if is_following {
            let whole: Vec<Event> = members.iter().map(|member| (*member).clone()).collect();
            if !ends_cleanly(&whole, &after, date.original - CHECKED_DAYS * DAY_MS, date.original) {
                return too_complex();
            }
        }
        writes.push(write(Some(members[0]), Some(after)));
    }
    let goes = |member: &&&Event| {
        let original = time(member, "recurrence_id");
        original.is_some_and(|one| one == date.original || (is_following && one > date.original))
    };
    writes.extend(members.iter().filter(goes).map(|member| write(Some(*member), None)));
    let title = title_of(entry.base());
    let shown = date.when.shown(ics::host_tz());
    let said = match is_following {
        true => "Removed one date of the event and every date after it. The earlier dates stay.",
        false => "Removed one date of the event. The other dates stay.",
    };
    let report = Report {
        said: format!("{said}{}", untold(entry)),
        details: format!("Event: {title}\nDate: {shown}"),
    };
    Ok(Plan {
        action: Action::ChangeEvent(Edit::Removes),
        items: 1,
        preview: Preview {
            fields: dates.fields(title, &[]),
            ..quiet("Remove dates from a repeating event".to_string())
        },
        job: revised(entry, writes, report, Some(entry.id.clone())),
    })
}

pub(in crate::mcp) async fn revise(store: &CalendarStore, event: &RevisedEvent) -> Result<Answer, Stop> {
    let uid = Uuid::new_v4().to_string();
    let mut writes = event.writes.clone();
    for write in writes.iter_mut().filter(|write| write.is_new_series) {
        if let Some(after) = &mut write.revision.after {
            after.insert("uid".to_string(), json!(uid));
        }
    }
    let id = match writes.iter().any(|write| write.is_new_series) {
        true => Some(event_id(event.calendar, &derived_name(&uid))),
        false => event.shown_id.clone(),
    };
    let revisions: Vec<Revision> = writes.into_iter().map(|write| write.revision).collect();
    let pre = Preconditions { if_match: Some(vec![event.etag.clone()]), ..Default::default() };
    match store.revise(event.calendar, &event.name, &revisions, &pre).await {
        Ok(()) => {
            let id = id.map(|id| format!("\nID: {id}")).unwrap_or_default();
            Ok(Answer { text: format!("{}{id}", event.report.shown()), items: 1 })
        }
        Err(error) => problem(&error),
    }
}
