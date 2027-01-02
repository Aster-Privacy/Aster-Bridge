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
use serde_json::{json, Value};
use uuid::Uuid;

use super::dates::{find_date, own_date, without_date};
use super::*;
use crate::calendar::store::TaskWrite;

const DEFAULT_TASKS: usize = 50;
const MOST_TASKS: usize = 100;
const OPEN_THE_APP: &str = "To change it, open Aster Calendar. Nothing changed.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::mcp) struct TaskChange {
    calendar: Uuid,
    writes: Vec<TaskWrite>,
    report: Report,
}

struct Listed<'a> {
    entry: &'a Entry,
    when: Option<When>,
}

fn is_done(task: &Event) -> bool {
    task.get("is_completed").and_then(Value::as_bool).unwrap_or(false)
}

fn has_no_date(task: &Event) -> bool {
    task.get("task_meta").and_then(|meta| meta.get("has_date")) == Some(&Value::Bool(false))
}

fn name_of(task: &Event) -> String {
    match text::line(field(task, "title"), TITLE_CHARS) {
        title if title.is_empty() => "Untitled task".to_string(),
        title => title,
    }
}

fn shown_when(when: Option<When>, zone: Tz) -> String {
    when.map_or_else(|| "No date".to_string(), |when| when.shown(zone))
}

fn known_task<'a>(desk: &Desk<'a>, id: &str) -> Result<&'a Entry, Stop> {
    let diary = desk.calendar;
    match diary.tasks.iter().find(|entry| entry.id == id && !is_hidden(desk, entry)) {
        Some(entry) => Ok(entry),
        None => explain(format!(
            "There is no task with the ID \"{}\". To get IDs, use find_tasks.",
            text::line(id, 100)
        )),
    }
}

fn row_of(entry: &Entry) -> Result<(Uuid, i64), Stop> {
    match (entry.resource.href.parse(), entry.resource.etag.parse()) {
        (Ok(id), Ok(version)) => Ok((id, version)),
        _ => not_saved(),
    }
}

fn change(entry: &Entry, blob: Event) -> Result<TaskWrite, Stop> {
    let (id, version) = row_of(entry)?;
    Ok(TaskWrite::Change { id, version, blob })
}

fn dates_of(entry: &Entry, opens: i64, closes: i64, budget: &mut ics::Budget) -> (Vec<When>, bool) {
    let dates = ics::occurrences_within(&entry.members(), opens, closes, budget);
    let whens = dates.found.iter().map(|date| When::of(date.starts_ms, date.ends_ms, date.all_day)).collect();
    (whens, dates.partial)
}

fn details_of(desk: &Desk<'_>, entry: &Entry, zone: Tz) -> String {
    let task = entry.base();
    let when = When::of_event(task).filter(|_| !has_no_date(task));
    let mut lines = vec![
        name_of(task),
        format!("When: {}", shown_when(when, zone)),
        format!("Done: {}", if is_done(task) { "yes" } else { "no" }),
    ];
    if let Some(repeat) = repeat_line(task, &entry.members(), zone, desk.now) {
        lines.push(format!("Repeats: {repeat}"));
    }
    let place = text::line(field(task, "location"), TITLE_CHARS);
    if !place.is_empty() {
        lines.push(format!("Place: {place}"));
    }
    let calendar = shown_name(desk, entry.calendar);
    if !calendar.is_empty() {
        lines.push(format!("Calendar: {calendar}"));
    }
    let (notes, more) = text::page(&text::clean(field(task, "description")), 0, SHOWN_NOTES);
    if !notes.trim().is_empty() {
        lines.push(format!("Notes: {}", notes.trim()));
    }
    if more.is_some() {
        lines.push("The notes are longer than this. To read the rest, open Aster Calendar.".to_string());
    }
    lines.push(format!("ID: {}", entry.id));
    lines.join("\n")
}

fn in_one_line(desk: &Desk<'_>, listed: &Listed<'_>, zone: Tz) -> String {
    let task = listed.entry.base();
    let done = if is_done(task) { " (done)" } else { "" };
    let mut line = format!("{}  {}{done} [{}]", shown_when(listed.when, zone), name_of(task), listed.entry.id);
    if let Some(repeat) = repeat_line(task, &listed.entry.members(), zone, desk.now) {
        line.push_str(&format!("\n  Repeats: {repeat}"));
    }
    line
}

pub(in crate::mcp) fn find_tasks(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let zone = ics::host_tz();
    let from = args.day("from").map_err(Stop::Explain)?;
    let to = args.day("to").map_err(Stop::Explain)?;
    let query = args.text("query").map_err(Stop::Explain)?;
    let id = args.text("task_id").map_err(Stop::Explain)?;
    let calendar = args.text("calendar").map_err(Stop::Explain)?;
    let with_done = args.flag("include_done").map_err(Stop::Explain)?.unwrap_or(false);
    let limit = args.number("limit", 1).map_err(Stop::Explain)?;
    let limit = limit.unwrap_or(DEFAULT_TASKS).min(MOST_TASKS);
    let start = args.number("start", 0).map_err(Stop::Explain)?.unwrap_or(0);
    finished(args)?;
    let now = DateTime::from_timestamp(desk.now, 0).unwrap_or_default();
    let zone_line = format!("Times are in {}. {}", zone.name(), now_line(now, zone));

    if let Some(id) = id {
        let shown = details_of(desk, known_task(desk, &id)?, zone);
        let text = format!("{}\n{zone_line}", framed(OPENING, "task", &shown));
        return Ok(tell(Action::ReadCalendar, text, 1));
    }

    let today = local(desk.now * 1000, zone).date();
    let range = match (from, to) {
        (None, None) => None,
        (from, to) => {
            let from = from.unwrap_or_else(|| to.map_or(today, |to| today.min(to)));
            let to = to.unwrap_or_else(|| from.checked_add_signed(Duration::days(SEARCH_DAYS)).unwrap_or(from));
            if to < from {
                return explain("\"to\" must be the same day as \"from\" or later.");
            }
            if !is_sane(from) || !is_sane(to) || (to - from).num_days() > MOST_DAYS {
                return explain("Those dates are too far apart. Look at up to two years at a time.");
            }
            Some((from, to))
        }
    };
    let calendar = calendar.map(|name| chosen_calendar(desk, &name)).transpose()?;
    let words: Vec<String> =
        query.iter().flat_map(|query| query.split_whitespace()).map(str::to_lowercase).collect();
    let (first, last) = range.unwrap_or((today, today + Duration::days(SEARCH_DAYS)));
    let opens = instant(first.and_time(NaiveTime::MIN), zone) - DAY_MS;
    let closes = instant(last.and_time(NaiveTime::MIN), zone) + 2 * DAY_MS;

    let mut rows: Vec<Listed<'_>> = Vec::new();
    let mut is_partial = false;
    let allowance = Allowance::new();
    for entry in &desk.calendar.tasks {
        let task = entry.base();
        let is_wanted = calendar.is_none_or(|calendar| calendar == entry.calendar)
            && (with_done || !is_done(task))
            && holds_words(task, &words)
            && !is_hidden(desk, entry);
        if !is_wanted {
            continue;
        }
        let own = When::of_event(task).filter(|_| !has_no_date(task));
        if !entry.repeats() {
            let is_shown = match (range, own) {
                (None, _) => true,
                (Some((from, to)), Some(when)) => when.is_within(from, to, zone),
                (Some(_), None) => false,
            };
            rows.extend(is_shown.then_some(Listed { entry, when: own }));
            continue;
        }
        let (dates, partial) = dates_of(entry, opens, closes, &mut allowance.next());
        is_partial |= partial;
        let mut dates: Vec<When> = dates.into_iter().filter(|when| when.is_within(first, last, zone)).collect();
        if range.is_none() {
            dates.sort_by_key(|when| when.starts(zone));
            let next = dates.first().copied().or(own);
            rows.push(Listed { entry, when: next });
        } else {
            rows.extend(dates.into_iter().map(|when| Listed { entry, when: Some(when) }));
        }
    }
    rows.sort_by_cached_key(|row| {
        let start = row.when.map_or(i64::MAX, |when| when.starts(zone));
        (start, name_of(row.entry.base()).to_lowercase(), &row.entry.id)
    });

    let warned = |text: String| {
        let mut text = with_warnings(text, is_partial, false);
        if desk.calendar.is_incomplete() {
            text.push_str("\nSome tasks couldn't be opened, so they aren't listed.");
        }
        text
    };
    if start >= rows.len() {
        let text = match rows.len() {
            0 if with_done => "No tasks match.".to_string(),
            0 => "No open tasks match. To see finished tasks too, set \"include_done\" to true.".to_string(),
            count => format!("No more tasks. There are {count}."),
        };
        return Ok(tell(Action::ReadCalendar, warned(format!("{text}\n{zone_line}")), 0));
    }
    let shown = text::fitting(rows.iter().skip(start).take(limit).map(|row| in_one_line(desk, row, zone)));
    let items = shown.len();
    let mut text = format!("{}\n{zone_line}", framed(OPENING, "tasks", &shown.join("\n")));
    let next = start + items;
    if next < rows.len() {
        text.push_str(&format!("\nShowing {items} of {} tasks. For more, use \"start\": {next}.", rows.len()));
    }
    Ok(tell(Action::ReadCalendar, warned(text), items))
}

pub(in crate::mcp) fn save_task(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    match args.text("task_id").map_err(Stop::Explain)? {
        Some(id) => change_task(desk, &id, args),
        None => add_task(desk, args),
    }
}

fn add_task(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    if args.flag("done").map_err(Stop::Explain)?.unwrap_or(false) || args.text("date").map_err(Stop::Explain)?.is_some() {
        return explain("\"done\" and \"date\" work only for a task that already exists. Give its \"task_id\".");
    }
    let new = NewEvent::read(desk, args)?;
    let parsed = ics::parse_resource(new.body.as_bytes())
        .ok()
        .and_then(|resource| ics::merge_component(None, resource.components.first()?).ok());
    let Some(mut blob) = parsed else {
        return not_saved();
    };
    blob.insert("event_kind".to_string(), json!("task"));
    blob.insert("is_completed".to_string(), json!(false));
    let id = Uuid::new_v4();
    let said = new.said(desk, &event_id(new.calendar, &id.to_string()));
    Ok(Plan {
        action: Action::ChangeTask(Edit::Adds),
        items: 1,
        preview: quiet("Add a task".to_string()),
        job: Job::SaveTask(TaskChange {
            calendar: new.calendar,
            writes: vec![TaskWrite::Add { id, blob }],
            report: Report { said, ..Default::default() },
        }),
    })
}

fn change_task(desk: &Desk<'_>, id: &str, mut args: Args) -> Result<Plan, Stop> {
    let entry = known_task(desk, id)?;
    let done = args.flag("done").map_err(Stop::Explain)?;
    let date = moment(&mut args, "date")?;
    let details = Details::read(&mut args)?;
    finished(args)?;
    ensure_writable(desk, entry.calendar)?;
    let old_name = name_of(entry.base());
    let is_plain = details.title.is_none() && details.place.is_none() && details.notes.is_none() && !details.moves();
    if entry.repeats() {
        if details.moves() {
            return explain(format!("Bridge can't change the dates of a repeating task. {OPEN_THE_APP}"));
        }
        if done == Some(true) {
            if !is_plain {
                return explain("Mark the task as done first, and then change its other details.");
            }
            return finish_one_date(entry, date);
        }
    }
    if date.is_some() {
        return explain("\"date\" is only for marking one date of a repeating task as done.");
    }

    let mut task = entry.base().clone();
    let mut changes: Vec<Difference> = Vec::new();
    if details.moves() {
        let was_undated = has_no_date(&task);
        let change = details.move_one(&mut task, desk.now)?;
        if was_undated {
            if let Some(meta) = task.get_mut("task_meta").and_then(Value::as_object_mut) {
                meta.insert("has_date".to_string(), json!(true));
            }
            let new = When::of_event(&task).map(|when| when.shown(ics::host_tz())).unwrap_or_default();
            changes.push(Difference { label: "When", old: String::new(), new, edit: Edit::Adds });
        } else {
            changes.extend(change);
        }
    }
    changes.extend(details.set_texts(std::slice::from_mut(&mut task), 0));
    if let Some(done) = done.filter(|done| *done != is_done(&task)) {
        task.insert("is_completed".to_string(), json!(done));
        let word = |done: bool| if done { "yes" } else { "no" }.to_string();
        changes.push(Difference { label: "Done", old: word(!done), new: word(done), edit: Edit::Adds });
    }
    if changes.is_empty() {
        let text = "This task already has these details, so nothing changed.".to_string();
        return Ok(tell(Action::ChangeTask(Edit::Adds), text, 0));
    }
    let edit = changes.iter().map(|one| one.edit).max().unwrap_or(Edit::Adds);
    let mut fields = vec![("Task".to_string(), old_name)];
    fields.extend(changes.iter().map(|change| (change.label.to_string(), change.shown())));
    let lines: String = changes.iter().map(|change| format!("\n{}: {}", change.label, change.shown())).collect();
    let note = if entry.repeats() { " This applies to every date." } else { "" };
    let report = Report {
        said: format!("Updated the task.{note}\nID: {}", entry.id),
        details: format!("Task: {}{lines}", name_of(&task)),
    };
    Ok(Plan {
        action: Action::ChangeTask(edit),
        items: 1,
        preview: Preview { fields, ..quiet("Change a task".to_string()) },
        job: Job::SaveTask(TaskChange { calendar: entry.calendar, writes: vec![change(entry, task)?], report }),
    })
}

fn finish_one_date(entry: &Entry, date: Option<Moment>) -> Result<Plan, Stop> {
    let Some(date) = date else {
        return explain("This task repeats. Give the \"date\" that is done, as find_tasks shows it.");
    };
    let task = entry.base();
    let date = find_date(entry, date)?;
    if ics::has_period_dates(task) {
        return explain(format!("Bridge can't mark one date of this task as done. {OPEN_THE_APP}"));
    }
    let Some(mut finished) = own_date(task, date.original) else {
        return not_saved();
    };
    finished.insert("is_completed".to_string(), json!(true));
    finished.remove("dav_name");
    let shown = date.when.shown(ics::host_tz());
    let name = name_of(task);
    let report = Report {
        said: format!("Marked one date as done. The other dates stay.\nID: {}", entry.id),
        details: format!("Task: {name}\nDate: {shown}"),
    };
    Ok(Plan {
        action: Action::ChangeTask(Edit::Adds),
        items: 1,
        preview: Preview {
            fields: vec![("Task".to_string(), name), ("Date".to_string(), shown)],
            ..quiet("Mark one date of a task as done".to_string())
        },
        job: Job::SaveTask(TaskChange {
            calendar: entry.calendar,
            writes: vec![
                change(entry, without_date(task.clone(), date.original)?)?,
                TaskWrite::Add { id: Uuid::new_v4(), blob: finished },
            ],
            report,
        }),
    })
}

pub(in crate::mcp) fn trash_task(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let id = args.required("task_id").map_err(Stop::Explain)?;
    finished(args)?;
    let entry = known_task(desk, &id)?;
    ensure_writable(desk, entry.calendar)?;
    let (id, version) = row_of(entry)?;
    let zone = ics::host_tz();
    let task = entry.base();
    let when = When::of_event(task).filter(|_| !has_no_date(task));
    let mut fields = vec![("Task".to_string(), name_of(task)), ("When".to_string(), shown_when(when, zone))];
    if entry.repeats() {
        fields.push(("Applies to".to_string(), "Every date".to_string()));
    }
    Ok(Plan {
        action: Action::TrashTask,
        items: 1,
        preview: Preview { fields, ..quiet("Move a task to the trash".to_string()) },
        job: Job::SaveTask(TaskChange {
            calendar: entry.calendar,
            writes: vec![TaskWrite::Trash { id, version }],
            report: Report {
                said: "Moved the task to the trash.".to_string(),
                details: format!("Task: {}", name_of(task)),
            },
        }),
    })
}

pub(in crate::mcp) async fn carry_out(store: &CalendarStore, change: &TaskChange) -> Result<Answer, Stop> {
    match store.write_tasks(change.calendar, &change.writes).await {
        Ok(()) => Ok(Answer { text: change.report.shown(), items: 1 }),
        Err(StoreError::Precondition | StoreError::NotFound) => explain(
            "This task changed a moment ago, so nothing was done. Look it up again before trying again.",
        ),
        Err(StoreError::TooLarge) => explain("This task is too large to save."),
        Err(StoreError::Quota | StoreError::NoWriteKey | StoreError::Location) => {
            explain("The account can't save this task right now, so nothing was saved.")
        }
        Err(error) => {
            tracing::warn!("changing a task for an AI app failed: {error:?}");
            explain("Aster couldn't confirm that the change was saved. Check with find_tasks before trying again.")
        }
    }
}
