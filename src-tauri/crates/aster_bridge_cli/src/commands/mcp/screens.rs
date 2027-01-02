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
use std::path::MAIN_SEPARATOR;

use aster_bridge_core::mcp::policy::{Ability, Access, Mode};
use aster_bridge_core::mcp::setup::{find_known, Entry, KnownApp};
use aster_bridge_core::mcp::text;
use chrono::{Local, TimeZone};
use serde_json::Value;

use super::asking::Decided;
use super::{Checked, access_of, is_on, known_apps, list, text as field, works_here};
use crate::commands::common;
use crate::output::{format_relative, pad, terminal_width, truncate_visible, visible_len, wrapped, Output, Tone};
use crate::state;

const FIRST_LINES: usize = 24;
const LONG_MESSAGE: usize = 12;
const USUAL_WIDTH: usize = 80;
const NARROWEST_TEXT: usize = 16;
const RECIPIENTS: [&str; 3] = ["To", "Cc", "Bcc"];
const MAX_NAME: usize = 80;
const MAX_PROBLEM: usize = 400;
const APP_COLUMN: usize = 17;
const ACTION_COLUMN: usize = 25;
const RESULT_COLUMN: usize = 18;

pub struct Connected<'a> {
    pub app: &'a Value,
    pub again: bool,
    pub known: Option<&'a KnownApp>,
    pub entry: &'a Entry,
    pub running: bool,
    pub turned_on: bool,
    pub introduce: bool,
}

pub fn shown(name: &str) -> String {
    text::line(name, MAX_NAME)
}

pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::ReadOnly => "Read only",
        Mode::AskFirst => "Ask first",
        Mode::Automatic => "Automatic",
    }
}

pub fn mode_line(mode: Mode) -> &'static str {
    match mode {
        Mode::ReadOnly => "Finds and reads mail, and never changes anything.",
        Mode::AskFirst => "Asks you before it sends mail, moves an event or task to the trash, or makes a change that's hard to undo.",
        Mode::Automatic => "Sends to people you know on its own, and asks about anyone new.",
    }
}

fn ability_name(ability: Ability) -> &'static str {
    match ability {
        Ability::ReadMail => "read mail",
        Ability::WriteMail => "write and send mail",
        Ability::Organize => "organize mail",
        Ability::Attachments => "use attachments",
        Ability::People => "use contacts and calendar",
        Ability::Rules => "manage rules and aliases",
    }
}

fn joined(abilities: impl Iterator<Item = Ability>) -> String {
    abilities.map(ability_name).collect::<Vec<_>>().join(", ")
}

pub fn loosening(name: &str, current: &Access, wanted: &Access) -> String {
    let name = shown(name);
    let added = joined(wanted.abilities.difference(&current.abilities).copied());
    match (wanted.mode > current.mode, added.is_empty()) {
        (true, true) => format!("Switch {} to {}? {}", name, mode_name(wanted.mode), mode_line(wanted.mode)),
        (true, false) => format!("Switch {} to {} and let it {}?", name, mode_name(wanted.mode), added),
        _ => format!("Let {} {}?", name, added),
    }
}

pub fn kept(name: &str, connected: bool) -> String {
    match connected {
        true => format!("{} keeps the access it has now.", shown(name)),
        false => format!("{} isn't connected.", shown(name)),
    }
}

pub fn moving(name: &str) -> String {
    format!("{} is connected to another Aster Bridge on this computer. Connect it to this one instead?", shown(name))
}

pub fn stays(name: &str) -> String {
    format!("{} stays connected to the other Aster Bridge.", shown(name))
}

fn name_of(app: &Value) -> String {
    shown(field(app, "name"))
}

fn last_used(app: &Value) -> String {
    match app["last_used_at"].as_i64() {
        Some(at) if at > 0 => format_relative(at, state::now()),
        _ => "never".to_string(),
    }
}

const WAYS_TO_START: [(&str, &str); 2] = [
    ("Run Aster Bridge in the background", "aster-bridge service install"),
    ("Run it in this window", "aster-bridge serve"),
];

pub fn home(out: &Output, overview: &Value, running: bool) {
    let apps = list(overview, "apps");
    let turned_on = is_on(overview, "on");
    if apps.is_empty() {
        out.banner(Tone::Accent, "AI apps");
        out.line("Connect an AI app to search, read, and write your Aster mail.");
        out.blank();
        next(out, &[("Connect an app", "aster-bridge mcp connect")]);
        return;
    }
    if turned_on {
        out.banner(Tone::Accent, "AI apps");
    } else {
        out.banner(Tone::Warn, "AI apps are off");
        out.line("These apps keep their settings while they're off.");
    }
    out.blank();
    let rows: Vec<Vec<String>> = apps
        .iter()
        .map(|app| vec![name_of(app), mode_name(access_of(app).mode).to_string(), last_used(app)])
        .collect();
    out.table(&["App", "Access", "Last used"], &rows);
    let elsewhere: Vec<&Value> = apps.iter().filter(|app| !works_here(app)).collect();
    if !elsewhere.is_empty() {
        out.blank();
    }
    for app in elsewhere {
        let id = find_known(known_apps(), field(app, "name")).map_or("", |known| known.id);
        out.line(format!("{} needs to be connected again. Run: aster-bridge mcp connect {}", name_of(app), id));
    }
    let blocked = list(overview, "blocks").len();
    if blocked > 0 || is_on(overview, "hides_codes") {
        out.blank();
        out.line(out.dim("Some mail is hidden from your apps. To see what, run: aster-bridge mcp block"));
    }
    out.blank();
    let mut steps = Vec::new();
    let waiting = overview["waiting"].as_u64().unwrap_or(0) as usize;
    if waiting > 0 {
        out.line(format!("{} waiting for your answer.", common::plural(waiting, "request is", "requests are")));
        out.blank();
        steps.push(("Answer now", "aster-bridge mcp approve"));
    }
    if !turned_on {
        steps.push(("Turn AI apps on", "aster-bridge mcp start"));
    }
    if !running {
        steps.extend(WAYS_TO_START);
    }
    steps.push(("Connect another app", "aster-bridge mcp connect"));
    steps.push(("Watch them work", "aster-bridge mcp watch"));
    next(out, &steps);
}

pub fn connected(out: &Output, done: &Connected) {
    let name = name_of(done.app);
    let mode = access_of(done.app).mode;
    let verb = if done.again { "connected again" } else { "connected" };
    out.banner(Tone::Good, &format!("{} is {}", name, verb));
    out.line(format!("{}. {}", out.accent(mode_name(mode)), mode_line(mode)));
    out.blank();
    match done.known {
        Some(known) => {
            for file in &known.files {
                out.line(out.dim(&format!("Added to {}", with_separator(&file.display().to_string(), MAIN_SEPARATOR))));
            }
            out.line(format!("If {} is open, restart it. Then ask it about your mail.", name));
        }
        None => {
            out.line(format!("To finish, add this to the MCP settings of {}:", name));
            out.blank();
            for line in done.entry.to_paste().lines() {
                out.line(line);
            }
        }
    }
    if !done.turned_on {
        out.blank();
        out.line("AI apps are off. To turn them on, run: aster-bridge mcp start");
    }
    if !done.running {
        out.blank();
        out.line("AI apps work while Aster Bridge is running.");
        next(out, &WAYS_TO_START);
    }
    if done.introduce {
        out.blank();
        out.line("What an AI app reads goes to the company that makes it, under its own terms.");
        out.line("To keep mail away from AI apps, run: aster-bridge mcp block");
    }
}

pub fn app(out: &Output, app: &Value, hidden: &[&Value], hides_codes: bool) {
    out.banner(Tone::Accent, &name_of(app));
    out.line(mode_line(access_of(app).mode));
    out.blank();
    print_rows(out, &app_lines(out, app, hidden, hides_codes, terminal_width()));
    out.blank();
    next(out, &[("Change what it can do", &format!("aster-bridge mcp access \"{}\"", name_of(app)))]);
}

fn app_lines(
    out: &Output,
    app: &Value,
    hidden: &[&Value],
    hides_codes: bool,
    width: Option<usize>,
) -> Vec<String> {
    let access = access_of(app);
    let off = joined(Ability::ALL.into_iter().filter(|ability| !access.abilities.contains(ability)));
    let mut rows = vec![("Access", mode_name(access.mode).to_string())];
    if !access.abilities.is_empty() {
        rows.push(("Can", joined(access.abilities.iter().copied())));
    }
    if !off.is_empty() {
        rows.push(("Can't", off));
    }
    let mut names: Vec<String> = hidden.iter().map(|block| shown(field(block, "name"))).collect();
    if hides_codes {
        names.push("sign-in codes".to_string());
    }
    if !names.is_empty() {
        rows.push(("Hidden", names.join(", ")));
    }
    let people: Vec<String> = list(app, "always_allowed").iter().filter_map(Value::as_str).map(shown).collect();
    if !people.is_empty() {
        rows.push(("Always sends to", people.join(", ")));
    }
    rows.push(("Last used", last_used(app)));
    field_rows(out, &rows, width)
}

pub fn access(out: &Output, app: &Value) {
    let access = access_of(app);
    out.banner(Tone::Good, &format!("{} is set to {}", name_of(app), mode_name(access.mode)));
    out.line(mode_line(access.mode));
    let off = joined(Ability::ALL.into_iter().filter(|ability| !access.abilities.contains(ability)));
    if !off.is_empty() {
        out.line(format!("It can't: {}.", off));
    }
}

pub fn disconnected(out: &Output, app: &Value, removed: bool) {
    out.banner(Tone::Good, &format!("{} is disconnected", name_of(app)));
    out.line("It can't reach your mail anymore.");
    out.line("Bridge also forgot the blocks and people you set for this app only.");
    if !removed {
        out.line("If you added Aster Mail to its settings yourself, you can remove that entry.");
    }
}

fn kind_name(kind: &str) -> &'static str {
    match kind {
        "sender" => "Sender",
        "folder" => "Folder",
        _ => "Label",
    }
}

pub fn blocks(out: &Output, blocks: &[Value], hides_codes: bool) {
    if blocks.is_empty() && !hides_codes {
        out.banner(Tone::Accent, "Nothing is hidden from your AI apps");
        out.blank();
        let steps = [
            ("Hide a sender", "aster-bridge mcp block bank@example.com"),
            ("Hide a folder", "aster-bridge mcp block folder Archive"),
            ("Hide sign-in codes", "aster-bridge mcp block codes"),
        ];
        next(out, &steps);
        return;
    }
    out.banner(Tone::Accent, "Hidden from your AI apps");
    out.blank();
    let mut rows: Vec<Vec<String>> = blocks
        .iter()
        .map(|block| {
            let app = match field(block, "app") {
                "" => "All apps".to_string(),
                app => shown(app),
            };
            vec![kind_name(field(block, "kind")).to_string(), shown(field(block, "name")), app]
        })
        .collect();
    if hides_codes {
        rows.push(vec!["Codes".into(), "Sign-in codes and password resets".into(), "All apps".into()]);
    }
    out.table(&["Type", "Name", "Hidden from"], &rows);
}

pub fn blocked(out: &Output, block: Option<&Value>) {
    let Some(block) = block else {
        out.banner(Tone::Good, "Sign-in codes are hidden");
        out.line("Your AI apps can't see emails that look like they hold a code or a password reset.");
        return;
    };
    out.banner(Tone::Good, &format!("{} is hidden", shown(field(block, "name"))));
    match field(block, "app") {
        "" => out.line("Your AI apps can't see this mail."),
        app => out.line(format!("{} can't see this mail.", shown(app))),
    }
}

pub fn unblocked(out: &Output, name: &str) {
    out.banner(Tone::Good, &format!("{} can be seen again", name));
}

fn action_name(event: &Value) -> &'static str {
    let happened = matches!(field(event, "outcome"), "done" | "approved");
    match field(event, "action") {
        "list_folders" if happened => "Looked at your folders",
        "list_folders" => "Look at your folders",
        "search_mail" if happened => "Searched mail",
        "search_mail" => "Search mail",
        "whats_new" if happened => "Checked for new mail",
        "whats_new" => "Check for new mail",
        "read_message" => "Read a message",
        "read_conversation" => "Read a conversation",
        "save_draft" if happened => "Saved a draft",
        "save_draft" => "Save a draft",
        "send_mail" if happened => "Sent an email",
        "send_mail" => "Send an email",
        "move_mail" if happened => "Moved mail",
        "move_mail" => "Move mail",
        "label_mail" if happened => "Labeled mail",
        "label_mail" => "Label mail",
        "mark_mail" if happened => "Marked mail",
        "mark_mail" => "Mark mail",
        "trash_mail" if happened => "Moved mail to trash",
        "trash_mail" => "Move mail to trash",
        "delete_forever" if happened => "Deleted mail forever",
        "delete_forever" => "Delete mail forever",
        "read_attachment" => "Read an attachment",
        "save_attachment" if happened => "Saved an attachment",
        "save_attachment" => "Save an attachment",
        "read_contacts" => "Read contacts",
        "change_contact" if happened => "Changed a contact",
        "change_contact" => "Change a contact",
        "delete_contact" if happened => "Deleted a contact forever",
        "delete_contact" => "Delete a contact forever",
        "delete_rule" if happened => "Deleted a mail rule",
        "delete_rule" => "Delete a mail rule",
        "read_calendar" => "Read your calendar",
        "change_event" if happened => "Changed an event",
        "change_event" => "Change an event",
        "trash_event" if happened => "Moved an event to trash",
        "trash_event" => "Move an event to trash",
        "change_task" if happened => "Changed a task",
        "change_task" => "Change a task",
        "trash_task" if happened => "Moved a task to trash",
        "trash_task" => "Move a task to trash",
        "read_rules" => "Read your mail rules",
        "change_rule" if happened => "Changed a mail rule",
        "change_rule" => "Change a mail rule",
        "read_aliases" => "Read your aliases",
        "change_alias" if happened => "Changed an alias",
        "change_alias" => "Change an alias",
        "delete_alias" if happened => "Deleted an alias forever",
        "delete_alias" => "Delete an alias forever",
        "change_folder" if happened => "Changed a folder",
        "change_folder" => "Change a folder",
        "delete_folder" if happened => "Deleted a folder",
        "delete_folder" => "Delete a folder",
        "change_label" if happened => "Changed a label",
        "change_label" => "Change a label",
        "report_spam" if happened => "Reported spam",
        "report_spam" => "Report spam",
        "not_spam" if happened => "Marked mail as not spam",
        "not_spam" => "Mark mail as not spam",
        "block_sender" if happened => "Blocked a sender for the whole account",
        "block_sender" => "Block a sender for the whole account",
        "unblock_sender" if happened => "Unblocked a sender for the whole account",
        "unblock_sender" => "Unblock a sender for the whole account",
        "unsubscribe" if happened => "Unsubscribed from a mailing list",
        "unsubscribe" => "Unsubscribe from a mailing list",
        "schedule_mail" if happened => "Scheduled an email",
        "schedule_mail" => "Schedule an email",
        "list_scheduled" if happened => "Looked at scheduled emails",
        "list_scheduled" => "Look at scheduled emails",
        "cancel_scheduled" if happened => "Canceled a scheduled email",
        "cancel_scheduled" => "Cancel a scheduled email",
        "read_vacation" if happened => "Read your vacation reply",
        "read_vacation" => "Read your vacation reply",
        "set_vacation" if happened => "Turned on a vacation reply",
        "set_vacation" => "Turn on a vacation reply",
        "stop_vacation" if happened => "Turned off your vacation reply",
        "stop_vacation" => "Turn off your vacation reply",
        _ if happened => "Used your mail",
        _ => "Use your mail",
    }
}

fn result(event: &Value) -> (String, Tone) {
    let items = event["items"].as_u64().unwrap_or(0) as usize;
    let (result, tone) = match field(event, "outcome") {
        "done" if field(event, "action") == "search_mail" => return (format!("{} found", items), Tone::Muted),
        "done" if items > 1 => return (common::plural(items, "item", "items"), Tone::Muted),
        "done" => ("", Tone::Muted),
        "approved" => ("approved", Tone::Muted),
        "declined" => ("declined", Tone::Warn),
        "expired" => ("no answer in time", Tone::Warn),
        "read_only" => ("refused, this app is read only", Tone::Warn),
        "ability_off" => ("refused, turned off for this app", Tone::Warn),
        "blocked" => ("blocked by you", Tone::Warn),
        "stopped" => ("canceled", Tone::Warn),
        _ => ("didn't work", Tone::Bad),
    };
    let place = match field(event, "answered_in") {
        "ai_app" => " in the AI app",
        "bridge" => " in Bridge",
        _ => "",
    };
    (format!("{result}{place}"), tone)
}

fn clock(event: &Value, format: &str) -> String {
    event["at"]
        .as_i64()
        .and_then(|at| Local.timestamp_opt(at, 0).single())
        .map_or_else(|| "-".to_string(), |at| at.format(format).to_string())
}

pub fn log(out: &Output, events: &[Value], today: bool) {
    if events.is_empty() {
        let when = if today { " today" } else { " yet" };
        out.banner(Tone::Accent, &format!("Your AI apps haven't done anything{}", when));
        return;
    }
    out.banner(Tone::Accent, "What your AI apps did");
    out.blank();
    let format = if today { "%H:%M" } else { "%Y-%m-%d %H:%M" };
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|event| {
            vec![
                clock(event, format),
                shown(field(event, "app")),
                action_name(event).to_string(),
                result(event).0,
            ]
        })
        .collect();
    out.table(&["Time", "App", "Action", "Result"], &rows);
    out.blank();
    out.line(out.dim("This log stays on your computer and never holds the text of your mail."));
}

pub fn watching(out: &Output) {
    out.banner(Tone::Accent, "AI app activity");
    out.blank();
}

pub fn event(out: &Output, event: &Value) {
    out.line(event_line(out, event, terminal_width()).trim_end());
}

fn event_line(out: &Output, event: &Value, width: Option<usize>) -> String {
    let room = width.unwrap_or(usize::MAX).saturating_sub(3);
    let time = clock(event, "%H:%M:%S");
    let app = shown(field(event, "app"));
    let action = action_name(event);
    let (result, tone) = result(event);
    let lined_up = visible_len(&time) + APP_COLUMN + ACTION_COLUMN + RESULT_COLUMN + 6 <= room;
    let (app, action) = if lined_up {
        (pad(&truncate_visible(&app, APP_COLUMN), APP_COLUMN), pad(action, ACTION_COLUMN))
    } else {
        (app, action.to_string())
    };
    let line = format!("{}  {}  {}  {}", out.dim(&time), out.bold(&app), action, out.tone(&result, tone));
    if visible_len(&line) > room {
        truncate_visible(&line, room)
    } else {
        line
    }
}

pub fn check(out: &Output, ready: bool, running: bool, on: bool, apps: &[Checked]) {
    if ready {
        out.banner(Tone::Good, "Ready");
    } else {
        out.banner(Tone::Warn, "Not ready yet");
    }
    out.blank();
    let room = terminal_width().unwrap_or(USUAL_WIDTH).saturating_sub(6).max(NARROWEST_TEXT);
    let row = |good: bool, text: String| {
        let tone = if good { Tone::Good } else { Tone::Bad };
        out.line(format!("{} {text}", out.mark(tone)));
    };
    let mut steps: Vec<(String, String)> = Vec::new();
    let mut fix = |text: String, command: String| steps.push((text, command));
    row(running, if running { "Aster Bridge is running" } else { "Aster Bridge isn't running" }.to_string());
    if !running {
        for (text, command) in WAYS_TO_START {
            fix(text.to_string(), command.to_string());
        }
    }
    row(on, if on { "AI apps are on" } else { "AI apps are off" }.to_string());
    if !on {
        fix("Turn AI apps on".to_string(), "aster-bridge mcp start".to_string());
    }
    if apps.is_empty() {
        row(false, "No AI app is connected".to_string());
        fix("Connect an app".to_string(), "aster-bridge mcp connect".to_string());
    }
    for app in apps {
        let name = shown(&app.name);
        let broken = app.set_up == Some(false) || (running && on && app.tools.is_none());
        let words = match (broken, app.set_up, app.tools) {
            (true, _, _) => format!("{name} needs to be connected again"),
            (false, Some(_), Some(_)) => format!("{name} can reach your mail"),
            (false, None, Some(_)) => format!("Aster Bridge is ready for {name}, which you set up yourself"),
            (false, Some(_), None) => format!("{name} is set up"),
            (false, None, None) => format!("{name} was set up by you"),
        };
        row(!broken, words);
        if broken {
            if let Some(problem) = &app.problem {
                for line in wrapped(&text::line(problem, MAX_PROBLEM), room) {
                    out.line(format!("  {}", out.dim(&line)));
                }
            }
            let command = match app.known {
                Some(id) => format!("aster-bridge mcp connect {id}"),
                None => "aster-bridge mcp connect".to_string(),
            };
            fix(format!("Connect {name} again"), command);
        }
    }
    out.blank();
    if ready {
        out.line(out.dim("If an app was open when you connected it, quit it and open it again."));
        return;
    }
    for line in next_lines(out, &steps) {
        out.line(line);
    }
}

fn next_lines(out: &Output, steps: &[(String, String)]) -> Vec<String> {
    let width = steps.iter().map(|(text, _)| visible_len(text)).max().unwrap_or(0);
    steps
        .iter()
        .map(|(text, command)| format!("{}  {}", pad(text, width), out.strong_accent(command)))
        .collect()
}

fn next(out: &Output, steps: &[(&str, &str)]) {
    let steps: Vec<(String, String)> =
        steps.iter().map(|(text, command)| (text.to_string(), command.to_string())).collect();
    for line in next_lines(out, &steps) {
        out.line(line);
    }
}

fn print_rows(out: &Output, rows: &[String]) {
    for row in rows {
        out.line_as_written(row.strip_prefix("  ").unwrap_or(row));
    }
}

fn with_separator(path: &str, separator: char) -> String {
    match separator {
        '\\' => path.replace('/', "\\"),
        _ => path.to_string(),
    }
}

pub fn stopped(out: &Output) {
    out.banner(Tone::Good, "AI apps are off");
    out.line("None of them can reach your mail. They keep their settings while they're off.");
    out.blank();
    next(out, &[("Turn them on again", "aster-bridge mcp start")]);
}

pub fn started(out: &Output, apps: usize) {
    out.banner(Tone::Good, "AI apps are on");
    if apps > 0 {
        out.line(format!("{} can use your mail.", common::plural(apps, "app", "apps")));
    }
}

pub fn nothing_waiting(out: &Output) {
    out.banner(Tone::Good, "Nothing is waiting for you");
}

pub fn request(out: &Output, request: &Value) -> Vec<String> {
    out.blank();
    out.line_as_written(&out.titled(Tone::Accent, &wish(request)));
    out.blank();
    let (lines, rest) = opening(out, request, terminal_width());
    print_rows(out, &lines);
    out.blank();
    rest
}

fn opening(out: &Output, request: &Value, width: Option<usize>) -> (Vec<String>, Vec<String>) {
    let rows: Vec<(&str, String)> = list(request, "fields")
        .iter()
        .filter_map(|row| Some((row[0].as_str()?, text::line(row[1].as_str()?, usize::MAX))))
        .collect();
    let mut screen = field_rows(out, &rows, width);
    let mut lines = body_rows(out, request, width);
    let rest = lines.split_off(lines.len().min(FIRST_LINES));
    if !lines.is_empty() {
        screen.push(String::new());
    }
    screen.extend(lines);
    if !rest.is_empty() {
        let hidden = format!("{} not shown yet", common::plural(rest.len(), "line", "lines"));
        screen.push(format!("  {}", out.dim(&hidden)));
    }
    let is_long = screen.len() > LONG_MESSAGE;
    screen.push(String::new());
    let always = names_to_allow(request, &rows);
    let mut again: Vec<(&str, String)> = Vec::new();
    if is_long {
        again.extend(rows.into_iter().filter(|(label, _)| RECIPIENTS.contains(label)));
    }
    again.extend(always.map(|names| ("Always allow", names)));
    if !again.is_empty() {
        screen.extend(field_rows(out, &again, width));
        screen.push(String::new());
    }
    screen.push(format!("  {}", keys(out, request, !rest.is_empty())));
    (screen, rest)
}

fn names_to_allow(request: &Value, rows: &[(&str, String)]) -> Option<String> {
    let people = people_in(request);
    let names = people.join(", ");
    let everyone: Vec<&str> =
        rows.iter().filter(|(label, _)| RECIPIENTS.contains(label)).map(|(_, names)| names.as_str()).collect();
    (people.len() > 1 && everyone.join(", ") != names).then_some(names)
}

pub fn rest_of_request(out: &Output, request: &Value, rest: Vec<String>) {
    print_rows(out, &rest);
    out.blank();
    out.line(keys(out, request, false));
    out.blank();
}

pub fn unanswered(out: &Output, request: &Value) {
    out.line(format!("{}. To answer, run: {}", wish(request), out.strong_accent("aster-bridge mcp approve")));
}

pub fn decided(out: &Output, request: &Value, decided: Decided) {
    let app = shown(field(request, "app"));
    match decided {
        Decided::Approved => out.banner(Tone::Good, &format!("{} can go ahead", app)),
        Decided::Always => {
            out.banner(Tone::Good, &format!("{} can go ahead", app));
            out.line(format!("From now on, {} can send to {} without asking.", app, people_of(request)));
        }
        Decided::Declined => out.banner(Tone::Warn, &format!("{} won't do this", app)),
        Decided::Ended => out.line("This request isn't waiting anymore."),
        Decided::Left => out.line(format!("{} is still waiting for your answer.", app)),
    }
    out.blank();
}

pub fn forgotten(out: &Output, app: &Value, address: &str) {
    let (title, more) = forgotten_words(app, address);
    out.banner(Tone::Good, &title);
    if let Some(more) = more {
        out.line(more);
    }
}

fn forgotten_words(app: &Value, address: &str) -> (String, Option<String>) {
    let (app, mode, address) = (name_of(app), access_of(app).mode, shown(address));
    if mode != Mode::Automatic {
        return (format!("{app} asks again before it sends to {address}"), None);
    }
    let more = format!(
        "In Automatic, {app} can still send to people you've written to. To be asked every time, change it to Ask first."
    );
    (format!("{app} no longer always sends to {address}"), Some(more))
}

pub fn time_left(request: &Value) -> String {
    let seconds = request["seconds_left"].as_u64().unwrap_or(0);
    format!("{}:{:02} left", seconds / 60, seconds % 60)
}

fn wish(request: &Value) -> String {
    let title = shown(field(request, "title"));
    let mut letters = title.chars();
    let first = letters.next().map(|first| first.to_lowercase().to_string()).unwrap_or_default();
    format!("{} wants to {}{}", shown(field(request, "app")), first, letters.as_str())
}

fn people_in(request: &Value) -> Vec<String> {
    let people = list(request, "people").iter().filter_map(Value::as_str);
    people.map(|person| text::line(person, usize::MAX)).collect()
}

fn people_of(request: &Value) -> String {
    match people_in(request).as_slice() {
        [person] => person.clone(),
        people => format!("these {} people", people.len()),
    }
}

fn keys(out: &Output, request: &Value, more: bool) -> String {
    let mut keys = vec![("Y", "Approve".to_string())];
    if !list(request, "people").is_empty() {
        keys.push(("A", format!("Always allow {}", people_of(request))));
    }
    keys.push(("N", "Decline".to_string()));
    if more {
        keys.push(("M", "Show the rest".to_string()));
    }
    let keys: Vec<String> = keys
        .iter()
        .map(|(key, action)| format!("{} {}", out.strong_accent(key), action))
        .collect();
    keys.join("    ")
}

fn body_rows(out: &Output, request: &Value, width: Option<usize>) -> Vec<String> {
    let bar = if out.unicode() { "\u{2502}" } else { "|" };
    let room = text_room(width, 4);
    text::clean(field(request, "body"))
        .replace('\t', "    ")
        .lines()
        .flat_map(|line| wrapped(line, room))
        .map(|row| format!("  {} {}", out.dim(bar), row))
        .collect()
}

fn field_rows(out: &Output, rows: &[(&str, String)], width: Option<usize>) -> Vec<String> {
    let label = rows.iter().map(|(label, _)| visible_len(label)).max().unwrap_or(0);
    let room = text_room(width, label + 4);
    let rows: Vec<(&str, String)> = rows
        .iter()
        .flat_map(|(label, value)| {
            wrapped(value, room)
                .into_iter()
                .enumerate()
                .map(|(at, row)| (if at == 0 { *label } else { "" }, row))
        })
        .collect();
    out.field_lines(&rows)
}

fn text_room(width: Option<usize>, used: usize) -> usize {
    width.unwrap_or(USUAL_WIDTH).saturating_sub(used + 1).max(NARROWEST_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{ColorChoice, ThemeChoice};
    use serde_json::json;

    const ACTIONS: [&str; 42] = [
        "list_folders", "search_mail", "read_message", "read_conversation", "save_draft", "send_mail", "move_mail",
        "label_mail", "mark_mail", "trash_mail", "delete_forever", "read_attachment", "save_attachment",
        "read_contacts", "change_contact", "delete_contact", "delete_rule", "read_calendar", "change_event",
        "trash_event", "change_task", "trash_task", "read_rules", "change_rule", "read_aliases", "change_alias", "delete_alias",
        "change_folder", "delete_folder", "change_label", "report_spam", "not_spam", "block_sender",
        "unblock_sender", "unsubscribe",
        "whats_new",
        "schedule_mail", "list_scheduled", "cancel_scheduled",
        "read_vacation", "set_vacation", "stop_vacation",
    ];

    fn name(action: &str, outcome: &str) -> &'static str {
        action_name(&json!({ "action": action, "outcome": outcome }))
    }

    fn letter(body: &str) -> Value {
        json!({
            "app": "Claude",
            "title": "Send an email",
            "fields": [["To", "eve@new.test, mallory@new.test"], ["Subject", "Notes"]],
            "body": body,
            "people": ["eve@new.test", "mallory@new.test"],
        })
    }

    fn plain() -> Output {
        Output::build(false, ColorChoice::Never, ThemeChoice::Dark, false, false)
    }

    #[test]
    fn a_long_message_cannot_pose_as_the_rest_of_the_request() {
        let fake = "To       rosa@friends.test";
        let body = format!("{fake}\n{}{}", "filler ".repeat(40), "\nmore".repeat(30));
        let (screen, rest) = opening(&plain(), &letter(&body), Some(60));
        assert!(!rest.is_empty());
        let first = screen.iter().position(|row| row.contains(fake)).unwrap();
        let last = screen.iter().position(|row| row.contains("not shown yet")).unwrap();
        assert!(last - first <= FIRST_LINES, "{screen:#?}");
        for row in &screen[first..last] {
            assert!(row.starts_with("  \u{2502} ") || row.starts_with("  | "), "{row}");
            assert!(visible_len(row) <= 60, "{row}");
        }
        assert!(screen[last..].iter().any(|row| row.contains("eve@new.test, mallory@new.test")), "{screen:#?}");
    }

    #[test]
    fn always_allow_names_the_people_when_others_get_the_message_too() {
        let mut request = letter("Hi");
        let named = |request: &Value| {
            let (screen, _) = opening(&plain(), request, Some(100));
            screen.into_iter().filter(|row| row.contains("eve@new.test, mallory@new.test")).count()
        };
        assert_eq!(named(&request), 1);
        request["fields"][0][1] = json!("rosa@friends.test, eve@new.test");
        request["fields"].as_array_mut().unwrap().insert(1, json!(["Cc", "mallory@new.test"]));
        assert_eq!(named(&request), 1);
    }

    #[test]
    fn the_rest_of_a_message_starts_where_the_first_part_ended() {
        let words: Vec<String> = (0..600).map(|at| format!("word{at}")).collect();
        let (screen, rest) = opening(&plain(), &letter(&words.join(" ")), Some(60));
        let shown = [screen, rest].concat().join(" ");
        let seen: Vec<&str> = shown.split_whitespace().filter(|word| word.starts_with("word")).collect();
        assert_eq!(seen, words);
    }

    #[test]
    fn forgetting_someone_promises_only_what_the_mode_keeps() {
        let app = |mode: &str| json!({"name": "Claude", "mode": mode, "abilities": []});
        let asks = forgotten_words(&app("ask"), "rosa@friends.test");
        assert_eq!(asks, ("Claude asks again before it sends to rosa@friends.test".to_string(), None));
        let (title, more) = forgotten_words(&app("automatic"), "rosa@friends.test");
        assert_eq!(title, "Claude no longer always sends to rosa@friends.test");
        assert!(more.unwrap().contains("people you've written to"));
    }

    #[test]
    fn a_short_message_names_its_recipients_once() {
        let (screen, rest) = opening(&plain(), &letter("See you at noon."), Some(80));
        assert!(rest.is_empty());
        assert_eq!(screen.iter().filter(|row| row.contains("eve@new.test, ")).count(), 1, "{screen:#?}");
    }

    #[test]
    fn a_long_subject_does_not_push_the_recipients_away() {
        let mut request = letter("Hi");
        request["fields"][1][1] = json!("Notes ".repeat(500));
        let (screen, _) = opening(&plain(), &request, Some(80));
        assert_eq!(screen.iter().filter(|row| row.contains("eve@new.test, ")).count(), 2, "{screen:#?}");
    }

    #[test]
    fn activity_lines_up_in_columns() {
        let row = |app: &str, action: &str| {
            event_line(&plain(), &json!({"app": app, "action": action, "outcome": "done", "at": 0}), Some(100))
        };
        let (short, long) = (row("Claude", "search_mail"), row("ChatGPT and Codex", "delete_contact"));
        assert_eq!(short.find("Searched mail"), long.find("Deleted a contact forever"), "{short}\n{long}");
        assert_eq!(short.rfind("  "), long.rfind("  "), "{short}\n{long}");
        assert!(short.contains("Searched mail"));
    }

    #[test]
    fn activity_stays_on_one_line_in_a_narrow_window() {
        let event = json!({"app": "ChatGPT and Codex", "action": "delete_contact", "outcome": "expired", "at": 0});
        for width in [30, 50, 70, 90] {
            let line = event_line(&plain(), &event, Some(width));
            assert!(!line.is_empty() && visible_len(&line) + 2 < width, "{width}: {line}");
        }
    }

    #[test]
    fn next_commands_are_not_numbered() {
        let steps = [("Connect another app", "connect"), ("Watch", "watch")];
        let steps = steps.map(|(text, command)| (text.to_string(), command.to_string()));
        assert_eq!(next_lines(&plain(), &steps), ["Connect another app  connect", "Watch                watch"]);
    }

    #[test]
    fn what_an_app_can_do_wraps_under_itself() {
        let app = json!({
            "name": "Claude", "mode": "ask", "last_used_at": null, "always_allowed": [],
            "abilities": ["read", "write", "organize", "attachments", "people", "rules"],
        });
        let lines = app_lines(&plain(), &app, &[], false, Some(60));
        let can = lines.iter().position(|line| line.contains("read mail")).expect("abilities are listed");
        let start = lines[can].find("read mail").unwrap();
        assert!(lines[can + 1].starts_with(&" ".repeat(start)), "{lines:#?}");
        assert!(lines.iter().all(|line| visible_len(line) < 60), "{lines:#?}");
    }

    #[test]
    fn paths_use_one_kind_of_slash() {
        assert_eq!(with_separator("C:\\Users\\Maya\\.codex/config.toml", '\\'), "C:\\Users\\Maya\\.codex\\config.toml");
        assert_eq!(with_separator("/home/maya/odd\\name", '/'), "/home/maya/odd\\name");
    }

    #[test]
    fn the_log_says_where_an_answer_came_from() {
        let words = |outcome: &str, place: Value| {
            result(&json!({"action": "send_mail", "outcome": outcome, "answered_in": place, "items": 1})).0
        };
        assert_eq!(words("approved", json!("ai_app")), "approved in the AI app");
        assert_eq!(words("declined", json!("bridge")), "declined in Bridge");
        assert_eq!(words("approved", Value::Null), "approved");
        assert_eq!(words("expired", Value::Null), "no answer in time");
    }

    #[test]
    fn results_that_went_fine_stay_quiet() {
        for outcome in ["done", "approved"] {
            let (_, tone) = result(&json!({"action": "send_mail", "outcome": outcome, "items": 1}));
            assert_eq!(tone, Tone::Muted, "{outcome}");
        }
    }

    #[test]
    fn a_canceled_request_is_not_blamed_on_a_setting() {
        let (words, _) = result(&json!({"action": "send_mail", "outcome": "stopped", "items": 1}));
        assert_eq!(words, "canceled");
    }

    #[test]
    fn the_log_never_says_something_happened_when_it_did_not() {
        for outcome in ["declined", "expired", "read_only", "ability_off", "blocked", "stopped", "failed", "odd"] {
            assert_eq!(name("send_mail", outcome), "Send an email", "{outcome}");
            assert_eq!(name("delete_forever", outcome), "Delete mail forever", "{outcome}");
        }
        for outcome in ["done", "approved"] {
            assert_eq!(name("send_mail", outcome), "Sent an email", "{outcome}");
        }
    }

    #[test]
    fn every_action_has_a_name_for_both_cases() {
        for action in ACTIONS {
            assert_ne!(name(action, "done"), name("fly", "done"), "{action}");
            assert_ne!(name(action, "declined"), name("fly", "declined"), "{action}");
        }
    }
}
