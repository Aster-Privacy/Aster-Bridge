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
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use super::lexer::push_folded;
use super::mapping::parse_mailto;
use super::parse::{parse_tree, Node};
use super::write::{normalized_sequence, partstat, render_resource};
use super::{parse_resource, Component, IcsError};

const HEAD: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Aster//Bridge//EN\r\nCALSCALE:GREGORIAN\r\n";
const EVENT_START: &str = "BEGIN:VEVENT\r\n";
const EVENT_END: &str = "END:VEVENT\r\n";
const PEOPLE: [&str; 2] = ["ORGANIZER", "ATTENDEE"];
const SHARED: [&str; 17] = [
    "UID", "SEQUENCE", "DTSTART", "DTEND", "DURATION", "RECURRENCE-ID", "RRULE", "EXDATE", "RDATE", "SUMMARY",
    "DESCRIPTION", "LOCATION", "STATUS", "TRANSP", "CLASS", "URL", "CONFERENCE",
];
const ANSWERED: [&str; 5] = ["UID", "SEQUENCE", "DTSTART", "DTEND", "SUMMARY"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Request,
    Cancel,
    Reply,
}

impl Method {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Method::Request => "REQUEST",
            Method::Cancel => "CANCEL",
            Method::Reply => "REPLY",
        }
    }
}

pub(crate) struct Guest {
    pub email: String,
    pub response: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotAnswerable {
    Canceled,
    NoRequest,
    OneDate,
    Broken,
}

pub(crate) struct Invitation {
    pub organizer: String,
    pub people: Vec<String>,
    pub component: Component,
    tree: Node,
}

fn assembled(method: Option<Method>, tree: &Node, people: &[String]) -> String {
    let mut text = HEAD.to_string();
    if let Some(method) = method {
        push_folded(&mut text, &format!("METHOD:{}", method.name()));
    }
    for child in &tree.children {
        child.write_raw(&mut text);
        if child.name == "VEVENT" && text.ends_with(EVENT_END) {
            text.truncate(text.len() - EVENT_END.len());
            people.iter().for_each(|line| push_folded(&mut text, line));
            text.push_str(EVENT_END);
        }
    }
    text.push_str("END:VCALENDAR\r\n");
    text
}

fn keep_only(tree: &mut Node, is_kept: impl Fn(&str) -> bool) {
    tree.children.retain(|child| matches!(child.name.as_str(), "VEVENT" | "VTIMEZONE"));
    for event in tree.children.iter_mut().filter(|child| child.name == "VEVENT") {
        event.children.clear();
        event.props.retain(|line| is_kept(&line.name));
    }
}

fn guest_line(guest: &Guest, organizer: &str, method: Method) -> String {
    let role = if guest.email == organizer { ";ROLE=CHAIR" } else { "" };
    let asks = method == Method::Request && guest.response == "needs_action";
    let reply = if asks { ";RSVP=TRUE" } else { "" };
    format!("ATTENDEE;PARTSTAT={}{role}{reply}:mailto:{}", partstat(&guest.response), guest.email)
}

pub(crate) fn guest_file(
    event: &Map<String, Value>,
    method: Method,
    organizer: &str,
    guests: &[Guest],
) -> Result<String, IcsError> {
    let mut event = event.clone();
    if method == Method::Cancel {
        event.insert("status".to_string(), Value::from("cancelled"));
    }
    let whole = render_resource(&[&event], None, &[])?;
    let mut tree = parse_tree(whole.as_bytes())?;
    keep_only(&mut tree, |name| SHARED.contains(&name));
    let mut people = vec![format!("ORGANIZER:mailto:{organizer}")];
    people.extend(guests.iter().map(|guest| guest_line(guest, organizer, method)));
    Ok(assembled(Some(method), &tree, &people))
}

pub(crate) fn sequence_of(event: &Map<String, Value>) -> i64 {
    normalized_sequence(event)
}

pub(crate) fn stamped(file: &str, now: i64) -> String {
    let time = DateTime::<Utc>::from_timestamp(now, 0).unwrap_or_default();
    let stamp = format!("{EVENT_START}DTSTAMP:{}\r\n", time.format("%Y%m%dT%H%M%SZ"));
    file.replacen(EVENT_START, &stamp, 1)
}

fn plain_mailto(value: &str) -> Option<String> {
    parse_mailto(value).filter(|email| !email.contains(['?', ',', ';', '%', '<', '>', '"']))
}

impl Invitation {
    pub(crate) fn read(file: &[u8]) -> Result<Self, NotAnswerable> {
        let broken = |_: IcsError| NotAnswerable::Broken;
        let mut tree = parse_tree(file).map_err(broken)?;
        let methods: Vec<String> = tree.all("METHOD").map(|line| line.value.trim().to_ascii_uppercase()).collect();
        match methods.as_slice() {
            [one] if one == "REQUEST" => {}
            [one] if one == "CANCEL" => return Err(NotAnswerable::Canceled),
            [] | [_] => return Err(NotAnswerable::NoRequest),
            _ => return Err(NotAnswerable::Broken),
        }
        let events: Vec<&Node> = tree.children.iter().filter(|child| child.name == "VEVENT").collect();
        let event = match events.as_slice() {
            [one] if one.all("RECURRENCE-ID").next().is_none() => *one,
            [] => return Err(NotAnswerable::Broken),
            _ => return Err(NotAnswerable::OneDate),
        };
        let organizers: Vec<&str> = event.all("ORGANIZER").map(|line| line.value.as_str()).collect();
        let [organizer] = organizers.as_slice() else {
            return Err(NotAnswerable::Broken);
        };
        let organizer = plain_mailto(organizer).ok_or(NotAnswerable::Broken)?;
        let people = event.all("ATTENDEE").filter_map(|line| plain_mailto(&line.value)).collect();
        keep_only(&mut tree, |name| {
            name == "DTSTAMP" || SHARED.contains(&name) || PEOPLE.contains(&name)
        });
        let mut parsed = parse_resource(assembled(None, &tree, &[]).as_bytes()).map_err(broken)?;
        let component = parsed.components.pop().ok_or(NotAnswerable::Broken)?;
        Ok(Self { organizer, people, component, tree })
    }

    pub(crate) fn reply(mut self, organizer: &str, guest: &Guest) -> String {
        keep_only(&mut self.tree, |name| ANSWERED.contains(&name));
        let people = [
            format!("ORGANIZER:mailto:{organizer}"),
            format!("ATTENDEE;PARTSTAT={}:mailto:{}", partstat(&guest.response), guest.email),
        ];
        assembled(Some(Method::Reply), &self.tree, &people)
    }
}
