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
use zeroize::Zeroizing;

use super::lexer::{is_name_byte, parse_content_line, push_folded, split_lines, split_lines_with, ContentLine};
use super::limits::{
    MAX_BLOB_EXDATES, MAX_COMPONENTS, MAX_DEPTH, MAX_NAME_BYTES, MAX_OBSERVANCES, MAX_PROPS_PER_COMPONENT,
    MAX_VALARMS, MAX_VEVENTS, MAX_VTIMEZONES,
};
use super::mapping::OVERRIDE_ID;
use super::IcsError;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Node {
    pub name: String,
    pub props: Vec<ContentLine>,
    pub children: Vec<Node>,
}

impl Node {
    fn new(name: String) -> Node {
        Node {
            name,
            props: Vec::new(),
            children: Vec::new(),
        }
    }

    pub(crate) fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a ContentLine> + 'a {
        self.props.iter().filter(move |p| p.name == name)
    }

    #[cfg(test)]
    pub(crate) fn first(&self, name: &str) -> Option<&ContentLine> {
        self.props.iter().find(|p| p.name == name)
    }

    pub(crate) fn write_raw(&self, out: &mut String) {
        push_folded(out, &format!("BEGIN:{}", self.name));
        for prop in &self.props {
            push_folded(out, &prop.raw);
        }
        for child in &self.children {
            child.write_raw(out);
        }
        push_folded(out, &format!("END:{}", self.name));
    }

    pub(crate) fn raw_lines(&self, out: &mut Vec<String>) {
        out.push(format!("BEGIN:{}", self.name));
        for prop in &self.props {
            out.push(prop.raw.clone());
        }
        for child in &self.children {
            child.raw_lines(out);
        }
        out.push(format!("END:{}", self.name));
    }
}

#[derive(Clone, Copy)]
struct Caps {
    strict: bool,
}

fn child_cap(parent: &str, child: &str) -> Option<usize> {
    match (parent, child) {
        ("VCALENDAR", "VEVENT") => Some(MAX_VEVENTS),
        ("VCALENDAR", "VTIMEZONE") => Some(MAX_VTIMEZONES),
        ("VTIMEZONE", _) => Some(MAX_OBSERVANCES),
        ("VEVENT", "VALARM") => Some(MAX_VALARMS),
        _ => None,
    }
}

fn total_cap(parent: &str) -> usize {
    match parent {
        "VCALENDAR" => MAX_VEVENTS + MAX_VTIMEZONES + MAX_COMPONENTS,
        "VTIMEZONE" => MAX_OBSERVANCES,
        _ => MAX_COMPONENTS,
    }
}

fn component_name(line: &ContentLine) -> Result<String, IcsError> {
    if !line.params.is_empty() {
        return Err(IcsError::ValidCalendarData);
    }
    let name = line.value.trim();
    if name.is_empty() || !name.bytes().all(is_name_byte) {
        return Err(IcsError::ValidCalendarData);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(IcsError::MaxResourceSize);
    }
    Ok(name.to_ascii_uppercase())
}

fn build(lines: &[Zeroizing<String>], caps: Caps) -> Result<Node, IcsError> {
    let mut stack: Vec<Node> = Vec::new();
    let mut counts: Vec<(usize, usize)> = Vec::new();
    let mut root: Option<Node> = None;
    for text in lines {
        if root.is_some() {
            return Err(IcsError::ValidCalendarData);
        }
        let line = parse_content_line(text)?;
        if line.name == "BEGIN" {
            let name = component_name(&line)?;
            match stack.last() {
                None => {
                    if name != "VCALENDAR" {
                        return Err(IcsError::ValidCalendarData);
                    }
                }
                Some(parent) => {
                    if name == "VCALENDAR" || stack.len() >= MAX_DEPTH {
                        return Err(IcsError::ValidCalendarData);
                    }
                    if caps.strict {
                        if parent.children.len() >= total_cap(&parent.name) {
                            return Err(IcsError::MaxResourceSize);
                        }
                        if let Some(cap) = child_cap(&parent.name, &name) {
                            let same = parent.children.iter().filter(|c| c.name == name).count();
                            if same >= cap {
                                return Err(IcsError::MaxResourceSize);
                            }
                        }
                    }
                }
            }
            stack.push(Node::new(name));
            counts.push((0, 0));
            continue;
        }
        if line.name == "END" {
            let name = component_name(&line)?;
            let Some(node) = stack.pop() else {
                return Err(IcsError::ValidCalendarData);
            };
            counts.pop();
            if node.name != name {
                return Err(IcsError::ValidCalendarData);
            }
            match stack.last_mut() {
                Some(parent) => parent.children.push(node),
                None => root = Some(node),
            }
            continue;
        }
        let (Some(top), Some(count)) = (stack.last_mut(), counts.last_mut()) else {
            return Err(IcsError::ValidCalendarData);
        };
        let (cap, used) = if line.name == OVERRIDE_ID {
            (MAX_BLOB_EXDATES, &mut count.1)
        } else {
            (MAX_PROPS_PER_COMPONENT, &mut count.0)
        };
        if caps.strict && *used >= cap {
            return Err(IcsError::MaxResourceSize);
        }
        *used += 1;
        top.props.push(line);
    }
    root.ok_or(IcsError::ValidCalendarData)
}

pub(crate) fn parse_tree(body: &[u8]) -> Result<Node, IcsError> {
    let lines = split_lines(body)?;
    build(&lines, Caps { strict: true })
}

pub(crate) fn parse_tree_relaxed(body: &[u8]) -> Result<Node, IcsError> {
    let lines = split_lines_with(body, usize::MAX, usize::MAX)?;
    build(&lines, Caps { strict: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(inner: &str) -> String {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{inner}END:VCALENDAR\r\n")
    }

    #[test]
    fn builds_tree() {
        let text = wrap("BEGIN:VEVENT\r\nUID:a\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\n");
        let tree = parse_tree(text.as_bytes()).expect("tree");
        assert_eq!(tree.name, "VCALENDAR");
        assert_eq!(tree.children[0].name, "VEVENT");
        assert_eq!(tree.children[0].children[0].name, "VALARM");
        assert_eq!(tree.first("VERSION").map(|l| l.value.as_str()), Some("2.0"));
        let mut out = String::new();
        tree.write_raw(&mut out);
        assert_eq!(out, text);
    }

    #[test]
    fn rejects_bad_structure() {
        assert_eq!(parse_tree(b"VERSION:2.0\r\n").err(), Some(IcsError::ValidCalendarData));
        assert_eq!(parse_tree(b"BEGIN:VEVENT\r\nEND:VEVENT\r\n").err(), Some(IcsError::ValidCalendarData));
        let mismatch = wrap("BEGIN:VEVENT\r\nEND:VTODO\r\n");
        assert_eq!(parse_tree(mismatch.as_bytes()).err(), Some(IcsError::ValidCalendarData));
        let unclosed = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\n";
        assert_eq!(parse_tree(unclosed.as_bytes()).err(), Some(IcsError::ValidCalendarData));
        let trailing = format!("{}X:1\r\n", wrap(""));
        assert_eq!(parse_tree(trailing.as_bytes()).err(), Some(IcsError::ValidCalendarData));
        let deep = wrap("BEGIN:VEVENT\r\nBEGIN:VALARM\r\nBEGIN:X-DEEP\r\nEND:X-DEEP\r\nEND:VALARM\r\nEND:VEVENT\r\n");
        assert_eq!(parse_tree(deep.as_bytes()).err(), Some(IcsError::ValidCalendarData));
        let params = wrap("BEGIN;X=1:VEVENT\r\nEND:VEVENT\r\n");
        assert_eq!(parse_tree(params.as_bytes()).err(), Some(IcsError::ValidCalendarData));
        let nested = wrap("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n");
        assert_eq!(parse_tree(nested.as_bytes()).err(), Some(IcsError::ValidCalendarData));
    }

    #[test]
    fn component_caps() {
        let event = "BEGIN:VEVENT\r\nEND:VEVENT\r\n";
        let ok = wrap(&event.repeat(MAX_VEVENTS));
        assert!(parse_tree(ok.as_bytes()).is_ok());
        let over = wrap(&event.repeat(MAX_VEVENTS + 1));
        assert_eq!(parse_tree(over.as_bytes()).err(), Some(IcsError::MaxResourceSize));
        assert!(parse_tree_relaxed(over.as_bytes()).is_ok());
        let alarm = "BEGIN:VALARM\r\nEND:VALARM\r\n";
        let alarms = wrap(&format!("BEGIN:VEVENT\r\n{}END:VEVENT\r\n", alarm.repeat(MAX_VALARMS + 1)));
        assert_eq!(parse_tree(alarms.as_bytes()).err(), Some(IcsError::MaxResourceSize));
        let props = wrap(&format!("BEGIN:VEVENT\r\n{}END:VEVENT\r\n", "X-A:1\r\n".repeat(MAX_PROPS_PER_COMPONENT)));
        assert!(parse_tree(props.as_bytes()).is_ok());
        let props = wrap(&format!("BEGIN:VEVENT\r\n{}END:VEVENT\r\n", "X-A:1\r\n".repeat(MAX_PROPS_PER_COMPONENT + 1)));
        assert_eq!(parse_tree(props.as_bytes()).err(), Some(IcsError::MaxResourceSize));
        let zones = wrap(&"BEGIN:VTIMEZONE\r\nEND:VTIMEZONE\r\n".repeat(MAX_VTIMEZONES + 1));
        assert_eq!(parse_tree(zones.as_bytes()).err(), Some(IcsError::MaxResourceSize));
        let observances = wrap(&format!(
            "BEGIN:VTIMEZONE\r\n{}END:VTIMEZONE\r\n",
            "BEGIN:STANDARD\r\nEND:STANDARD\r\n".repeat(MAX_OBSERVANCES + 1)
        ));
        assert_eq!(parse_tree(observances.as_bytes()).err(), Some(IcsError::MaxResourceSize));
    }
}
