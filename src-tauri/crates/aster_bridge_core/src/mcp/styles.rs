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
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::text::{after_escape, after_quoted, declarations, declare, Declarations};

const MOST_WORK: usize = 2_000_000;

type Weight = [usize; 3];

#[derive(Default)]
struct Selector {
    ids: Vec<String>,
    classes: Vec<String>,
    tag: Option<String>,
}

struct Rule {
    selector: Selector,
    declared: Rc<Declarations>,
}

#[derive(Default)]
pub(super) struct Styles {
    rules: Vec<Rule>,
    places: HashMap<String, Vec<usize>>,
    work: usize,
}

impl Selector {
    fn parse(text: &str) -> Option<Self> {
        let mut found = Self::default();
        let mut rest = text;
        if let Some(after) = rest.strip_prefix('*') {
            rest = after;
        } else if !rest.starts_with(['.', '#']) {
            let (tag, after) = identifier(rest)?;
            found.tag = Some(tag.to_ascii_lowercase());
            rest = after;
        }
        while !rest.is_empty() {
            let kept = if rest.starts_with('#') { &mut found.ids } else { &mut found.classes };
            let (name, after) = identifier(rest.strip_prefix(['.', '#'])?)?;
            kept.push(name);
            rest = after;
        }
        found.place().is_some().then_some(found)
    }

    fn place(&self) -> Option<String> {
        let id = self.ids.first().map(|id| format!("#{id}"));
        id.or_else(|| self.classes.first().map(|class| format!(".{class}"))).or_else(|| self.tag.clone())
    }

    fn weight(&self) -> Weight {
        [self.ids.len(), self.classes.len(), usize::from(self.tag.is_some())]
    }

    fn matches(&self, name: &str, id: Option<&str>, classes: &HashSet<&str>) -> bool {
        self.tag.as_deref().is_none_or(|tag| tag == name)
            && self.ids.iter().all(|wanted| id == Some(wanted.as_str()))
            && self.classes.iter().all(|class| classes.contains(class.as_str()))
    }
}

impl Styles {
    pub(super) fn of(sheets: &[String]) -> Self {
        let mut styles = Self::default();
        for sheet in sheets {
            styles.read(sheet);
        }
        styles
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn read(&mut self, sheet: &str) {
        let mut rest = without_gaps(sheet);
        while !rest.is_empty() {
            let is_at_rule = rest.starts_with('@');
            let ends: &[char] = if is_at_rule { &['{', ';'] } else { &['{'] };
            let (selectors, after) = rest.split_at(end_of(rest, ends));
            rest = after.get(1..).unwrap_or_default();
            if after.starts_with('{') {
                let (body, after) = block(rest);
                rest = after;
                if !is_at_rule {
                    self.add(selectors, body);
                }
            }
            rest = without_gaps(rest);
        }
    }

    fn add(&mut self, selectors: &str, body: &str) {
        let Some(selectors) = listed(selectors) else {
            return;
        };
        let mut declared = declarations(&without_blocks(body));
        declared.retain(|_, declared| declared.valid);
        if declared.is_empty() {
            return;
        }
        let declared = Rc::new(declared);
        for selector in selectors {
            if let Some(place) = selector.place() {
                self.places.entry(place).or_default().push(self.rules.len());
                self.rules.push(Rule { selector, declared: Rc::clone(&declared) });
            }
        }
    }

    pub(super) fn on(&mut self, name: &str, attributes: &HashMap<String, String>) -> Declarations {
        let mut found = Declarations::new();
        if self.is_empty() {
            return found;
        }
        let id = attributes.get("id").map(String::as_str);
        let classes: HashSet<&str> =
            attributes.get("class").map(|names| names.split_ascii_whitespace().collect()).unwrap_or_default();
        let places = classes
            .iter()
            .map(|class| format!(".{class}"))
            .chain(id.map(|id| format!("#{id}")))
            .chain([name.to_string()]);
        let mut matching: Vec<(Weight, usize)> = Vec::new();
        for at in places.filter_map(|place| self.places.get(&place)).flatten() {
            let rule = &self.rules[*at];
            let weight = rule.selector.weight();
            self.work += 1 + weight.iter().sum::<usize>();
            if self.work > MOST_WORK {
                return Declarations::new();
            }
            if rule.selector.matches(name, id, &classes) {
                self.work += rule.declared.len();
                matching.push((weight, *at));
            }
        }
        matching.sort_unstable();
        for (_, at) in matching {
            for (name, declared) in self.rules[at].declared.iter() {
                declare(&mut found, name, declared);
            }
        }
        found
    }
}

fn identifier(text: &str) -> Option<(String, &str)> {
    let mut name = String::new();
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        let after = &rest[ch.len_utf8()..];
        rest = match ch {
            '\\' => {
                let (named, after) = after_escape(after);
                name.push(named.unwrap_or(char::REPLACEMENT_CHARACTER));
                after
            }
            _ if ch.is_ascii_alphanumeric() || !ch.is_ascii() || matches!(ch, '-' | '_') => {
                name.push(ch);
                after
            }
            _ => break,
        };
    }
    let starts_well = !text.starts_with(|ch: char| ch.is_ascii_digit());
    (starts_well && !name.is_empty()).then_some((name, rest))
}

fn listed(selectors: &str) -> Option<Vec<Selector>> {
    let mut found = Vec::new();
    let mut rest = selectors;
    loop {
        let (part, after) = rest.split_at(end_of(rest, &[',']));
        let part = without_comments(part);
        if part.trim().is_empty() {
            return None;
        }
        found.extend(Selector::parse(part.trim()));
        match after.strip_prefix(',') {
            Some(after) => rest = after,
            None => return Some(found),
        }
    }
}

fn after_comment(rest: &str) -> &str {
    rest.split_once("*/").map_or("", |(_, after)| after)
}

fn without_comments(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("/*") {
        out.push_str(before);
        rest = after_comment(after);
    }
    out.push_str(rest);
    out
}

fn without_gaps(mut rest: &str) -> &str {
    loop {
        rest = rest.trim_start();
        rest = if let Some(after) = rest.strip_prefix("/*") {
            after_comment(after)
        } else if let Some(after) = rest.strip_prefix("<!--").or_else(|| rest.strip_prefix("-->")) {
            after
        } else {
            return rest;
        };
    }
}

fn block(rest: &str) -> (&str, &str) {
    let (inside, after) = rest.split_at(end_of(rest, &['}']));
    (inside, after.get(1..).unwrap_or_default())
}

fn without_blocks(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (part, after) = rest.split_at(end_of(rest, &[';', '{']));
        rest = after.get(1..).unwrap_or_default();
        if after.starts_with('{') {
            rest = block(rest).1;
        } else {
            out.push_str(part);
            out.push(';');
        }
    }
    out
}

fn end_of(css: &str, ends: &[char]) -> usize {
    let mut open: Vec<char> = Vec::new();
    let mut rest = css;
    while let Some(ch) = rest.chars().next() {
        let at = css.len() - rest.len();
        if open.is_empty() && ends.contains(&ch) {
            return at;
        }
        let after = &rest[ch.len_utf8()..];
        let is_address = ch == '('
            && at >= 3
            && css.as_bytes()[at - 3..at].eq_ignore_ascii_case(b"url")
            && !after.trim_start().starts_with(['"', '\'']);
        rest = match ch {
            '/' if after.starts_with('*') => after_comment(&after[1..]),
            '\\' => after_escape(after).1,
            '"' | '\'' => after_quoted(after, ch),
            '(' if is_address => after_quoted(after, ')'),
            '(' | '[' | '{' => {
                open.push(match ch {
                    '(' => ')',
                    '[' => ']',
                    _ => '}',
                });
                after
            }
            _ => {
                if open.last() == Some(&ch) {
                    open.pop();
                }
                after
            }
        };
    }
    css.len()
}
