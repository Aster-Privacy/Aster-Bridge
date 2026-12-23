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
    tests: Vec<Test>,
}

struct Test {
    name: String,
    way: Option<char>,
    value: String,
}

struct Rule {
    weight: Weight,
    declared: Rc<Declarations>,
}

struct Step {
    selector: Selector,
    inside: Option<(usize, bool)>,
    rule: Option<Rule>,
}

#[derive(Default)]
pub(super) struct Styles {
    steps: Vec<Step>,
    open: Vec<usize>,
    roots: Vec<Vec<usize>>,
    places: HashMap<String, Vec<usize>>,
    work: usize,
}

impl Test {
    fn parse(text: &str) -> Option<(Self, &str)> {
        let (name, after) = identifier(text.trim_start())?;
        let name = name.to_ascii_lowercase();
        let after = after.trim_start();
        if let Some(after) = after.strip_prefix(']') {
            return Some((Self { name, way: None, value: String::new() }, after));
        }
        let way = after.chars().next()?;
        let after = after.strip_prefix(['~', '|', '^', '$', '*']).unwrap_or(after).strip_prefix('=')?.trim_start();
        let (value, after) = match after.chars().next()? {
            quote @ ('"' | '\'') => quoted(&after[1..], quote)?,
            _ => identifier(after)?,
        };
        Some((Self { name, way: Some(way), value }, after.trim_start().strip_prefix(']')?))
    }

    fn accepts(&self, attributes: &HashMap<String, String>) -> bool {
        let Some(value) = attributes.get(&self.name) else {
            return false;
        };
        let wanted = self.value.as_str();
        match self.way {
            None => true,
            Some('=') => value == wanted,
            Some('~') => value.split_ascii_whitespace().any(|word| word == wanted),
            Some('|') => {
                value.strip_prefix(wanted).is_some_and(|after| after.is_empty() || after.starts_with('-'))
            }
            Some(_) if wanted.is_empty() => false,
            Some('^') => value.starts_with(wanted),
            Some('$') => value.ends_with(wanted),
            Some(_) => value.contains(wanted),
        }
    }
}

impl Selector {
    fn parse(text: &str) -> Option<(Self, &str)> {
        let mut found = Self::default();
        let mut rest = text;
        if let Some(after) = rest.strip_prefix('*') {
            rest = after;
        } else if !rest.starts_with(['.', '#', '[']) {
            let (tag, after) = identifier(rest)?;
            found.tag = Some(tag.to_ascii_lowercase());
            rest = after;
        }
        while let Some(kind @ ('#' | '.' | '[')) = rest.chars().next() {
            rest = &rest[1..];
            if kind == '[' {
                let (test, after) = Test::parse(rest)?;
                found.tests.push(test);
                rest = after;
            } else {
                let (name, after) = identifier(rest)?;
                let kept = if kind == '#' { &mut found.ids } else { &mut found.classes };
                kept.push(name);
                rest = after;
            }
        }
        Some((found, rest))
    }

    fn place(&self) -> String {
        let id = self.ids.first().map(|id| format!("#{id}"));
        id.or_else(|| self.classes.first().map(|class| format!(".{class}")))
            .or_else(|| self.tag.clone())
            .unwrap_or_else(|| "*".to_string())
    }

    fn weight(&self) -> Weight {
        [self.ids.len(), self.classes.len() + self.tests.len(), usize::from(self.tag.is_some())]
    }

    fn work(&self, attributes: &HashMap<String, String>) -> usize {
        let read = self.tests.iter().filter_map(|test| attributes.get(&test.name)).map(|value| value.len() / 32);
        1 + self.weight().iter().sum::<usize>() + read.sum::<usize>()
    }

    fn matches(&self, name: &str, attributes: &HashMap<String, String>, classes: &HashSet<&str>) -> bool {
        self.tag.as_deref().is_none_or(|tag| tag == name)
            && self.ids.iter().all(|wanted| attributes.get("id") == Some(wanted))
            && self.classes.iter().all(|class| classes.contains(class.as_str()))
            && self.tests.iter().all(|test| test.accepts(attributes))
    }
}

impl Styles {
    pub(super) fn of(sheets: &[String]) -> Self {
        let mut styles = Self::default();
        for sheet in sheets {
            styles.read(sheet);
        }
        styles.open = vec![0; styles.steps.len()];
        for name in ["html", "body"] {
            let steps = styles.on(name, &HashMap::new(), None).1;
            styles.enter(&steps);
            styles.roots.push(steps);
        }
        styles
    }

    pub(super) fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    pub(super) fn is_too_complex(&self) -> bool {
        self.work > MOST_WORK
    }

    pub(super) fn enter(&mut self, steps: &[usize]) {
        for step in steps {
            self.open[*step] += 1;
        }
    }

    pub(super) fn leave(&mut self, steps: &[usize]) {
        for step in steps {
            self.open[*step] -= 1;
        }
    }

    fn read(&mut self, sheet: &str) {
        let mut open = 0_usize;
        let mut rest = without_gaps(sheet);
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix('}').filter(|_| open > 0) {
                open -= 1;
                rest = without_gaps(after);
                continue;
            }
            let is_at_rule = rest.starts_with('@');
            let ends: &[char] = match (is_at_rule, open > 0) {
                (true, true) => &['{', ';', '}'],
                (true, false) => &['{', ';'],
                (false, true) => &['{', '}'],
                (false, false) => &['{'],
            };
            let (start, after) = rest.split_at(end_of(rest, ends));
            rest = match after.strip_prefix('{') {
                Some(inside) if is_at_rule && opens_for_screens(start) => {
                    open += 1;
                    inside
                }
                Some(inside) => {
                    let (body, after) = block(inside);
                    if !is_at_rule {
                        self.add(start, body);
                    }
                    after
                }
                None => after.strip_prefix(';').unwrap_or(after),
            };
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
        for path in selectors {
            let weight = path.iter().fold([0; 3], |sum: Weight, (selector, _)| {
                let more = selector.weight();
                [sum[0] + more[0], sum[1] + more[1], sum[2] + more[2]]
            });
            let last = path.len() - 1;
            for (at, (selector, is_child)) in path.into_iter().enumerate() {
                let step = self.steps.len();
                self.places.entry(selector.place()).or_default().push(step);
                self.steps.push(Step {
                    selector,
                    inside: (at > 0).then(|| (step - 1, is_child)),
                    rule: (at == last).then(|| Rule { weight, declared: Rc::clone(&declared) }),
                });
            }
        }
    }

    pub(super) fn on(
        &mut self,
        name: &str,
        attributes: &HashMap<String, String>,
        parent: Option<&[usize]>,
    ) -> (Declarations, Vec<usize>) {
        let mut found = Declarations::new();
        let mut steps = Vec::new();
        if self.is_empty() || self.is_too_complex() {
            return (found, steps);
        }
        let parent = parent.unwrap_or_else(|| match name {
            "html" => &[],
            "body" => &self.roots[0],
            _ => &self.roots[1],
        });
        let is_root = matches!(name, "html" | "body");
        let classes: HashSet<&str> =
            attributes.get("class").map(|names| names.split_ascii_whitespace().collect()).unwrap_or_default();
        let places = classes
            .iter()
            .map(|class| format!(".{class}"))
            .chain(attributes.get("id").map(|id| format!("#{id}")))
            .chain([name.to_string(), "*".to_string()]);
        let mut matching: Vec<(Weight, usize, &Declarations)> = Vec::new();
        for at in places.filter_map(|place| self.places.get(&place)).flatten() {
            let step = &self.steps[*at];
            self.work += step.selector.work(attributes);
            if self.work > MOST_WORK {
                return (Declarations::new(), Vec::new());
            }
            let sits_well = step.inside.is_none_or(|(around, is_child)| match is_child || is_root {
                true => parent.binary_search(&around).is_ok(),
                false => self.open[around] > 0,
            });
            if !sits_well || !step.selector.matches(name, attributes, &classes) {
                continue;
            }
            match &step.rule {
                Some(rule) => {
                    self.work += rule.declared.len();
                    matching.push((rule.weight, *at, rule.declared.as_ref()));
                }
                None => steps.push(*at),
            }
        }
        matching.sort_unstable_by_key(|(weight, at, _)| (*weight, *at));
        for (_, _, declared) in matching {
            for (name, declared) in declared {
                declare(&mut found, name, *declared);
            }
        }
        steps.sort_unstable();
        (found, steps)
    }
}

pub(super) fn is_for_screens(media: &str) -> bool {
    let is_shown = |query: &str| {
        let words: Vec<&str> = query.split_whitespace().collect();
        matches!(words.join(" ").to_ascii_lowercase().as_str(), "all" | "screen" | "only all" | "only screen")
    };
    media.trim().is_empty() || media.split(',').any(is_shown)
}

fn opens_for_screens(start: &str) -> bool {
    let start = without_comments(start);
    let (name, media) = start.split_once(char::is_whitespace).unwrap_or((start.as_str(), ""));
    name.eq_ignore_ascii_case("@media") && is_for_screens(media)
}

fn quoted(text: &str, quote: char) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        if ch == quote {
            return Some((value, rest));
        }
        if ch == '\\' {
            let (named, after) = after_escape(rest);
            value.push(named.unwrap_or(char::REPLACEMENT_CHARACTER));
            rest = after;
        } else {
            value.push(ch);
        }
    }
    None
}

fn path_of(text: &str) -> Option<Vec<(Selector, bool)>> {
    let mut found = Vec::new();
    let mut rest = text;
    let mut is_child = false;
    loop {
        let (selector, after) = Selector::parse(rest)?;
        found.push((selector, is_child));
        rest = after.trim_start();
        if rest.is_empty() {
            return Some(found);
        }
        is_child = rest.starts_with('>');
        if !is_child && rest.len() == after.len() {
            return None;
        }
        rest = rest.strip_prefix('>').unwrap_or(rest).trim_start();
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

fn listed(selectors: &str) -> Option<Vec<Vec<(Selector, bool)>>> {
    let mut found = Vec::new();
    let mut rest = selectors;
    loop {
        let (part, after) = rest.split_at(end_of(rest, &[',']));
        let part = without_comments(part);
        if part.trim().is_empty() {
            return None;
        }
        found.extend(path_of(part.trim()));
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
