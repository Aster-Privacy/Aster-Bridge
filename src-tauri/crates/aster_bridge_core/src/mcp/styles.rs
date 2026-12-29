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
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::text::{after_escape, after_quoted, declarations, declare, in_pixels, measure, Declarations, UNREAD_SUM};

const MOST_WORK: usize = 2_000_000;
const NARROWEST_SCREEN: f64 = 320.0;
const LOWEST_SCREEN: f64 = 100.0;
const LARGEST_SCREEN: f64 = 10_000.0;
const DEEPEST_CONDITION: usize = 8;
const DEEPEST_PLACE: usize = 8;
const OUTSIDE_LAYERS: usize = 0;
const WIDELY_SUPPORTED_DISPLAYS: &[&str] = &[
    "none", "block", "inline", "inline-block", "flex", "inline-flex", "grid", "inline-grid", "table", "contents",
];

type Weight = [usize; 3];

#[derive(Default)]
struct Selector {
    ids: Vec<String>,
    classes: Vec<String>,
    tag: Option<String>,
    tests: Vec<Test>,
    is_root: bool,
}

struct Test {
    name: String,
    way: Option<char>,
    value: String,
    ignores_case: bool,
}

struct Rule {
    layer: usize,
    weight: Weight,
    declared: Rc<Declarations>,
}

struct Step {
    selector: Selector,
    inside: Option<(usize, bool)>,
    rule: Option<Rule>,
}

#[derive(Default)]
struct Layers {
    around: Vec<usize>,
    named: HashMap<(usize, String), usize>,
}

#[derive(Default)]
pub(super) struct Styles {
    layers: Layers,
    steps: Vec<Step>,
    open: Vec<usize>,
    roots: Vec<Vec<usize>>,
    on_roots: Vec<Rc<Declarations>>,
    places: HashMap<String, Vec<usize>>,
    work: usize,
    skips_colors: bool,
}

impl Layers {
    fn add(&mut self, around: usize) -> usize {
        self.around.push(around);
        self.around.len()
    }

    fn named(&mut self, around: usize, path: Vec<String>) -> usize {
        path.into_iter().fold(around, |around, name| match self.named.get(&(around, name.clone())) {
            Some(layer) => *layer,
            None => {
                let layer = self.add(around);
                self.named.insert((around, name), layer);
                layer
            }
        })
    }

    fn ranks(&self) -> Vec<usize> {
        let mut inside = vec![Vec::new(); self.around.len() + 1];
        for (at, around) in self.around.iter().enumerate() {
            inside[*around].push(at + 1);
        }
        let mut ranks = vec![0; inside.len()];
        let mut next = inside.len();
        let mut left = vec![OUTSIDE_LAYERS];
        while let Some(layer) = left.pop() {
            next -= 1;
            ranks[layer] = next;
            left.append(&mut inside[layer]);
        }
        ranks
    }
}

impl Test {
    fn parse(text: &str) -> Option<(Self, &str)> {
        let (name, after) = identifier(text.trim_start())?;
        let name = name.to_ascii_lowercase();
        let after = after.trim_start();
        if let Some(after) = after.strip_prefix(']') {
            return Some((Self { name, way: None, value: String::new(), ignores_case: false }, after));
        }
        let way = after.chars().next()?;
        let after = after.strip_prefix(['~', '|', '^', '$', '*']).unwrap_or(after).strip_prefix('=')?.trim_start();
        let (mut value, after) = match after.chars().next()? {
            quote @ ('"' | '\'') => quoted(&after[1..], quote)?,
            _ => identifier(after)?,
        };
        let after = after.trim_start();
        let ignores_case = after.starts_with(['i', 'I']);
        let after = after.strip_prefix(['i', 'I', 's', 'S']).unwrap_or(after);
        if ignores_case {
            value.make_ascii_lowercase();
        }
        Some((Self { name, way: Some(way), value, ignores_case }, after.trim_start().strip_prefix(']')?))
    }

    fn accepts(&self, attributes: &HashMap<String, String>) -> bool {
        let Some(value) = attributes.get(&self.name) else {
            return false;
        };
        let value = match self.ignores_case {
            true => Cow::Owned(value.to_ascii_lowercase()),
            false => Cow::Borrowed(value.as_str()),
        };
        let wanted = self.value.as_str();
        match self.way {
            None => true,
            Some('=') => value.as_ref() == wanted,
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
        } else if !rest.starts_with(['.', '#', '[', ':']) {
            let (tag, after) = identifier(rest)?;
            found.tag = Some(tag.to_ascii_lowercase());
            rest = after;
        }
        while let Some(kind @ ('#' | '.' | '[' | ':')) = rest.chars().next() {
            rest = &rest[1..];
            if kind == '[' {
                let (test, after) = Test::parse(rest)?;
                found.tests.push(test);
                rest = after;
            } else if kind == ':' {
                let (state, after) = identifier(rest)?;
                if !state.eq_ignore_ascii_case("root") || after.starts_with('(') {
                    return None;
                }
                found.is_root = true;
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
            .or_else(|| self.is_root.then(|| "html".to_string()))
            .unwrap_or_else(|| "*".to_string())
    }

    fn weight(&self) -> Weight {
        [self.ids.len(), self.classes.len() + self.tests.len() + usize::from(self.is_root), usize::from(self.tag.is_some())]
    }

    fn work(&self, attributes: &HashMap<String, String>) -> usize {
        let read = self.tests.iter().filter_map(|test| attributes.get(&test.name)).map(|value| value.len() / 32);
        let names = self.classes.iter().chain(self.tests.iter().map(|test| &test.name)).map(|name| name.len() / 32);
        1 + self.weight().iter().sum::<usize>() + read.chain(names).sum::<usize>()
    }

    fn matches(&self, name: &str, attributes: &HashMap<String, String>, classes: &HashSet<&str>) -> bool {
        self.tag.as_deref().is_none_or(|tag| tag == name)
            && (!self.is_root || name == "html")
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
        let ranks = styles.layers.ranks();
        for rule in styles.steps.iter_mut().filter_map(|step| step.rule.as_mut()) {
            rule.layer = ranks[rule.layer];
        }
        styles.open = vec![0; styles.steps.len()];
        for name in ["html", "body"] {
            let (declared, steps) = styles.on(name, &HashMap::new(), None);
            styles.enter(&steps);
            styles.roots.push(steps);
            styles.on_roots.push(Rc::new(declared));
        }
        styles
    }

    pub(super) fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    pub(super) fn skips_colors(&self) -> bool {
        self.skips_colors
    }

    pub(super) fn is_too_complex(&self) -> bool {
        self.work > MOST_WORK
    }

    pub(super) fn spend(&mut self, work: usize) {
        self.work += work;
    }

    pub(super) fn on_roots(&self) -> Vec<Rc<Declarations>> {
        self.on_roots.clone()
    }

    pub(super) fn on_body(&self) -> Rc<Declarations> {
        self.on_roots.last().cloned().unwrap_or_default()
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
        let mut open: Vec<usize> = Vec::new();
        let mut rest = without_gaps(sheet);
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix('}').filter(|_| !open.is_empty()) {
                open.pop();
                rest = without_gaps(after);
                continue;
            }
            let is_at_rule = rest.starts_with('@');
            let ends: &[char] = match (is_at_rule, !open.is_empty()) {
                (true, true) => &['{', ';', '}'],
                (true, false) => &['{', ';'],
                (false, true) => &['{', '}'],
                (false, false) => &['{'],
            };
            let (start, after) = rest.split_at(end_of(rest, ends));
            let layer = open.last().copied().unwrap_or(OUTSIDE_LAYERS);
            rest = match after.strip_prefix('{') {
                Some(inside) if is_at_rule => match self.layer_inside(start, layer) {
                    Some(layer) => {
                        open.push(layer);
                        inside
                    }
                    None => {
                        let (body, after) = block(inside);
                        self.skips_colors |= is_shown_somewhere(start) && names_a_color(body);
                        after
                    }
                },
                Some(inside) => {
                    let (body, after) = block(inside);
                    self.add(start, body, layer);
                    after
                }
                None => {
                    if is_at_rule {
                        self.name_layers(start, layer);
                    }
                    after.strip_prefix(';').unwrap_or(after)
                }
            };
            rest = without_gaps(rest);
        }
    }

    fn layer_inside(&mut self, start: &str, around: usize) -> Option<usize> {
        let (name, about) = at_rule(start);
        match name.as_str() {
            "media" => is_for_screens(&about).then_some(around),
            "supports" => is_supported(&about).then_some(around),
            "layer" if about.trim().is_empty() => Some(self.layers.add(around)),
            "layer" => Some(self.layers.named(around, layer_path(&about)?)),
            _ => None,
        }
    }

    fn name_layers(&mut self, start: &str, around: usize) {
        let (name, about) = at_rule(start);
        if name != "layer" {
            return;
        }
        let paths: Option<Vec<Vec<String>>> = about.split(',').map(layer_path).collect();
        for path in paths.unwrap_or_default() {
            self.layers.named(around, path);
        }
    }

    fn add(&mut self, selectors: &str, body: &str, layer: usize) {
        let mut check = Check::default();
        let Some(selectors) = listed(selectors, &mut check) else {
            return;
        };
        let mut declared = declarations(&without_blocks(body));
        self.skips_colors |= (check.is_unsure || check.is_dropped) && declared.keys().any(|name| is_color_name(name));
        declared.retain(|name, declared| {
            declared.valid && (!check.is_unsure || declared.can_hide() || name == UNREAD_SUM)
        });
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
                    rule: (at == last).then(|| Rule { layer, weight, declared: Rc::clone(&declared) }),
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
        let mut matching: Vec<(usize, Weight, usize, &Declarations)> = Vec::new();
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
                    self.work += rule.declared.keys().map(|name| 1 + name.len() / 32).sum::<usize>();
                    matching.push((rule.layer, rule.weight, *at, rule.declared.as_ref()));
                }
                None => steps.push(*at),
            }
        }
        matching.sort_unstable_by_key(|(layer, weight, at, _)| (*layer, *weight, *at));
        for (.., declared) in &matching {
            for (name, declared) in declared.iter().filter(|(_, declared)| !declared.is_important()) {
                declare(&mut found, name.clone(), declared.clone());
            }
        }
        matching.sort_unstable_by_key(|(layer, weight, at, _)| (Reverse(*layer), *weight, *at));
        for (.., declared) in &matching {
            for (name, declared) in declared.iter().filter(|(_, declared)| declared.is_important()) {
                declare(&mut found, name.clone(), declared.clone());
            }
        }
        steps.sort_unstable();
        (found, steps)
    }
}

pub(super) fn is_for_screens(media: &str) -> bool {
    media.trim().is_empty() || media.split(',').any(|query| on_every_screen(query) == Some(true))
}

fn on_every_screen(query: &str) -> Option<bool> {
    let spaced = query.replace(')', ") ").to_ascii_lowercase();
    let words: Vec<&str> = spaced.split_whitespace().collect();
    let query = words.join(" ");
    let (is_flipped, rest) = match query.strip_prefix("not ") {
        Some(rest) => (true, rest),
        None => (false, query.strip_prefix("only ").unwrap_or(&query)),
    };
    let parts = split_outside_brackets(rest, " and ");
    let is_a_type = |text: &str| {
        text.starts_with(|ch: char| ch.is_ascii_alphabetic())
            && text.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
            && !matches!(text, "not" | "only" | "and" | "or" | "layer")
    };
    if !is_a_type(parts[0]) {
        return condition_on_every_screen(&query, 0);
    }
    let is_screen = Some(matches!(parts[0], "all" | "screen"));
    let rest = parts[1..].iter().map(|part| group_on_every_screen(part, 0));
    all_hold(std::iter::once(is_screen).chain(rest)).map(|holds| holds != is_flipped)
}

fn all_hold(parts: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    parts.fold(Some(true), |all, part| match (all, part) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    })
}

fn condition_on_every_screen(text: &str, depth: usize) -> Option<bool> {
    if let Some(rest) = text.strip_prefix("not ") {
        return group_on_every_screen(rest, depth).map(|holds| !holds);
    }
    let either = split_outside_brackets(text, " or ");
    if either.len() > 1 {
        let fails = either.iter().map(|part| group_on_every_screen(part, depth).map(|holds| !holds));
        return all_hold(fails).map(|fails| !fails);
    }
    let parts = split_outside_brackets(text, " and ");
    all_hold(parts.iter().map(|part| group_on_every_screen(part, depth)))
}

fn group_on_every_screen(text: &str, depth: usize) -> Option<bool> {
    let inner = in_brackets(text)?.trim();
    match inner.starts_with('(') || inner.starts_with("not ") {
        true if depth < DEEPEST_CONDITION => condition_on_every_screen(inner, depth + 1),
        true => None,
        false => size_on_every_screen(inner),
    }
}

fn split_outside_brackets<'a>(text: &'a str, separator: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let (mut from, mut depth) = (0, 0usize);
    for (at, ch) in text.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && at >= from && text[at..].starts_with(separator) => {
                parts.push(&text[from..at]);
                from = at + separator.len();
            }
            _ => {}
        }
    }
    parts.push(&text[from..]);
    parts
}

fn in_brackets(text: &str) -> Option<&str> {
    text.trim().strip_prefix('(')?.strip_suffix(')')
}

fn size_on_every_screen(condition: &str) -> Option<bool> {
    let (name, value, is_least) = match condition.split_once(':') {
        Some((name, value)) => match name.trim().split_once('-')? {
            ("min", name) => (name, value, true),
            ("max", name) => (name, value, false),
            _ => return None,
        },
        None => {
            let at = condition.find(['<', '>'])?;
            let (left, right) = (condition[..at].trim(), condition[at + 1..].trim_start_matches('=').trim());
            let is_more = condition[at..].starts_with('>');
            match left.starts_with(|ch: char| ch.is_ascii_alphabetic()) {
                true => (left, right, is_more),
                false => (right, left, !is_more),
            }
        }
    };
    let smallest = match name.trim() {
        "width" | "device-width" => NARROWEST_SCREEN,
        "height" | "device-height" => LOWEST_SCREEN,
        _ => return None,
    };
    let size = match measure(value.trim())? {
        (number, "") if number == 0.0 => 0.0,
        (number, unit @ ("px" | "em" | "rem" | "pt" | "pc" | "in" | "cm" | "mm")) => in_pixels((number, unit)),
        _ => return None,
    };
    match size {
        size if size <= smallest => Some(is_least),
        size if size > LARGEST_SCREEN => Some(!is_least),
        _ => None,
    }
}

fn is_supported(condition: &str) -> bool {
    let words: Vec<&str> = condition.split_whitespace().collect();
    words.join(" ").to_ascii_lowercase().split(" and ").all(|part| {
        in_brackets(part).and_then(|part| part.split_once(':')).is_some_and(|(name, value)| {
            match name.trim() {
                "display" => WIDELY_SUPPORTED_DISPLAYS.contains(&value.trim()),
                "position" => matches!(value.trim(), "static" | "relative" | "absolute" | "fixed" | "sticky"),
                _ => false,
            }
        })
    })
}

fn at_rule(start: &str) -> (String, String) {
    let start = without_comments(start);
    let start = start.strip_prefix('@').unwrap_or(&start);
    let end = start.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-')).unwrap_or(start.len());
    (start[..end].to_ascii_lowercase(), start[end..].to_string())
}

fn layer_path(text: &str) -> Option<Vec<String>> {
    let mut path = Vec::new();
    let mut rest = text.trim();
    loop {
        let (name, after) = identifier(rest)?;
        path.push(name);
        if after.is_empty() {
            return Some(path);
        }
        rest = after.strip_prefix('.')?;
    }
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
    let starts_well = &text[..text.len() - rest.len()] != "-" && !text.strip_prefix('-').unwrap_or(text).starts_with(|ch: char| ch.is_ascii_digit());
    (starts_well && !name.is_empty()).then_some((name, rest))
}

#[derive(Default)]
struct Check {
    depth: usize,
    is_unsure: bool,
    is_dropped: bool,
}

impl Check {
    fn inside(&mut self, places: &str, accepts: impl Fn(&str, &mut Self) -> bool) -> bool {
        if self.depth == DEEPEST_PLACE {
            self.is_unsure = true;
            return true;
        }
        self.depth += 1;
        let mut rest = places;
        let is_accepted = loop {
            let (part, after) = rest.split_at(end_of(rest, &[',']));
            if !accepts(part.trim(), self) {
                break false;
            }
            match after.strip_prefix(',') {
                Some(after) => rest = after,
                None => break true,
            }
        };
        self.depth -= 1;
        is_accepted
    }
}

fn is_selector(text: &str, check: &mut Check) -> bool {
    let mut rest = text;
    loop {
        let Some(after) = after_place(rest, check) else {
            return false;
        };
        rest = after.trim_start();
        if rest.is_empty() {
            return true;
        }
        rest = match rest.strip_prefix(['>', '+', '~']) {
            Some(next) => next.trim_start(),
            None if rest.len() < after.len() => rest,
            None => return false,
        };
    }
}

fn after_place<'a>(text: &'a str, check: &mut Check) -> Option<&'a str> {
    let mut rest = text
        .strip_prefix("*|")
        .or_else(|| text.strip_prefix('|'))
        .unwrap_or(text);
    rest = rest.strip_prefix('*').or_else(|| identifier(rest).map(|(_, after)| after)).unwrap_or(rest);
    while let Some(kind) = rest.chars().next() {
        rest = match kind {
            '#' | '.' => identifier(&rest[1..])?.1,
            '[' => {
                let test = rest[1..].trim_start();
                Test::parse(test.strip_prefix("*|").or_else(|| test.strip_prefix('|')).unwrap_or(test))?.1
            }
            ':' => after_state(&rest[1..], check)?,
            '&' => &rest[1..],
            _ => break,
        };
    }
    (rest.len() < text.len()).then_some(rest)
}

fn after_state<'a>(text: &'a str, check: &mut Check) -> Option<&'a str> {
    let (name, after) = identifier(text.strip_prefix(':').unwrap_or(text))?;
    let name = name.to_ascii_lowercase();
    let (details, after) = match after.strip_prefix('(') {
        Some(inside) => {
            let end = end_of(inside, &[')']);
            (Some(inside[..end].trim()), inside.get(end + 1..)?)
        }
        None => (None, after),
    };
    let is_element = ELEMENTS.contains(&name.as_str());
    let is_early_element = matches!(name.as_str(), "after" | "before" | "first-letter" | "first-line");
    let is_double = text.starts_with(':');
    let is_own_kind = is_double == is_element || is_early_element || name.starts_with("-webkit-");
    let is_out_of_place = is_element && (check.depth > 0 || !(after.is_empty() || after.starts_with(':')));
    check.is_unsure |= !is_own_kind || is_out_of_place;
    let is_known = match (name.as_str(), details) {
        ("cue" | "host", None) => true,
        ("nth-child" | "nth-last-child", Some(details)) => match details.to_ascii_lowercase().find("of") {
            Some(at) => {
                let (count, places) = (&details[..at], &details[at + 2..]);
                count.ends_with(|ch: char| ch.is_ascii_whitespace())
                    && is_count(count)
                    && !places.starts_with(|ch: char| ch.is_alphanumeric() || matches!(ch, '-' | '_'))
                    && check.inside(places, is_selector)
            }
            None => is_count(details),
        },
        ("nth-last-of-type" | "nth-of-type", Some(details)) => is_count(details),
        ("is" | "where", Some(_)) => true,
        ("cue" | "host" | "host-context" | "not" | "slotted", Some(details)) => check.inside(details, is_selector),
        ("has", Some(details)) => check.inside(details, |part, check| {
            is_selector(part.strip_prefix(['>', '+', '~']).unwrap_or(part).trim_start(), check)
        }),
        (name, Some(details)) if DETAILED_STATES.contains(&name) => !details.is_empty(),
        (name, None) if DETAILED_STATES.contains(&name) => false,
        (name, details) if STATES.contains(&name) || ELEMENTS.contains(&name) => details.is_none(),
        (name, _) if is_double && name.starts_with("-webkit-") => true,
        _ => {
            check.is_unsure = true;
            true
        }
    };
    is_known.then_some(after)
}

fn is_count(text: &str) -> bool {
    let text = text.trim().to_ascii_lowercase();
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if matches!(text.as_str(), "even" | "odd") {
        return true;
    }
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(&text);
    let Some((every, from)) = unsigned.split_once('n') else {
        return is_number(unsigned);
    };
    let from = from.trim_start();
    (every.is_empty() || is_number(every))
        && (from.is_empty() || from.strip_prefix(['+', '-']).is_some_and(|from| is_number(from.trim_start())))
}

const DETAILED_STATES: &[&str] = &[
    "active-view-transition-type", "dir", "has", "highlight", "host-context", "is", "lang", "not", "nth-child",
    "nth-last-child", "nth-last-of-type", "nth-of-type", "part", "picker", "scroll-button", "slotted", "state",
    "view-transition-group", "view-transition-image-pair", "view-transition-new", "view-transition-old", "where",
];

const ELEMENTS: &[&str] = &[
    "after", "backdrop", "before", "checkmark", "column", "cue", "details-content", "file-selector-button",
    "first-letter", "first-line", "grammar-error", "highlight", "marker", "part", "picker", "picker-icon",
    "placeholder", "scroll-button", "scroll-marker", "scroll-marker-group", "selection", "slotted", "spelling-error",
    "target-text", "view-transition", "view-transition-group", "view-transition-image-pair", "view-transition-new",
    "view-transition-old",
];

const STATES: &[&str] = &[
    "active", "active-view-transition", "any-link", "autofill", "buffering", "checked", "default", "defined",
    "disabled", "empty", "enabled", "first", "first-child", "first-of-type", "focus", "focus-visible", "focus-within",
    "fullscreen", "future", "has-slotted", "hover", "in-range", "indeterminate", "invalid", "last-child",
    "last-of-type", "link", "modal", "muted", "only-child", "only-of-type", "open", "optional", "out-of-range",
    "past", "paused", "picture-in-picture", "placeholder-shown", "playing", "popover-open", "read-only", "read-write",
    "required", "root", "scope", "seeking", "stalled", "target", "user-invalid", "user-valid", "valid", "visited",
    "volume-locked", "-webkit-full-screen", "-webkit-any-link", "-webkit-autofill",
];

fn listed(selectors: &str, check: &mut Check) -> Option<Vec<Vec<(Selector, bool)>>> {
    let mut found = Vec::new();
    let mut rest = selectors;
    loop {
        let (part, after) = rest.split_at(end_of(rest, &[',']));
        let part = without_comments(part);
        if !is_selector(part.trim(), check) {
            return None;
        }
        match path_of(part.trim()) {
            Some(path) => found.push(path),
            None => check.is_dropped = true,
        }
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

fn is_shown_somewhere(start: &str) -> bool {
    let (name, about) = at_rule(start);
    let about = about.trim().to_ascii_lowercase();
    matches!(name.as_str(), "media" | "supports") && !matches!(about.as_str(), "print" | "only print")
}

fn is_color_name(name: &str) -> bool {
    matches!(name, "color" | "-webkit-text-fill-color" | "background" | "background-color" | "background-image")
}

fn names_a_color(body: &str) -> bool {
    let body = body.to_ascii_lowercase();
    body.contains("color") || body.contains("background")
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

pub(super) fn end_of(css: &str, ends: &[char]) -> usize {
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
