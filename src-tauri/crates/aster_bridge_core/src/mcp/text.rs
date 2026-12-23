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

use html5ever::{ns, QualName};
use mail_parser::decoders::html::add_html_token;

use super::markup::{scan_attributes, Kind, Node, Page};
use super::styles::{self, Styles};
use crate::address::split_address_list;
use crate::auth::app_passwords::is_hidden_format_char;
use crate::jmap::preview::entity_len;

const PARAGRAPHS: &[&str] = &[
    "blockquote",
    "dl",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "ol",
    "p",
    "pre",
    "ul",
];
const LINES: &[&str] = &[
    "address",
    "article",
    "aside",
    "caption",
    "center",
    "dd",
    "details",
    "div",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "header",
    "hr",
    "legend",
    "li",
    "main",
    "nav",
    "section",
    "summary",
    "table",
    "tbody",
    "tfoot",
    "thead",
    "tr",
];
const CELLS: &[&str] = &["td", "th"];
const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];
const NEVER_DRAWN: &[&str] = &[
    "clipPath", "defs", "desc", "filter", "linearGradient", "marker", "mask", "metadata", "pattern", "radialGradient",
    "symbol",
];
const SET_BY_ATTRIBUTE: &[&str] = &[
    "color", "display", "fill", "fill-opacity", "font-size", "opacity", "stroke", "stroke-opacity", "stroke-width",
    "transform", "visibility",
];
const SIZED_BY_ATTRIBUTE: &[&str] = &["height", "width"];
const BOXED_BY_ATTRIBUTE: &[&str] = &["overflow", "height", "width"];
const SIZED_BY_STYLE: &[&str] = &["height", "max-height", "max-width", "width"];
const BOTH_WAYS: &[&str] = &["overflow-x", "overflow-y"];
const USUAL_DRAWING_WIDTH: f64 = 300.0;
const DEPENDS_ON_THE_READER: &[&str] = &["requiredextensions", "requiredfeatures", "systemlanguage"];
const NEVER_DRAWN_IN_MATH: &[&str] = &["annotation", "annotation-xml", "mphantom"];
const LINK_SCHEMES: &[&str] = &["http://", "https://", "mailto:", "tel:"];

pub(crate) fn is_invisible(ch: char) -> bool {
    is_hidden_format_char(ch)
        || matches!(ch, '\u{034F}' | '\u{180E}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E01EF}')
}

fn joins_letters(ch: char) -> bool {
    !ch.is_ascii() && !ch.is_whitespace() && !ch.is_control()
}

pub(super) fn without_hidden(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut before = ' ';
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        let is_kept = match ch {
            '\u{2028}' | '\u{2029}' => true,
            '\u{200C}' | '\u{200D}' => {
                joins_letters(before)
                    && chars
                        .peek()
                        .is_some_and(|next| joins_letters(*next) && !is_invisible(*next))
            }
            '\u{FE0F}' => !before.is_whitespace() && !before.is_control() && !is_invisible(before),
            _ => !is_invisible(ch),
        };
        if is_kept {
            out.push(ch);
            before = ch;
        }
    }
    out
}

pub fn clean(text: &str) -> String {
    let mut lines: Vec<String> = vec![String::new()];
    let visible = without_hidden(text);
    let mut chars = visible.chars().peekable();
    while let Some(ch) = chars.next() {
        let kept = match ch {
            '\r' => {
                chars.next_if_eq(&'\n');
                '\n'
            }
            '\u{2028}' | '\u{2029}' => '\n',
            '\n' | '\t' => ch,
            _ if ch.is_control() => continue,
            _ if ch.is_whitespace() => ' ',
            _ => ch,
        };
        match (kept, lines.last_mut()) {
            ('\n', _) | (_, None) => lines.push(String::new()),
            (_, Some(line)) => line.push(kept),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut blank = false;
    for line in lines.iter().map(|line| line.trim_end()) {
        if line.is_empty() {
            blank = true;
            continue;
        }
        if !out.is_empty() {
            out.push_str(if blank { "\n\n" } else { "\n" });
        }
        blank = false;
        out.push_str(line);
    }
    out.trim().to_string()
}

pub fn line(text: &str, max_chars: usize) -> String {
    let flat = clean(text).split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max_chars {
        return flat;
    }
    let mut cut: String = flat.chars().take(max_chars.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

const SHORTEST_NAME: usize = 20;
const LONGEST_ADDRESS: usize = 254;
const LONGEST_PERSON: usize = 100;

fn cut_in_the_middle(address: &str) -> String {
    let count = address.chars().count();
    if count <= LONGEST_ADDRESS {
        return address.to_string();
    }
    let half = LONGEST_ADDRESS / 2;
    let start: String = address.chars().take(half).collect();
    let end: String = address.chars().skip(count - half).collect();
    format!("{start}…{end}")
}

pub fn person(text: &str, max_chars: usize) -> String {
    let flat = line(text, usize::MAX);
    if flat.chars().count() <= max_chars {
        return flat;
    }
    if let Some((name, address)) = flat.strip_suffix('>').and_then(|rest| rest.rsplit_once('<')) {
        let address = cut_in_the_middle(address.trim());
        let room = max_chars.saturating_sub(address.chars().count() + 3).max(SHORTEST_NAME);
        return format!("{} <{address}>", line(name, room)).trim_start().to_string();
    }
    if flat.contains('@') && !flat.contains(' ') {
        return cut_in_the_middle(&flat);
    }
    line(&flat, max_chars)
}

pub fn people(list: &str, max_chars: usize) -> String {
    let flat = line(list, usize::MAX);
    if flat.chars().count() <= max_chars {
        return flat;
    }
    let everyone = split_address_list(&flat);
    let mut length = 0;
    let shown: Vec<String> = everyone
        .iter()
        .map(|one| person(one, LONGEST_PERSON))
        .enumerate()
        .take_while(|(index, one)| {
            length += one.chars().count() + 2;
            *index == 0 || length <= max_chars
        })
        .map(|(_, one)| one)
        .collect();
    match everyone.len() - shown.len() {
        0 => shown.join(", "),
        more => format!("{}, and {more} more", shown.join(", ")),
    }
}

pub const MOST_LISTED: usize = 32_000;

pub fn page(text: &str, start: usize, max_chars: usize) -> (String, Option<usize>) {
    let mut part = String::new();
    for (taken, ch) in text.chars().skip(start).enumerate() {
        if taken == max_chars || part.len() + ch.len_utf8() > max_chars * 2 {
            return (part, Some(start + taken));
        }
        part.push(ch);
    }
    (part, None)
}

pub fn fitting(parts: impl Iterator<Item = String>) -> Vec<String> {
    let mut length = 0;
    parts
        .enumerate()
        .take_while(|(index, part)| {
            length += part.len();
            *index == 0 || length <= MOST_LISTED
        })
        .map(|(_, part)| part)
        .collect()
}

fn numbered_character(text: &str) -> Option<(Option<u32>, usize)> {
    let written = text.strip_prefix("&#")?;
    let (digits, base) = match written.strip_prefix(['x', 'X']) {
        Some(digits) => (digits, 16),
        None => (written, 10),
    };
    let count = digits.find(|ch: char| !ch.is_digit(base)).unwrap_or(digits.len());
    if count == 0 {
        return None;
    }
    let number = u32::from_str_radix(&digits[..count], base).ok();
    let number = number.filter(|number| char::from_u32(*number).is_some());
    let end = text.len() - digits.len() + count;
    Some((number, end + usize::from(text[end..].starts_with(';'))))
}

pub(super) fn decode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some((ch, len)) = numbered_character(rest) {
            match ch {
                Some(number) => add_html_token(&mut out, format!("&#{number};").as_bytes(), false),
                None => out.push(char::REPLACEMENT_CHARACTER),
            }
            rest = &rest[len..];
            continue;
        }
        let taken = match entity_len(rest) {
            Some(len) => {
                add_html_token(&mut out, &rest.as_bytes()[..len], false);
                len
            }
            None => {
                out.push('&');
                1
            }
        };
        rest = &rest[taken..];
    }
    out.push_str(rest);
    out
}

fn add_attributes(tag: &str, known: &mut HashMap<String, String>) {
    scan_attributes(tag, |name, value| {
        known.entry(name.to_ascii_lowercase()).or_insert_with(|| decode(value));
    });
}

pub(super) fn after_escape(rest: &str) -> (Option<char>, &str) {
    let digits = rest.chars().take(6).take_while(char::is_ascii_hexdigit).count();
    if digits == 0 {
        let mut chars = rest.chars();
        return (chars.next(), chars.as_str());
    }
    let named = u32::from_str_radix(&rest[..digits], 16).ok().and_then(char::from_u32);
    let after = &rest[digits..];
    (named, after.strip_prefix(|ch: char| ch.is_ascii_whitespace()).unwrap_or(after))
}

pub(super) fn after_quoted(mut rest: &str, end: char) -> &str {
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        match ch {
            '\\' => rest = after_escape(rest).1,
            ch if ch == end => return rest,
            '\n' if end != ')' => return rest,
            _ => {}
        }
    }
    rest
}

fn style_parts(style: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut open: Vec<char> = Vec::new();
    let mut rest = style;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        if ch == ';' && open.is_empty() {
            parts.push(String::new());
            continue;
        }
        let Some(part) = parts.last_mut() else {
            break;
        };
        match ch {
            '/' if rest.starts_with('*') => {
                rest = rest[1..].split_once("*/").map_or("", |(_, after)| after);
            }
            '\\' => {
                let (named, after) = after_escape(rest);
                rest = after;
                let is_plain = |ch: &char| ch.is_alphanumeric() || *ch == '-';
                part.push(named.filter(is_plain).unwrap_or('_').to_ascii_lowercase());
            }
            '"' | '\'' => {
                rest = after_quoted(rest, ch);
                part.push_str("''");
            }
            '(' => {
                part.push(ch);
                let is_address = part.ends_with("url(") && !rest.trim_start().starts_with(['"', '\'']);
                if is_address {
                    rest = after_quoted(rest, ')');
                    part.push(')');
                } else {
                    open.push(')');
                }
            }
            '[' | '{' => {
                part.push(ch);
                open.push(if ch == '[' { ']' } else { '}' });
            }
            _ => {
                if open.last() == Some(&ch) {
                    open.pop();
                }
                part.push(ch.to_ascii_lowercase());
            }
        }
    }
    parts
}

#[derive(Clone, Copy, PartialEq)]
enum Meaning {
    Plain,
    Hides,
    Shows,
    Follows,
    Resets,
    Placed,
    Shifted,
    TakesTextShape,
    KeepsLines,
}

#[derive(Clone, Copy)]
pub(super) struct Declared {
    meaning: Meaning,
    important: bool,
    pub(super) valid: bool,
}

impl Declared {
    pub(super) fn is_important(&self) -> bool {
        self.important
    }
}

pub(super) type Declarations = HashMap<&'static str, Declared>;

const TOLD_APART: &[&str] = &[
    "-webkit-background-clip", "-webkit-text-fill-color", "-webkit-text-stroke", "background", "background-clip",
    "background-color", "background-image", "bottom", "clip", "clip-path", "color", "content-visibility", "display",
    "fill", "fill-opacity", "filter", "font-size", "height", "left", "line-height", "margin-bottom", "margin-left", "margin-right",
    "margin-top", "max-height", "max-width", "min-height", "min-width", "opacity", "overflow", "overflow-x", "overflow-y", "position", "right",
    "rotate", "scale", "stroke", "stroke-opacity", "stroke-width", "text-indent", "text-shadow", "top", "transform", "translate", "visibility", "white-space",
    "width", "zoom",
];

impl Meaning {
    fn of(name: &str, value: &str, valid: bool) -> Self {
        let hides = match name {
            "color" => return if valid { Self::of_color(value) } else { Self::Resets },
            "-webkit-text-fill-color" => return if valid { Self::of_fill(value) } else { Self::Follows },
            "fill" | "stroke" => return if valid { Self::of_paint(value) } else { Self::Follows },
            "fill-opacity" | "stroke-opacity" | "stroke-width" => {
                return match value {
                    _ if !valid => Self::Follows,
                    "inherit" | "unset" => Self::Follows,
                    size if name == "stroke-width" && pixels(size).is_some_and(|width| width <= 0.0) => Self::Hides,
                    amount if name != "stroke-width" && is_see_through(amount) => Self::Hides,
                    _ => Self::Shows,
                };
            }
            "height" | "width" if is_worked_out_later(value) => return Self::Resets,
            "background" | "background-clip" | "-webkit-background-clip" if words(value).contains(&"text") => {
                return Self::TakesTextShape;
            }
            "background" | "background-color" | "background-image" => return Self::shows_if(is_set(value)),
            "text-shadow" | "-webkit-text-stroke" => {
                return Self::shows_if(is_set(value) && !value.contains("transparent"));
            }
            "white-space" if matches!(value, "pre" | "pre-wrap" | "break-spaces") => return Self::KeepsLines,
            "position" => {
                return match value {
                    "absolute" | "fixed" => Self::Placed,
                    "relative" => Self::Shifted,
                    _ => Self::Plain,
                };
            }
            "visibility" if value == "visible" => return Self::Shows,
            "visibility" => matches!(value, "hidden" | "collapse"),
            "font-size" if !is_unreadable(value) => {
                let follows_parent = !valid
                    || matches!(value, "inherit" | "unset" | "smaller" | "larger")
                    || value.ends_with('%')
                    || is_em(value);
                return if follows_parent { Self::Follows } else { Self::Shows };
            }
            "font-size" => true,
            "height" | "max-height" | "width" | "max-width" => has_no_length(value),
            "min-height" if value.ends_with('%') => return Self::Plain,
            "min-height" | "min-width" => {
                return if pixels(value).is_some_and(|size| size > 1.0) { Self::Shows } else { Self::Plain };
            }
            "overflow" if value == "visible" => return Self::Shows,
            "line-height" => has_no_line(value),
            "overflow" | "overflow-x" | "overflow-y" => {
                ["auto", "clip", "hidden", "overlay", "scroll"].iter().any(|cut| value.contains(cut))
            }
            "text-indent" | "top" | "right" | "bottom" | "left" => is_far_off(value),
            "margin-top" | "margin-right" | "margin-bottom" | "margin-left" => is_far_margin(value),
            "clip" => is_clipped_away(value),
            "clip-path" => is_cut_away(value),
            "transform" => is_moved_away(value),
            "translate" => words(value).into_iter().take(2).any(is_far_off),
            "scale" => words(value).into_iter().take(2).any(is_squashed),
            "zoom" => is_squashed(value),
            "rotate" => is_turned_away(value),
            "display" => value == "none",
            "content-visibility" => value == "hidden",
            "opacity" => is_see_through(value),
            "filter" => functions(value)
                .into_iter()
                .any(|(name, amount)| name == "opacity" && is_see_through(amount.trim())),
            _ => false,
        };
        if hides { Self::Hides } else { Self::Plain }
    }

    fn of_color(value: &str) -> Self {
        match value {
            "inherit" | "unset" | "currentcolor" => Self::Follows,
            "" | "revert" | "revert-layer" => Self::Resets,
            color if is_clear(color) => Self::Hides,
            _ => Self::Shows,
        }
    }

    fn of_fill(value: &str) -> Self {
        match value {
            "" | "inherit" | "unset" | "revert" | "revert-layer" => Self::Follows,
            "initial" | "currentcolor" => Self::Resets,
            color if is_clear(color) => Self::Hides,
            _ => Self::Shows,
        }
    }

    fn of_paint(value: &str) -> Self {
        match value {
            "" | "inherit" | "unset" | "revert" | "revert-layer" => Self::Follows,
            "initial" => Self::Plain,
            "currentcolor" => Self::Resets,
            paint if paint == "none" || is_clear(paint) => Self::Hides,
            _ => Self::Shows,
        }
    }

    fn shows_if(shows: bool) -> Self {
        if shows { Self::Shows } else { Self::Plain }
    }
}

fn is_worked_out_later(size: &str) -> bool {
    BOX_SIZES.contains(&size) || matches!(size, "inherit" | "initial" | "unset" | "revert" | "revert-layer")
}

fn is_set(value: &str) -> bool {
    !matches!(value, "" | "none" | "transparent" | "initial" | "inherit" | "unset")
}

pub(super) fn declare(found: &mut Declarations, name: &'static str, new: Declared) {
    let replaces = found
        .get(name)
        .is_none_or(|before| new.valid && (new.important || !before.important || !before.valid));
    if replaces {
        found.insert(name, new);
    }
}

pub(super) fn declarations(style: &str) -> Declarations {
    let mut found = Declarations::new();
    let mut declare = |name: &str, value: &str, important: bool| {
        if let Some(name) = TOLD_APART.iter().find(|known| **known == name) {
            let valid = is_valid(name, value);
            declare(&mut found, name, Declared { meaning: Meaning::of(name, value, valid), important, valid });
        }
    };
    for declaration in style_parts(style) {
        let Some((name, value)) = declaration.split_once(':') else {
            continue;
        };
        let (value, important) = match value.split_once('!') {
            Some((value, flag)) if flag.trim() == "important" => (value.trim(), true),
            Some(_) => continue,
            None => (value.trim(), false),
        };
        match name.trim() {
            "font" => declare("font-size", size_in(value), important),
            "margin" if is_valid("margin", value) => {
                for (side, value) in MARGINS.iter().zip(on_each_side(&words(value))) {
                    declare(side, value, important);
                }
            }
            "inset" if is_valid("inset", value) => {
                for (side, value) in SIDES.iter().zip(on_each_side(&words(value))) {
                    declare(side, value, important);
                }
            }
            name => declare(usual_name(name), value, important),
        }
    }
    found
}

fn usual_name(name: &str) -> &str {
    match name {
        "inset-block-start" => "top",
        "inset-block-end" => "bottom",
        "inset-inline-start" => "left",
        "inset-inline-end" => "right",
        "margin-block-start" => "margin-top",
        "margin-block-end" => "margin-bottom",
        "margin-inline-start" => "margin-left",
        "margin-inline-end" => "margin-right",
        "block-size" => "height",
        "inline-size" => "width",
        "max-block-size" => "max-height",
        "max-inline-size" => "max-width",
        "min-block-size" => "min-height",
        "min-inline-size" => "min-width",
        name => name,
    }
}

fn words(value: &str) -> Vec<&str> {
    let mut depth = 0_usize;
    value
        .split(|ch: char| {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth == 0 && (ch == ',' || ch.is_whitespace())
        })
        .filter(|word| !word.is_empty())
        .collect()
}

fn on_each_side<'a>(values: &[&'a str]) -> [&'a str; 4] {
    let first = values.first().copied().unwrap_or_default();
    let right = values.get(1).copied().unwrap_or(first);
    let bottom = values.get(2).copied().unwrap_or(first);
    [first, right, bottom, values.get(3).copied().unwrap_or(right)]
}

fn functions(value: &str) -> Vec<(&str, &str)> {
    let mut found = Vec::new();
    let (mut depth, mut from, mut inside) = (0_usize, 0, 0);
    for (at, ch) in value.char_indices() {
        match ch {
            '(' => {
                depth += 1;
                if depth == 1 {
                    inside = at + 1;
                }
            }
            ')' if depth == 1 => {
                found.push((value[from..inside - 1].trim(), &value[inside..at]));
                (depth, from) = (0, at + 1);
            }
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    found
}

const WORKED_OUT: &[&str] = &["calc(", "min(", "max(", "clamp("];
const DEEPEST_SUM: usize = 8;

fn is_worked_out(value: &str) -> bool {
    WORKED_OUT.iter().any(|start| value.starts_with(start))
}

struct Sum<'a> {
    rest: &'a str,
    depth: usize,
}

impl<'a> Sum<'a> {
    fn takes(&mut self, start: &str) -> bool {
        match self.rest.trim_start().strip_prefix(start) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn total(&mut self) -> Option<(f64, &'a str)> {
        let mut total = self.product()?;
        loop {
            let sign = match () {
                _ if self.takes("+") => 1.0,
                _ if self.takes("-") => -1.0,
                _ => return Some(total),
            };
            let (number, unit) = self.product()?;
            total = added(total, (sign * number, unit))?;
        }
    }

    fn product(&mut self) -> Option<(f64, &'a str)> {
        let mut total = self.value()?;
        loop {
            if self.takes("*") {
                let (number, unit) = self.value()?;
                total = match (total.1, unit) {
                    (unit, "") | ("", unit) => (total.0 * number, unit),
                    _ => return None,
                };
            } else if self.takes("/") {
                match self.value()? {
                    (number, "") if number != 0.0 => total.0 /= number,
                    _ => return None,
                }
            } else {
                return Some(total);
            }
        }
    }

    fn value(&mut self) -> Option<(f64, &'a str)> {
        let opening = WORKED_OUT.iter().chain(&["("]).find(|start| self.takes(start));
        let Some(opening) = opening else {
            let (number, rest) = leading_number(self.rest.trim_start())?;
            let end = rest.find(|ch: char| !(ch.is_ascii_alphabetic() || ch == '%')).unwrap_or(rest.len());
            self.rest = &rest[end..];
            return Some((number, &rest[..end]));
        };
        self.depth += 1;
        if self.depth > DEEPEST_SUM {
            return None;
        }
        let mut values = vec![self.total()?];
        while self.takes(",") {
            values.push(self.total()?);
        }
        self.depth -= 1;
        if !self.takes(")") {
            return None;
        }
        match (*opening, &values[..]) {
            ("calc(" | "(", [value]) => Some(*value),
            ("min(", values) => values.iter().copied().reduce(|a, b| if in_pixels(b) < in_pixels(a) { b } else { a }),
            ("max(", values) => values.iter().copied().reduce(|a, b| if in_pixels(b) > in_pixels(a) { b } else { a }),
            ("clamp(", [least, value, most]) => {
                let capped = if in_pixels(*most) < in_pixels(*value) { most } else { value };
                Some(if in_pixels(*capped) < in_pixels(*least) { *least } else { *capped })
            }
            _ => None,
        }
    }
}

fn added<'a>(one: (f64, &'a str), other: (f64, &'a str)) -> Option<(f64, &'a str)> {
    match (one, other) {
        ((a, unit), (b, same)) if unit == same => Some((a + b, unit)),
        ((0.0, _), other) => Some(other),
        (one, (0.0, _)) => Some(one),
        ((_, "%" | ""), _) | (_, (_, "%" | "")) => None,
        (one, other) => Some((in_pixels(one) + in_pixels(other), "px")),
    }
}

fn is_length(value: &str) -> bool {
    is_worked_out(value)
        || ["var(", "env("].iter().any(|start| value.starts_with(start))
        || measure(value).is_some_and(|(number, unit)| match unit {
            "" => number == 0.0,
            unit => LENGTH_UNITS.contains(&unit),
        })
}

fn is_valid(name: &str, value: &str) -> bool {
    if matches!(value, "inherit" | "initial" | "unset" | "revert" | "revert-layer") || value.starts_with("var(") {
        return true;
    }
    let all_in = |known: &[&str]| !value.is_empty() && value.split_whitespace().all(|word| known.contains(&word));
    match name {
        "display" => all_in(DISPLAYS),
        "visibility" => all_in(&["visible", "hidden", "collapse"]),
        "position" => all_in(&["static", "relative", "absolute", "fixed", "sticky", "-webkit-sticky"]),
        "overflow" | "overflow-x" | "overflow-y" => all_in(&["visible", "hidden", "clip", "scroll", "auto", "overlay"]),
        "fill" | "stroke" => {
            value == "none" || is_color(value) || ["url(", "context-"].iter().any(|start| value.starts_with(start))
        }
        "stroke-width" => is_length(value),
        "opacity" | "fill-opacity" | "stroke-opacity" => {
            is_worked_out(value) || measure(value).is_some_and(|(_, unit)| matches!(unit, "" | "%"))
        }
        "font-size" => {
            FONT_SIZES.contains(&value) || is_length(value) && (is_worked_out(value) || measure(value).is_none_or(|(number, _)| number >= 0.0))
        }
        "width" | "height" | "max-width" | "max-height" | "min-width" | "min-height" => {
            BOX_SIZES.contains(&value) || is_length(value) && (is_worked_out(value) || measure(value).is_none_or(|(number, _)| number >= 0.0))
        }
        "left" | "right" | "top" | "bottom" => value == "auto" || is_length(value),
        "text-indent" => is_length(value),
        "margin" | "inset" => {
            value.contains('(')
                || (1..=4).contains(&words(value).len())
                    && words(value).into_iter().all(|side| side == "auto" || is_length(side))
        }
        "margin-left" | "margin-right" | "margin-top" | "margin-bottom" => value == "auto" || is_length(value),
        "clip" => value == "auto" || value.starts_with("rect("),
        "clip-path" => value == "none" || value.ends_with("-box") || !functions(value).is_empty(),
        "transform" => value == "none" || !functions(value).is_empty(),
        "color" | "-webkit-text-fill-color" => is_color(value),
        _ => true,
    }
}

fn size_in(font: &str) -> &str {
    let parts: Vec<&str> = font.split_whitespace().collect();
    let sizes = parts.iter().map(|part| part.split('/').next().unwrap_or_default());
    let is_size = |part: &str| FONT_SIZES.contains(&part) || is_length(part);
    match sizes.enumerate().find(|(_, part)| is_size(part)) {
        Some((at, size)) if at + 1 < parts.len() => size,
        Some(_) => "",
        None => font,
    }
}

pub(super) fn measure(value: &str) -> Option<(f64, &str)> {
    if is_worked_out(value) {
        let mut sum = Sum { rest: value, depth: 0 };
        return sum.value().filter(|_| sum.rest.trim().is_empty());
    }
    let (number, unit) = leading_number(value)?;
    Some((number, unit.trim()))
}

fn leading_number(value: &str) -> Option<(f64, &str)> {
    let digits_end = |from: usize, signs_and_dots: &[char]| {
        value[from..]
            .find(|c: char| !(c.is_ascii_digit() || signs_and_dots.contains(&c)))
            .map_or(value.len(), |at| from + at)
    };
    let mut end = digits_end(0, &['.', '+', '-']);
    if let Some(power) = value[end..].strip_prefix('e') {
        let sign = usize::from(power.starts_with(['+', '-']));
        if power[sign..].starts_with(|c: char| c.is_ascii_digit()) {
            end = digits_end(end + 1 + sign, &[]);
        }
    }
    let number = value[..end].parse().ok()?;
    Some((number, &value[end..]))
}

fn is_zero(value: &str) -> bool {
    measure(value).is_some_and(|(number, _)| number == 0.0)
}

fn is_unreadable(size: &str) -> bool {
    measure(size).is_some_and(|(number, unit)| {
        let smallest = match unit {
            "px" | "pt" => 2.0,
            "q" => 2.0,
            "mm" => 0.5,
            "cm" => 0.05,
            "in" => 0.02,
            "pc" => 0.15,
            "em" | "rem" | "ex" | "ch" | "vw" | "vh" => 0.1,
            "%" => 10.0,
            _ => 0.0,
        };
        number <= smallest
    })
}

fn is_see_through(opacity: &str) -> bool {
    measure(opacity).is_some_and(|(number, unit)| number <= if unit == "%" { 5.0 } else { 0.05 })
}

fn is_color(value: &str) -> bool {
    match value.strip_prefix('#') {
        Some(digits) => matches!(digits.len(), 3 | 4 | 6 | 8) && digits.chars().all(|ch| ch.is_ascii_hexdigit()),
        None => COLORS.contains(&value) || functions(value).first().is_some_and(|(name, _)| COLOR_WAYS.contains(name)),
    }
}

fn is_clear(color: &str) -> bool {
    if let Some(digits) = color.strip_prefix('#') {
        return match digits.len() {
            4 => digits.ends_with('0'),
            8 => digits.get(6..).and_then(|part| u8::from_str_radix(part, 16).ok()).is_some_and(|part| part <= 12),
            _ => false,
        };
    }
    let is_mixed = |name: &str| matches!(name, "color-mix" | "light-dark" | "var");
    color == "transparent"
        || functions(color).first().is_some_and(|(name, inside)| {
            let parts = words(inside);
            let last = parts.last().filter(|_| parts.len() == 4 && !inside.contains('/'));
            let strength = inside.rsplit_once('/').map(|(_, strength)| strength).or(last.copied());
            !is_mixed(name) && strength.is_some_and(|strength| is_see_through(strength.trim()))
        })
}

fn pixels(value: &str) -> Option<f64> {
    measure(value).map(in_pixels)
}

pub(super) fn in_pixels((number, unit): (f64, &str)) -> f64 {
    let each = match unit {
        "em" | "rem" | "pc" | "lh" | "rlh" | "ic" => 16.0,
        "ex" | "ch" | "cap" => 8.0,
        "in" => 96.0,
        "cm" => 37.8,
        "mm" => 3.78,
        "q" => 0.94,
        "pt" => 1.33,
        "" | "px" => 1.0,
        _ => 10.0,
    };
    number * each
}

fn is_far_off(value: &str) -> bool {
    pixels(value).is_some_and(|pixels| pixels <= FAR_OFF || pixels >= FAR_ALONG)
}

fn is_far_margin(value: &str) -> bool {
    is_far_off(value) && measure(value) != Some((-100.0, "%"))
}

fn has_no_length(value: &str) -> bool {
    pixels(value).is_some_and(|pixels| pixels <= 1.0)
}

fn has_no_line(height: &str) -> bool {
    match measure(height) {
        Some((number, "")) => has_no_length(&format!("{number}em")),
        _ => has_no_length(height),
    }
}

fn is_clipped_away(clip: &str) -> bool {
    functions(clip).first().is_some_and(|(name, inside)| {
        let sides: Vec<Option<f64>> = words(inside).into_iter().map(pixels).collect();
        let is_empty = |from: usize, to: usize| match (sides.get(from), sides.get(to)) {
            (Some(Some(from)), Some(Some(to))) => to - from <= 1.0,
            _ => false,
        };
        *name == "rect" && (is_empty(0, 2) || is_empty(3, 1))
    })
}

fn is_cut_away(clip_path: &str) -> bool {
    functions(clip_path).first().is_some_and(|(name, inside)| {
        let values = words(inside.split(" round ").next().unwrap_or_default());
        match *name {
            "inset" => {
                let share = |value: &str| match measure(value) {
                    Some((number, "%")) => number,
                    _ => 0.0,
                };
                let [top, right, bottom, left] = on_each_side(&values).map(share);
                top + bottom >= 100.0 || left + right >= 100.0
            }
            "circle" | "ellipse" => values.first().is_some_and(|radius| is_zero(radius)),
            "polygon" => values.iter().all(|value| is_zero(value)),
            _ => false,
        }
    })
}

fn is_squashed(value: &str) -> bool {
    measure(value).is_some_and(|(number, unit)| number.abs() <= if unit == "%" { 5.0 } else { 0.05 })
}

fn is_edge_on(angle: &str) -> bool {
    measure(angle).is_some_and(|(number, unit)| {
        let turned = match unit {
            "deg" => number.to_radians(),
            "grad" => (number * 0.9).to_radians(),
            "turn" => (number * 360.0).to_radians(),
            "rad" => number,
            _ => 0.0,
        };
        turned.cos().abs() < 0.05
    })
}

fn is_turned_away(rotate: &str) -> bool {
    let values = words(rotate);
    let leans = match values[..] {
        ["x" | "y", _] | [_, "x" | "y"] => true,
        [x, y, z, _] => !(is_zero(x) && is_zero(y)) && is_zero(z),
        _ => false,
    };
    leans && values.iter().any(|value| is_edge_on(value))
}

fn is_moved_away(transform: &str) -> bool {
    functions(transform).into_iter().any(|(name, inside)| {
        let values = words(inside);
        match name {
            "scale" | "scalex" | "scaley" | "scale3d" => values
                .iter()
                .take(2)
                .any(|value| is_squashed(value)),
            "translate" | "translatex" | "translatey" | "translate3d" => {
                values.iter().take(2).any(|value| is_far_off(value))
            }
            "rotatex" | "rotatey" => is_edge_on(inside.trim()),
            "rotate3d" => is_turned_away(inside),
            "matrix" | "matrix3d" => {
                let mut numbers: Vec<f64> = values.iter().filter_map(|value| value.parse().ok()).collect();
                if let [a, b, _, _, c, d, _, _, _, _, _, _, x, y, _, _] = numbers[..] {
                    numbers = vec![a, b, c, d, x, y];
                }
                matches!(numbers[..], [a, b, c, d, x, y]
                    if (a * d - b * c).abs() < 0.001 || x.min(y) <= FAR_OFF || x.max(y) >= FAR_ALONG)
            }
            _ => false,
        }
    })
}

const FAR_OFF: f64 = -900.0;
const FAR_ALONG: f64 = 5000.0;
const SIDES: [&str; 4] = ["top", "right", "bottom", "left"];
const MARGINS: [&str; 4] = ["margin-top", "margin-right", "margin-bottom", "margin-left"];
const LENGTH_UNITS: &[&str] = &[
    "%", "cap", "ch", "cm", "dvh", "dvw", "em", "ex", "ic", "in", "lh", "lvh", "lvw", "mm", "pc", "pt", "px", "q",
    "rem", "rlh", "svh", "svw", "vb", "vh", "vi", "vmax", "vmin", "vw",
];
const FONT_SIZES: &[&str] = &[
    "xx-small", "x-small", "small", "medium", "large", "x-large", "xx-large", "xxx-large", "smaller", "larger",
];
const BOX_SIZES: &[&str] = &[
    "auto", "none", "min-content", "max-content", "fit-content", "stretch", "-webkit-fill-available", "-moz-available",
];
const DISPLAYS: &[&str] = &[
    "none", "block", "inline", "inline-block", "flex", "inline-flex", "grid", "inline-grid", "flow", "flow-root",
    "contents", "list-item", "run-in", "ruby", "table", "inline-table", "table-caption", "table-cell", "table-column",
    "table-column-group", "table-footer-group", "table-header-group", "table-row", "table-row-group", "-webkit-box",
    "-webkit-inline-box", "-webkit-flex", "-webkit-inline-flex",
];
const COLOR_WAYS: &[&str] = &[
    "color", "color-mix", "hsl", "hsla", "hwb", "lab", "lch", "light-dark", "oklab", "oklch", "rgb", "rgba",
];
const COLORS: &[&str] = &[
    "aliceblue", "antiquewhite", "aqua", "aquamarine", "azure", "beige", "bisque", "black", "blanchedalmond",
    "blue", "blueviolet", "brown", "burlywood", "cadetblue", "chartreuse", "chocolate", "coral", "cornflowerblue",
    "cornsilk", "crimson", "cyan", "darkblue", "darkcyan", "darkgoldenrod", "darkgray", "darkgreen", "darkgrey",
    "darkkhaki", "darkmagenta", "darkolivegreen", "darkorange", "darkorchid", "darkred", "darksalmon",
    "darkseagreen", "darkslateblue", "darkslategray", "darkslategrey", "darkturquoise", "darkviolet", "deeppink",
    "deepskyblue", "dimgray", "dimgrey", "dodgerblue", "firebrick", "floralwhite", "forestgreen", "fuchsia",
    "gainsboro", "ghostwhite", "gold", "goldenrod", "gray", "green", "greenyellow", "grey", "honeydew", "hotpink",
    "indianred", "indigo", "ivory", "khaki", "lavender", "lavenderblush", "lawngreen", "lemonchiffon", "lightblue",
    "lightcoral", "lightcyan", "lightgoldenrodyellow", "lightgray", "lightgreen", "lightgrey", "lightpink",
    "lightsalmon", "lightseagreen", "lightskyblue", "lightslategray", "lightslategrey", "lightsteelblue",
    "lightyellow", "lime", "limegreen", "linen", "magenta", "maroon", "mediumaquamarine", "mediumblue",
    "mediumorchid", "mediumpurple", "mediumseagreen", "mediumslateblue", "mediumspringgreen", "mediumturquoise",
    "mediumvioletred", "midnightblue", "mintcream", "mistyrose", "moccasin", "navajowhite", "navy", "oldlace",
    "olive", "olivedrab", "orange", "orangered", "orchid", "palegoldenrod", "palegreen", "paleturquoise",
    "palevioletred", "papayawhip", "peachpuff", "peru", "pink", "plum", "powderblue", "purple", "rebeccapurple",
    "red", "rosybrown", "royalblue", "saddlebrown", "salmon", "sandybrown", "seagreen", "seashell", "sienna",
    "silver", "skyblue", "slateblue", "slategray", "slategrey", "snow", "springgreen", "steelblue", "tan", "teal",
    "thistle", "tomato", "turquoise", "violet", "wheat", "white", "whitesmoke", "yellow", "yellowgreen",
    "currentcolor", "transparent", "accentcolor", "accentcolortext", "activetext", "buttonborder", "buttonface",
    "buttontext", "canvas", "canvastext", "field", "fieldtext", "graytext", "highlight", "highlighttext",
    "linktext", "mark", "marktext", "selecteditem", "selecteditemtext", "visitedtext", "activeborder",
    "activecaption", "appworkspace", "background", "buttonhighlight", "buttonshadow", "captiontext",
    "inactiveborder", "inactivecaption", "inactivecaptiontext", "infobackground", "infotext", "menu", "menutext",
    "scrollbar", "threeddarkshadow", "threedface", "threedhighlight", "threedlightshadow", "threedshadow", "window",
    "windowframe", "windowtext",
];
const LABEL_ROOM: usize = 256;
const DEEPEST_QUOTE: usize = 4;

#[derive(Clone, Copy, Default, PartialEq)]
enum Drawing {
    #[default]
    Page,
    Shapes,
    Words,
    Nothing,
}

impl Drawing {
    fn inside(self, name: &str, attributes: &HashMap<String, String>, style: &Declarations) -> Self {
        let size = |side: &str| style.get(side).filter(|size| size.valid).map(|size| size.meaning);
        let has_size = SIZED_BY_ATTRIBUTE.iter().all(|side| size(side) == Some(Meaning::Plain));
        let is_flat = SIZED_BY_ATTRIBUTE.iter().any(|side| size(side) == Some(Meaning::Hides));
        let has_path = ["href", "xlink:href"].iter().any(|name| attributes.contains_key(*name));
        match (self, name) {
            (Self::Page | Self::Shapes, "svg") if !is_flat => Self::Shapes,
            (Self::Shapes, "a" | "g" | "switch") => Self::Shapes,
            (Self::Shapes, "text") => Self::Words,
            (Self::Shapes, "foreignObject") if has_size => Self::Page,
            (Self::Words, "a" | "tspan") => Self::Words,
            (Self::Words, "textPath") if has_path => Self::Words,
            _ => Self::Nothing,
        }
    }
}

fn drawn_length(value: &str) -> Option<f64> {
    let value = value.trim();
    let length = match value.strip_suffix('%') {
        Some(share) => share.parse::<f64>().ok()? / 100.0 * USUAL_DRAWING_WIDTH,
        None => value.strip_suffix("px").unwrap_or(value).parse().ok()?,
    };
    Some(length).filter(|length| length.is_finite())
}

fn viewed_size(view_box: &str) -> Option<(f64, f64)> {
    let numbers: Vec<f64> = view_box
        .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
        .filter(|number| !number.is_empty())
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    match numbers[..] {
        [_, _, width, height] if width > 0.0 && height > 0.0 => Some((width, height)),
        _ => None,
    }
}

fn scale_inside(around: Look, attributes: &HashMap<String, String>, style: &Declarations) -> f64 {
    let outer = around.scale.unwrap_or(1.0);
    let Some(view_box) = attributes.get("viewbox") else {
        return outer;
    };
    let is_nested = around.drawing == Drawing::Shapes;
    let is_unclear = SIZED_BY_STYLE.iter().any(|side| style.contains_key(side))
        || is_nested && SIZED_BY_ATTRIBUTE.iter().any(|side| attributes.get(*side).is_none_or(|size| size.contains('%')));
    let own = viewed_size(view_box).filter(|_| !is_unclear).and_then(|(width, height)| {
        let across = attributes.get("width").map_or(Some(USUAL_DRAWING_WIDTH), |wide| drawn_length(wide))? / width;
        let down = attributes.get("height").map_or(Some(across), |tall| Some(drawn_length(tall)? / height))?;
        Some(outer * across.min(down))
    });
    own.filter(|scale| scale.is_finite()).unwrap_or(outer.min(1.0))
}

#[derive(Clone, Copy, PartialEq)]
enum Paint {
    Nothing,
    TextColor,
    Set,
}

impl Paint {
    fn after(before: Option<Self>, meaning: Option<Meaning>) -> Option<Self> {
        match meaning {
            Some(Meaning::Hides) => Some(Self::Nothing),
            Some(Meaning::Resets) => Some(Self::TextColor),
            Some(Meaning::Shows) => Some(Self::Set),
            Some(Meaning::Plain) => None,
            _ => before,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Look {
    removed: bool,
    drawing: Drawing,
    scale: Option<f64>,
    fill: Option<Paint>,
    stroke: Option<Paint>,
    clear_shape: bool,
    clear_stroke: bool,
    thin_stroke: bool,
    invisible: bool,
    tiny: bool,
    preformatted: bool,
    clear: bool,
    clear_fill: Option<bool>,
    painted: bool,
}

impl Look {
    fn is_hidden(self) -> bool {
        self.removed || self.invisible || self.tiny || self.is_undrawn() || self.is_see_through()
    }

    fn is_link_hidden(self) -> bool {
        match self.drawing {
            Drawing::Shapes => self.removed || self.invisible,
            _ => self.is_hidden(),
        }
    }

    fn is_undrawn(self) -> bool {
        matches!(self.drawing, Drawing::Shapes | Drawing::Nothing)
    }

    fn is_see_through(self) -> bool {
        if self.drawing == Drawing::Words {
            let draws = |paint: Paint| paint == Paint::Set || paint == Paint::TextColor && !self.clear;
            let is_filled = !self.clear_shape && draws(self.fill.unwrap_or(Paint::Set));
            let is_outlined =
                !self.clear_stroke && !self.thin_stroke && draws(self.stroke.unwrap_or(Paint::Nothing));
            return !is_filled && !is_outlined;
        }
        !self.painted && self.clear_fill.unwrap_or(self.clear)
    }

    fn colored(mut self, name: &str, attributes: &HashMap<String, String>, style: &Declarations) -> Self {
        let meaning = |name: &str| style.get(name).map(|declared| declared.meaning);
        let has_own_color = matches!(name, "button" | "mark" | "select" | "textarea")
            || name == "a" && attributes.contains_key("href")
            || name == "font" && attributes.contains_key("color");
        self.clear = match meaning("color") {
            Some(Meaning::Hides) => true,
            Some(Meaning::Shows) => false,
            Some(Meaning::Follows) => self.clear,
            _ => self.clear && !has_own_color,
        };
        self.clear_fill = match meaning("-webkit-text-fill-color") {
            Some(Meaning::Hides) => Some(true),
            Some(Meaning::Shows) => Some(false),
            Some(Meaning::Resets) => None,
            _ => self.clear_fill,
        };
        let any = |names: &[&str], wanted: Meaning| names.iter().any(|name| meaning(name) == Some(wanted));
        let has_background = any(&["background"], Meaning::TakesTextShape)
            || any(&["background", "background-image", "background-color"], Meaning::Shows);
        let is_clipped_to_text =
            any(&["background-clip", "-webkit-background-clip", "background"], Meaning::TakesTextShape);
        self.painted |= is_clipped_to_text && has_background
            || any(&["text-shadow", "-webkit-text-stroke"], Meaning::Shows);
        self.fill = Paint::after(self.fill, meaning("fill"));
        self.stroke = Paint::after(self.stroke, meaning("stroke"));
        let hides = |name: &str, before: bool| match meaning(name) {
            Some(Meaning::Hides) => true,
            Some(Meaning::Shows) => false,
            _ => before,
        };
        self.clear_shape = hides("fill-opacity", self.clear_shape);
        self.clear_stroke = hides("stroke-opacity", self.clear_stroke);
        self.thin_stroke = hides("stroke-width", self.thin_stroke);
        self
    }

    fn drawn(mut self, name: &QualName, attributes: &HashMap<String, String>, style: &Declarations) -> Self {
        let local = &*name.local;
        if name.ns == ns!(svg) {
            self.removed |= NEVER_DRAWN.contains(&local);
            self.drawing = self.drawing.inside(local, attributes, style);
        } else if name.ns == ns!(mathml) {
            self.removed |= NEVER_DRAWN_IN_MATH.contains(&local);
        }
        self
    }

    fn inside(mut self, name: &str, attributes: &HashMap<String, String>, style: &Declarations) -> Self {
        self = self.colored(name, attributes, style);
        self.removed |= matches!(name, "audio" | "canvas" | "datalist" | "template" | "video")
            || name == "dialog" && !attributes.contains_key("open")
            || ["hidden", "popover"].iter().any(|name| attributes.contains_key(*name));
        self.preformatted |= name == "pre";
        if style.is_empty() {
            return self;
        }
        let meaning = |name: &str| style.get(name).map(|declared| declared.meaning);
        let hides = |names: &[&str]| names.iter().any(|name| meaning(name) == Some(Meaning::Hides));
        self.preformatted |= meaning("white-space") == Some(Meaning::KeepsLines);
        let grows_with_text = matches!(name, "table" | "td" | "th");
        let has_no_room = hides(&["line-height"])
            || hides(&["height", "max-height"]) && meaning("min-height") != Some(Meaning::Shows)
            || !grows_with_text && hides(&["width", "max-width"]) && meaning("min-width") != Some(Meaning::Shows);
        let is_cut_off = hides(&["overflow", "overflow-x", "overflow-y"]);
        let is_placed = meaning("position") == Some(Meaning::Placed);
        let is_shifted = is_placed || meaning("position") == Some(Meaning::Shifted);
        self.removed |= hides(&["display", "content-visibility", "opacity", "filter", "text-indent"])
            || hides(&["clip-path", "transform", "translate", "scale", "zoom", "rotate"])
            || hides(&MARGINS)
            || (is_shifted && hides(&SIDES))
            || (is_placed && hides(&["clip"]))
            || (has_no_room && is_cut_off);
        self.invisible = match meaning("visibility") {
            Some(Meaning::Hides) => true,
            Some(Meaning::Shows) => false,
            _ => self.invisible,
        };
        self.tiny = match meaning("font-size") {
            Some(Meaning::Hides) => true,
            Some(Meaning::Shows) => false,
            _ => self.tiny,
        };
        self
    }
}

fn is_em(size: &str) -> bool {
    size.ends_with("em") && !size.ends_with("rem")
}

struct Link {
    start: usize,
    url: String,
    tag: usize,
}

struct Element {
    name: String,
    look: Look,
    link: Option<Link>,
    steps: Vec<usize>,
    shows_one: bool,
    has_shown_one: bool,
}

#[derive(Default)]
struct Reader {
    out: String,
    breaks: usize,
    space: bool,
    bullet: bool,
    open: Vec<Element>,
    quotes: usize,
    paragraphs: usize,
    templates: usize,
    is_cut_short: bool,
    linked: HashSet<usize>,
    unwritten: HashMap<usize, (usize, String)>,
    copies: HashMap<usize, usize>,
    hides_text: bool,
    styles: Styles,
    sheets: Vec<String>,
}

enum Step {
    Enter(usize),
    Leave,
}

impl Reader {
    fn style_of(
        &mut self,
        element: &QualName,
        name: &str,
        attributes: &HashMap<String, String>,
    ) -> (Declarations, Vec<usize>, Option<f64>) {
        let mut scale = self.look().scale;
        let parent = self.open.last().filter(|parent| parent.name != "html" || name == "body");
        let (mut style, steps) = self.styles.on(name, attributes, parent.map(|parent| parent.steps.as_slice()));
        for (name, declared) in attributes.get("style").map(|own| declarations(own)).unwrap_or_default() {
            declare(&mut style, name, declared);
        }
        if element.ns == ns!(svg) {
            let sizes = if matches!(name, "svg" | "foreignobject") { BOXED_BY_ATTRIBUTE } else { &[] };
            if name == "svg" {
                scale = Some(scale_inside(self.look(), attributes, &style));
            }
            let enlarged = scale.unwrap_or(1.0).max(1.0);
            let may_be_open = name == "foreignobject";
            for name in SET_BY_ATTRIBUTE.iter().chain(sizes) {
                let Some(value) = attributes.get(*name).filter(|_| style.get(name).is_none_or(|set| !set.valid)) else {
                    continue;
                };
                let mut value = value.trim().to_ascii_lowercase();
                if matches!(*name, "font-size" | "height" | "stroke-width" | "width") {
                    if let Ok(number) = value.parse::<f64>() {
                        let scale = if *name == "font-size" { enlarged } else { 1.0 };
                        let scaled = Some(number * scale).filter(|size| size.is_finite()).unwrap_or(number);
                        value = format!("{scaled}px");
                    }
                }
                if is_valid(name, &value) {
                    let is_open = may_be_open
                        && style.get("overflow").is_some_and(|set| set.meaning == Meaning::Shows)
                        && !BOTH_WAYS.iter().any(|way| style.get(way).is_some_and(|set| set.meaning == Meaning::Hides));
                    let has_length = is_open && pixels(&value).is_some_and(|size| size > 0.0);
                    let meaning = match Meaning::of(name, &value, true) {
                        Meaning::Hides if has_length && SIZED_BY_ATTRIBUTE.contains(name) => Meaning::Plain,
                        meaning => meaning,
                    };
                    style.insert(name, Declared { meaning, important: false, valid: true });
                }
            }
        }
        (style, steps, scale)
    }

    fn is_passed_over(&mut self, attributes: &HashMap<String, String>) -> bool {
        let Some(parent) = self.open.last_mut().filter(|parent| parent.shows_one) else {
            return false;
        };
        let is_passed_over = parent.has_shown_one;
        let may_be_skipped = parent.name == "switch"
            && DEPENDS_ON_THE_READER.iter().any(|name| attributes.contains_key(*name));
        parent.has_shown_one |= !may_be_skipped;
        is_passed_over
    }

    fn write_missing_links(&mut self) {
        let mut missing: Vec<(usize, String)> = self.unwritten.drain().map(|(_, link)| link).collect();
        if missing.is_empty() {
            return;
        }
        missing.sort();
        let mut whole = String::with_capacity(self.out.len());
        let mut done = 0;
        for (at, url) in missing {
            whole.push_str(&self.out[done..at]);
            done = at;
            if whole.chars().next_back().is_some_and(|ch| !ch.is_whitespace()) {
                whole.push(' ');
            }
            whole.push_str(&format!("({url})"));
            if self.out[at..].starts_with(|ch: char| !ch.is_whitespace()) {
                whole.push(' ');
            }
        }
        whole.push_str(&self.out[done..]);
        self.out = whole;
    }

    fn look(&self) -> Look {
        self.open
            .last()
            .map(|element| element.look)
            .unwrap_or_default()
    }

    fn gap(&mut self, breaks: usize) {
        if !self.look().removed {
            self.breaks = self.breaks.max(breaks);
        }
    }

    fn quote(&mut self) {
        self.out.extend(std::iter::repeat_n("> ", self.quotes.min(DEEPEST_QUOTE)));
    }

    fn flush(&mut self) {
        if self.out.is_empty() {
            self.quote();
        } else if self.breaks > 0 {
            for _ in 0..self.breaks.min(2) {
                self.out.push('\n');
                self.quote();
            }
        } else if self.space {
            self.out.push(' ');
        }
        self.breaks = 0;
        self.space = false;
        if std::mem::take(&mut self.bullet) {
            self.out.push_str("- ");
        }
    }

    fn text(&mut self, text: &str) {
        let look = self.look();
        if look.is_hidden() {
            self.hides_text = self.hides_text
                || text.chars().any(|ch| !ch.is_whitespace() && !is_invisible(ch));
            return;
        }
        for ch in text.chars() {
            if look.preformatted && ch == '\n' {
                self.breaks += 1;
            } else if ch.is_whitespace() && !look.preformatted {
                self.space = true;
            } else if !is_invisible(ch) || matches!(ch, '\u{200C}' | '\u{200D}' | '\u{FE0F}') {
                self.flush();
                self.out.push(ch);
            }
        }
    }

    fn count(&mut self, name: &str) -> Option<&mut usize> {
        match name {
            "blockquote" => Some(&mut self.quotes),
            "p" => Some(&mut self.paragraphs),
            "template" => Some(&mut self.templates),
            _ => None,
        }
    }

    fn leave(&mut self) {
        let Some(element) = self.open.pop() else {
            return;
        };
        self.styles.leave(&element.steps);
        if let Some(count) = self.count(&element.name) {
            *count -= 1;
        }
        if let Some(link) = &element.link {
            if element.look.drawing == Drawing::Shapes && self.out[link.start..].trim().is_empty() {
                self.linked.remove(&link.tag);
            } else {
                self.finish_link(link);
            }
        }
        self.gap(breaks_around(&element.name));
        if CELLS.contains(&element.name.as_str()) {
            self.space = true;
        }
    }

    fn finish_link(&mut self, link: &Link) {
        let url = link.url.as_str();
        let written = &self.out[link.start..];
        let is_longer = written.len() > url.len() + LABEL_ROOM;
        let label = match is_longer {
            true => "",
            false => written.trim_start_matches(['>', ' ', '\n']).trim_end(),
        };
        let bare = url
            .strip_prefix("mailto:")
            .or_else(|| url.strip_prefix("tel:"))
            .unwrap_or(url);
        if label == url || label == bare {
            return;
        }
        let has_more = self.copies.get(&link.tag).is_some_and(|left| *left > 0);
        if !is_longer && label.is_empty() && has_more {
            self.linked.remove(&link.tag);
            self.unwritten.insert(link.tag, (self.out.len(), link.url.clone()));
            return;
        }
        if is_longer || !label.is_empty() {
            self.breaks = 0;
            self.space = true;
        }
        self.flush();
        self.out.push('(');
        self.out.push_str(url);
        self.out.push(')');
    }

    fn enter(&mut self, page: &Page, node: &Node, element: &QualName, tags: &[usize]) -> bool {
        let name = str::to_ascii_lowercase(&element.local);
        let is_html = element.ns == ns!(html);
        let is_math = element.ns == ns!(mathml);
        let is_table_in_paragraph = name == "table" && self.paragraphs > 0;
        self.gap(if is_table_in_paragraph { 2 } else { breaks_around(&name) });
        if name == "br" && !self.look().is_hidden() {
            self.breaks += 1;
        }
        let mut attributes = HashMap::new();
        for tag in tags {
            add_attributes(page.tags[*tag], &mut attributes);
        }
        let is_passed_over = self.is_passed_over(&attributes);
        if is_html && VOID.contains(&name.as_str()) || !is_math && matches!(name.as_str(), "script" | "title") {
            return false;
        }
        if matches!(name.as_str(), "iframe" | "noembed" | "noframes") {
            self.hides_text |= !page.text_of(node).trim().is_empty();
            return false;
        }
        if name == "style" && !is_math {
            if self.templates == 0 && is_read(&attributes) {
                self.sheets.push(page.text_of(node));
            }
            return false;
        }
        let around = self.look();
        let (style, steps, scale) = self.style_of(element, &name, &attributes);
        let mut look = around.drawn(element, &attributes, &style).inside(&name, &attributes, &style);
        look.removed |= is_passed_over;
        look.scale = scale;
        if name == "li" && !look.is_hidden() {
            self.bullet = true;
        }
        let tag = tags.first().copied().filter(|_| name == "a");
        if let Some(left) = tag.and_then(|tag| self.copies.get_mut(&tag)) {
            *left -= 1;
        }
        let link = attributes
            .get("href")
            .or_else(|| attributes.get("xlink:href").filter(|_| element.ns == ns!(svg)))
            .filter(|_| name == "a" && !look.is_link_hidden())
            .and_then(|href| safe_link(href))
            .zip(tag.filter(|tag| self.linked.insert(*tag)))
            .map(|(url, tag)| Link { start: self.out.len(), url, tag });
        if let Some(link) = &link {
            self.unwritten.remove(&link.tag);
        }
        if let Some(count) = self.count(&name) {
            *count += 1;
        }
        self.styles.enter(&steps);
        let shows_one = element.ns == ns!(svg) && name == "switch"
            || is_math && matches!(name.as_str(), "maction" | "semantics");
        self.open.push(Element { name, look, link, steps, shows_one, has_shown_one: false });
        true
    }

    fn walk(&mut self, page: &Page) {
        for node in &page.nodes {
            if let Kind::Element { name, tags } = &node.kind {
                if let Some(tag) = tags.first().filter(|_| &*name.local == "a") {
                    *self.copies.entry(*tag).or_default() += 1;
                }
            }
        }
        let mut steps: Vec<Step> = page.top().iter().rev().map(|at| Step::Enter(*at)).collect();
        while let Some(step) = steps.pop() {
            let node = match step {
                Step::Enter(at) => &page.nodes[at],
                Step::Leave => {
                    self.leave();
                    continue;
                }
            };
            match &node.kind {
                Kind::Text(text) => self.text(text),
                Kind::Element { name, tags } => {
                    if self.enter(page, node, name, tags) {
                        steps.push(Step::Leave);
                        steps.extend(node.children.iter().rev().map(|at| Step::Enter(*at)));
                    }
                }
            }
        }
        self.write_missing_links();
    }
}

fn is_read(attributes: &HashMap<String, String>) -> bool {
    let kind = attributes.get("type").map(|kind| kind.trim().to_ascii_lowercase()).unwrap_or_default();
    matches!(kind.as_str(), "" | "text/css")
        && attributes.get("media").is_none_or(|media| styles::is_for_screens(media))
}

fn breaks_around(name: &str) -> usize {
    if PARAGRAPHS.contains(&name) {
        2
    } else {
        usize::from(LINES.contains(&name))
    }
}

fn safe_link(href: &str) -> Option<String> {
    let url: String = href
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control() && !is_invisible(*c))
        .collect();
    let lower = url.get(..8).unwrap_or(&url).to_ascii_lowercase();
    LINK_SCHEMES
        .iter()
        .any(|scheme| lower.starts_with(scheme))
        .then_some(url)
}

#[derive(Default)]
pub(super) struct Seen {
    pub(super) text: String,
    pub(super) hides_text: bool,
    pub(super) unchecked: bool,
}

impl Seen {
    pub(super) fn plain(text: String) -> Self {
        Self { text, ..Self::default() }
    }

    pub(super) fn of_html(html: &str) -> Self {
        let reader = read(html);
        Self {
            text: clean(&reader.out),
            hides_text: reader.hides_text,
            unchecked: reader.is_cut_short || reader.styles.is_too_complex(),
        }
    }
}

pub fn from_html(html: &str) -> String {
    clean(&read(html).out)
}

#[cfg(test)]
pub fn hides_text(html: &str) -> bool {
    read(html).hides_text
}

fn read(html: &str) -> Reader {
    let page = Page::of(html);
    let reader = read_with(&page, Styles::default());
    let styles = Styles::of(&reader.sheets);
    if styles.is_empty() {
        return reader;
    }
    read_with(&page, styles)
}

fn read_with(page: &Page, styles: Styles) -> Reader {
    let mut reader = Reader {
        styles,
        hides_text: page.is_cut_short,
        is_cut_short: page.is_cut_short,
        ..Reader::default()
    };
    reader.walk(page);
    reader
}
