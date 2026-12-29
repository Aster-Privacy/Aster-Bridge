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
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use html5ever::{ns, QualName};
use mail_parser::decoders::html::add_html_token;

use super::colors::{blends, is_faint, Shade, BLACK, WHITE};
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
const PLACED_BY_ATTRIBUTE: &[&str] = &["x", "y", "dx", "dy"];
const THINNEST_OUTLINE: f64 = 1.0;
const GROWS_WHEN_SCROLLED: &[&str] = &["table", "tbody", "td", "tfoot", "th", "thead", "tr"];
const NUMBERED_FONT_SIZES: [&str; 7] = ["10px", "13px", "16px", "18px", "24px", "32px", "48px"];
const DEPENDS_ON_THE_READER: &[&str] = &["requiredextensions", "requiredfeatures", "systemlanguage"];
const NEVER_DRAWN_IN_MATH: &[&str] = &["annotation", "annotation-xml", "mphantom"];
const LINK_SCHEMES: &[&str] = &["http://", "https://", "mailto:", "tel:"];

pub(crate) fn is_invisible(ch: char) -> bool {
    is_hidden_format_char(ch)
        || matches!(
            ch,
            '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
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

fn is_name_letter(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || !ch.is_ascii() || matches!(ch, '-' | '_')
}

fn as_name_letter(ch: char) -> char {
    match is_name_letter(ch) {
        true => ch,
        false => char::from_u32(FIRST_PRIVATE_LETTER + u32::from(ch)).unwrap_or('_'),
    }
}

fn style_parts(style: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut word = None;
    let mut open: Vec<char> = Vec::new();
    let mut rest = style;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        if !is_name_letter(ch) && ch != '\\' {
            word = None;
        }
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
                let is_own = part[*word.get_or_insert(part.len())..].starts_with("--");
                part.push(match is_own {
                    true => as_name_letter(named.unwrap_or('_')),
                    false => named.filter(is_plain).unwrap_or('_').to_ascii_lowercase(),
                });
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
            _ if is_name_letter(ch) => {
                let is_own = part[*word.get_or_insert(part.len())..].starts_with("--");
                part.push(if is_own { ch } else { ch.to_ascii_lowercase() });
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
    Scrolls,
    Boxed,
    Tabular,
    Shifted,
    TakesTextShape,
    KeepsLines,
}

#[derive(Clone)]
pub(super) struct Declared {
    value: Rc<str>,
    meaning: Meaning,
    important: bool,
    pub(super) valid: bool,
    source: Option<&'static str>,
}

impl Declared {
    pub(super) fn can_hide(&self) -> bool {
        matches!(self.meaning, Meaning::Hides | Meaning::Placed | Meaning::Shifted | Meaning::TakesTextShape)
    }

    pub(super) fn is_important(&self) -> bool {
        self.important
    }
}

pub(super) type Declarations = HashMap<Cow<'static, str>, Declared>;

const TOLD_APART: &[&str] = &[
    "-webkit-background-clip", "-webkit-text-fill-color", "-webkit-text-stroke", "background", "background-clip",
    "background-color", "background-image", "bottom", "clip", "clip-path", "color", "content-visibility", "display",
    "fill", "fill-opacity", "filter", "font-size", "height", "left", "line-height", "margin-bottom", "margin-left", "margin-right",
    "margin-top", "mask-image", "max-height", "max-width", "opacity", "overflow", "overflow-x", "overflow-y", "position", "right",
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
                    "inherit" | "revert" | "revert-layer" | "unset" => Self::Follows,
                    "initial" => Self::Shows,
                    size if name == "stroke-width" && is_thin_outline(size) => Self::Hides,
                    amount if name != "stroke-width" && is_see_through(amount) => Self::Hides,
                    _ => Self::Shows,
                };
            }
            "height" | "width" if is_worked_out_later(value) => return Self::Resets,
            "background-clip" | "-webkit-background-clip" if words(value).contains(&"text") => return Self::TakesTextShape,
            "background" if words(value).contains(&"text") && has_paint(value) => return Self::TakesTextShape,
            "background" | "background-color" | "background-image" => return Self::shows_if(has_paint(value)),
            "text-shadow" | "-webkit-text-stroke" => {
                return match value {
                    _ if !valid => Self::Follows,
                    "inherit" | "revert" | "revert-layer" | "unset" => Self::Follows,
                    shadow if name == "text-shadow" => Self::shows_if(layers(shadow).into_iter().any(has_shadow)),
                    outline => Self::shows_if(has_outline(outline)),
                };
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
            "line-height" => has_no_line(value),
            "overflow" | "overflow-x" | "overflow-y" if ["clip", "hidden"].iter().any(|cut| value.contains(cut)) => true,
            "overflow" | "overflow-x" | "overflow-y" => {
                let scrolls = ["auto", "overlay", "scroll"].iter().any(|way| value.contains(way));
                return if scrolls { Self::Scrolls } else { Self::Plain };
            }
            "text-indent" | "top" | "right" | "bottom" | "left" => is_far_off(value),
            "margin-top" | "margin-right" | "margin-bottom" | "margin-left" => is_far_margin(value),
            "clip" => is_clipped_away(value),
            "clip-path" => is_cut_away(value),
            "mask-image" => is_behind_clear_mask(value),
            "transform" => is_moved_away(value),
            "translate" => words(value).into_iter().take(2).any(is_far_off),
            "scale" => words(value).into_iter().take(2).any(is_squashed),
            "zoom" => is_squashed(value),
            "rotate" => is_turned_away(value),
            "display" if matches!(value, "none" | "table-column" | "table-column-group") => true,
            "display" if value.contains("table") => return Self::Tabular,
            "display" if matches!(value, "inline" | "contents") || KEYWORDS.contains(&value) => false,
            "display" => return Self::Boxed,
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

fn is_painted(color: &str) -> bool {
    color != "currentcolor" && is_color(color) && !is_clear(color)
}

fn has_paint(background: &str) -> bool {
    words(background).into_iter().any(|word| match functions(word).first() {
        Some((name, inside)) if name.ends_with("gradient") => {
            let mut colors = words(inside).into_iter().filter(|part| is_color(part)).peekable();
            colors.peek().is_none() || colors.any(is_painted)
        }
        Some((name, _)) if matches!(*name, "url" | "image-set" | "-webkit-image-set" | "cross-fade") => true,
        _ => is_painted(word),
    })
}

fn layers(value: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = Some(value);
    while let Some(value) = rest {
        let end = styles::end_of(value, &[',']);
        found.push(value[..end].trim());
        rest = value.get(end + 1..);
    }
    found
}

fn is_shadow(layer: &str) -> bool {
    let (colors, places): (Vec<&str>, Vec<&str>) = words(layer).into_iter().partition(|word| is_color(word));
    colors.len() <= 1 && (2..=3).contains(&places.len()) && places.into_iter().all(is_length)
}

fn has_shadow(layer: &str) -> bool {
    let words = words(layer);
    let is_beside = words.iter().filter(|word| is_length(word)).take(2).any(|place| is_far_off(place));
    !is_beside && words.into_iter().any(is_painted)
}

fn is_outline(value: &str) -> bool {
    let (colors, widths): (Vec<&str>, Vec<&str>) = words(value).into_iter().partition(|word| is_color(word));
    let is_width = |width: &str| matches!(width, "thin" | "medium" | "thick") || is_length(width) && is_not_negative(width);
    !value.is_empty() && colors.len() <= 1 && widths.len() <= 1 && widths.into_iter().all(is_width)
}

fn has_outline(value: &str) -> bool {
    let words = words(value);
    let is_wide = |word: &&str| matches!(*word, "thin" | "medium" | "thick") || is_length(word) && !is_zero(word);
    words.iter().any(is_wide) && words.iter().any(|word| is_painted(word))
}

pub(super) fn declare(found: &mut Declarations, name: Cow<'static, str>, new: Declared) {
    let replaces = found
        .get(&name)
        .is_none_or(|before| new.valid && (new.important || !before.important || !before.valid));
    if replaces {
        found.insert(name, new);
    }
}

pub(super) fn declarations(style: &str) -> Declarations {
    let mut found = Declarations::new();
    for declaration in style_parts(style) {
        let Some((name, value)) = declaration.split_once(':') else {
            continue;
        };
        let (value, important) = match value.split_once('!') {
            Some((value, flag)) if flag.trim() == "important" => (value.trim(), true),
            Some(_) => continue,
            None => (value.trim(), false),
        };
        declare_all(&mut found, name.trim(), value, important);
    }
    found
}

fn has_unread_sum(value: &str) -> bool {
    let is_called = |start: &str| value.match_indices(start).any(|(at, _)| !value[..at].ends_with(is_name_letter));
    let (mut depth, mut deepest) = (0_usize, 0_usize);
    for letter in value.chars() {
        match letter {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        deepest = deepest.max(depth);
    }
    deepest > DEEPEST_SUM || NOT_WORKED_OUT.iter().any(|start| is_called(start))
}

fn note_unsettled_color(style: &mut Declarations, name: &str) {
    let marker = match name {
        "color" | "-webkit-text-fill-color" => UNSETTLED_INK,
        "background" | "background-color" | "background-image" => UNSETTLED_GROUND,
        _ => return,
    };
    let noted = Declared { value: "".into(), meaning: Meaning::Plain, important: false, valid: true, source: None };
    style.insert(Cow::Borrowed(marker), noted);
}

fn declare_all(found: &mut Declarations, name: &str, value: &str, important: bool) {
    if name.starts_with("--") {
        let kept = Declared { value: value.into(), meaning: Meaning::Plain, important, valid: true, source: None };
        return declare(found, Cow::Owned(name.to_string()), kept);
    }
    if name_used_in(value).is_some() {
        return declare_later(found, name, value, important);
    }
    let usual = usual_name(name);
    let matters = matches!(name, "font" | "margin" | "inset") || both_sides(name).is_some() || TOLD_APART.contains(&usual);
    if matters && (has_unread_sum(value) || is_unsettled(usual, value)) {
        note_unread(found);
    }
    let mut declare = |name: &str, value: &str| {
        if let Some(name) = TOLD_APART.iter().copied().find(|known| *known == name) {
            let valid = is_valid(name, value);
            let meaning = Meaning::of(name, value, valid);
            let value = if valid { shortened(name, value) } else { value.into() };
            declare(found, Cow::Borrowed(name), Declared { value, meaning, important, valid, source: None });
        }
    };
    if let Some((whole, [first, last])) = both_sides(name) {
        if is_valid(whole, value) {
            let values = words(value);
            declare(first, values.first().copied().unwrap_or_default());
            declare(last, values.last().copied().unwrap_or_default());
        }
        return;
    }
    match name {
        name if is_known_by_some(name) => {
            if matches!(Meaning::of(usual, value, is_valid(usual, value)), Meaning::Hides) {
                declare(usual, value);
            }
        }
        "-webkit-text-stroke-width" if is_length(value) && is_zero(value) => declare("-webkit-text-stroke", value),
        "-webkit-text-stroke-color" if is_color(value) && is_clear(value) => declare("-webkit-text-stroke", value),
        "font" => declare("font-size", size_in(value)),
        "margin" if is_valid("margin", value) => {
            for (side, value) in MARGINS.iter().zip(on_each_side(&words(value))) {
                declare(side, value);
            }
        }
        "inset" if is_valid("inset", value) => {
            for (side, value) in SIDES.iter().zip(on_each_side(&words(value))) {
                declare(side, value);
            }
        }
        _ => declare(usual, value),
    }
}

fn note_unread(found: &mut Declarations) {
    let noted = Declared { value: "".into(), meaning: Meaning::Plain, important: false, valid: true, source: None };
    declare(found, Cow::Borrowed(UNREAD_SUM), noted);
}

fn is_known_by_some(name: &str) -> bool {
    matches!(name, "-moz-transform" | "-webkit-clip-path" | "-webkit-opacity")
}

fn both_sides(name: &str) -> Option<(&'static str, [&'static str; 2])> {
    Some(match name {
        "inset-block" => ("inset-block", ["top", "bottom"]),
        "inset-inline" => ("inset-inline", ["left", "right"]),
        "margin-block" => ("margin-block", ["margin-top", "margin-bottom"]),
        "margin-inline" => ("margin-inline", ["margin-left", "margin-right"]),
        _ => return None,
    })
}

fn is_unsettled(name: &str, value: &str) -> bool {
    match name {
        "clip-path" => {
            let is_unread = functions(value).first().is_some_and(|(shape, _)| {
                matches!(shape.split_whitespace().last(), Some("path" | "shape" | "url"))
            });
            is_unread || is_cut_away_at(value, NARROWEST_BOX) != is_cut_away_at(value, WIDEST_PAGE)
        }
        "font" | "font-size" => {
            let is_lines = |unit: &str| {
                value.match_indices(unit).any(|(at, _)| value[..at].ends_with(|ch: char| ch.is_ascii_digit() || ch == '.'))
            };
            let size = if name == "font" { size_in(value) } else { value };
            size.len() > LONGEST_SIZE || is_lines("lh") || is_lines("rlh")
        }
        _ => false,
    }
}

fn declare_later(found: &mut Declarations, name: &str, value: &str, important: bool) {
    if is_known_by_some(name) || matches!(name, "-webkit-text-stroke-color" | "-webkit-text-stroke-width") {
        return note_unread(found);
    }
    let usual = TOLD_APART.iter().copied().find(|known| *known == usual_name(name));
    let sides = both_sides(name);
    let (source, names): (&'static str, Vec<&'static str>) = match (name, usual) {
        ("font", _) => ("font", vec!["font-size"]),
        ("margin", _) => ("margin", MARGINS.to_vec()),
        ("inset", _) => ("inset", SIDES.to_vec()),
        (_, Some(usual)) => (usual, vec![usual]),
        _ => match sides {
            Some((whole, sides)) => (whole, sides.to_vec()),
            None => return,
        },
    };
    let value: Rc<str> = value.into();
    for name in names {
        let waiting =
            Declared { value: Rc::clone(&value), meaning: Meaning::Plain, important, valid: true, source: Some(source) };
        declare(found, Cow::Borrowed(name), waiting);
    }
}

fn name_used_in(value: &str) -> Option<usize> {
    value.match_indices("var(").map(|(at, _)| at).find(|at| !value[..*at].ends_with(is_name_letter))
}

type Names = Rc<HashMap<Rc<str>, Rc<str>>>;

struct Filling<'a> {
    around: &'a Names,
    own: &'a Declarations,
    known: HashMap<String, Option<Rc<str>>>,
    open: Vec<String>,
    looped: HashSet<String>,
    depth: usize,
    written: usize,
    seen: usize,
    is_cut_short: bool,
}

impl<'a> Filling<'a> {
    fn new(around: &'a Names, own: &'a Declarations) -> Self {
        Self {
            around,
            own,
            known: HashMap::new(),
            open: Vec::new(),
            looped: HashSet::new(),
            depth: 0,
            written: 0,
            seen: 0,
            is_cut_short: false,
        }
    }

    fn value_of(&mut self, name: &str) -> Option<Rc<str>> {
        if let Some(known) = self.known.get(name) {
            return known.clone();
        }
        let own = self.own;
        let Some(own) = own.get(name) else {
            return self.around.get(name).cloned();
        };
        if let Some(at) = self.open.iter().position(|open| open == name) {
            self.looped.extend(self.open[at..].iter().cloned());
            return None;
        }
        let found = match &*own.value {
            "initial" => None,
            "inherit" | "unset" | "revert" | "revert-layer" => self.around.get(name).cloned(),
            value => {
                self.open.push(name.to_string());
                let filled = self.fill(value);
                self.open.pop();
                filled.map(Rc::from)
            }
        };
        let found = found.filter(|_| !self.looped.contains(name));
        self.known.insert(name.to_string(), found.clone());
        found
    }

    fn fill(&mut self, value: &str) -> Option<String> {
        self.seen += value.len().min(LONGEST_VALUE);
        if self.depth == DEEPEST_NAME || value.len() > LONGEST_VALUE {
            self.is_cut_short = true;
            return None;
        }
        self.depth += 1;
        let filled = self.filled(value);
        self.depth -= 1;
        filled
    }

    fn filled(&mut self, value: &str) -> Option<String> {
        let mut out = String::new();
        let mut rest = value;
        while let Some(at) = name_used_in(rest) {
            self.write(&mut out, &rest[..at])?;
            let inside = &rest[at + "var(".len()..];
            let end = styles::end_of(inside, &[')']);
            let (name, instead) = match inside[..end].split_once(',') {
                Some((name, instead)) => (name.trim(), Some(instead)),
                None => (inside[..end].trim(), None),
            };
            if !name.starts_with("--") {
                return None;
            }
            match self.value_of(name) {
                Some(value) => self.write(&mut out, &value)?,
                None => {
                    let instead = self.fill(instead?)?;
                    self.write(&mut out, &instead)?;
                }
            }
            rest = inside.get(end + 1..).unwrap_or_default();
        }
        self.write(&mut out, rest)?;
        Some(out)
    }

    fn write(&mut self, out: &mut String, text: &str) -> Option<()> {
        self.written += text.len();
        if self.written > LONGEST_VALUE {
            self.is_cut_short = true;
            return None;
        }
        if out.ends_with(is_name_letter) && text.starts_with(is_name_letter) {
            out.push(' ');
        }
        out.push_str(text);
        Some(())
    }
}

fn usual_name(name: &str) -> &str {
    match name {
        "inset-block-start" => "top",
        "inset-block-end" => "bottom",
        "inset-inline-start" => "left",
        "inset-inline-end" => "right",
        "margin-block-start" => "margin-top",
        "margin-block-end" => "margin-bottom",
        "margin-inline-start" | "-webkit-margin-start" => "margin-left",
        "margin-inline-end" | "-webkit-margin-end" => "margin-right",
        "overflow-block" => "overflow-y",
        "overflow-inline" => "overflow-x",
        "-webkit-transform" | "-moz-transform" => "transform",
        "-webkit-clip-path" => "clip-path",
        "-webkit-filter" => "filter",
        "-webkit-opacity" => "opacity",
        "block-size" => "height",
        "inline-size" => "width",
        "max-block-size" => "max-height",
        "max-inline-size" => "max-width",
        "mask" | "-webkit-mask" | "-webkit-mask-image" => "mask-image",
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
const NOT_WORKED_OUT: &[&str] = &[
    "abs(", "acos(", "asin(", "atan(", "atan2(", "cos(", "exp(", "hypot(", "log(", "mod(", "pow(", "rem(", "round(", "sign(",
    "sin(", "sqrt(", "tan(", "attr(", "sibling-index(", "sibling-count(", "env(", "random(", "random-item(", "if(",
    "progress(", "calc-size(", "calc-mix(", "anchor(", "anchor-size(", "first-valid(", "toggle(", "inherit(",
    "-webkit-calc(", "-moz-calc(",
];
pub(super) const UNREAD_SUM: &str = "-unread-sum";
const UNSETTLED_INK: &str = "-unsettled-ink";
const UNSETTLED_GROUND: &str = "-unsettled-ground";
const DEEPEST_SUM: usize = 8;
const TEXT_SIZE: f64 = 16.0;
const SMALLEST_TEXT: f64 = 2.0;
const LARGEST_TEXT: f64 = 10_000.0;
const FAINTEST: f64 = 0.05;
const FIRST_PRIVATE_LETTER: u32 = 0xE000;
const DEEPEST_NAME: usize = 32;
const LONGEST_VALUE: usize = 20_000;
const LONGEST_SIZE: usize = 1_000;

fn is_worked_out(value: &str) -> bool {
    WORKED_OUT.iter().any(|start| value.starts_with(start))
}

#[derive(Clone, Copy, PartialEq)]
enum Measured {
    Number,
    Share,
    Length,
    Angle,
    Mixed,
}

struct Sum<'a> {
    rest: &'a str,
    depth: usize,
    text_size: f64,
    root_size: f64,
    share: f64,
}

impl Sum<'_> {
    fn takes(&mut self, start: &str) -> bool {
        match self.rest.trim_start().strip_prefix(start) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn total(&mut self) -> Option<(Measured, f64)> {
        let mut total = self.product()?;
        loop {
            let after = self.rest.trim_start();
            let sign = match after.chars().next() {
                Some('+') => 1.0,
                Some('-') => -1.0,
                _ => return Some(total),
            };
            if after.len() == self.rest.len() || !after[1..].starts_with(char::is_whitespace) {
                return None;
            }
            self.rest = &after[1..];
            let (kind, amount) = self.product()?;
            total = added(total, (kind, sign * amount))?;
        }
    }

    fn product(&mut self) -> Option<(Measured, f64)> {
        let mut total = self.value()?;
        loop {
            if self.takes("*") {
                let (kind, amount) = self.value()?;
                total = match (total.0, kind) {
                    (kind, Measured::Number) | (Measured::Number, kind) => (kind, total.1 * amount),
                    _ => return None,
                };
            } else if self.takes("/") {
                match self.value()? {
                    (Measured::Number, amount) => total.1 /= amount,
                    _ => return None,
                }
            } else {
                return Some(total);
            }
        }
    }

    fn constant(&mut self) -> Option<f64> {
        let start = self.rest.trim_start();
        let (sign, word) = match start.strip_prefix('-') {
            Some(word) => (-1.0, word),
            None => (1.0, start),
        };
        let end = word.find(|ch: char| !is_name_letter(ch)).unwrap_or(word.len());
        let amount = match &word[..end] {
            "infinity" => f64::INFINITY,
            "nan" => f64::NAN,
            "pi" => std::f64::consts::PI,
            "e" => std::f64::consts::E,
            _ => return None,
        };
        self.rest = &word[end..];
        Some(sign * amount)
    }

    fn value(&mut self) -> Option<(Measured, f64)> {
        if let Some(amount) = (self.depth > 0).then(|| self.constant()).flatten() {
            return Some((Measured::Number, amount));
        }
        let opening = WORKED_OUT.iter().chain(&["("]).find(|start| self.takes(start));
        let Some(opening) = opening else {
            let (number, rest) = leading_number(self.rest.trim_start())?;
            let end = rest.find(|ch: char| !(ch.is_ascii_alphabetic() || ch == '%')).unwrap_or(rest.len());
            self.rest = &rest[end..];
            return self.measured(number, &rest[..end]);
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
        let smaller = |a: (Measured, f64), b: (Measured, f64)| if b.1 < a.1 || b.1.is_nan() { b } else { a };
        let larger = |a: (Measured, f64), b: (Measured, f64)| if b.1 > a.1 || b.1.is_nan() { b } else { a };
        match (*opening, &values[..]) {
            ("calc(" | "(", [value]) => Some(*value),
            ("min(", values) => values.iter().copied().reduce(smaller),
            ("max(", values) => values.iter().copied().reduce(larger),
            ("clamp(", [least, value, most]) => Some(larger(*least, smaller(*value, *most))),
            _ => None,
        }
    }

    fn measured(&self, number: f64, unit: &str) -> Option<(Measured, f64)> {
        let around = self.text_size / TEXT_SIZE;
        Some(match unit {
            "" => (Measured::Number, number),
            "%" => (Measured::Share, number * self.share),
            "em" | "ex" | "ch" | "cap" | "ic" => (Measured::Length, in_pixels((number, unit)) * around),
            "rem" | "rlh" => (Measured::Length, in_pixels((number, unit)) * self.root_size / TEXT_SIZE),
            unit if LENGTH_UNITS.contains(&unit) => (Measured::Length, in_pixels((number, unit))),
            unit => (Measured::Angle, in_degrees(number, unit)?),
        })
    }
}

fn added(one: (Measured, f64), other: (Measured, f64)) -> Option<(Measured, f64)> {
    match (one, other) {
        ((kind, a), (same, b)) if kind == same => Some((kind, a + b)),
        ((Measured::Number | Measured::Angle, _), _) | (_, (Measured::Number | Measured::Angle, _)) => None,
        ((_, 0.0), other) => Some(other),
        (one, (_, 0.0)) => Some(one),
        ((_, a), (_, b)) => Some((Measured::Mixed, a + b)),
    }
}

fn in_degrees(number: f64, unit: &str) -> Option<f64> {
    match unit {
        "deg" => Some(number),
        "grad" => Some(number * 0.9),
        "rad" => Some(number.to_degrees()),
        "turn" => Some(number * 360.0),
        _ => None,
    }
}

fn sized(value: &str, around: f64, root_size: f64) -> Option<f64> {
    worked_out(Sum { rest: value, depth: 0, text_size: around, root_size, share: around / 100.0 }).map(|(_, size)| size)
}

fn at_width(value: &str, width: f64) -> Option<f64> {
    worked_out(Sum { rest: value, depth: 0, text_size: TEXT_SIZE, root_size: TEXT_SIZE, share: width / 100.0 })
        .filter(|(kind, _)| *kind != Measured::Angle)
        .map(|(_, size)| size)
}

fn reckoned(value: &str) -> Option<(Measured, f64)> {
    worked_out(Sum { rest: value, depth: 0, text_size: TEXT_SIZE, root_size: TEXT_SIZE, share: 1.0 })
}

fn worked_out(mut sum: Sum) -> Option<(Measured, f64)> {
    let (kind, amount) = sum.value().filter(|_| sum.rest.trim().is_empty())?;
    Some((kind, if amount.is_nan() { 0.0 } else { amount }))
}

fn is_length(value: &str) -> bool {
    match reckoned(value) {
        Some((Measured::Number, amount)) => amount == 0.0 && !is_worked_out(value),
        Some((kind, _)) => kind != Measured::Angle,
        None => false,
    }
}

fn is_amount(value: &str) -> bool {
    matches!(reckoned(value), Some((Measured::Number | Measured::Share, _)))
}

fn is_angle(value: &str) -> bool {
    matches!(reckoned(value), Some((Measured::Angle, _)) | Some((Measured::Number, 0.0)))
}

fn is_not_negative(value: &str) -> bool {
    is_worked_out(value) || measure(value).is_none_or(|(number, _)| number >= 0.0)
}

fn is_display(value: &str) -> bool {
    let is_outside = |word: &str| matches!(word, "block" | "inline" | "run-in");
    let is_inside = |word: &str| matches!(word, "flow" | "flow-root" | "table" | "flex" | "grid" | "ruby");
    match value.split_whitespace().collect::<Vec<_>>()[..] {
        [word] => DISPLAYS.contains(&word),
        [one, other] if one != "list-item" && other != "list-item" => {
            is_outside(one) && is_inside(other) || is_inside(one) && is_outside(other)
        }
        [_, _] | [_, _, _] => {
            let is_known = |word: &str| is_outside(word) || matches!(word, "flow" | "flow-root" | "list-item");
            value.split_whitespace().all(is_known) && value.matches("list-item").count() == 1
        }
        _ => false,
    }
}

fn are_functions(value: &str, is_known: impl Fn(&str, &str) -> bool) -> bool {
    !value.is_empty()
        && words(value).into_iter().all(|word| word.ends_with(')'))
        && functions(value).into_iter().all(|(name, inside)| is_known(name, inside))
}

fn is_move(name: &str, inside: &str) -> bool {
    let values = words(inside);
    let (counts, is_fitting): (_, fn(&str) -> bool) = match name {
        "translate" => (1..=2, is_length),
        "translatex" | "translatey" | "translatez" => (1..=1, is_length),
        "translate3d" => (3..=3, is_length),
        "scale" => (1..=2, is_amount),
        "scalex" | "scaley" | "scalez" => (1..=1, is_amount),
        "scale3d" => (3..=3, is_amount),
        "rotate" | "rotatex" | "rotatey" | "rotatez" | "skewx" | "skewy" => (1..=1, is_angle),
        "skew" => (1..=2, is_angle),
        "rotate3d" => (4..=4, |value| is_amount(value) || is_angle(value)),
        "matrix" => (6..=6, is_amount),
        "matrix3d" => (16..=16, is_amount),
        "perspective" => (1..=1, |value| value == "none" || is_length(value)),
        _ => return false,
    };
    counts.contains(&values.len()) && values.into_iter().all(is_fitting)
}

fn is_shape(name: &str, inside: &str) -> bool {
    let values: Vec<&str> = words(inside).into_iter().take_while(|word| !matches!(*word, "at" | "round")).collect();
    let is_radius = |value: &&str| {
        is_length(value) || matches!(*value, "closest-side" | "farthest-side" | "closest-corner" | "farthest-corner")
    };
    match name {
        "inset" => (1..=4).contains(&values.len()) && values.iter().all(|value| is_length(value)),
        "circle" | "ellipse" => values.len() <= 2 && values.iter().all(is_radius),
        "polygon" => {
            let corners = without_fill_rule(&values);
            !corners.is_empty() && corners.len() % 2 == 0 && corners.iter().all(|value| is_length(value))
        }
        "path" | "rect" | "xywh" | "shape" | "url" => true,
        _ => false,
    }
}

fn without_fill_rule<'a, 'b>(values: &'b [&'a str]) -> &'b [&'a str] {
    match values {
        ["evenodd" | "nonzero", corners @ ..] => corners,
        corners => corners,
    }
}

fn is_clip_path(value: &str) -> bool {
    let is_box = |word: &str| {
        matches!(
            word,
            "border-box" | "padding-box" | "content-box" | "margin-box" | "fill-box" | "stroke-box" | "view-box"
        )
    };
    let shapes: Vec<&str> = words(value).into_iter().filter(|word| !is_box(word)).collect();
    match shapes[..] {
        [] => !value.is_empty(),
        [shape] => shape == "none" && value == "none" || are_functions(shape, is_shape),
        _ => false,
    }
}

fn is_effect(name: &str, inside: &str) -> bool {
    let inside = inside.trim();
    match name {
        "blur" => inside.is_empty() || is_length(inside),
        "brightness" | "contrast" | "grayscale" | "invert" | "opacity" | "saturate" | "sepia" => {
            inside.is_empty() || is_amount(inside)
        }
        "hue-rotate" => inside.is_empty() || is_angle(inside),
        "drop-shadow" => !inside.is_empty(),
        name => name == "url",
    }
}

fn around_slash(inside: &str) -> (&str, Option<&str>) {
    let end = styles::end_of(inside, &['/']);
    (&inside[..end], inside.get(end + 1..))
}

fn is_color_way(name: &str, inside: &str) -> bool {
    if !COLOR_WAYS.contains(&name) {
        return false;
    }
    let (color, strength) = around_slash(inside);
    let parts: Vec<&str> = [color, strength.unwrap_or_default()].into_iter().flat_map(words).collect();
    let is_part = |part: &&str| *part == "none" || is_amount(part) || is_angle(part);
    match name {
        "rgb" | "rgba" | "hsl" | "hsla" if parts.first() != Some(&"from") => {
            (3..=4).contains(&parts.len()) && parts.iter().all(is_part)
        }
        _ => !parts.is_empty(),
    }
}

fn is_valid(name: &str, value: &str) -> bool {
    if KEYWORDS.contains(&value) || value.contains("env(") {
        return true;
    }
    let count = words(value).len();
    let is_sized = is_length(value) && is_not_negative(value);
    match name {
        "display" => is_display(value),
        "visibility" => matches!(value, "visible" | "hidden" | "collapse"),
        "position" => matches!(value, "static" | "relative" | "absolute" | "fixed" | "sticky" | "-webkit-sticky"),
        "content-visibility" => matches!(value, "visible" | "auto" | "hidden"),
        "overflow" | "overflow-x" | "overflow-y" => {
            let is_known = |word| matches!(word, "visible" | "hidden" | "clip" | "scroll" | "auto" | "overlay");
            count > 0 && count <= if name == "overflow" { 2 } else { 1 } && value.split_whitespace().all(is_known)
        }
        "fill" | "stroke" => {
            value == "none" || is_color(value) || ["url(", "context-"].iter().any(|start| value.starts_with(start))
        }
        "stroke-width" => (is_length(value) || is_amount(value)) && is_not_negative(value),
        "opacity" | "fill-opacity" | "stroke-opacity" => is_amount(value),
        "font-size" => FONT_SIZES.contains(&value) || is_sized,
        "width" | "height" | "max-width" | "max-height" => {
            BOX_SIZES.contains(&value) || ["fit-content(", "calc-size("].iter().any(|start| value.starts_with(start)) || is_sized
        }
        "left" | "right" | "top" | "bottom" => value == "auto" || is_length(value),
        "text-indent" => is_length(value),
        "margin" | "inset" => {
            (1..=4).contains(&count) && words(value).into_iter().all(|side| side == "auto" || is_length(side))
        }
        "margin-block" | "margin-inline" | "inset-block" | "inset-inline" => {
            (1..=2).contains(&count) && words(value).into_iter().all(|side| side == "auto" || is_length(side))
        }
        "margin-left" | "margin-right" | "margin-top" | "margin-bottom" => value == "auto" || is_length(value),
        "zoom" => matches!(value, "normal" | "reset" | "document") || is_amount(value) && is_not_negative(value),
        "rotate" => value == "none" || turn_parts(value).is_some(),
        "line-height" => value == "normal" || (is_length(value) || is_amount(value)) && is_not_negative(value),
        "text-shadow" => value == "none" || layers(value).into_iter().all(is_shadow),
        "-webkit-text-stroke" => is_outline(value),
        "clip" => value == "auto" || value.starts_with("rect("),
        "clip-path" => is_clip_path(value),
        "filter" => value == "none" || are_functions(value, is_effect),
        "mask-image" => value == "none" || !functions(value).is_empty(),
        "scale" => value == "none" || (1..=3).contains(&count) && words(value).into_iter().all(is_amount),
        "translate" => value == "none" || (1..=3).contains(&count) && words(value).into_iter().all(is_length),
        "transform" => value == "none" || are_functions(value, is_move),
        "color" | "-webkit-text-fill-color" => is_color(value),
        _ => true,
    }
}

fn size_in(font: &str) -> &str {
    let parts = words(font);
    let sizes = parts.iter().map(|part| &part[..styles::end_of(part, &['/'])]);
    let is_size = |part: &str| FONT_SIZES.contains(&part) || is_length(part);
    match sizes.enumerate().find(|(_, part)| is_size(part)) {
        Some((at, size)) if at + 1 < parts.len() => size,
        Some(_) => "",
        None => font,
    }
}

pub(super) fn measure(value: &str) -> Option<(f64, &str)> {
    if is_worked_out(value) {
        return match reckoned(value)? {
            (Measured::Number, amount) => Some((amount, "")),
            (Measured::Share, amount) => Some((amount, "%")),
            (Measured::Length, amount) => Some((amount, "px")),
            (Measured::Angle, amount) => Some((amount, "deg")),
            (Measured::Mixed, _) => None,
        };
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

fn text_size(value: &str, around: f64, root_size: f64) -> Option<f64> {
    let size = match value {
        "xx-small" => 9.0,
        "x-small" => 10.0,
        "small" => 13.0,
        "medium" | "initial" => TEXT_SIZE,
        "large" => 18.0,
        "x-large" => 24.0,
        "xx-large" => 32.0,
        "xxx-large" => 48.0,
        "smaller" => around / 1.2,
        "larger" => around * 1.2,
        "inherit" | "unset" | "revert" | "revert-layer" | "math" => around,
        value => sized(value, around, root_size)?,
    };
    Some(size.min(LARGEST_TEXT))
}

fn strength_of(opacity: &str) -> f64 {
    let strength = match reckoned(opacity) {
        Some((Measured::Share, amount)) => amount / 100.0,
        Some((Measured::Number, amount)) => amount,
        _ => 1.0,
    };
    strength.clamp(0.0, 1.0)
}

fn strength_after(filter: &str) -> f64 {
    functions(filter).into_iter().filter(|(name, _)| *name == "opacity").map(|(_, amount)| strength_of(amount.trim())).product()
}

fn is_see_through(opacity: &str) -> bool {
    measure(opacity).is_some_and(|(number, unit)| number <= if unit == "%" { 5.0 } else { 0.05 })
}

fn is_color(value: &str) -> bool {
    match value.strip_prefix('#') {
        Some(digits) => matches!(digits.len(), 3 | 4 | 6 | 8) && digits.chars().all(|ch| ch.is_ascii_hexdigit()),
        None => COLORS.contains(&value) || words(value).len() == 1 && are_functions(value, is_color_way),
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
            let (color, strength) = around_slash(inside);
            let parts = words(color);
            let takes_four = matches!(*name, "rgb" | "rgba" | "hsl" | "hsla");
            let last = parts.last().filter(|_| takes_four && parts.len() == 4);
            let is_missing = strength.is_some_and(|strength| strength.trim() == "none");
            let strength = strength.or(last.copied());
            !is_mixed(name) && (is_missing || strength.is_some_and(|strength| is_see_through(strength.trim())))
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

fn holds_at_any_width(value: &str, holds: fn(f64) -> bool) -> bool {
    match pixels(value) {
        Some(pixels) => holds(pixels),
        None => {
            is_worked_out(value)
                && [NARROWEST_BOX, WIDEST_PAGE].into_iter().all(|width| at_width(value, width).is_some_and(holds))
        }
    }
}

fn is_out_of_sight(place: f64) -> bool {
    place <= FAR_OFF || place >= FAR_ALONG
}

fn is_far_off(value: &str) -> bool {
    holds_at_any_width(value, is_out_of_sight)
}

fn is_far_margin(value: &str) -> bool {
    is_far_off(value) && measure(value) != Some((-100.0, "%"))
}

fn has_no_length(value: &str) -> bool {
    holds_at_any_width(value, |pixels| pixels <= 1.0)
}

fn is_thin_outline(width: &str) -> bool {
    width.contains('%') || pixels(width).is_none_or(|width| width < THINNEST_OUTLINE)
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
    [NARROWEST_BOX, WIDEST_PAGE].into_iter().all(|width| is_cut_away_at(clip_path, width))
}

fn is_cut_away_at(clip_path: &str, width: f64) -> bool {
    functions(clip_path).first().is_some_and(|(name, inside)| {
        let values = words(inside.split(" round ").next().unwrap_or_default());
        leaves_nothing(name.split_whitespace().last().unwrap_or_default(), &values, width)
    })
}

fn leaves_nothing(shape: &str, values: &[&str], width: f64) -> bool {
    let is_thin = |value: &&str| at_width(value, width).is_some_and(|size| size <= 1.0);
    let far_side = width - 1.0;
    let is_beside = |from: f64, to: f64| to <= 1.0 || from >= far_side;
    match shape {
        "inset" => {
            let [top, right, bottom, left] = on_each_side(values).map(|value| at_width(value, width).unwrap_or(0.0));
            [(top, bottom), (left, right)]
                .into_iter()
                .any(|(one, other)| one >= width || other >= width || one + other >= far_side - 0.01)
        }
        "circle" | "ellipse" => {
            let (radii, center) = match values.iter().position(|value| *value == "at") {
                Some(at) => (&values[..at], &values[at + 1..]),
                None => (values, &[][..]),
            };
            let across = radii.first().map_or(Some(0.0), |radius| at_width(radius, width));
            let down = radii.last().map_or(Some(0.0), |radius| at_width(radius, width));
            let reaches = [across, down].into_iter().zip(center).any(|(radius, middle)| {
                let (Some(radius), Some(middle)) = (radius, at_width(middle, width)) else {
                    return false;
                };
                is_beside(middle - radius, middle + radius)
            });
            radii.iter().any(is_thin) || center.len() == 2 && reaches
        }
        "rect" => {
            let place = |at: usize, usual: f64| values.get(at).and_then(|value| at_width(value, width)).unwrap_or(usual);
            [(place(0, 0.0), place(2, width)), (place(3, 0.0), place(1, width))]
                .into_iter()
                .any(|(from, to)| to - from <= 1.0 || is_beside(from, to))
        }
        "xywh" => {
            let sizes: Vec<Option<f64>> = values.iter().take(4).map(|value| at_width(value, width)).collect();
            match sizes[..] {
                [left, top, across, down] => [(left, across), (top, down)].into_iter().any(|(from, size)| {
                    size.is_some_and(|size| size <= 1.0 || from.is_some_and(|from| is_beside(from, from + size)))
                }),
                _ => false,
            }
        }
        "polygon" => {
            let corners = without_fill_rule(values).iter().map(|value| at_width(value, width));
            corners.collect::<Option<Vec<f64>>>().is_some_and(|places| {
                let is_past = |side: usize, is_past: fn(f64, f64) -> bool| {
                    places.len() > 1 && places.iter().skip(side).step_by(2).all(|place| is_past(*place, width))
                };
                let is_outside =
                    |side: usize| is_past(side, |place, _| place <= 0.0) || is_past(side, |place, width| place >= width);
                is_flat(&places) || is_outside(0) || is_outside(1)
            })
        }
        _ => false,
    }
}

fn is_flat(places: &[f64]) -> bool {
    let corners: Vec<(f64, f64)> = places.chunks_exact(2).map(|place| (place[0], place[1])).collect();
    let Some(&(x, y)) = corners.first() else {
        return false;
    };
    corners.windows(2).all(|pair| ((pair[0].0 - x) * (pair[1].1 - y) - (pair[1].0 - x) * (pair[0].1 - y)).abs() < 1.0)
}

fn is_behind_clear_mask(mask: &str) -> bool {
    let layers = functions(mask);
    let colors: Vec<&str> =
        layers.iter().flat_map(|(_, inside)| words(inside)).filter(|word| is_color(word)).collect();
    !colors.is_empty()
        && layers.iter().all(|(name, _)| name.ends_with("gradient"))
        && colors.into_iter().all(is_clear)
}

fn is_squashed(value: &str) -> bool {
    measure(value).is_some_and(|(number, unit)| number.abs() <= if unit == "%" { 5.0 } else { 0.05 })
}

fn scale_amount(value: &str) -> f64 {
    let amount = match reckoned(value) {
        Some((Measured::Share, amount)) => amount / 100.0,
        Some((Measured::Number, amount)) => amount,
        _ => 1.0,
    };
    amount.abs()
}

fn scale_after(transform: &str) -> (f64, f64) {
    let steps = functions(transform).into_iter().map(|(name, inside)| {
        let amounts: Vec<f64> = words(inside).into_iter().map(scale_amount).collect();
        match (name, &amounts[..]) {
            ("scale", [both]) => (*both, *both),
            ("scale", [across, down]) | ("scale3d", [across, down, _]) => (*across, *down),
            ("scalex", [across]) => (*across, 1.0),
            ("scaley", [down]) => (1.0, *down),
            ("rotatex", _) => (1.0, lean(inside.trim())),
            ("rotatey", _) => (lean(inside.trim()), 1.0),
            ("rotate3d", _) => turned(inside),
            ("matrix", [a, b, c, d, _, _]) => (a.hypot(*b), c.hypot(*d)),
            ("matrix3d", [a, b, _, _, c, d, ..]) if amounts.len() == 16 => (a.hypot(*b), c.hypot(*d)),
            _ => (1.0, 1.0),
        }
    });
    steps.fold((1.0, 1.0), |total, step| (total.0 * step.0, total.1 * step.1))
}

fn scale_of(scale: &str) -> (f64, f64) {
    let amounts: Vec<f64> = words(scale).into_iter().map(scale_amount).collect();
    match amounts[..] {
        [both] => (both, both),
        [across, down] | [across, down, _] => (across, down),
        _ => (1.0, 1.0),
    }
}

fn shortened(name: &str, value: &str) -> Rc<str> {
    if value == "inherit" {
        return value.into();
    }
    let (across, down) = match name {
        "transform" => scale_after(value),
        "scale" => scale_of(value),
        "rotate" => turned(value),
        "zoom" => (scale_amount(value), scale_amount(value)),
        "opacity" => (strength_of(value), 1.0),
        "filter" => (strength_after(value), 1.0),
        "font-size" if value.len() > LONGEST_SIZE => return "".into(),
        _ => return value.into(),
    };
    format!("{} {}", across.min(LARGEST_SCALE), down.min(LARGEST_SCALE)).into()
}

fn lean(angle: &str) -> f64 {
    measure(angle)
        .and_then(|(number, unit)| in_degrees(number, unit))
        .map_or(1.0, |degrees| degrees.to_radians().cos().abs())
}

fn is_edge_on(angle: &str) -> bool {
    lean(angle) < 0.05
}

fn turn_parts(rotate: &str) -> Option<(Vec<&str>, &str)> {
    let mut axis = words(rotate);
    let at = axis.iter().position(|part| matches!(reckoned(part), Some((Measured::Angle, _))))?;
    if at != 0 && at + 1 != axis.len() {
        return None;
    }
    let angle = axis.remove(at);
    let is_number = |part: &&str| matches!(reckoned(part), Some((Measured::Number, _)));
    let is_axis = match axis[..] {
        [] | ["x" | "y" | "z"] => true,
        [_, _, _] => axis.iter().all(is_number),
        _ => false,
    };
    is_axis.then_some((axis, angle))
}

fn turned(rotate: &str) -> (f64, f64) {
    let Some((axis, angle)) = turn_parts(rotate) else {
        return (1.0, 1.0);
    };
    match axis[..] {
        ["x"] => (1.0, lean(angle)),
        ["y"] => (lean(angle), 1.0),
        [x, y, z] if is_zero(z) && !(is_zero(x) && is_zero(y)) => {
            if is_zero(x) { (lean(angle), 1.0) } else { (1.0, lean(angle)) }
        }
        _ => (1.0, 1.0),
    }
}

fn is_turned_away(rotate: &str) -> bool {
    let (across, down) = turned(rotate);
    across.min(down) < 0.05
}

fn drawn_moves(transform: &str, (left, top): (f64, f64)) -> Option<String> {
    let transform = transform.to_ascii_lowercase();
    let mut whole = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
    let steps = functions(&transform);
    if steps.is_empty() {
        return None;
    }
    for (name, inside) in steps {
        let numbers = drawn_numbers(inside)?;
        let turned = |degrees: f64| {
            let (sin, cos) = degrees.to_radians().sin_cos();
            [cos, sin, -sin, cos, 0.0, 0.0]
        };
        let next = match (name.trim_start_matches(',').trim_start(), &numbers[..]) {
            ("matrix", &[a, b, c, d, x, y]) => [a, b, c, d, x, y],
            ("translate", &[x]) => [1.0, 0.0, 0.0, 1.0, x, 0.0],
            ("translate", &[x, y]) => [1.0, 0.0, 0.0, 1.0, x, y],
            ("scale", &[x]) => [x, 0.0, 0.0, x, 0.0, 0.0],
            ("scale", &[x, y]) => [x, 0.0, 0.0, y, 0.0, 0.0],
            ("rotate", &[degrees]) => turned(degrees),
            ("rotate", &[degrees, x, y]) => {
                let around = after([1.0, 0.0, 0.0, 1.0, x, y], turned(degrees));
                after(around, [1.0, 0.0, 0.0, 1.0, -x, -y])
            }
            ("skewx", &[degrees]) => [1.0, 0.0, degrees.to_radians().tan(), 1.0, 0.0, 0.0],
            ("skewy", &[degrees]) => [1.0, degrees.to_radians().tan(), 0.0, 1.0, 0.0, 0.0],
            _ => return None,
        };
        whole = after(whole, next);
    }
    whole = after(whole, [1.0, 0.0, 0.0, 1.0, left, top]);
    if !whole.iter().all(|number| number.is_finite()) {
        return Some("scale(0)".to_string());
    }
    let [a, b, c, d, x, y] = whole;
    Some(format!("matrix({a},{b},{c},{d},{x},{y})"))
}

fn drawn_at(name: &str, attributes: &HashMap<String, String>) -> (f64, f64) {
    let place = |side: &str| {
        let first = attributes.get(side)?.split(|ch: char| ch == ',' || ch.is_whitespace()).find(|part| !part.is_empty())?;
        first.trim_end_matches("px").parse::<f64>().ok().filter(|place| place.is_finite())
    };
    match name {
        "text" | "foreignobject" | "foreignObject" => (place("x").unwrap_or(0.0), place("y").unwrap_or(0.0)),
        _ => (0.0, 0.0),
    }
}

fn after(first: [f64; 6], next: [f64; 6]) -> [f64; 6] {
    let ([a, b, c, d, x, y], [e, f, g, h, right, down]) = (first, next);
    [
        a * e + c * f,
        b * e + d * f,
        a * g + c * h,
        b * g + d * h,
        a * right + c * down + x,
        b * right + d * down + y,
    ]
}

fn drawn_numbers(list: &str) -> Option<Vec<f64>> {
    let mut numbers = Vec::new();
    let mut rest = list.trim();
    while !rest.is_empty() {
        let mut end = 0;
        let (mut has_point, mut has_power) = (false, false);
        for (at, ch) in rest.char_indices() {
            match ch {
                '+' | '-' if at == 0 || rest[..at].ends_with('e') => {}
                '.' if !has_point && !has_power => has_point = true,
                'e' if !has_power => has_power = true,
                ch if ch.is_ascii_digit() => {}
                _ => break,
            }
            end = at + 1;
        }
        numbers.push(rest[..end].parse().ok().filter(|number: &f64| number.is_finite())?);
        rest = rest[end..].trim_start();
        rest = rest.strip_prefix(',').unwrap_or(rest).trim_start();
    }
    Some(numbers)
}

fn is_drawn_far_off(name: &str, attributes: &HashMap<String, String>) -> bool {
    let is_far = |place: &str| match place.parse::<f64>() {
        Ok(place) => place <= FAR_OFF || place >= FAR_ALONG,
        Err(_) => is_far_off(&place.to_ascii_lowercase()),
    };
    matches!(name, "foreignObject" | "svg" | "text" | "tspan")
        && PLACED_BY_ATTRIBUTE
            .iter()
            .filter_map(|side| attributes.get(*side))
            .any(|places| places.split(|ch: char| ch == ',' || ch.is_whitespace()).any(is_far))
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
                let number = |value: &&str| match reckoned(value) {
                    Some((Measured::Number, number)) => Some(number),
                    _ => None,
                };
                let mut numbers: Vec<f64> = values.iter().filter_map(number).collect();
                if let [a, b, _, _, c, d, _, _, _, _, _, _, x, y, _, _] = numbers[..] {
                    numbers = vec![a, b, c, d, x, y];
                }
                matches!(numbers[..], [a, b, c, d, x, y]
                    if is_flattened([a, b, c, d]) || x.min(y) <= FAR_OFF || x.max(y) >= FAR_ALONG)
            }
            _ => false,
        }
    })
}

fn is_flattened([a, b, c, d]: [f64; 4]) -> bool {
    let (across, down) = (a.hypot(b), c.hypot(d));
    across.min(down) <= 0.05 || (a * d - b * c).abs() < 0.001 * across * down
}

const FAR_OFF: f64 = -900.0;
const FAR_ALONG: f64 = 5000.0;
const LONGEST_PLACE: usize = 64;
const LARGEST_SCALE: f64 = 1_000_000.0;
const NARROWEST_BOX: f64 = 20.0;
const WIDEST_PAGE: f64 = 1500.0;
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
const KEYWORDS: &[&str] = &["inherit", "initial", "revert", "revert-layer", "unset"];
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
    shadowed: bool,
    outlined: bool,
    text_size: Option<f64>,
    ink: Option<Shade>,
    fill_ink: Option<Shade>,
    ground: Option<Shade>,
    root_size: Option<f64>,
    scale: Option<(f64, f64)>,
    own_scales: Option<[(f64, f64); 4]>,
    strength: Option<f64>,
    own_strengths: Option<[f64; 2]>,
}

impl Look {
    fn is_hidden(self) -> bool {
        self.removed
            || self.invisible
            || self.tiny
            || self.is_shrunk()
            || self.is_undrawn()
            || self.is_see_through()
    }

    fn is_shrunk(self) -> bool {
        let least = self.scale.map_or(1.0, |(across, down)| across.min(down));
        least < 1.0 && self.text_size.unwrap_or(TEXT_SIZE) * least <= SMALLEST_TEXT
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
        let is_blended = matches!(self.shades(), (Shade::Known(ink), Shade::Known(ground)) if blends(ink, ground));
        !(self.painted || self.shadowed || self.outlined) && (self.clear_fill.unwrap_or(self.clear) || is_blended)
    }

    fn shades(self) -> (Shade, Shade) {
        let ink = self.fill_ink.or(self.ink).unwrap_or(Shade::Known(BLACK));
        (ink, self.ground.unwrap_or(Shade::Known(WHITE)))
    }

    fn is_color_unchecked(self) -> bool {
        let (ink, ground) = self.shades();
        let is_low = matches!((ink, ground), (Shade::Known(ink), Shade::Known(ground)) if is_faint(ink, ground));
        self.drawing == Drawing::Words
            || ink == Shade::Unknown
            || ground == Shade::Unknown
            || self.painted
            || is_low
    }

    fn shaded(mut self, name: &str, attributes: &HashMap<String, String>, style: &Declarations) -> Self {
        let declared = |name: &str| style.get(name);
        let attribute = |name: &str| attributes.get(name).map(|value| Shade::attribute(value));
        let is_control = matches!(name, "button" | "select" | "textarea");
        self.ink = match declared("color").map(|declared| (declared.meaning, &*declared.value)) {
            Some((Meaning::Shows, value)) => Some(Shade::css(value)),
            Some((Meaning::Resets, _)) => Some(Shade::Unknown),
            Some(_) => self.ink,
            None => match name {
                "font" => attribute("color").or(self.ink),
                "body" => attribute("text").or(self.ink),
                "a" if attributes.contains_key("href") => Some(Shade::LINK),
                "mark" => Some(Shade::Known(BLACK)),
                _ if is_control => Some(Shade::Unknown),
                _ => self.ink,
            },
        };
        self.fill_ink = match declared("-webkit-text-fill-color").map(|declared| (declared.meaning, &*declared.value)) {
            Some((Meaning::Shows, value)) => Some(Shade::css(value)),
            Some((Meaning::Resets, _)) => None,
            _ => self.fill_ink,
        };
        let paints = |name: &str| declared(name).filter(|declared| declared.meaning == Meaning::Shows);
        let flat = paints("background-color").map(|declared| Shade::css(&declared.value));
        let short = paints("background").map(|declared| Shade::css(&declared.value));
        let declares = ["background", "background-color", "background-image"].iter().any(|name| declared(name).is_some());
        let takes_attributes = matches!(name, "body" | "table" | "tbody" | "thead" | "tfoot" | "tr" | "td" | "th");
        let own = match (paints("background-image"), flat, short) {
            (Some(_), _, _) => Some(Shade::Unknown),
            (None, Some(flat), Some(short)) if flat != short => Some(Shade::Unknown),
            (None, Some(shade), _) | (None, None, Some(shade)) => Some(shade),
            (None, None, None) if takes_attributes && attributes.contains_key("background") => Some(Shade::Unknown),
            (None, None, None) if takes_attributes && !declares => attribute("bgcolor"),
            (None, None, None) if name == "mark" => Some(Shade::MARK),
            (None, None, None) if is_control => Some(Shade::Unknown),
            (None, None, None) => None,
        };
        let is_placed = declared("position").is_some_and(|declared| declared.meaning == Meaning::Placed);
        self.ground = own.or(if is_placed { Some(Shade::Unknown) } else { self.ground });
        if style.contains_key(UNSETTLED_INK) {
            self.ink = Some(Shade::Unknown);
            self.fill_ink = self.fill_ink.map(|_| Shade::Unknown);
        }
        if style.contains_key(UNSETTLED_GROUND) {
            self.ground = Some(Shade::Unknown);
        }
        self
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
        self.painted |= is_clipped_to_text && has_background;
        let shows = |name: &str, before: bool| match meaning(name) {
            Some(Meaning::Shows) => true,
            Some(Meaning::Plain) => false,
            _ => before,
        };
        self.shadowed = shows("text-shadow", self.shadowed);
        self.outlined = shows("-webkit-text-stroke", self.outlined);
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
            self.removed |= NEVER_DRAWN.contains(&local) || is_drawn_far_off(local, attributes);
            self.drawing = self.drawing.inside(local, attributes, style);
        } else if name.ns == ns!(mathml) {
            self.removed |= NEVER_DRAWN_IN_MATH.contains(&local);
        }
        self
    }

    fn inside(mut self, name: &str, attributes: &HashMap<String, String>, style: &Declarations) -> Self {
        self = self.colored(name, attributes, style).shaded(name, attributes, style);
        self.removed |= matches!(name, "audio" | "canvas" | "datalist" | "meter" | "progress" | "template" | "video")
            || name == "dialog" && !attributes.contains_key("open")
            || ["hidden", "popover"].iter().any(|name| attributes.contains_key(*name));
        self.preformatted |= name == "pre";
        let scales_around = self.own_scales.take().unwrap_or([(1.0, 1.0); 4]);
        let strengths_around = self.own_strengths.take().unwrap_or([1.0; 2]);
        if style.is_empty() {
            return self;
        }
        let meaning = |name: &str| style.get(name).map(|declared| declared.meaning);
        let hides = |names: &[&str]| names.iter().any(|name| meaning(name) == Some(Meaning::Hides));
        self.preformatted |= meaning("white-space") == Some(Meaning::KeepsLines);
        let grows_with_text = matches!(name, "table" | "td" | "th");
        let is_flat = hides(&["height", "max-height"]) || !grows_with_text && hides(&["width", "max-width"]);
        let ways = ["overflow", "overflow-x", "overflow-y"];
        let is_cut_off = hides(&ways) && (is_flat || hides(&["line-height"]));
        let scrolls = ways.iter().any(|way| meaning(way) == Some(Meaning::Scrolls));
        let is_placed = meaning("position") == Some(Meaning::Placed);
        let is_page = matches!(name, "body" | "html");
        let grows_when_scrolled = match meaning("display") {
            _ if is_page => true,
            Some(Meaning::Boxed) => false,
            Some(Meaning::Tabular) => !is_placed,
            _ => !is_placed && GROWS_WHEN_SCROLLED.contains(&name),
        };
        let is_scrolled_away = scrolls && is_flat && !grows_when_scrolled;
        let is_shifted = is_placed || meaning("position") == Some(Meaning::Shifted);
        self.removed |= hides(&["display", "content-visibility", "mask-image", "opacity", "filter", "text-indent"])
            || hides(&["clip-path", "transform", "translate", "scale", "zoom", "rotate"])
            || hides(&MARGINS)
            || (is_shifted && hides(&SIDES))
            || (is_placed && hides(&["clip"]))
            || is_cut_off
            || is_scrolled_away;
        self.invisible = match meaning("visibility") {
            Some(Meaning::Hides) => true,
            Some(Meaning::Shows) => false,
            _ => self.invisible,
        };
        let value = |name: &str| style.get(name).filter(|declared| declared.valid).map(|declared| &*declared.value);
        let (around, root_size) = (self.text_size.unwrap_or(TEXT_SIZE), self.root_size.unwrap_or(TEXT_SIZE));
        let text_size = value("font-size").and_then(|size| text_size(size, around, root_size));
        self.text_size = text_size.or(self.text_size);
        if name == "html" {
            self.root_size = self.text_size;
        }
        let (own_size, root_size) = (self.text_size.unwrap_or(TEXT_SIZE), self.root_size.unwrap_or(TEXT_SIZE));
        let is_sent_off = |name: &str| {
            value(name).filter(|value| value.len() < LONGEST_PLACE && value.contains("em")).is_some_and(|value| {
                let places = words(value).into_iter().take(2);
                places.filter_map(|place| sized(place, own_size, root_size)).any(is_out_of_sight)
            })
        };
        self.removed |= ["text-indent", "translate"].iter().chain(&MARGINS).any(|name| is_sent_off(name))
            || is_shifted && SIDES.iter().any(|name| is_sent_off(name));
        let mut scales = scales_around;
        for (name, scale) in ["transform", "scale", "zoom", "rotate"].into_iter().zip(&mut scales) {
            match value(name) {
                Some("inherit") => {}
                own => *scale = own.map_or((1.0, 1.0), scale_of),
            }
        }
        self.own_scales = Some(scales);
        self.scale = Some(scales.into_iter().fold(self.scale.unwrap_or((1.0, 1.0)), |total, step| {
            (total.0 * step.0, total.1 * step.1)
        }));
        let mut strengths = strengths_around;
        for (name, strength) in ["opacity", "filter"].into_iter().zip(&mut strengths) {
            match value(name) {
                Some("inherit") => {}
                own => *strength = own.map_or(1.0, |kept| scale_of(kept).0),
            }
        }
        self.own_strengths = Some(strengths);
        let strength = strengths.iter().product::<f64>() * self.strength.unwrap_or(1.0);
        self.strength = Some(strength);
        self.removed |= strength <= FAINTEST;
        self.tiny = match meaning("font-size") {
            Some(Meaning::Hides) => true,
            _ if text_size.is_some_and(|size| size <= SMALLEST_TEXT) => true,
            _ if text_size.is_some() => false,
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
    names: Names,
    shows_one: bool,
    has_shown_one: bool,
}

#[derive(Default)]
struct Reader {
    out: String,
    seen: usize,
    breaks: usize,
    space: bool,
    bullet: bool,
    open: Vec<Element>,
    quotes: usize,
    paragraphs: usize,
    templates: usize,
    is_cut_short: bool,
    depends_on_the_reader: bool,
    linked: HashSet<usize>,
    unwritten: HashMap<usize, (usize, String)>,
    copies: HashMap<usize, usize>,
    hides_text: bool,
    colors_unchecked: bool,
    styles: Styles,
    sheets: Vec<String>,
    names: Vec<Names>,
}

enum Step {
    Enter(usize),
    Leave,
}

fn depends_on_the_reader(attributes: &HashMap<String, String>) -> bool {
    DEPENDS_ON_THE_READER.iter().any(|name| attributes.contains_key(*name))
}

fn font_size(size: &str) -> Option<&'static str> {
    let size = size.trim_start();
    let digits = size.strip_prefix(['+', '-']).unwrap_or(size);
    let end = digits.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    let number = digits[..end].parse::<usize>().unwrap_or(usize::MAX);
    let step = match size.as_bytes()[0] {
        b'+' => number.saturating_add(3),
        b'-' => 3_usize.saturating_sub(number),
        _ => number,
    };
    Some(NUMBERED_FONT_SIZES[step.clamp(1, NUMBERED_FONT_SIZES.len()) - 1])
}

impl Reader {
    fn style_of(
        &mut self,
        element: &QualName,
        name: &str,
        attributes: &HashMap<String, String>,
    ) -> (Declarations, Vec<usize>, Names) {
        let parent = self.open.last().filter(|parent| parent.name != "html" || name == "body");
        let (mut style, steps) = self.styles.on(name, attributes, parent.map(|parent| parent.steps.as_slice()));
        for (name, declared) in attributes.get("style").map(|own| declarations(own)).unwrap_or_default() {
            declare(&mut style, name, declared);
        }
        let size = attributes.get("size").filter(|_| element.ns == ns!(html) && name == "font");
        if let Some(size) = size.and_then(|size| font_size(size)) {
            if style.get("font-size").is_none_or(|set| !set.valid) {
                declare_all(&mut style, "font-size", size, false);
            }
        }
        if element.ns == ns!(svg) {
            let sizes = if matches!(name, "svg" | "foreignobject") { SIZED_BY_ATTRIBUTE } else { &[] };
            let place = drawn_at(name, attributes);
            for name in SET_BY_ATTRIBUTE.iter().chain(sizes).copied() {
                let Some(value) = attributes.get(name).filter(|_| style.get(name).is_none_or(|set| !set.valid)) else {
                    continue;
                };
                let mut value = style_parts(value.trim()).join(";");
                if name == "transform" {
                    value = drawn_moves(&value, place).unwrap_or(value);
                }
                if matches!(name, "font-size" | "height" | "stroke-width" | "width") && value.parse::<f64>().is_ok() {
                    value.push_str("px");
                }
                let mut set = Declarations::new();
                declare_all(&mut set, name, &value, false);
                if let Some(noted) = set.remove(UNREAD_SUM) {
                    style.insert(Cow::Borrowed(UNREAD_SUM), noted);
                }
                if let Some(set) = set.remove(name).filter(|set| set.valid) {
                    style.insert(Cow::Borrowed(name), set);
                }
            }
        }
        let around = self.names_around(name);
        let names = self.names_in(&around, &style);
        self.settle(&mut style, &names);
        self.depends_on_the_reader |= style.contains_key(UNREAD_SUM);
        (style, steps, names)
    }

    fn names_around(&mut self, name: &str) -> Names {
        let base = match (self.open.last(), name) {
            (Some(parent), name) if parent.name == "html" && name != "body" => {
                let names = Rc::clone(&parent.names);
                let body = self.styles.on_body();
                return self.names_in(&names, &body);
            }
            (Some(parent), _) => Some(&parent.names),
            (None, "html") => None,
            (None, "body") => self.names.first(),
            (None, _) => self.names.last(),
        };
        base.cloned().unwrap_or_default()
    }

    fn names_in(&mut self, around: &Names, style: &Declarations) -> Names {
        let own: Vec<&str> = style.keys().map(|name| &**name).filter(|name| name.starts_with("--")).collect();
        if own.is_empty() || self.styles.is_too_complex() {
            return Rc::clone(around);
        }
        let mut filling = Filling::new(around, style);
        let mut names = HashMap::clone(around);
        for name in own {
            match filling.value_of(name) {
                Some(value) => names.insert(name.into(), value),
                None => names.remove(name),
            };
        }
        self.is_cut_short |= filling.is_cut_short;
        self.styles.spend(names.len() * 4 + (filling.written + filling.seen) / 8);
        Rc::new(names)
    }

    fn settle(&mut self, style: &mut Declarations, names: &Names) {
        let waiting: Vec<(Cow<'static, str>, Declared, &'static str)> = style
            .iter()
            .filter_map(|(name, declared)| Some((name.clone(), declared.clone(), declared.source?)))
            .collect();
        let own = Declarations::new();
        let mut filling = Filling::new(names, &own);
        for (name, declared, source) in waiting {
            style.remove(&name);
            if self.styles.is_too_complex() {
                continue;
            }
            let done = filling.written + filling.seen;
            let mut settled = Declarations::new();
            if let Some(value) = filling.fill(&declared.value) {
                declare_all(&mut settled, source, value.trim(), declared.important);
            }
            self.depends_on_the_reader |= settled.contains_key(UNREAD_SUM);
            match settled.remove(&name).filter(|settled| settled.valid && settled.source.is_none()) {
                Some(settled) => {
                    style.insert(name, settled);
                }
                None => note_unsettled_color(style, &name),
            }
            self.styles.spend(filling.written + filling.seen - done);
        }
        self.is_cut_short |= filling.is_cut_short;
    }

    fn is_passed_over(&mut self, attributes: &HashMap<String, String>) -> bool {
        let Some(parent) = self.open.last_mut().filter(|parent| parent.shows_one) else {
            return false;
        };
        let is_passed_over = parent.has_shown_one;
        let may_be_skipped = parent.name == "switch" && depends_on_the_reader(attributes);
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
        self.colors_unchecked |= look.is_color_unchecked() && !text.trim().is_empty();
        for ch in text.chars() {
            if look.preformatted && ch == '\n' {
                self.breaks += 1;
            } else if ch.is_whitespace() && !look.preformatted {
                self.space = true;
            } else if !is_invisible(ch) || matches!(ch, '\u{200C}' | '\u{200D}' | '\u{FE0F}') {
                self.flush();
                self.out.push(ch);
                if !ch.is_whitespace() && !ch.is_control() && !is_invisible(ch) {
                    self.seen = self.out.len();
                }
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
            if element.look.drawing != Drawing::Page && self.seen <= link.start {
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
        self.depends_on_the_reader |= element.ns == ns!(svg) && depends_on_the_reader(&attributes);
        let is_passed_over = self.is_passed_over(&attributes);
        if is_html && VOID.contains(&name.as_str()) || is_html && name == "rp" || !is_math && matches!(name.as_str(), "script" | "title") {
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
        let (style, steps, names) = self.style_of(element, &name, &attributes);
        let mut look = around.drawn(element, &attributes, &style).inside(&name, &attributes, &style);
        look.removed |= is_passed_over;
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
        self.open.push(Element { name, look, link, steps, names, shows_one, has_shown_one: false });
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
    pub(super) colors_unchecked: bool,
    pub(super) omits_quotes: bool,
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
            unchecked: reader.is_cut_short || reader.depends_on_the_reader || reader.styles.is_too_complex(),
            colors_unchecked: reader.colors_unchecked || reader.styles.skips_colors(),
            omits_quotes: false,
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
    if styles.is_empty() && !styles.skips_colors() {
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
    for style in reader.styles.on_roots() {
        let around = reader.names.last().cloned().unwrap_or_default();
        let names = reader.names_in(&around, &style);
        reader.names.push(names);
    }
    reader.walk(page);
    reader
}
