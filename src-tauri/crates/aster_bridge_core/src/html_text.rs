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
use mail_parser::decoders::html::add_html_token;
use reqwest::Url;

use crate::jmap::preview::{entity_len, find_closing_tag, in_list, is_invisible, tag_name, TagEnds};

const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_OPEN_ELEMENTS: usize = 512;
const MAX_TARGET_CHARS: usize = 2048;
const MAX_BASE_BYTES: usize = 512;
const MAX_OUTPUT_BYTES: usize = 2 * MAX_INPUT_BYTES;

const REST_NOT_SHOWN: &str = "[The rest of this message is not shown.]";
const LINK_REMOVED: &str = "link removed";

const SKIPPED_ELEMENTS: &[&str] = &["script", "style", "title", "template", "xml", "iframe", "noframes"];
const HEAD_ELEMENTS: &[&str] = &["html", "head", "meta", "link", "base", "basefont", "bgsound", "noscript", "object"];
const VOID_ELEMENTS: &[&str] = &[
    "area", "base", "basefont", "bgsound", "br", "col", "embed", "frame", "hr", "img", "input", "link", "meta",
    "param", "source", "track", "wbr",
];
const LINE_ELEMENTS: &[&str] = &[
    "address", "article", "aside", "body", "caption", "center", "dd", "details", "dir", "div", "dt",
    "fieldset", "figcaption", "figure", "footer", "form", "header", "legend", "li", "main", "nav", "option",
    "section", "summary", "tbody", "tfoot", "thead", "tr",
];
const PARAGRAPH_ELEMENTS: &[&str] = &[
    "blockquote", "dl", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "ol", "p", "pre", "table", "ul",
];
const SIBLING_GROUPS: &[&[&str]] = &[&["td", "th"], &["tr"], &["li"], &["dt", "dd"], &["option"]];
const SILENT_SCHEMES: &[&str] = &["cid:", "mid:"];
const REMOVED_SCHEMES: &[&str] = &["data:", "javascript:", "vbscript:", "about:"];

const WINDOWS_1252: [char; 32] = [
    '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}', '\u{017D}', '\u{FFFD}',
    '\u{FFFD}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
];

#[derive(Clone, Copy, Default)]
struct Look {
    removed: bool,
    invisible: bool,
    tiny: bool,
    pre: bool,
}

struct Element<'a> {
    name: &'a str,
    key: u64,
    look: Look,
}

struct Link {
    target: String,
    start: usize,
    depth: usize,
    has_image: bool,
}

#[derive(Default)]
struct Writer {
    out: String,
    breaks: usize,
    spaces: usize,
    bullet: bool,
}

impl Writer {
    fn line_break(&mut self, least: usize) {
        if !self.out.is_empty() {
            self.breaks = self.breaks.max(least);
        }
        self.spaces = 0;
    }

    fn extra_break(&mut self) {
        let next = (self.breaks + 1).min(2);
        self.line_break(next);
    }

    fn gap(&mut self) {
        if !self.out.is_empty() && self.breaks == 0 {
            self.spaces = self.spaces.max(1);
        }
    }

    fn settle(&mut self) {
        for _ in 0..std::mem::take(&mut self.breaks) {
            self.out.push_str("\r\n");
        }
        if std::mem::take(&mut self.bullet) {
            self.out.push_str("- ");
            self.spaces = 0;
        }
        for _ in 0..std::mem::take(&mut self.spaces) {
            self.out.push(' ');
        }
    }

    fn put(&mut self, c: char, pre: bool) {
        match c {
            '\u{200C}' | '\u{200D}' => {
                let joins = self.breaks == 0 && self.spaces == 0;
                if joins && self.out.chars().next_back().is_some_and(takes_joiner) {
                    self.out.push(c);
                }
            }
            '\n' if pre => self.extra_break(),
            '\r' if pre => {}
            c if c.is_whitespace() && pre => self.spaces += 1,
            c if c.is_whitespace() => self.gap(),
            c if c.is_control() || is_invisible(c) || is_direction_control(c) => {}
            c => {
                self.settle();
                self.out.push(c);
            }
        }
    }

    fn text(&mut self, s: &str, pre: bool) {
        for c in decode(s).chars() {
            self.put(c, pre);
        }
    }
}

fn takes_joiner(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, '\u{200C}' | '\u{200D}')
}

pub(crate) fn is_direction_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

pub(crate) fn decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        match entity_len(rest) {
            Some(n) => {
                let mut token = String::new();
                add_html_token(&mut token, &rest.as_bytes()[..n], false);
                out.extend(token.chars().map(|c| match c {
                    '\u{80}'..='\u{9F}' => WINDOWS_1252[c as usize - 0x80],
                    c => c,
                }));
                rest = &rest[n..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn name_key(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |key, b| {
        (key ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(0x0100_0000_01b3)
    })
}

fn split_while(s: &str, keep: impl Fn(char) -> bool) -> (&str, &str) {
    s.split_at(s.find(|c| !keep(c)).unwrap_or(s.len()))
}

fn attributes(tag: &str) -> Vec<(&str, &str)> {
    let space = |c: char| c.is_ascii_whitespace();
    let mut found = Vec::new();
    let mut rest = tag;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if rest.is_empty() {
            return found;
        }
        let first = rest.chars().next().map_or(0, char::len_utf8);
        let (tail, _) = split_while(&rest[first..], |c| !c.is_ascii_whitespace() && c != '/' && c != '=');
        let name = &rest[..first + tail.len()];
        rest = &rest[name.len()..];
        let Some(assigned) = rest.trim_start_matches(space).strip_prefix('=') else {
            found.push((name, ""));
            continue;
        };
        let assigned = assigned.trim_start_matches(space);
        let quote = assigned.chars().next().filter(|c| matches!(c, '"' | '\''));
        let value = match quote {
            Some(quote) => {
                let inner = &assigned[1..];
                let end = inner.find(quote).unwrap_or(inner.len());
                rest = inner.get(end + 1..).unwrap_or("");
                &inner[..end]
            }
            None => {
                let (value, after) = split_while(assigned, |c| !c.is_ascii_whitespace());
                rest = after;
                value
            }
        };
        found.push((name, value));
    }
}

fn attribute<'a>(found: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    found.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| *v)
}

fn without_css_comments(style: &str) -> String {
    let mut out = String::with_capacity(style.len());
    let mut rest = style;
    while let Some(at) = rest.find("/*") {
        out.push_str(&rest[..at]);
        rest = rest[at + 2..].find("*/").map_or("", |end| &rest[at + 2 + end + 2..]);
    }
    out.push_str(rest);
    out
}

fn is_zero(value: &str) -> bool {
    let (number, unit) = split_while(value, |c| c.is_ascii_digit() || matches!(c, '.' | '+' | '-'));
    number.parse::<f64>().is_ok_and(|n| n <= 0.0) && unit.chars().all(|c| c.is_ascii_alphabetic() || c == '%')
}

fn apply_font_size(look: &mut Look, value: &str) {
    if is_zero(value) {
        look.tiny = true;
        return;
    }
    let relative = value.ends_with('%')
        || ["em", "ex", "ch"].iter().any(|unit| value.ends_with(unit) && !value.ends_with("rem"))
        || matches!(value, "" | "inherit" | "unset" | "larger" | "smaller");
    if !relative {
        look.tiny = false;
    }
}

fn apply_style(look: &mut Look, style: &str) {
    let style = without_css_comments(&decode(style)).to_ascii_lowercase();
    let mut displayed = true;
    let mut opaque = true;
    for declaration in style.split(';') {
        let Some((property, value)) = declaration.split_once(':') else {
            continue;
        };
        let value = value.split('!').next().unwrap_or("").trim();
        match property.trim() {
            "display" => displayed = value != "none",
            "opacity" => opaque = !is_zero(value),
            "visibility" => match value {
                "hidden" | "collapse" => look.invisible = true,
                "visible" | "initial" => look.invisible = false,
                _ => {}
            },
            "font-size" => apply_font_size(look, value),
            "font" => {
                let size = value
                    .split_ascii_whitespace()
                    .filter_map(|word| word.split('/').next())
                    .find(|word| {
                        word.starts_with(|c: char| c.is_ascii_digit() || c == '.')
                            && (is_zero(word) || word.ends_with(|c: char| !c.is_ascii_digit()))
                    });
                if let Some(size) = size {
                    apply_font_size(look, size);
                }
            }
            "white-space" => look.pre = value.starts_with("pre") && value != "pre-line",
            _ => {}
        }
    }
    look.removed |= !displayed || !opaque;
}

fn clean_target(href: &str) -> (String, bool) {
    let mut target = String::new();
    for (count, c) in decode(href).trim().chars().enumerate() {
        if count >= MAX_TARGET_CHARS {
            return (target, true);
        }
        match c {
            ' ' => target.push_str("%20"),
            c if c.is_whitespace() || c.is_control() || is_invisible(c) || is_direction_control(c) => {}
            '\u{200D}' => {}
            c => target.push(c),
        }
    }
    (target, false)
}

fn has_scheme(target: &str) -> bool {
    target.starts_with(|c: char| c.is_ascii_alphabetic())
        && target
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .is_some_and(|at| target[at..].starts_with(':'))
}

fn starts_with_any(target: &str, schemes: &[&str]) -> bool {
    schemes
        .iter()
        .any(|scheme| target.get(..scheme.len()).is_some_and(|start| start.eq_ignore_ascii_case(scheme)))
}

fn base_address(href: &str) -> Option<Url> {
    let (target, shortened) = clean_target(href);
    if shortened || target.len() > MAX_BASE_BYTES {
        return None;
    }
    Url::parse(&target)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
}

fn link_target(href: &str, base: Option<&Url>) -> Option<String> {
    let (mut target, shortened) = clean_target(href);
    if starts_with_any(&target, REMOVED_SCHEMES) {
        return Some(LINK_REMOVED.to_string());
    }
    if starts_with_any(&target, SILENT_SCHEMES) {
        return None;
    }
    if !has_scheme(&target) {
        match base.and_then(|base| base.join(&target).ok()) {
            Some(full) => target = full.into(),
            None if target.is_empty() || target.starts_with('#') => return None,
            None => {}
        }
    }
    if shortened {
        target.push_str("...");
    }
    Some(target)
}

fn names_target(text: &str, target: &str) -> bool {
    let address = target
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("mailto:"))
        .map_or(target, |_| &target[7..]);
    text == target || text == address || target.strip_suffix('/') == Some(text)
}

struct Converter<'a> {
    writer: Writer,
    ends: TagEnds,
    open: Vec<Element<'a>>,
    link: Option<Link>,
    base: Option<Url>,
    unresolved: bool,
    in_head: bool,
    cut: bool,
}

impl<'a> Converter<'a> {
    fn new(html: &str, base: Option<Url>) -> Self {
        Converter {
            writer: Writer::default(),
            ends: TagEnds::new(html),
            open: Vec::new(),
            link: None,
            base,
            unresolved: false,
            in_head: false,
            cut: false,
        }
    }

    fn look(&self) -> Look {
        self.open.last().map(|e| e.look).unwrap_or_default()
    }

    fn text(&mut self, s: &str) {
        let look = self.look();
        if !self.in_head && !look.removed && !look.invisible && !look.tiny {
            self.writer.text(s, look.pre);
        }
    }

    fn close_link(&mut self) {
        let Some(link) = self.link.take() else {
            return;
        };
        let text = self.writer.out[link.start..].trim();
        if text.is_empty() {
            if link.has_image {
                self.writer.settle();
                self.writer.out.push_str(&link.target);
            }
        } else if !names_target(text, &link.target) {
            self.writer.out.push_str(" (");
            self.writer.out.push_str(&link.target);
            self.writer.out.push(')');
        }
    }

    fn breaks_for(&mut self, name: &str) {
        if in_list(name, PARAGRAPH_ELEMENTS) {
            self.writer.line_break(2);
        } else if in_list(name, LINE_ELEMENTS) {
            self.writer.line_break(1);
        }
    }

    fn end(&mut self, name: &'a str) {
        if name.eq_ignore_ascii_case("head") {
            self.in_head = false;
            return;
        }
        let key = name_key(name);
        let Some(at) = self.open.iter().rposition(|e| e.key == key) else {
            return;
        };
        let removed = self.open[at].look.removed;
        self.open.truncate(at);
        if self.link.as_ref().is_some_and(|link| link.depth >= at) {
            self.close_link();
        }
        if !removed {
            self.breaks_for(name);
            if name.eq_ignore_ascii_case("li") {
                self.writer.bullet = false;
            }
        }
    }

    fn end_implied(&mut self, name: &str) {
        let Some(last) = self.open.last().map(|e| e.name) else {
            return;
        };
        let block = in_list(name, PARAGRAPH_ELEMENTS) || in_list(name, LINE_ELEMENTS);
        let sibling = SIBLING_GROUPS.iter().any(|group| in_list(name, group) && in_list(last, group));
        if sibling || (block && last.eq_ignore_ascii_case("p")) {
            self.end(last);
        }
    }

    fn start(&mut self, name: &'a str, tag: &'a str) {
        if name.eq_ignore_ascii_case("head") {
            self.in_head = true;
            return;
        }
        if name.eq_ignore_ascii_case("base") && self.base.is_none() {
            self.base = attribute(&attributes(tag), "href").and_then(base_address);
        }
        if self.in_head {
            if in_list(name, HEAD_ELEMENTS) {
                return;
            }
            self.in_head = false;
        }
        self.end_implied(name);
        let found = attributes(tag);
        let mut look = self.look();
        if name.eq_ignore_ascii_case("pre") {
            look.pre = true;
        }
        if attribute(&found, "hidden").is_some() {
            look.removed = true;
        }
        if let Some(style) = attribute(&found, "style") {
            apply_style(&mut look, style);
        }
        if !look.removed {
            self.breaks_for(name);
            if !look.invisible || name.eq_ignore_ascii_case("a") {
                self.mark(name, &found);
            }
        }
        if in_list(name, VOID_ELEMENTS) {
            return;
        }
        if self.open.len() >= MAX_OPEN_ELEMENTS {
            self.cut = true;
            return;
        }
        self.open.push(Element { name, key: name_key(name), look });
    }

    fn mark(&mut self, name: &str, found: &[(&str, &str)]) {
        match name.to_ascii_lowercase().as_str() {
            "br" => self.writer.extra_break(),
            "td" | "th" => self.writer.gap(),
            "li" => self.writer.bullet = true,
            "img" => {
                if let Some(link) = self.link.as_mut() {
                    link.has_image = true;
                }
                if let Some(alt) = attribute(found, "alt") {
                    self.writer.text(alt, false);
                }
            }
            "a" => {
                self.close_link();
                self.unresolved |= self.base.is_none() && attribute(found, "href").is_some();
                let target = attribute(found, "href").and_then(|href| link_target(href, self.base.as_ref()));
                self.link = target.map(|target| Link {
                    target,
                    start: self.writer.out.len(),
                    depth: self.open.len(),
                    has_image: false,
                });
            }
            _ => {}
        }
    }

    fn markup(&mut self, rest: &'a str) -> Option<&'a str> {
        if let Some(body) = rest.strip_prefix("<!--") {
            if let Some(tail) = body.strip_prefix('>').or_else(|| body.strip_prefix("->")) {
                return Some(tail);
            }
            return body.find("-->").map(|at| &body[at + 3..]);
        }
        let after = &rest[1..];
        if after.starts_with(['!', '?']) {
            return after.find('>').map(|at| &after[at + 1..]);
        }
        let (closing, named) = match after.strip_prefix('/') {
            Some(tail) => (true, tail),
            None => (false, after),
        };
        if !named.starts_with(|c: char| c.is_ascii_alphabetic()) {
            if closing {
                return named.find('>').map(|at| &named[at + 1..]);
            }
            self.text("<");
            return Some(after);
        }
        let name = tag_name(named);
        let end = self.ends.find(named)?;
        let tail = &named[end + 1..];
        if closing {
            self.end(name);
            return Some(tail);
        }
        if in_list(name, SKIPPED_ELEMENTS) {
            let at = find_closing_tag(tail, name)?;
            let close = tail[at..].find('>')?;
            return Some(&tail[at + close + 1..]);
        }
        self.start(name, &named[name.len()..end]);
        Some(tail)
    }

    fn run(mut self, html: &'a str, shortened: bool) -> Result<String, Url> {
        let mut rest = html;
        while !self.cut {
            let Some(at) = rest.find('<') else {
                self.text(rest);
                break;
            };
            self.text(&rest[..at]);
            match self.markup(&rest[at..]) {
                Some(tail) => rest = tail,
                None => self.cut = true,
            }
            self.cut |= self.writer.out.len() > MAX_OUTPUT_BYTES;
        }
        if let Some(base) = self.base.take().filter(|_| self.unresolved) {
            return Err(base);
        }
        self.close_link();
        if (self.cut || shortened || self.look().removed) && !self.writer.out.is_empty() {
            self.writer.bullet = false;
            self.writer.line_break(2);
            self.writer.text(REST_NOT_SHOWN, false);
        }
        Ok(self.writer.out)
    }
}

pub(crate) fn from_html(html: &str) -> String {
    let mut end = html.len().min(MAX_INPUT_BYTES);
    while !html.is_char_boundary(end) {
        end -= 1;
    }
    let kept = &html[..end];
    let shortened = end < html.len();
    Converter::new(kept, None)
        .run(kept, shortened)
        .or_else(|base| Converter::new(kept, Some(base)).run(kept, shortened))
        .unwrap_or_default()
}
