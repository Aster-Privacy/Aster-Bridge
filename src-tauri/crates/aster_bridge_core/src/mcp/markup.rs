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
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use html5ever::interface::tree_builder::Tracer;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{Doctype, Tag, TagKind, Token, TokenSink, TokenSinkResult};
use html5ever::tree_builder::{
    ElementFlags, NodeOrText, QuirksMode, TreeBuilder, TreeBuilderOpts, TreeSink,
};
use html5ever::{ns, Attribute, ExpandedName, LocalName, QualName};

use super::text::decode;

const MOST_WORK: usize = 10_000_000;
const WORK_PER_BYTE: usize = 8;
const WORK_PER_ELEMENT: usize = 32;
const WORK_PER_FORMAT: usize = 4;
const FEWEST_BEFORE_MEASURING: usize = 64;
const DOCUMENT: usize = 0;
const NUMBER: &str = "tag";
const FORMATTING: &[&str] = &[
    "a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u",
];

pub(super) struct Ending {
    at: usize,
    closes_itself: bool,
}

pub(super) fn scan_attributes<'a>(text: &'a str, mut found: impl FnMut(&'a str, &'a str)) -> Option<Ending> {
    let bytes = text.as_bytes();
    let past = |from: usize, is_passed: fn(u8) -> bool| {
        bytes[from..].iter().position(|byte| !is_passed(*byte)).map_or(bytes.len(), |len| from + len)
    };
    let past_spaces = |from| past(from, |byte| byte.is_ascii_whitespace());
    let mut at = 0;
    loop {
        let start = past(at, |byte| byte == b'/' || byte.is_ascii_whitespace());
        if *bytes.get(start)? == b'>' {
            let closes_itself = start > at && bytes[start - 1] == b'/';
            return Some(Ending { at: start, closes_itself });
        }
        at = past(start + 1, |byte| !matches!(byte, b'=' | b'/' | b'>') && !byte.is_ascii_whitespace());
        let name = &text[start..at];
        let equals = past_spaces(at);
        if bytes.get(equals) != Some(&b'=') {
            found(name, "");
            continue;
        }
        let start = past_spaces(equals + 1);
        match bytes.get(start) {
            Some(b'"' | b'\'') => {
                let quote = char::from(bytes[start]);
                let inside = &text[start + 1..];
                let Some(len) = inside.find(quote) else {
                    found(name, inside);
                    return None;
                };
                found(name, &inside[..len]);
                at = start + 1 + len + 1;
            }
            _ => {
                at = past(start, |byte| byte != b'>' && !byte.is_ascii_whitespace());
                found(name, &text[start..at]);
            }
        }
    }
}

fn after_comment(rest: &str) -> &str {
    let mut body = &rest[4..];
    if let Some(after) = body.strip_prefix('>').or_else(|| body.strip_prefix("->")) {
        return after;
    }
    while let Some(at) = body.find("--") {
        let after = &body[at + 2..];
        if let Some(after) = after.strip_prefix('>').or_else(|| after.strip_prefix("!>")) {
            return after;
        }
        body = &body[at + 1..];
    }
    ""
}

fn is_tag(text: &str, opening: &str, name: &str) -> bool {
    let len = opening.len() + name.len();
    text.starts_with(opening)
        && text.get(opening.len()..len).is_some_and(|found| found.eq_ignore_ascii_case(name))
        && text[len..].starts_with(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '/' | '>'))
}

fn split_raw_text<'a>(rest: &'a str, name: &str) -> (&'a str, &'a str) {
    let is_script = name == "script";
    let (mut is_escaped, mut is_nested) = (false, false);
    let mut at = 0;
    while let Some(found) = rest[at..].find(['<', '-']) {
        at += found;
        let here = &rest[at..];
        if is_script && !is_escaped && here.starts_with("<!--") {
            is_escaped = true;
            at += 2;
        } else if is_escaped && here.starts_with("-->") {
            (is_escaped, is_nested) = (false, false);
            at += 3;
        } else if is_tag(here, "</", name) {
            if !is_nested {
                let closing = &here[2 + name.len()..];
                let after = scan_attributes(closing, |_, _| {}).map_or("", |end| &closing[end.at + 1..]);
                return (&rest[..at], after);
            }
            is_nested = false;
            at += 1;
        } else {
            is_nested |= is_escaped && is_tag(here, "<", name);
            at += 1;
        }
    }
    (rest, "")
}

fn no_name() -> QualName {
    QualName::new(None, ns!(), LocalName::from(""))
}

#[derive(Clone)]
struct Handle {
    at: usize,
    name: Rc<QualName>,
}

pub(super) enum Kind {
    Element { name: Rc<QualName>, tags: Vec<usize> },
    Text(String),
}

pub(super) struct Node {
    pub(super) kind: Kind,
    pub(super) children: Vec<usize>,
    parent: Option<usize>,
    joins_html: bool,
}

#[derive(Default)]
struct Tree {
    nodes: RefCell<Vec<Node>>,
    lengths: RefCell<Vec<(usize, bool)>>,
    work: Cell<usize>,
}

impl Tree {
    fn worked(&self, amount: usize) {
        self.work.set(self.work.get().saturating_add(amount));
    }

    fn add(&self, kind: Kind, joins_html: bool) -> usize {
        let mut nodes = self.nodes.borrow_mut();
        nodes.push(Node { kind, children: Vec::new(), parent: None, joins_html });
        nodes.len() - 1
    }

    fn element(&self, name: QualName, tags: Vec<usize>, joins_html: bool) -> Handle {
        let name = Rc::new(name);
        let at = self.add(Kind::Element { name: name.clone(), tags }, joins_html);
        Handle { at, name }
    }

    fn unnamed(&self) -> Handle {
        self.element(no_name(), Vec::new(), false)
    }

    fn place_of(&self, child: usize) -> Option<(usize, usize)> {
        let nodes = self.nodes.borrow();
        let parent = nodes[child].parent?;
        let siblings = &nodes[parent].children;
        let place = siblings.iter().rposition(|at| *at == child)?;
        self.worked(siblings.len() - place);
        Some((parent, place))
    }

    fn detach(&self, child: usize) {
        if let Some((parent, place)) = self.place_of(child) {
            let mut nodes = self.nodes.borrow_mut();
            nodes[parent].children.remove(place);
            nodes[child].parent = None;
        }
    }

    fn insert(&self, parent: usize, place: usize, child: NodeOrText<Handle>) {
        let child = match child {
            NodeOrText::AppendNode(node) => node.at,
            NodeOrText::AppendText(text) => {
                let mut nodes = self.nodes.borrow_mut();
                let before = place.checked_sub(1).map(|before| nodes[parent].children[before]);
                if let Some(before) = before {
                    if let Kind::Text(written) = &mut nodes[before].kind {
                        written.push_str(&text);
                        return;
                    }
                }
                drop(nodes);
                self.add(Kind::Text(text.to_string()), false)
            }
        };
        let mut nodes = self.nodes.borrow_mut();
        nodes[parent].children.insert(place, child);
        nodes[child].parent = Some(parent);
    }

    fn free(&self, child: &NodeOrText<Handle>) {
        if let NodeOrText::AppendNode(node) = child {
            self.detach(node.at);
        }
    }

    fn numbers(attributes: &[Attribute]) -> Vec<usize> {
        let number = attributes.iter().find(|attribute| &*attribute.name.local == NUMBER);
        number.and_then(|attribute| attribute.value.parse().ok()).into_iter().collect()
    }
}

impl TreeSink for Tree {
    type Handle = Handle;
    type Output = Self;
    type ElemName<'a> = ExpandedName<'a>;

    fn finish(self) -> Self {
        self
    }

    fn parse_error(&self, _: std::borrow::Cow<'static, str>) {}

    fn get_document(&self) -> Handle {
        if self.nodes.borrow().is_empty() {
            return self.unnamed();
        }
        Handle { at: DOCUMENT, name: Rc::new(no_name()) }
    }

    fn elem_name<'a>(&'a self, target: &'a Handle) -> ExpandedName<'a> {
        self.worked(1);
        target.name.expanded()
    }

    fn create_element(&self, name: QualName, attributes: Vec<Attribute>, flags: ElementFlags) -> Handle {
        let tags = Self::numbers(&attributes);
        self.worked(WORK_PER_ELEMENT);
        for number in &tags {
            if let Some((len, is_used)) = self.lengths.borrow_mut().get_mut(*number) {
                if std::mem::replace(is_used, true) {
                    self.worked(*len);
                }
            }
        }
        self.element(name, tags, flags.mathml_annotation_xml_integration_point)
    }

    fn create_comment(&self, _: StrTendril) -> Handle {
        self.unnamed()
    }

    fn create_pi(&self, _: StrTendril, _: StrTendril) -> Handle {
        self.unnamed()
    }

    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        self.free(&child);
        let end = self.nodes.borrow()[parent.at].children.len();
        self.insert(parent.at, end, child);
    }

    fn append_based_on_parent_node(&self, element: &Handle, before: &Handle, child: NodeOrText<Handle>) {
        let has_parent = self.nodes.borrow()[element.at].parent.is_some();
        match has_parent {
            true => self.append_before_sibling(element, child),
            false => self.append(before, child),
        }
    }

    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) {}

    fn get_template_contents(&self, target: &Handle) -> Handle {
        target.clone()
    }

    fn same_node(&self, one: &Handle, other: &Handle) -> bool {
        self.worked(1);
        one.at == other.at
    }

    fn set_quirks_mode(&self, _: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Handle, child: NodeOrText<Handle>) {
        self.free(&child);
        if let Some((parent, place)) = self.place_of(sibling.at) {
            self.insert(parent, place, child);
        }
    }

    fn add_attrs_if_missing(&self, target: &Handle, attributes: Vec<Attribute>) {
        if let Kind::Element { tags, .. } = &mut self.nodes.borrow_mut()[target.at].kind {
            tags.extend(Self::numbers(&attributes));
        }
    }

    fn remove_from_parent(&self, target: &Handle) {
        self.detach(target.at);
    }

    fn reparent_children(&self, node: &Handle, new_parent: &Handle) {
        let mut nodes = self.nodes.borrow_mut();
        let moved = std::mem::take(&mut nodes[node.at].children);
        self.worked(moved.len());
        for child in &moved {
            nodes[*child].parent = Some(new_parent.at);
        }
        nodes[new_parent.at].children.extend(moved);
    }

    fn is_mathml_annotation_xml_integration_point(&self, handle: &Handle) -> bool {
        self.nodes.borrow()[handle.at].joins_html
    }
}

#[derive(Default)]
struct Counter(Cell<usize>);

impl Tracer for Counter {
    type Handle = Handle;

    fn trace_handle(&self, _: &Handle) {
        self.0.set(self.0.get() + 1);
    }
}

struct Builder<'a> {
    builder: TreeBuilder<Handle, Tree>,
    tags: Vec<&'a str>,
    numbers: HashMap<&'a str, usize>,
    most_work: usize,
    measured: usize,
    opened: usize,
    unsent: String,
}

impl<'a> Builder<'a> {
    fn new(html: &str) -> Self {
        let options = TreeBuilderOpts {
            scripting_enabled: false,
            quirks_mode: QuirksMode::Quirks,
            ..TreeBuilderOpts::default()
        };
        Self {
            builder: TreeBuilder::new(Tree::default(), options),
            tags: Vec::new(),
            numbers: HashMap::new(),
            most_work: MOST_WORK.saturating_add(html.len().saturating_mul(WORK_PER_BYTE)),
            measured: 0,
            opened: 0,
            unsent: String::new(),
        }
    }

    fn is_cut_short(&self) -> bool {
        self.builder.sink.work.get() > self.most_work
    }

    fn is_in_drawing(&self) -> bool {
        self.builder.adjusted_current_node_present_but_not_in_html_namespace()
    }

    fn send(&self, token: Token) -> TokenSinkResult<Handle> {
        self.builder.process_token(token, 1)
    }

    fn send_text(&mut self) {
        if !self.unsent.is_empty() {
            let text = StrTendril::from(std::mem::take(&mut self.unsent));
            let _ = self.send(Token::CharacterTokens(text));
        }
    }

    fn text(&mut self, text: &str, is_encoded: bool) {
        let mut text = text.replace("\r\n", "\n").replace('\r', "\n");
        if is_encoded {
            text = decode(&text);
        }
        self.unsent.extend(text.chars().filter(|ch| *ch != '\0'));
    }

    fn count_formatting(&mut self, kind: TagKind) {
        if self.opened > self.measured.max(FEWEST_BEFORE_MEASURING) {
            let counter = Counter::default();
            self.builder.trace_handles(&counter);
            self.measured = counter.0.get();
            self.opened = 0;
        }
        self.opened += usize::from(kind == TagKind::StartTag);
        self.builder.sink.worked(WORK_PER_FORMAT * (self.measured + self.opened));
    }

    fn number(&mut self, name: &str, inside: &'a str) -> usize {
        let next = self.tags.len();
        let number = match name {
            "a" => next,
            _ => *self.numbers.entry(inside).or_insert(next),
        };
        if number == next {
            self.tags.push(inside);
            self.builder.sink.lengths.borrow_mut().push((inside.len(), false));
        }
        number
    }

    fn attributes(&mut self, name: &str, inside: &'a str) -> Vec<Attribute> {
        if inside.trim().is_empty() {
            return Vec::new();
        }
        let attribute = |name: &str, value: String| Attribute {
            name: QualName::new(None, ns!(), LocalName::from(name)),
            value: StrTendril::from(value),
        };
        let mut attributes = vec![attribute(NUMBER, self.number(name, inside).to_string())];
        let needed: &[&str] = match name {
            "annotation-xml" => &["encoding"],
            "font" => &["color", "face", "size"],
            "input" => &["type"],
            _ => return attributes,
        };
        scan_attributes(inside, |found, value| {
            let found = found.to_ascii_lowercase();
            let is_new = attributes.iter().all(|known| *known.name.local != *found);
            if is_new && needed.contains(&found.as_str()) {
                attributes.push(attribute(&found, decode(value)));
            }
        });
        attributes
    }

    fn tag(&mut self, kind: TagKind, name: &str, inside: &'a str, closes_itself: bool) -> TokenSinkResult<Handle> {
        self.send_text();
        if FORMATTING.contains(&name) {
            self.count_formatting(kind);
        }
        let attributes = match kind {
            TagKind::StartTag => self.attributes(name, inside),
            TagKind::EndTag => Vec::new(),
        };
        self.send(Token::TagToken(Tag {
            kind,
            name: LocalName::from(name),
            self_closing: closes_itself,
            attrs: attributes,
            had_duplicate_attributes: false,
        }))
    }

    fn read_tag(&mut self, kind: TagKind, body: &'a str) -> &'a str {
        let is_past_name = |ch: char| ch.is_ascii_whitespace() || matches!(ch, '/' | '>');
        let (name, inside) = body.split_at(body.find(is_past_name).unwrap_or(body.len()));
        let name = name.to_ascii_lowercase();
        let Some(end) = scan_attributes(inside, |_, _| {}) else {
            return "";
        };
        let rest = &inside[end.at + 1..];
        if matches!(name.as_str(), "frameset" | "frame") {
            return rest;
        }
        match self.tag(kind, &name, &inside[..end.at], end.closes_itself) {
            TokenSinkResult::RawData(raw) => {
                let (inside, after) = split_raw_text(rest, &name);
                self.text(inside, matches!(raw, RawKind::Rcdata));
                let _ = self.tag(TagKind::EndTag, &name, "", false);
                after
            }
            TokenSinkResult::Plaintext => {
                self.text(rest, false);
                ""
            }
            _ => rest,
        }
    }

    fn read(&mut self, html: &'a str) {
        let mut rest = html;
        while let Some(at) = rest.find('<') {
            if self.is_cut_short() {
                return;
            }
            self.text(&rest[..at], true);
            rest = &rest[at..];
            let closing = rest[1..].strip_prefix('/');
            let body = closing.unwrap_or(&rest[1..]);
            if rest.starts_with("<!--") {
                rest = after_comment(rest);
            } else if let Some(inside) = rest.strip_prefix("<![CDATA[").filter(|_| self.is_in_drawing()) {
                let (inside, after) = inside.split_once("]]>").unwrap_or((inside, ""));
                self.text(inside, false);
                rest = after;
            } else if body.starts_with(|ch: char| ch.is_ascii_alphabetic()) {
                let kind = match closing {
                    Some(_) => TagKind::EndTag,
                    None => TagKind::StartTag,
                };
                rest = self.read_tag(kind, body);
            } else if closing.is_some() || body.starts_with(['!', '?']) {
                if let Some(inside) = body.get(..8).filter(|start| start.eq_ignore_ascii_case("!doctype")).map(|_| &body[8..]) {
                    self.send_text();
                    let _ = self.send(Token::DoctypeToken(doctype(inside)));
                }
                rest = body.split_once('>').map_or("", |(_, after)| after);
            } else {
                self.text("<", false);
                rest = body;
            }
        }
        self.text(rest, true);
        self.send_text();
        if !self.is_cut_short() {
            let _ = self.send(Token::EOFToken);
        }
    }
}

fn quoted(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_ascii_start();
    let mark = text.chars().next().filter(|mark| matches!(mark, '"' | '\''))?;
    text[1..].split_once(mark)
}

fn doctype(rest: &str) -> Doctype {
    let (inside, is_closed) = rest.split_once('>').map_or((rest, false), |(inside, _)| (inside, true));
    let inside = inside.trim_ascii();
    let (name, rest) = inside.split_at(inside.find(|ch: char| ch.is_ascii_whitespace()).unwrap_or(inside.len()));
    let mut doctype = Doctype {
        name: (!name.is_empty()).then(|| name.to_ascii_lowercase().into()),
        public_id: None,
        system_id: None,
        force_quirks: name.is_empty() || !is_closed,
    };
    let rest = rest.trim_ascii_start();
    if rest.is_empty() {
        return doctype;
    }
    let (keyword, ids) = rest.split_at_checked(6).unwrap_or_default();
    let is_public = keyword.eq_ignore_ascii_case("public");
    let Some((first, after)) = quoted(ids).filter(|_| is_public || keyword.eq_ignore_ascii_case("system")) else {
        doctype.force_quirks = true;
        return doctype;
    };
    if !is_public {
        doctype.system_id = Some(first.into());
        return doctype;
    }
    doctype.public_id = Some(first.into());
    doctype.system_id = quoted(after).map(|(second, _)| second.into());
    doctype.force_quirks |= doctype.system_id.is_none() && !after.trim_ascii().is_empty();
    doctype
}

pub(super) struct Page<'a> {
    pub(super) nodes: Vec<Node>,
    pub(super) tags: Vec<&'a str>,
    pub(super) is_cut_short: bool,
}

impl<'a> Page<'a> {
    pub(super) fn of(html: &'a str) -> Self {
        let mut builder = Builder::new(html);
        builder.read(html);
        Self {
            is_cut_short: builder.is_cut_short(),
            tags: builder.tags,
            nodes: builder.builder.sink.nodes.into_inner(),
        }
    }

    pub(super) fn top(&self) -> &[usize] {
        self.nodes.first().map_or(&[], |document| &document.children)
    }

    pub(super) fn text_of(&self, node: &Node) -> String {
        let written = |at: &usize| match &self.nodes[*at].kind {
            Kind::Text(text) => Some(text.as_str()),
            Kind::Element { .. } => None,
        };
        node.children.iter().filter_map(written).collect()
    }
}

#[cfg(test)]
#[path = "markup_tests.rs"]
mod tests;
