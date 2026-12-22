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
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use super::Problem;

const DEEPEST: usize = 256;
const MOST_VALUES: usize = 200;
const MOST_PREFIXES: usize = 1_000;
const MOST_REQUIRED: usize = 32;
const VERSIONS: &str = "AlternateContent";
const CHOICE: &str = "Choice";
const FALLBACK: &str = "Fallback";
const PREFIX: &str = "xmlns:";
const ENDS_WORD: &[&str] = &["p", "tc", "br", "tab", "v"];
const PLACES: &[&str] = &[
    "align", "posOffset", "pctPosHOffset", "pctPosVOffset", "pctWidth", "pctHeight", "col", "colOff", "row",
    "rowOff",
];
const OFFICE: &str = "http://schemas.microsoft.com/office/";
const SUPPORTED: &[&str] = &[
    "word/2010/wordml", "word/2010/wordprocessingShape", "word/2010/wordprocessingGroup",
    "word/2010/wordprocessingCanvas", "word/2010/wordprocessingInk", "word/2010/wordprocessingDrawing",
    "word/2012/wordml", "word/2012/wordprocessingDrawing", "word/2015/wordml/symex", "word/2016/wordml/cid",
    "word/2018/wordml", "word/2018/wordml/cex", "word/2020/wordml/sdtdatahash",
    "word/2023/wordml/word16du", "word/2024/wordml/sdtformatlock",
    "drawing/2007/8/2/chart", "drawing/2008/diagram", "drawing/2010/main", "drawing/2010/slicer",
    "drawing/2012/main", "drawing/2012/chart", "drawing/2012/slicer", "drawing/2014/main",
    "drawing/2014/chart", "drawing/2014/chartex", "drawing/2015/9/8/chartex", "drawing/2015/10/21/chartex",
    "drawing/2016/5/9/chartex", "drawing/2016/5/10/chartex", "drawing/2016/5/11/chartex",
    "drawing/2016/5/12/chartex", "drawing/2016/5/13/chartex", "drawing/2016/5/14/chartex",
    "drawing/2016/ink", "drawing/2017/model3d",
    "powerpoint/2010/main", "powerpoint/2012/main", "powerpoint/2014/inkAction", "powerpoint/2015/09/main",
    "powerpoint/2016/slidezoom", "powerpoint/2016/sectionzoom", "powerpoint/2016/summaryzoom",
    "spreadsheetml/2009/9/main", "spreadsheetml/2009/9/ac", "spreadsheetml/2010/11/main",
    "spreadsheetml/2011/1/ac",
];

pub(super) struct Tag {
    pub name: String,
    values: Vec<(String, bool, String)>,
    prefixes: Vec<(String, bool)>,
}

pub(super) enum Piece {
    Open(Tag),
    Close(String),
    Text(String),
    Unused(String),
    End,
}

struct Prefix {
    depth: usize,
    name: String,
    is_supported: bool,
}

struct Versions {
    start: usize,
    is_chosen: bool,
    unused: Vec<String>,
}

pub(super) struct Xml<'a> {
    reader: Reader<&'a [u8]>,
    path: Vec<String>,
    is_empty: bool,
    prefixes: Vec<Prefix>,
    versions: Vec<Versions>,
    said: String,
}

fn damaged<E>(_: E) -> Problem {
    Problem::Damaged
}

pub(super) fn text_of(bytes: Vec<u8>) -> Result<String, Problem> {
    let wide = |order: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|pair| order([pair[0], pair[1]])).collect();
        String::from_utf16(&units).map_err(damaged)
    };
    match bytes.as_slice() {
        [0xff, 0xfe, ..] => wide(u16::from_le_bytes),
        [0xfe, 0xff, ..] => wide(u16::from_be_bytes),
        _ => String::from_utf8(bytes).map_err(damaged),
    }
}

pub(super) fn is_on(value: Option<&str>) -> bool {
    !matches!(value, Some("0" | "false" | "off"))
}

fn is_supported(address: &str) -> bool {
    address == "urn:schemas-microsoft-com:vml"
        || address.strip_prefix(OFFICE).is_some_and(|rest| SUPPORTED.contains(&rest))
}

fn has_same_text(one: &str, other: &str) -> bool {
    let letters = |text: &str| text.chars().filter(|ch| !ch.is_whitespace()).collect::<String>();
    letters(one) == letters(other)
}

fn local(name: &[u8]) -> Result<(String, bool), Problem> {
    let name = std::str::from_utf8(name).map_err(damaged)?;
    Ok(match name.split_once(':') {
        Some((_, rest)) => (rest.to_string(), true),
        None => (name.to_string(), false),
    })
}

impl Tag {
    fn of(start: &BytesStart<'_>) -> Result<Self, Problem> {
        let (name, _) = local(start.name().as_ref())?;
        let mut values = Vec::new();
        let mut prefixes = Vec::new();
        for value in start.attributes().with_checks(false) {
            let value = value.map_err(damaged)?;
            if values.len() + prefixes.len() == MOST_VALUES {
                return Err(Problem::Damaged);
            }
            let (name, is_linked) = local(value.key.as_ref())?;
            let content = value.normalized_value(XmlVersion::Implicit1_0).map_err(damaged)?;
            if value.key.as_ref().starts_with(PREFIX.as_bytes()) {
                prefixes.push((name, is_supported(&content)));
                continue;
            }
            values.push((name, is_linked, content.into_owned()));
        }
        Ok(Self { name, values, prefixes })
    }

    pub(super) fn value(&self, name: &str) -> Option<&str> {
        self.values.iter().find(|value| value.0 == name).map(|value| value.2.as_str())
    }

    pub(super) fn own(&self, name: &str) -> Option<&str> {
        self.values.iter().find(|value| value.0 == name && !value.1).map(|value| value.2.as_str())
    }

    pub(super) fn linked(&self, name: &str) -> Option<&str> {
        self.values.iter().find(|value| value.0 == name && value.1).map(|value| value.2.as_str())
    }
}

impl<'a> Xml<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            reader: Reader::from_str(text.trim_start_matches('\u{feff}')),
            path: Vec::new(),
            is_empty: false,
            prefixes: Vec::new(),
            versions: Vec::new(),
            said: String::new(),
        }
    }

    pub(super) fn is_in(&self, parents: &[&str]) -> bool {
        self.ends_with(self.path.len().saturating_sub(1), parents)
    }

    pub(super) fn has_open(&self, names: &[&str]) -> bool {
        self.ends_with(self.path.len(), names)
    }

    fn ends_with(&self, end: usize, parents: &[&str]) -> bool {
        let mut names = self.path[..end]
            .iter()
            .rev()
            .filter(|name| ![VERSIONS, CHOICE, FALLBACK].contains(&name.as_str()));
        parents.iter().rev().all(|parent| names.next().is_some_and(|name| name == parent))
    }

    pub(super) fn next(&mut self) -> Result<Piece, Problem> {
        let piece = self.read()?;
        if let Piece::Text(text) = &piece {
            let is_place = self.path.last().is_some_and(|name| PLACES.contains(&name.as_str()));
            if !self.versions.is_empty() && !is_place {
                self.said.push_str(text);
            }
        }
        Ok(piece)
    }

    fn read(&mut self) -> Result<Piece, Problem> {
        loop {
            if self.is_empty {
                self.is_empty = false;
                return self.close();
            }
            match self.reader.read_event().map_err(damaged)? {
                Event::Start(start) => {
                    if let Some(tag) = self.open(&start)? {
                        return Ok(Piece::Open(tag));
                    }
                }
                Event::Empty(start) => {
                    self.is_empty = true;
                    if let Some(tag) = self.open(&start)? {
                        return Ok(Piece::Open(tag));
                    }
                }
                Event::End(_) => return self.close(),
                Event::Text(text) => {
                    return Ok(Piece::Text(text.xml10_content().map_err(damaged)?.into_owned()));
                }
                Event::CData(text) => {
                    return Ok(Piece::Text(text.xml10_content().map_err(damaged)?.into_owned()));
                }
                Event::GeneralRef(entity) => {
                    if let Some(ch) = entity.resolve_char_ref().map_err(damaged)? {
                        return Ok(Piece::Text(ch.to_string()));
                    }
                    let name = entity.decode().map_err(damaged)?;
                    let text = resolve_predefined_entity(&name).ok_or(Problem::Damaged)?;
                    return Ok(Piece::Text(text.to_string()));
                }
                Event::DocType(_) => return Err(Problem::Damaged),
                Event::Eof if self.path.is_empty() => return Ok(Piece::End),
                Event::Eof => return Err(Problem::Damaged),
                Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            }
        }
    }

    fn open(&mut self, start: &BytesStart<'_>) -> Result<Option<Tag>, Problem> {
        let mut tag = Tag::of(start)?;
        if self.path.len() == DEEPEST || self.prefixes.len() + tag.prefixes.len() > MOST_PREFIXES {
            return Err(Problem::Damaged);
        }
        let is_version = self.path.last().is_some_and(|parent| parent == VERSIONS);
        self.path.push(tag.name.clone());
        let depth = self.path.len();
        let prefixes = tag.prefixes.drain(..);
        self.prefixes.extend(prefixes.map(|(name, is_supported)| Prefix { depth, name, is_supported }));
        match tag.name.as_str() {
            VERSIONS => {
                self.versions.push(Versions { start: self.said.len(), is_chosen: false, unused: Vec::new() });
            }
            CHOICE | FALLBACK if is_version && !self.chooses(&tag) => {
                self.leave_version()?;
                return Ok(None);
            }
            _ => {}
        }
        Ok(Some(tag))
    }

    fn supports(&self, required: &str) -> bool {
        let mut names = required.split_whitespace().peekable();
        names.peek().is_some()
            && names.enumerate().all(|(at, name)| {
                let prefix = self.prefixes.iter().rev().find(|prefix| prefix.name == name);
                at < MOST_REQUIRED && prefix.is_some_and(|prefix| prefix.is_supported)
            })
    }

    fn chooses(&mut self, tag: &Tag) -> bool {
        let fits = tag.name == FALLBACK || tag.own("Requires").is_some_and(|required| self.supports(required));
        let Some(versions) = self.versions.last_mut() else {
            return true;
        };
        let chooses = fits && !versions.is_chosen;
        versions.is_chosen |= chooses;
        chooses
    }

    fn leave_version(&mut self) -> Result<(), Problem> {
        let start = self.said.len();
        let mut inner = String::new();
        self.pass(0, |piece| {
            if let Piece::Unused(text) = piece {
                inner.push_str(text);
            }
        })?;
        let text = self.said.split_off(start) + &inner;
        if let Some(versions) = self.versions.last_mut().filter(|_| !text.trim().is_empty()) {
            versions.unused.push(text);
        }
        Ok(())
    }

    fn close(&mut self) -> Result<Piece, Problem> {
        let name = self.path.pop().ok_or(Problem::Damaged)?;
        let depth = self.path.len();
        while self.prefixes.last().is_some_and(|prefix| prefix.depth > depth) {
            self.prefixes.pop();
        }
        if !self.versions.is_empty() && ENDS_WORD.contains(&name.as_str()) {
            self.said.push('\n');
        }
        let closed = if name == VERSIONS { self.versions.pop() } else { None };
        let Some(Versions { start, mut unused, .. }) = closed else {
            return Ok(Piece::Close(name));
        };
        unused.retain(|text| !has_same_text(text, &self.said[start..]));
        if self.versions.is_empty() {
            self.said.clear();
        }
        Ok(match unused.is_empty() {
            true => Piece::Close(name),
            false => Piece::Unused(format!("\n{}\n", unused.join("\n"))),
        })
    }

    pub(super) fn skip(&mut self, levels_up: usize) -> Result<(), Problem> {
        self.pass(levels_up, |_| {})
    }

    pub(super) fn pass(&mut self, levels_up: usize, mut each: impl FnMut(&Piece)) -> Result<(), Problem> {
        let outside = self.path.len().saturating_sub(levels_up + 1);
        while self.path.len() > outside {
            each(&self.next()?);
        }
        Ok(())
    }
}
