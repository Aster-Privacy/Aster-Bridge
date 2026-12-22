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
const SKIPPED: &str = "Fallback";

pub(super) struct Tag {
    pub name: String,
    values: Vec<(String, bool, String)>,
}

pub(super) enum Piece {
    Open(Tag),
    Close(String),
    Text(String),
    End,
}

pub(super) struct Xml<'a> {
    reader: Reader<&'a [u8]>,
    path: Vec<String>,
    is_empty: bool,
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
        for value in start.attributes().with_checks(false) {
            let value = value.map_err(damaged)?;
            if values.len() == MOST_VALUES {
                return Err(Problem::Damaged);
            }
            let (name, is_linked) = local(value.key.as_ref())?;
            let content = value.normalized_value(XmlVersion::Implicit1_0).map_err(damaged)?;
            values.push((name, is_linked, content.into_owned()));
        }
        Ok(Self { name, values })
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
        Self { reader: Reader::from_str(text.trim_start_matches('\u{feff}')), path: Vec::new(), is_empty: false }
    }

    pub(super) fn is_in(&self, parents: &[&str]) -> bool {
        let above = self.path.len().saturating_sub(1);
        let Some(first) = above.checked_sub(parents.len()) else {
            return false;
        };
        self.path[first..above].iter().zip(parents).all(|(name, parent)| name == parent)
    }

    pub(super) fn next(&mut self) -> Result<Piece, Problem> {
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
        let tag = Tag::of(start)?;
        if self.path.len() == DEEPEST {
            return Err(Problem::Damaged);
        }
        self.path.push(tag.name.clone());
        if tag.name != SKIPPED {
            return Ok(Some(tag));
        }
        self.skip(0)?;
        Ok(None)
    }

    fn close(&mut self) -> Result<Piece, Problem> {
        self.path.pop().map(Piece::Close).ok_or(Problem::Damaged)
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
