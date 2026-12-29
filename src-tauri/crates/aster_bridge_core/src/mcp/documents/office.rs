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
use super::xml::{text_of, Piece, Xml};
use super::zip::{plain_name, Package};
use super::{sheets, slides, words, Contents, Family, Problem, Reply, MOST_TEXT};

const FOLDERS_UP: &str = "..";
const ENDS_LINE: &[&str] = &["p", "v", "comment", "threadedComment"];

pub(super) struct Link {
    pub id: String,
    pub kind: String,
    pub part: String,
}

#[derive(Default)]
pub(super) struct Output {
    text: String,
    unseen: String,
    heading: Option<String>,
    pub left_out: bool,
    pub is_cut: bool,
    pub is_unchecked: bool,
    pub colors_unchecked: bool,
}

struct Row {
    cells: Vec<String>,
    is_hidden: bool,
}

pub(super) struct Flow<'o> {
    pub output: &'o mut Output,
    cells: Vec<String>,
    rows: Vec<Row>,
}

fn push_within(text: &mut String, more: &str) -> bool {
    let room = MOST_TEXT.saturating_sub(text.len());
    let fits = more.len() <= room;
    text.push_str(&more[..more.floor_char_boundary(room)]);
    fits
}

fn end_line(text: &mut String) {
    let kept = text.trim_end_matches([' ', '\t']).len();
    text.truncate(kept);
    if !text.is_empty() && !text.ends_with("\n\n") {
        text.push('\n');
    }
}

impl Output {
    pub(super) fn miss(&mut self) {
        self.left_out = true;
        self.is_unchecked = true;
    }

    pub(super) fn push(&mut self, text: &str) {
        if !text.trim().is_empty() {
            self.show_heading();
        }
        if self.heading.is_none() {
            self.is_cut |= !push_within(&mut self.text, text);
        }
    }

    pub(super) fn hide(&mut self, text: &str) {
        self.left_out |= !text.trim().is_empty();
        self.note(text);
    }

    pub(super) fn note(&mut self, text: &str) {
        self.is_unchecked |= !push_within(&mut self.unseen, text);
    }

    pub(super) fn hide_output(&mut self, other: Output) {
        self.left_out |= other.left_out;
        self.colors_unchecked |= other.colors_unchecked;
        self.is_unchecked |= other.is_unchecked || other.is_cut;
        for text in [other.text, other.unseen] {
            self.hide(&text);
            self.end_line();
        }
    }

    pub(super) fn note_output(&mut self, other: Output) {
        self.is_unchecked |= other.is_unchecked || other.is_cut;
        for text in [other.text, other.unseen] {
            self.note(&text);
            self.end_line();
        }
    }

    pub(super) fn is_unseen_full(&self) -> bool {
        self.unseen.len() + char::MAX.len_utf8() > MOST_TEXT
    }

    pub(super) fn into_text(self) -> String {
        self.text
    }

    fn show_heading(&mut self) {
        let Some(heading) = self.heading.take() else {
            return;
        };
        self.text.truncate(self.text.trim_end().len());
        let gap = if self.text.is_empty() { "" } else { "\n\n" };
        self.is_cut |= !push_within(&mut self.text, &format!("{gap}{heading}\n"));
    }

    pub(super) fn end_line(&mut self) {
        end_line(&mut self.unseen);
        if self.heading.is_none() {
            end_line(&mut self.text);
        }
    }

    pub(super) fn head(&mut self, heading: String) {
        self.heading = Some(heading);
    }

    pub(super) fn finish(self, family: Family) -> Reply {
        let text = self.text.trim().to_string();
        let unseen = self.unseen.trim().to_string();
        let unchecked = self.is_unchecked || self.is_cut;
        if text.is_empty() && unseen.is_empty() && !unchecked {
            return Err(Problem::NoText);
        }
        Ok(Contents { family, text, unseen, left_out: self.left_out, cut: self.is_cut, unchecked, colors_unchecked: self.colors_unchecked })
    }
}

impl<'o> Flow<'o> {
    pub(super) fn new(output: &'o mut Output) -> Self {
        Self { output, cells: Vec::new(), rows: Vec::new() }
    }

    pub(super) fn push(&mut self, text: &str) {
        match self.cells.last_mut() {
            Some(cell) => self.output.is_cut |= !push_within(cell, text),
            None => self.output.push(text),
        }
    }

    pub(super) fn end_line(&mut self) {
        match self.cells.last_mut() {
            Some(cell) => {
                end_line(cell);
                end_line(&mut self.output.unseen);
            }
            None => self.output.end_line(),
        }
    }

    pub(super) fn open_row(&mut self) {
        self.rows.push(Row { cells: Vec::new(), is_hidden: false });
    }

    pub(super) fn hide_row(&mut self) {
        if let Some(row) = self.rows.last_mut() {
            row.is_hidden = true;
        }
    }

    pub(super) fn open_cell(&mut self) {
        self.cells.push(String::new());
    }

    pub(super) fn close_cell(&mut self) {
        let (Some(cell), Some(row)) = (self.cells.pop(), self.rows.last_mut()) else {
            return;
        };
        row.cells.push(cell.split_whitespace().collect::<Vec<_>>().join(" "));
    }

    pub(super) fn close_row(&mut self) {
        let Some(row) = self.rows.pop() else {
            return;
        };
        let has_text = row.cells.iter().any(|cell| !cell.is_empty());
        if row.is_hidden {
            self.output.hide(&row.cells.join("\t"));
            self.output.end_line();
        } else if has_text {
            self.push(&row.cells.join("\t"));
            self.end_line();
        }
    }
}

fn resolved(from: &str, target: &str) -> String {
    let target = target.replace('\\', "/");
    let base = match target.starts_with('/') {
        true => "",
        false => from.rsplit_once('/').map_or("", |(folder, _)| folder),
    };
    let mut path: Vec<&str> = Vec::new();
    for step in base.split('/').chain(target.split('/')) {
        match step {
            "" | "." => {}
            FOLDERS_UP => {
                path.pop();
            }
            _ => path.push(step),
        }
    }
    plain_name(&path.join("/"))
}

pub(super) fn links(package: &mut Package<'_>, part: &str) -> Result<Vec<Link>, Problem> {
    let (folder, name) = part.rsplit_once('/').unwrap_or(("", part));
    let place = plain_name(&format!("{folder}/_rels/{name}.rels"));
    let mut found = Vec::new();
    let Some(text) = text_part(package, &place)? else {
        return Ok(found);
    };
    let mut xml = Xml::new(&text);
    loop {
        match xml.next()? {
            Piece::Open(tag) if tag.name == "Relationship" => {
                let is_outside = tag.value("TargetMode").is_some_and(|mode| mode.eq_ignore_ascii_case("external"));
                if is_outside {
                    continue;
                }
                let value = |name: &str| tag.value(name).unwrap_or_default();
                found.push(Link {
                    id: value("Id").to_string(),
                    kind: value("Type").rsplit('/').next().unwrap_or_default().to_string(),
                    part: resolved(part, value("Target")),
                });
            }
            Piece::End => return Ok(found),
            _ => {}
        }
    }
}

pub(super) fn text_part(package: &mut Package<'_>, name: &str) -> Result<Option<String>, Problem> {
    package.part(name)?.map(text_of).transpose()
}

pub(super) fn hide_part(package: &mut Package<'_>, part: &str, output: &mut Output) {
    output.left_out = true;
    output.is_unchecked |= hide_all(package, part, output).is_err();
    output.end_line();
}

fn hide_all(package: &mut Package<'_>, part: &str, output: &mut Output) -> Result<(), Problem> {
    let text = text_part(package, part)?.ok_or(Problem::Damaged)?;
    let mut xml = Xml::new(&text);
    while !output.is_unseen_full() {
        match xml.next()? {
            Piece::End => return Ok(()),
            piece => hide_piece(&piece, output),
        }
    }
    Err(Problem::TooBig)
}

pub(super) fn hide_piece(piece: &Piece, output: &mut Output) {
    if let Piece::Text(text) | Piece::Unused(text) = piece {
        output.left_out |= !text.trim().is_empty();
    }
    note_piece(piece, output);
}

pub(super) fn note_piece(piece: &Piece, output: &mut Output) {
    match piece {
        Piece::Text(text) | Piece::Unused(text) => output.note(text),
        Piece::Close(name) if ENDS_LINE.contains(&name.as_str()) => output.end_line(),
        _ => {}
    }
}

fn root_of(text: &str) -> Result<String, Problem> {
    let mut xml = Xml::new(text);
    loop {
        match xml.next()? {
            Piece::Open(tag) => return Ok(tag.name),
            Piece::End => return Err(Problem::Damaged),
            _ => {}
        }
    }
}

pub(super) fn read(data: &[u8]) -> Reply {
    let mut package = Package::open(data)?;
    let main = links(&mut package, "")?.into_iter().find(|link| link.kind == "officeDocument");
    let main = main.ok_or(Problem::Unsupported)?.part;
    if main.ends_with(".bin") {
        return Err(Problem::Unsupported);
    }
    let text = text_part(&mut package, &main)?.ok_or(Problem::Damaged)?;
    match root_of(&text)?.as_str() {
        "document" => words::read(&mut package, &main, &text),
        "workbook" => sheets::read(&mut package, &main, &text),
        "presentation" => slides::read(&mut package, &main, &text),
        _ => Err(Problem::Unsupported),
    }
}
