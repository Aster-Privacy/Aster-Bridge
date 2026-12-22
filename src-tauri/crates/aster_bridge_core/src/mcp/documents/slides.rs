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
use super::office::{hide_part, hide_piece, links, text_part, Flow, Output};
use super::xml::{is_on, Piece, Tag, Xml};
use super::zip::Package;
use super::{Family, Problem, Reply};

const NOTES: &str = "notesSlide";
const UNREAD: &[&str] = &["chart", "chartEx", "diagramData", "comments"];

fn is_set(tag: &Tag, name: &str) -> bool {
    tag.own(name).is_some_and(|value| is_on(Some(value)))
}

fn open(tag: &Tag, xml: &mut Xml<'_>, flow: &mut Flow<'_>) -> Result<(), Problem> {
    match tag.name.as_str() {
        "cNvPr" if is_set(tag, "hidden") => {
            flow.output.left_out = true;
            xml.pass(2, |piece| hide_piece(piece, flow.output))?;
        }
        "ph" if tag.own("type") == Some("sldNum") => xml.skip(3)?,
        "tr" => flow.open_row(),
        "tc" => flow.open_cell(),
        "br" => flow.push("\n"),
        _ => {}
    }
    Ok(())
}

pub(super) fn tell(text: &str, output: &mut Output) -> Result<(), Problem> {
    let mut xml = Xml::new(text);
    let mut flow = Flow::new(output);
    let mut is_text = false;
    while !flow.output.is_cut {
        match xml.next()? {
            Piece::Open(tag) if tag.name == "t" => is_text = true,
            Piece::Open(tag) => open(&tag, &mut xml, &mut flow)?,
            Piece::Close(name) => match name.as_str() {
                "t" => is_text = false,
                "p" => flow.end_line(),
                "tc" => flow.close_cell(),
                "tr" => flow.close_row(),
                _ => {}
            },
            Piece::Text(text) if is_text => flow.push(&text),
            Piece::Text(_) => {}
            Piece::Unused(text) => flow.output.hide(&text),
            Piece::End => return Ok(()),
        }
    }
    Ok(())
}

fn order(text: &str) -> Result<Vec<String>, Problem> {
    let mut xml = Xml::new(text);
    let mut found = Vec::new();
    loop {
        match xml.next()? {
            Piece::Open(tag) if tag.name == "sldId" => found.extend(tag.linked("id").map(str::to_string)),
            Piece::End => return Ok(found),
            _ => {}
        }
    }
}

fn is_shown(text: &str) -> Result<bool, Problem> {
    let mut xml = Xml::new(text);
    loop {
        match xml.next()? {
            Piece::Open(tag) => return Ok(is_on(tag.own("show"))),
            Piece::End => return Err(Problem::Damaged),
            _ => {}
        }
    }
}

pub(super) fn read(package: &mut Package<'_>, main: &str, text: &str) -> Reply {
    let slides = links(package, main)?;
    let mut output = Output::default();
    for (at, id) in order(text)?.iter().enumerate() {
        if output.is_cut {
            break;
        }
        let Some(slide) = slides.iter().find(|link| link.id == *id) else {
            continue;
        };
        let text = text_part(package, &slide.part)?.ok_or(Problem::Damaged)?;
        if !is_shown(&text)? {
            hide_part(package, &slide.part, &mut output);
            for link in links(package, &slide.part)? {
                if link.kind == NOTES || UNREAD.contains(&link.kind.as_str()) {
                    hide_part(package, &link.part, &mut output);
                }
            }
            continue;
        }
        output.head(format!("Slide {}:", at + 1));
        tell(&text, &mut output)?;
        for link in links(package, &slide.part)? {
            if link.kind == NOTES {
                let notes = text_part(package, &link.part)?.ok_or(Problem::Damaged)?;
                output.head(format!("Notes for slide {}:", at + 1));
                tell(&notes, &mut output)?;
            }
            if UNREAD.contains(&link.kind.as_str()) {
                hide_part(package, &link.part, &mut output);
            }
        }
    }
    output.finish(Family::Slides)
}
