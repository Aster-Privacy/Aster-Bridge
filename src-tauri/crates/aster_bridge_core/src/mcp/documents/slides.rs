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

const TURNS_IN_DEGREE: f64 = 60_000.0;
const NOTES: &str = "notesSlide";
const UNREAD: &[&str] = &["chart", "chartEx", "diagramData", "comments"];

fn is_set(tag: &Tag, name: &str) -> bool {
    tag.own(name).is_some_and(|value| is_on(Some(value)))
}

type Pair = (f64, f64);

#[derive(Clone, Copy)]
struct Area {
    center: Pair,
    half: Pair,
}

#[derive(Clone, Copy, Default)]
struct Place {
    turn: f64,
    is_flipped: (bool, bool),
    off: Option<Pair>,
    ext: Option<Pair>,
    inner_off: Option<Pair>,
    inner_ext: Option<Pair>,
}

struct Places {
    size: Option<Pair>,
    groups: Vec<Place>,
    current: Place,
}

fn pair(tag: &Tag, first: &str, second: &str) -> Option<Pair> {
    let number = |name: &str| tag.own(name)?.trim().parse::<f64>().ok().filter(|number| number.is_finite());
    Some((number(first)?, number(second)?))
}

fn area(off: Pair, ext: Pair) -> Area {
    let half = (ext.0 / 2.0, ext.1 / 2.0);
    Area { center: (off.0 + half.0, off.1 + half.1), half }
}

impl Area {
    fn turned(self, turn: f64, around: Pair) -> Self {
        if turn == 0.0 {
            return self;
        }
        let (sin, cos) = (turn / TURNS_IN_DEGREE).to_radians().sin_cos();
        let (x, y) = (self.center.0 - around.0, self.center.1 - around.1);
        let reach = self.half.0.hypot(self.half.1);
        Self { center: (around.0 + x * cos - y * sin, around.1 + x * sin + y * cos), half: (reach, reach) }
    }

    fn is_off(&self, size: Pair) -> bool {
        let is_past = |center: f64, half: f64, end: f64| center + half < 0.0 || center - half > end;
        is_past(self.center.0, self.half.0, size.0) || is_past(self.center.1, self.half.1, size.1)
    }
}

impl Place {
    fn of(tag: &Tag) -> Self {
        Self {
            turn: tag.own("rot").and_then(|turn| turn.parse().ok()).unwrap_or_default(),
            is_flipped: (is_set(tag, "flipH"), is_set(tag, "flipV")),
            ..Self::default()
        }
    }

    fn area(&self) -> Option<Area> {
        let whole = area(self.off?, self.ext?);
        Some(whole.turned(self.turn, whole.center))
    }

    fn outward(&self, inner: Area) -> Area {
        let (Some(off), Some(ext), Some(inner_off), Some(inner_ext)) =
            (self.off, self.ext, self.inner_off, self.inner_ext)
        else {
            return inner;
        };
        let whole = area(off, ext);
        let scale = |outer: f64, inner: f64| if inner == 0.0 { 1.0 } else { outer / inner };
        let by = (scale(ext.0, inner_ext.0), scale(ext.1, inner_ext.1));
        let flip = |at: f64, middle: f64, is_flipped: bool| if is_flipped { 2.0 * middle - at } else { at };
        let x = off.0 + (inner.center.0 - inner_off.0) * by.0;
        let y = off.1 + (inner.center.1 - inner_off.1) * by.1;
        let center = (flip(x, whole.center.0, self.is_flipped.0), flip(y, whole.center.1, self.is_flipped.1));
        Area { center, half: (inner.half.0 * by.0, inner.half.1 * by.1) }.turned(self.turn, whole.center)
    }
}

impl Places {
    fn read(&mut self, tag: &Tag) {
        match tag.name.as_str() {
            "off" => self.current.off = pair(tag, "x", "y"),
            "ext" => self.current.ext = pair(tag, "cx", "cy"),
            "chOff" => self.current.inner_off = pair(tag, "x", "y"),
            "chExt" => self.current.inner_ext = pair(tag, "cx", "cy"),
            _ => {}
        }
    }

    fn is_off(&self) -> bool {
        let (Some(size), Some(area)) = (self.size, self.current.area()) else {
            return false;
        };
        self.groups.iter().rev().fold(area, |area, group| group.outward(area)).is_off(size)
    }

    fn close(&mut self, xml: &mut Xml<'_>, flow: &mut Flow<'_>) -> Result<(), Problem> {
        if xml.has_open(&["grpSp", "grpSpPr"]) {
            if let Some(group) = self.groups.last_mut() {
                *group = self.current;
            }
            return Ok(());
        }
        let levels_up = match (xml.has_open(&["spPr"]), xml.has_open(&["graphicFrame"])) {
            (true, _) => 1,
            (_, true) => 0,
            _ => return Ok(()),
        };
        if self.is_off() {
            xml.pass(levels_up, |piece| hide_piece(piece, flow.output))?;
            flow.end_line();
        }
        Ok(())
    }
}

fn open(tag: &Tag, xml: &mut Xml<'_>, flow: &mut Flow<'_>, places: &mut Places) -> Result<(), Problem> {
    match tag.name.as_str() {
        "grpSp" => places.groups.push(Place::default()),
        "xfrm" => places.current = Place::of(tag),
        "off" | "ext" | "chOff" | "chExt" if xml.is_in(&["xfrm"]) => places.read(tag),
        "cNvPr" if is_set(tag, "hidden") => {
            flow.output.left_out = true;
            if xml.is_in(&["grpSp", "nvGrpSpPr"]) {
                places.groups.pop();
            }
            xml.pass(2, |piece| hide_piece(piece, flow.output))?;
        }
        "ph" if tag.own("type") == Some("sldNum") => xml.skip(3)?,
        "tr" => flow.open_row(),
        "tc" if is_set(tag, "hMerge") || is_set(tag, "vMerge") => {
            flow.output.left_out = true;
            flow.open_cell();
            xml.pass(0, |piece| hide_piece(piece, flow.output))?;
            flow.close_cell();
        }
        "tc" => flow.open_cell(),
        "br" => flow.push("\n"),
        _ => {}
    }
    Ok(())
}

pub(super) fn tell(text: &str, size: Option<Pair>, output: &mut Output) -> Result<(), Problem> {
    let mut xml = Xml::new(text);
    let mut flow = Flow::new(output);
    let mut places = Places { size, groups: Vec::new(), current: Place::default() };
    let mut is_text = false;
    while !flow.output.is_cut {
        match xml.next()? {
            Piece::Open(tag) if tag.name == "t" => is_text = true,
            Piece::Open(tag) => open(&tag, &mut xml, &mut flow, &mut places)?,
            Piece::Close(name) => match name.as_str() {
                "t" => is_text = false,
                "p" => flow.end_line(),
                "tc" => flow.close_cell(),
                "tr" => flow.close_row(),
                "xfrm" => places.close(&mut xml, &mut flow)?,
                "grpSp" => {
                    places.groups.pop();
                }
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

fn order(text: &str) -> Result<(Vec<String>, Option<Pair>), Problem> {
    let mut xml = Xml::new(text);
    let mut found = Vec::new();
    let mut size = None;
    loop {
        match xml.next()? {
            Piece::Open(tag) if tag.name == "sldId" => found.extend(tag.linked("id").map(str::to_string)),
            Piece::Open(tag) if tag.name == "sldSz" => size = pair(&tag, "cx", "cy"),
            Piece::End => return Ok((found, size)),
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
    let (order, size) = order(text)?;
    for (at, id) in order.iter().enumerate() {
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
        tell(&text, size, &mut output)?;
        for link in links(package, &slide.part)? {
            if link.kind == NOTES {
                let notes = text_part(package, &link.part)?.ok_or(Problem::Damaged)?;
                output.head(format!("Notes for slide {}:", at + 1));
                tell(&notes, None, &mut output)?;
            }
            if UNREAD.contains(&link.kind.as_str()) {
                hide_part(package, &link.part, &mut output);
            }
        }
    }
    output.finish(Family::Slides)
}
