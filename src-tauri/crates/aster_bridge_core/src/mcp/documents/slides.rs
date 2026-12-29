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

use super::super::colors::{blends, hex, Rgb};
use super::office::{hide_part, hide_piece, links, text_part, Flow, Output};
use super::xml::{is_on, Piece, Tag, Xml};
use super::zip::Package;
use super::{Family, Problem, Reply};

const TURNS_IN_DEGREE: f64 = 60_000.0;
const TINY_HUNDREDTHS: f64 = 100.0;
const LEAST_SCALE: f64 = 10.0;
const LONGEST_NUMBER: usize = 4;
const NOTES: &str = "notesSlide";
const UNREAD: &[&str] = &["chart", "chartEx", "diagramData", "comments"];
const DRAWN: &[&str] = &["chart", "chartEx", "diagramData"];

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

struct Holder {
    kind: &'static str,
    at: Option<String>,
    is_off: Option<bool>,
}

#[derive(Default)]
struct Holders {
    by_place: HashMap<String, (&'static str, Option<bool>)>,
    by_kind: HashMap<&'static str, Option<bool>>,
}

struct Background {
    text: String,
    holders: Holders,
    shows_master: bool,
    master: Option<String>,
    drawn: Vec<String>,
}

#[derive(Clone, Copy, Default)]
struct Behind<'b> {
    layout: Option<&'b Background>,
    master: Option<&'b Background>,
}

struct Shapes<'b> {
    places: Places,
    behind: Behind<'b>,
    is_background: bool,
    is_off_by_layout: bool,
    is_number: bool,
    size: Option<f64>,
    ink: Option<Rgb>,
    ground: Option<Rgb>,
    scale: Option<f64>,
    held: String,
}

fn percent(value: &str) -> Option<f64> {
    let value = value.trim();
    match value.strip_suffix('%') {
        Some(number) => number.parse::<f64>().ok(),
        None => value.parse::<f64>().ok().map(|thousandths| thousandths / 1000.0),
    }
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

impl Holder {
    fn of(tag: &Tag) -> Self {
        let kind = match tag.own("type") {
            Some("title" | "ctrTitle") => "title",
            Some("dt") => "dt",
            Some("ftr") => "ftr",
            Some("sldNum") => "sldNum",
            _ => "body",
        };
        Self { kind, at: tag.own("idx").map(str::to_string), is_off: None }
    }
}

impl Holders {
    fn add(&mut self, holder: Holder) {
        if let Some(at) = holder.at {
            self.by_place.entry(at).or_insert((holder.kind, holder.is_off));
        }
        self.by_kind.entry(holder.kind).or_insert(holder.is_off);
    }

    fn matching(&self, holder: &Holder) -> Option<(&'static str, Option<bool>)> {
        let same_place = holder.at.as_ref().and_then(|at| self.by_place.get(at)).copied();
        same_place.or_else(|| Some((holder.kind, *self.by_kind.get(holder.kind)?)))
    }
}

impl Background {
    fn read(package: &mut Package<'_>, part: &str, size: Option<Pair>) -> Result<Self, Problem> {
        let text = text_part(package, part)?.ok_or(Problem::Damaged)?;
        let links = links(package, part)?;
        let drawn = links.iter().filter(|link| DRAWN.contains(&link.kind.as_str()));
        Ok(Self {
            holders: holders(&text, size)?,
            shows_master: shows_master(&text)?,
            master: links.iter().find(|link| link.kind == "slideMaster").map(|link| link.part.clone()),
            drawn: drawn.map(|link| link.part.clone()).collect(),
            text,
        })
    }
}

impl Behind<'_> {
    fn puts_off(&self, holder: &Holder) -> bool {
        let layout = self.layout.and_then(|layout| layout.holders.matching(holder));
        let (kind, is_off) = layout.unwrap_or((holder.kind, None));
        let master = self.master.and_then(|master| master.holders.by_kind.get(kind).copied().flatten());
        is_off.or(master).unwrap_or(false)
    }
}

impl Shapes<'_> {
    fn end(&mut self, flow: &mut Flow<'_>) {
        let held = std::mem::take(&mut self.held);
        if is_slide_number(&held) {
            flow.output.note(&held);
        } else {
            flow.push(held.trim_end_matches('\n'));
        }
        if !held.is_empty() {
            flow.end_line();
        }
        (self.is_number, self.is_off_by_layout, self.size, self.scale) = (false, false, None, None);
    }
}

fn holders(text: &str, size: Option<Pair>) -> Result<Holders, Problem> {
    let mut xml = Xml::new(text);
    let mut places = Places { size, groups: Vec::new(), current: Place::default() };
    let mut found = Holders::default();
    let mut current: Option<Holder> = None;
    loop {
        match xml.next()? {
            Piece::Open(tag) => match tag.name.as_str() {
                "sp" => current = None,
                "ph" => current = Some(Holder::of(&tag)),
                "xfrm" => places.current = Place::of(&tag),
                "off" | "ext" if xml.is_in(&["xfrm"]) => places.read(&tag),
                _ => {}
            },
            Piece::Close(name) if name == "xfrm" && places.current.area().is_some() => {
                if let Some(holder) = &mut current {
                    holder.is_off = Some(places.is_off());
                }
            }
            Piece::Close(name) if name == "sp" => {
                if let Some(holder) = current.take() {
                    found.add(holder);
                }
            }
            Piece::End => return Ok(found),
            _ => {}
        }
    }
}

impl Shapes<'_> {
    fn is_camouflaged(&self) -> bool {
        self.ink.zip(self.ground).is_some_and(|(ink, ground)| blends(ink, ground))
    }

    fn is_too_small(&self) -> bool {
        let scale = self.scale.unwrap_or(100.0);
        scale < LEAST_SCALE || self.size.is_some_and(|size| size * scale / 100.0 <= TINY_HUNDREDTHS)
    }
}

fn is_slide_number(text: &str) -> bool {
    let text = text.trim();
    text == "\u{2039}#\u{203a}" || text.len() <= LONGEST_NUMBER && text.chars().all(|digit| digit.is_ascii_digit())
}

fn open(tag: &Tag, xml: &mut Xml<'_>, flow: &mut Flow<'_>, shapes: &mut Shapes<'_>) -> Result<(), Problem> {
    if matches!(tag.name.as_str(), "sp" | "graphicFrame" | "pic" | "cxnSp" | "grpSp") {
        shapes.end(flow);
    }
    let places = &mut shapes.places;
    match tag.name.as_str() {
        "ph" if shapes.is_background => xml.skip(3)?,
        "ph" => {
            shapes.is_off_by_layout = shapes.behind.puts_off(&Holder::of(tag));
            shapes.is_number = tag.own("type") == Some("sldNum") && xml.is_in(&["sp", "nvSpPr", "nvPr"]);
        }
        "txBody" if shapes.is_off_by_layout => {
            xml.pass(0, |piece| hide_piece(piece, flow.output))?;
            flow.end_line();
        }
        "normAutofit" => shapes.scale = tag.own("fontScale").and_then(percent),
        "r" | "fld" => (shapes.size, shapes.ink) = (None, None),
        "srgbClr" if xml.is_in(&["rPr", "solidFill"]) => shapes.ink = tag.own("val").and_then(hex),
        "srgbClr" if xml.is_in(&["spPr", "solidFill"]) => shapes.ground = tag.own("val").and_then(hex),
        "alpha" | "lumMod" | "lumOff" | "tint" | "shade" if xml.is_in(&["rPr", "solidFill", "srgbClr"]) => {
            shapes.ink = None
        }
        "alpha" | "lumMod" | "lumOff" | "tint" | "shade" if xml.is_in(&["spPr", "solidFill", "srgbClr"]) => {
            shapes.ground = None
        }
        "rPr" if xml.is_in(&["r"]) || xml.is_in(&["fld"]) => {
            shapes.size = tag.own("sz").and_then(|size| size.trim().parse().ok());
        }
        "grpSp" => places.groups.push(Place::default()),
        "xfrm" => places.current = Place::of(tag),
        "off" | "ext" | "chOff" | "chExt" if xml.is_in(&["xfrm"]) => {
            shapes.is_off_by_layout = false;
            places.read(tag);
        }
        "cNvPr" if is_set(tag, "hidden") => {
            flow.output.left_out = true;
            if xml.is_in(&["grpSp", "nvGrpSpPr"]) {
                places.groups.pop();
            }
            xml.pass(2, |piece| hide_piece(piece, flow.output))?;
        }
        "tr" => flow.open_row(),
        "tc" if is_set(tag, "hMerge") || is_set(tag, "vMerge") => {
            flow.output.left_out = true;
            flow.open_cell();
            xml.pass(0, |piece| hide_piece(piece, flow.output))?;
            flow.close_cell();
        }
        "tc" => flow.open_cell(),
        "br" if shapes.is_number => shapes.held.push('\n'),
        "br" => flow.push("\n"),
        _ => {}
    }
    Ok(())
}

pub(super) fn tell(text: &str, size: Option<Pair>, output: &mut Output) -> Result<(), Problem> {
    tell_shapes(text, size, Behind::default(), false, output)
}

fn tell_shapes(
    text: &str,
    size: Option<Pair>,
    behind: Behind<'_>,
    is_background: bool,
    output: &mut Output,
) -> Result<(), Problem> {
    let mut xml = Xml::new(text);
    let mut flow = Flow::new(output);
    let mut shapes = Shapes {
        places: Places { size, groups: Vec::new(), current: Place::default() },
        behind,
        is_background,
        is_off_by_layout: false,
        is_number: false,
        size: None,
        ink: None,
        ground: None,
        scale: None,
        held: String::new(),
    };
    let mut is_text = false;
    while !flow.output.is_cut {
        match xml.next()? {
            Piece::Open(tag) if tag.name == "t" => is_text = true,
            Piece::Open(tag) => open(&tag, &mut xml, &mut flow, &mut shapes)?,
            Piece::Close(name) => match name.as_str() {
                "t" => is_text = false,
                "p" if shapes.is_number => shapes.held.push('\n'),
                "p" => flow.end_line(),
                "sp" => {
                    shapes.end(&mut flow);
                    shapes.ground = None;
                }
                "pic" | "cxnSp" => shapes.ground = None,
                "r" | "fld" => (shapes.size, shapes.ink) = (None, None),
                "tc" => flow.close_cell(),
                "tr" => flow.close_row(),
                "xfrm" => shapes.places.close(&mut xml, &mut flow)?,
                "grpSp" => {
                    shapes.places.groups.pop();
                }
                _ => {}
            },
            Piece::Text(text) if is_text && (shapes.is_too_small() || shapes.is_camouflaged()) => {
                flow.output.hide(&text)
            }
            Piece::Text(text) if is_text && shapes.is_number => shapes.held.push_str(&text),
            Piece::Text(text) if is_text => {
                flow.output.colors_unchecked |= !text.trim().is_empty();
                flow.push(&text);
            }
            Piece::Text(_) => {}
            Piece::Unused(text) => flow.output.hide(&text),
            Piece::End => break,
        }
    }
    shapes.end(&mut flow);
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
    is_on_at_top(text, "show")
}

fn shows_master(text: &str) -> Result<bool, Problem> {
    is_on_at_top(text, "showMasterSp")
}

fn is_on_at_top(text: &str, name: &str) -> Result<bool, Problem> {
    let mut xml = Xml::new(text);
    loop {
        match xml.next()? {
            Piece::Open(tag) => return Ok(is_on(tag.own(name))),
            Piece::End => return Err(Problem::Damaged),
            _ => {}
        }
    }
}

fn find<'b>(
    package: &mut Package<'_>,
    part: Option<&str>,
    size: Option<Pair>,
    known: &mut HashMap<String, Option<Background>>,
) {
    if let Some(part) = part {
        if !known.contains_key(part) {
            known.insert(part.to_string(), Background::read(package, part, size).ok());
        }
    }
}

pub(super) fn read(package: &mut Package<'_>, main: &str, text: &str) -> Reply {
    let slides = links(package, main)?;
    let mut output = Output::default();
    let (order, size) = order(text)?;
    let mut known = HashMap::new();
    let mut told = HashSet::new();
    for (at, id) in order.iter().enumerate() {
        if output.is_cut {
            break;
        }
        let Some(slide) = slides.iter().find(|link| link.id == *id) else {
            output.miss();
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
        let parts = links(package, &slide.part)?;
        let layout = parts.iter().find(|link| link.kind == "slideLayout").map(|link| link.part.clone());
        find(package, layout.as_deref(), size, &mut known);
        let master = layout.as_ref().and_then(|part| known.get(part)?.as_ref()?.master.clone());
        find(package, master.as_deref(), size, &mut known);
        let known_part = |part: &Option<String>| known.get(part.as_ref()?)?.as_ref();
        let behind = Behind { layout: known_part(&layout), master: known_part(&master) };
        tell_shapes(&text, size, behind, false, &mut output)?;
        let shows_layout = shows_master(&text)?;
        let shows_both = shows_layout && behind.layout.is_none_or(|layout| layout.shows_master);
        for (part, is_shown) in [(&layout, shows_layout), (&master, shows_both)] {
            let Some(part) = part else {
                continue;
            };
            if !told.insert((part.clone(), is_shown)) {
                continue;
            }
            let Some(Some(background)) = known.get(part) else {
                output.miss();
                continue;
            };
            let mut unused = Output::default();
            let target = if is_shown { &mut output } else { &mut unused };
            if is_shown {
                target.head(format!("Background of slide {}:", at + 1));
            }
            tell_shapes(&background.text, size, Behind::default(), true, target)?;
            if is_shown {
                for part in &background.drawn {
                    hide_part(package, part, &mut output);
                }
            } else {
                output.note_output(unused);
            }
        }
        for link in parts {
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
