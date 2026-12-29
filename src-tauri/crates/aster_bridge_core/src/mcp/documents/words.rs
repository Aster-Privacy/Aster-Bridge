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

use super::super::colors::{blends, hex, is_faint, Rgb, Shade, BLACK, WHITE};
use super::office::{hide_part, hide_piece, links, text_part, Flow, Link, Output};
use super::xml::{is_on, Piece, Tag, Xml};
use super::zip::Package;
use super::{Family, Problem, Reply};

const DEEPEST_STYLE: usize = 20;
const TINY_HALF_POINTS: f64 = 2.0;
const SYMBOL_FONT_START: u32 = 0xF000;
const UNREAD: &[&str] = &["chart", "chartEx", "diagramData"];
const EXTRAS: &[(&str, &str)] = &[
    ("header", "Header:"),
    ("footer", "Footer:"),
    ("footnotes", "Footnotes:"),
    ("endnotes", "Endnotes:"),
    ("comments", "Comments:"),
];

#[derive(Clone, Copy, Default)]
struct Look {
    is_hidden: Option<bool>,
    is_tiny: Option<bool>,
    ink: Option<Shade>,
    marked: Option<Shade>,
    shaded: Option<Shade>,
}

#[derive(Default)]
struct Style {
    based_on: Option<String>,
    look: Look,
}

#[derive(Default)]
struct Styles {
    named: HashMap<String, Style>,
    default_paragraph: Option<String>,
    look: Look,
}

#[derive(Default)]
struct Run {
    look: Look,
    style: Look,
}

struct Story<'x, 'o> {
    xml: Xml<'x>,
    flow: Flow<'o>,
    styles: &'x Styles,
    paragraphs: Vec<Look>,
    runs: Vec<Run>,
    boxes: Vec<bool>,
    cell_grounds: Vec<Option<Shade>>,
    table_grounds: Vec<Option<Shade>>,
    styled_tables: Vec<bool>,
    page_ground: Option<Shade>,
    merged_cells: Vec<bool>,
    is_text: bool,
}

fn value(tag: &Tag) -> &str {
    tag.value("val").unwrap_or_default()
}

fn symbol(tag: &Tag) -> Option<char> {
    let code = u32::from_str_radix(tag.value("char")?, 16).ok()?;
    let is_from_symbol_font = (SYMBOL_FONT_START..=SYMBOL_FONT_START + 0xFF).contains(&code);
    char::from_u32(if is_from_symbol_font { code - SYMBOL_FONT_START } else { code })
}

const HIGHLIGHTS: &[(&str, Rgb)] = &[
    ("black", BLACK),
    ("blue", [0, 0, 255]),
    ("cyan", [0, 255, 255]),
    ("darkBlue", [0, 0, 128]),
    ("darkCyan", [0, 128, 128]),
    ("darkGray", [128, 128, 128]),
    ("darkGreen", [0, 128, 0]),
    ("darkMagenta", [128, 0, 128]),
    ("darkRed", [128, 0, 0]),
    ("darkYellow", [128, 128, 0]),
    ("green", [0, 255, 0]),
    ("lightGray", [192, 192, 192]),
    ("magenta", [255, 0, 255]),
    ("red", [255, 0, 0]),
    ("white", WHITE),
    ("yellow", [255, 255, 0]),
];

fn painted(tag: &Tag, key: &str, themed: &str) -> Option<Shade> {
    if tag.value(themed).is_some() {
        return Some(Shade::Unknown);
    }
    match tag.value(key) {
        Some("auto") | None => None,
        Some(code) => Some(hex(code).map_or(Shade::Unknown, Shade::Known)),
    }
}

fn half_points(size: &str) -> Option<f64> {
    let size = size.trim();
    let end = size.find(|ch: char| ch.is_ascii_alphabetic()).unwrap_or(size.len());
    let scale = match &size[end..] {
        "" => 1.0,
        "pt" => 2.0,
        "pc" | "pi" => 24.0,
        "in" => 144.0,
        "cm" => 144.0 / 2.54,
        "mm" => 14.4 / 2.54,
        _ => return None,
    };
    size[..end].parse::<f64>().ok().map(|number| number * scale)
}

impl Look {
    fn or(self, other: Self) -> Self {
        Self {
            is_hidden: self.is_hidden.or(other.is_hidden),
            is_tiny: self.is_tiny.or(other.is_tiny),
            ink: self.ink.or(other.ink),
            marked: self.marked.or(other.marked),
            shaded: self.shaded.or(other.shaded),
        }
    }

    fn read(&mut self, tag: &Tag) {
        match tag.name.as_str() {
            "vanish" => self.is_hidden = Some(is_on(tag.value("val"))),
            "sz" => self.is_tiny = half_points(value(tag)).map(|size| size <= TINY_HALF_POINTS),
            "textFill" => self.ink = Some(Shade::Unknown),
            "color" if tag.value("themeColor").is_some() => self.ink = Some(Shade::Unknown),
            "color" => {
                self.ink = match value(tag) {
                    "auto" => None,
                    code => Some(hex(code).map_or(Shade::Unknown, Shade::Known)),
                }
            }
            "highlight" => {
                self.marked = HIGHLIGHTS.iter().find(|(name, _)| *name == value(tag)).map(|(_, color)| Shade::Known(*color));
            }
            "shd" if matches!(tag.value("val"), None | Some("clear" | "nil")) => {
                self.shaded = painted(tag, "fill", "themeFill");
            }
            "shd" => self.shaded = Some(Shade::Unknown),
            _ => {}
        }
    }

    fn hides(self) -> bool {
        self.is_hidden == Some(true) || self.is_tiny == Some(true)
    }
}

impl Styles {
    fn of(text: &str) -> Result<Self, Problem> {
        let mut styles = Self::default();
        let mut xml = Xml::new(text);
        let mut current = String::new();
        loop {
            let tag = match xml.next()? {
                Piece::Open(tag) => tag,
                Piece::End => return Ok(styles),
                _ => continue,
            };
            match tag.name.as_str() {
                "style" => {
                    current = tag.value("styleId").unwrap_or_default().to_string();
                    styles.named.insert(current.clone(), Style::default());
                    if tag.value("type") == Some("paragraph") && tag.value("default").is_some_and(|on| is_on(Some(on))) {
                        styles.default_paragraph = Some(current.clone());
                    }
                }
                "basedOn" if xml.is_in(&["style"]) => {
                    if let Some(style) = styles.named.get_mut(&current) {
                        style.based_on = Some(value(&tag).to_string());
                    }
                }
                "vanish" | "sz" | "color" | "highlight" | "shd" | "textFill" if xml.is_in(&["rPrDefault", "rPr"]) => {
                    styles.look.read(&tag)
                }
                "vanish" | "sz" | "color" | "highlight" | "shd" | "textFill" if xml.is_in(&["style", "rPr"]) => {
                    if let Some(style) = styles.named.get_mut(&current) {
                        style.look.read(&tag);
                    }
                }
                "shd" if xml.is_in(&["style", "pPr"]) => {
                    if let Some(style) = styles.named.get_mut(&current) {
                        style.look.read(&tag);
                    }
                }
                _ => {}
            }
        }
    }

    fn look_of(&self, name: &str) -> Look {
        let mut look = Look::default();
        let mut next = self.named.get(name);
        for _ in 0..DEEPEST_STYLE {
            let Some(style) = next else {
                break;
            };
            look = look.or(style.look);
            next = style.based_on.as_ref().and_then(|name| self.named.get(name));
        }
        look
    }
}

impl Story<'_, '_> {
    fn is_under_another_cell(&self) -> bool {
        self.merged_cells.last().copied().unwrap_or_default()
    }

    fn is_covered(&self) -> bool {
        self.is_under_another_cell() || self.boxes.last() == Some(&true)
    }

    fn look(&self) -> Look {
        let (own, style) = self.runs.last().map(|run| (run.look, run.style)).unwrap_or_default();
        let paragraph = self.paragraphs.last().copied().unwrap_or_default();
        let is_on = |look: Look| look.is_hidden == Some(true);
        let is_hidden = is_on(self.styles.look) || is_on(paragraph) != is_on(style);
        Look { is_hidden: own.is_hidden.or(Some(is_hidden)), ..own.or(style).or(paragraph).or(self.styles.look) }
    }

    fn hides_text(&self) -> bool {
        self.is_covered() || self.look().hides()
    }

    fn is_camouflaged(&mut self, text: &str) -> bool {
        if text.trim().is_empty() {
            return false;
        }
        let look = self.look();
        let cell = self.cell_grounds.last().copied().flatten();
        let ground = look.marked.or(look.shaded).or(cell).or(self.page_ground);
        let is_assumed = ground.is_none() && (!self.boxes.is_empty() || self.styled_tables.last() == Some(&true));
        let Some(ink) = look.ink else {
            let is_dark = matches!(ground, Some(Shade::Unknown));
            self.flow.output.colors_unchecked |= is_dark;
            return false;
        };
        match (ink, ground.unwrap_or(Shade::Known(WHITE))) {
            (Shade::Known(ink), Shade::Known(ground)) if blends(ink, ground) => {
                self.flow.output.colors_unchecked |= is_assumed;
                !is_assumed
            }
            (Shade::Known(ink), Shade::Known(ground)) => {
                self.flow.output.colors_unchecked |= is_faint(ink, ground);
                false
            }
            _ => {
                self.flow.output.colors_unchecked = true;
                false
            }
        }
    }

    fn push(&mut self, text: &str) {
        if self.hides_text() || self.is_camouflaged(text) {
            self.flow.output.hide(text);
        } else {
            self.flow.push(text);
        }
    }

    fn leave_out(&mut self, levels_up: usize) -> Result<(), Problem> {
        let output = &mut *self.flow.output;
        output.left_out = true;
        self.xml.pass(levels_up, |piece| hide_piece(piece, output))
    }

    fn open(&mut self, tag: &Tag) -> Result<(), Problem> {
        let is_in_run = self.xml.is_in(&["r"]);
        match tag.name.as_str() {
            "p" => {
                let default = self.styles.default_paragraph.as_ref();
                self.paragraphs.push(default.map(|name| self.styles.look_of(name)).unwrap_or_default());
            }
            "r" => self.runs.push(Run::default()),
            "pStyle" if self.xml.is_in(&["p", "pPr"]) => {
                let name = value(tag);
                if let Some(paragraph) = self.paragraphs.last_mut().filter(|_| self.styles.named.contains_key(name)) {
                    *paragraph = self.styles.look_of(name);
                }
            }
            "rStyle" if self.xml.is_in(&["r", "rPr"]) => {
                if let Some(run) = self.runs.last_mut() {
                    run.style = self.styles.look_of(value(tag));
                }
            }
            "shd" if self.xml.is_in(&["p", "pPr"]) => {
                if let Some(paragraph) = self.paragraphs.last_mut() {
                    paragraph.read(tag);
                }
            }
            "shd" if self.xml.is_in(&["tc", "tcPr"]) => {
                if let Some(ground) = self.cell_grounds.last_mut() {
                    *ground = painted(tag, "fill", "themeFill").or(*ground);
                }
            }
            "background" if self.xml.is_in(&["document"]) => {
                let is_white = |ground: &Shade| matches!(ground, Shade::Known(color) if blends(*color, WHITE));
                let painted = painted(tag, "color", "themeColor").filter(|ground| !is_white(ground));
                self.page_ground = painted.map(|_| Shade::Unknown);
            }
            "tbl" => {
                self.styled_tables.push(false);
                self.table_grounds.push(self.cell_grounds.last().copied().flatten());
            }
            "shd" if self.xml.is_in(&["tbl", "tblPr"]) => {
                if let Some(ground) = self.table_grounds.last_mut() {
                    *ground = painted(tag, "fill", "themeFill").or(*ground);
                }
            }
            "shd" if self.xml.is_in(&["tr", "tblPrEx"]) => {
                if let Some(ground) = self.table_grounds.last_mut() {
                    *ground = Some(Shade::Unknown);
                }
            }
            "tblStyle" => {
                if let Some(is_styled) = self.styled_tables.last_mut() {
                    *is_styled = true;
                }
            }
            "vanish" | "sz" | "color" | "highlight" | "shd" | "textFill" if self.xml.is_in(&["r", "rPr"]) => {
                if let Some(run) = self.runs.last_mut() {
                    run.look.read(tag);
                }
            }
            "del" if self.xml.is_in(&["trPr"]) => self.flow.hide_row(),
            "del" | "moveFrom" if !self.xml.is_in(&["rPr"]) => self.leave_out(0)?,
            "docPr" if tag.own("hidden").is_some_and(|hidden| is_on(Some(hidden))) => self.leave_out(1)?,
            "altChunk" => self.flow.output.miss(),
            "hidden" if self.xml.is_in(&["trPr"]) && is_on(tag.value("val")) => self.flow.hide_row(),
            "txbxContent" => {
                self.boxes.push(self.is_covered() || self.look().is_hidden == Some(true));
                self.flow.end_line();
            }
            "textpath" => {
                self.push(tag.own("string").unwrap_or_default());
                self.flow.end_line();
            }
            "sym" if is_in_run => {
                if let Some(symbol) = symbol(tag) {
                    self.flow.output.hide(symbol.encode_utf8(&mut [0; 4]));
                }
            }
            "tr" => self.flow.open_row(),
            "tc" => {
                self.merged_cells.push(self.is_under_another_cell());
                self.cell_grounds.push(self.table_grounds.last().copied().flatten());
                self.flow.open_cell();
            }
            "vMerge" | "hMerge" if self.xml.is_in(&["tc", "tcPr"]) && value(tag) != "restart" => {
                self.flow.output.left_out = true;
                if let Some(is_merged) = self.merged_cells.last_mut() {
                    *is_merged = true;
                }
            }
            "t" if is_in_run => self.is_text = true,
            "tab" if is_in_run => self.push("\t"),
            "br" | "cr" if is_in_run => self.push("\n"),
            "noBreakHyphen" if is_in_run => self.push("-"),
            _ => {}
        }
        Ok(())
    }

    fn close(&mut self, name: &str) {
        match name {
            "p" => {
                self.paragraphs.pop();
                self.flow.end_line();
            }
            "r" => {
                self.runs.pop();
            }
            "t" => self.is_text = false,
            "txbxContent" => {
                self.boxes.pop();
            }
            "tc" => {
                self.merged_cells.pop();
                self.cell_grounds.pop();
                self.flow.close_cell();
            }
            "tr" => self.flow.close_row(),
            "tbl" => {
                self.styled_tables.pop();
                self.table_grounds.pop();
            }
            _ => {}
        }
    }

    fn tell(mut self) -> Result<(), Problem> {
        while !self.flow.output.is_cut {
            match self.xml.next()? {
                Piece::Open(tag) => self.open(&tag)?,
                Piece::Close(name) => self.close(&name),
                Piece::Text(text) if self.is_text => self.push(&text),
                Piece::Text(_) => {}
                Piece::Unused(text) => self.flow.output.hide(&text),
                Piece::End => return Ok(()),
            }
        }
        Ok(())
    }
}

fn tell(text: &str, styles: &Styles, output: &mut Output) -> Result<(), Problem> {
    Story {
        xml: Xml::new(text),
        flow: Flow::new(output),
        styles,
        paragraphs: Vec::new(),
        runs: Vec::new(),
        boxes: Vec::new(),
        cell_grounds: Vec::new(),
        table_grounds: Vec::new(),
        styled_tables: Vec::new(),
        page_ground: None,
        merged_cells: Vec::new(),
        is_text: false,
    }
    .tell()
}

fn has_even_pages(settings: &str) -> Result<bool, Problem> {
    let mut xml = Xml::new(settings);
    loop {
        match xml.next()? {
            Piece::Open(tag) if tag.name == "evenAndOddHeaders" => {
                return Ok(is_on(tag.value("val")))
            }
            Piece::End => return Ok(false),
            _ => {}
        }
    }
}

fn margins_in_use(text: &str, has_even_pages: bool) -> Result<Option<HashSet<String>>, Problem> {
    let mut xml = Xml::new(text);
    let mut current: HashMap<(String, String), String> = HashMap::new();
    let mut in_use = None;
    let mut has_first_page = false;
    loop {
        match xml.next()? {
            Piece::Open(tag) => match tag.name.as_str() {
                "sectPrChange" => xml.skip(0)?,
                "sectPr" => has_first_page = false,
                "titlePg" if xml.is_in(&["sectPr"]) => has_first_page = is_on(tag.value("val")),
                "headerReference" | "footerReference" if xml.is_in(&["sectPr"]) => {
                    let page = tag.value("type").unwrap_or("default").to_string();
                    let id = tag.linked("id").unwrap_or_default().to_string();
                    current.insert((tag.name.clone(), page), id);
                }
                _ => {}
            },
            Piece::Close(name) if name == "sectPr" => {
                let shown = current.iter().filter(|((_, page), _)| match page.as_str() {
                    "first" => has_first_page,
                    "even" => has_even_pages,
                    _ => true,
                });
                in_use
                    .get_or_insert_with(HashSet::new)
                    .extend(shown.map(|(_, id)| id.clone()));
            }
            Piece::End => return Ok(in_use),
            _ => {}
        }
    }
}

fn hide_unread(package: &mut Package<'_>, parts: &[Link], output: &mut Output) {
    for link in parts.iter().filter(|link| UNREAD.contains(&link.kind.as_str())) {
        hide_part(package, &link.part, output);
    }
}

pub(super) fn read(package: &mut Package<'_>, main: &str, text: &str) -> Reply {
    let parts = links(package, main)?;
    let styles = match parts.iter().find(|link| link.kind == "styles") {
        Some(link) => text_part(package, &link.part)?,
        None => None,
    };
    let styles = styles.map_or_else(|| Ok(Styles::default()), |text| Styles::of(&text))?;
    let settings = match parts.iter().find(|link| link.kind == "settings") {
        Some(link) => text_part(package, &link.part)?,
        None => None,
    };
    let has_even_pages = settings.map_or(Ok(false), |text| has_even_pages(&text))?;
    let margins = margins_in_use(text, has_even_pages)?;
    let is_unused = |link: &Link| {
        matches!(link.kind.as_str(), "header" | "footer")
            && margins
                .as_ref()
                .is_some_and(|in_use| !in_use.contains(&link.id))
    };
    let mut output = Output::default();
    tell(text, &styles, &mut output)?;
    hide_unread(package, &parts, &mut output);
    let mut told = HashSet::new();
    for (kind, heading) in EXTRAS {
        for link in parts.iter().filter(|link| link.kind == *kind) {
            let Some(text) = text_part(package, &link.part)? else {
                output.miss();
                continue;
            };
            let inner = links(package, &link.part)?;
            hide_unread(package, &inner, &mut output);
            if is_unused(link) {
                hide_part(package, &link.part, &mut output);
                continue;
            }
            if told.insert(text.clone()) {
                output.head(heading.to_string());
                tell(&text, &styles, &mut output)?;
            }
        }
    }
    output.finish(Family::Word)
}
