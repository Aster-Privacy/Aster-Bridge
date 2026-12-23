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

use super::office::{hide_part, hide_piece, links, text_part, Flow, Link, Output};
use super::xml::{is_on, Piece, Tag, Xml};
use super::zip::Package;
use super::{Family, Problem, Reply};

const DEEPEST_STYLE: usize = 20;
const EXTRAS: &[(&str, &str)] = &[
    ("header", "Header:"),
    ("footer", "Footer:"),
    ("footnotes", "Footnotes:"),
    ("endnotes", "Endnotes:"),
    ("comments", "Comments:"),
];

#[derive(Default)]
struct Style {
    based_on: Option<String>,
    is_hidden: Option<bool>,
}

#[derive(Default)]
struct Styles {
    named: HashMap<String, Style>,
    default_paragraph: Option<String>,
    is_hidden: bool,
}

#[derive(Default)]
struct Run {
    is_hidden: Option<bool>,
    style: Option<bool>,
}

struct Story<'x, 'o> {
    xml: Xml<'x>,
    flow: Flow<'o>,
    styles: &'x Styles,
    paragraphs: Vec<Option<bool>>,
    runs: Vec<Run>,
    merged_cells: Vec<bool>,
    is_text: bool,
}

fn value(tag: &Tag) -> &str {
    tag.value("val").unwrap_or_default()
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
                "vanish" if xml.is_in(&["rPrDefault", "rPr"]) => {
                    styles.is_hidden = is_on(tag.value("val"));
                }
                "vanish" if xml.is_in(&["style", "rPr"]) => {
                    if let Some(style) = styles.named.get_mut(&current) {
                        style.is_hidden = Some(is_on(tag.value("val")));
                    }
                }
                _ => {}
            }
        }
    }

    fn hides(&self, name: &str) -> Option<bool> {
        let mut style = self.named.get(name)?;
        for _ in 0..DEEPEST_STYLE {
            if style.is_hidden.is_some() {
                return style.is_hidden;
            }
            style = self.named.get(style.based_on.as_ref()?)?;
        }
        None
    }
}

impl Story<'_, '_> {
    fn is_under_another_cell(&self) -> bool {
        self.merged_cells.last().copied().unwrap_or_default()
    }

    fn hides_text(&self) -> bool {
        if self.is_under_another_cell() {
            return true;
        }
        let run = self.runs.last();
        run.and_then(|run| run.is_hidden.or(run.style))
            .or(self.paragraphs.last().copied().flatten())
            .unwrap_or(self.styles.is_hidden)
    }

    fn push(&mut self, text: &str) {
        if self.hides_text() {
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
                self.paragraphs.push(default.and_then(|name| self.styles.hides(name)));
            }
            "r" => self.runs.push(Run::default()),
            "pStyle" if self.xml.is_in(&["p", "pPr"]) => {
                if let Some(paragraph) = self.paragraphs.last_mut() {
                    *paragraph = self.styles.hides(value(tag));
                }
            }
            "rStyle" if self.xml.is_in(&["r", "rPr"]) => {
                if let Some(run) = self.runs.last_mut() {
                    run.style = self.styles.hides(value(tag));
                }
            }
            "vanish" if self.xml.is_in(&["r", "rPr"]) => {
                if let Some(run) = self.runs.last_mut() {
                    run.is_hidden = Some(is_on(tag.value("val")));
                }
            }
            "del" if self.xml.is_in(&["trPr"]) => self.flow.hide_row(),
            "del" | "moveFrom" if !self.xml.is_in(&["rPr"]) => self.leave_out(0)?,
            "docPr" if tag.own("hidden").is_some_and(|hidden| is_on(Some(hidden))) => self.leave_out(1)?,
            "altChunk" => {
                self.flow.output.left_out = true;
                self.flow.output.is_unchecked = true;
            }
            "hidden" if self.xml.is_in(&["trPr"]) && is_on(tag.value("val")) => self.flow.hide_row(),
            "txbxContent" => self.flow.end_line(),
            "tr" => self.flow.open_row(),
            "tc" => {
                self.merged_cells.push(self.is_under_another_cell());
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
            "tc" => {
                self.merged_cells.pop();
                self.flow.close_cell();
            }
            "tr" => self.flow.close_row(),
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

pub(super) fn read(package: &mut Package<'_>, main: &str, text: &str) -> Reply {
    let links = links(package, main)?;
    let styles = match links.iter().find(|link| link.kind == "styles") {
        Some(link) => text_part(package, &link.part)?,
        None => None,
    };
    let styles = styles.map_or_else(|| Ok(Styles::default()), |text| Styles::of(&text))?;
    let settings = match links.iter().find(|link| link.kind == "settings") {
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
    let mut told = HashSet::new();
    for (kind, heading) in EXTRAS {
        for link in links.iter().filter(|link| link.kind == *kind) {
            let Some(text) = text_part(package, &link.part)? else {
                continue;
            };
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
