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
use std::collections::HashMap;
use std::ops::Range;

use chrono::{Duration, NaiveDate, NaiveDateTime};

use super::super::colors::{blends, hex, Rgb, BLACK, WHITE};
use super::office::{hide_part, links, note_piece, text_part, Link, Output};
use super::slides;
use super::xml::{is_on, Piece, Tag, Xml};
use super::zip::Package;
use super::{Family, Problem, Reply};

const MOST_COLUMNS: usize = 16_384;
const MOST_COLUMN_RANGES: usize = 16_384;
const MOST_MERGED_COLUMNS: usize = 1 << 26;
const MOST_GAP: usize = 16;
const LONGEST_CELL: usize = 32_767;
const LAST_DAY: f64 = 2_958_466.0;
const DAY_THAT_NEVER_WAS: i64 = 60;
const SECONDS_IN_DAY: f64 = 86_400.0;
const UNREAD: &[&str] = &["comments", "threadedComment"];
const UNREAD_IN_DRAWINGS: &[&str] = &["chart", "chartEx", "diagramData"];
const MARGINS: &[&str] = &["oddHeader", "oddFooter", "evenHeader", "evenFooter", "firstHeader", "firstFooter"];
const LONGEST_COLOR: usize = 6;

struct Step {
    row: usize,
    columns: Range<usize>,
    change: i32,
}

struct MergedCells {
    steps: Vec<Step>,
    done: usize,
    row: usize,
    covering: Vec<i32>,
}

struct Sheet {
    name: String,
    id: String,
    is_hidden: bool,
}

#[derive(Default)]
struct Book {
    sheets: Vec<Sheet>,
    starts_in_1904: bool,
    strings: Vec<Vec<Run>>,
    styles: Vec<Format>,
}

#[derive(Default)]
struct Run {
    ink: Option<Tone>,
    text: String,
}

struct Shown {
    text: String,
    unseen: String,
    is_cut: bool,
    is_rich: bool,
    is_color_unchecked: bool,
}

fn tidy(text: &str) -> (String, bool) {
    let end = text.char_indices().nth(LONGEST_CELL).map(|(end, _)| end);
    let within = &text[..end.unwrap_or(text.len())];
    (within.split_whitespace().collect::<Vec<_>>().join(" "), end.is_some())
}

#[derive(Clone, Copy, Default)]
struct Format {
    is_date: bool,
    hides_more: bool,
    hides_less: bool,
    hides_zero: bool,
    hides_text: bool,
    is_camouflaged: bool,
    is_color_unchecked: bool,
    colors: Option<(Tone, Tone)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Tone {
    Solid(Rgb),
    Themed(usize, bool),
    Unknown,
}

impl Tone {
    fn of(tag: &Tag) -> Self {
        let number = |name: &str| tag.own(name).and_then(|value| value.parse::<usize>().ok());
        let has_tint = tag.own("tint").is_some();
        if let Some(code) = tag.own("rgb") {
            let color = code.get(code.len().saturating_sub(6)..).and_then(hex);
            return color.map_or(Self::Unknown, Self::Solid);
        }
        match (number("theme"), number("indexed")) {
            (Some(0), _) if !has_tint => Self::Solid(WHITE),
            (Some(1), _) if !has_tint => Self::Solid(BLACK),
            (Some(theme), _) => Self::Themed(theme, has_tint),
            (None, Some(8 | 64)) => Self::Solid(BLACK),
            (None, Some(9 | 65)) => Self::Solid(WHITE),
            _ => Self::Unknown,
        }
    }

    fn matches(self, ground: Self) -> Option<bool> {
        match (self, ground) {
            (Self::Solid(ink), Self::Solid(ground)) => Some(blends(ink, ground)),
            (Self::Themed(ink, false), Self::Themed(ground, false)) if ink == ground => Some(true),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Cell {
    column: usize,
    kind: String,
    format: Format,
    value: String,
    runs: Vec<Run>,
}

struct Reading<'b, 'o> {
    book: &'b Book,
    output: &'o mut Output,
    hidden_columns: Vec<bool>,
    merged: MergedCells,
    are_columns_hidden: bool,
    column_ranges: usize,
    is_sheet_hidden: bool,
    is_repainted: bool,
    is_row_hidden: bool,
    next_column: usize,
    last_written: Option<usize>,
    cell: Cell,
    is_value: bool,
    margin: Option<Margin>,
    margins: Vec<Margin>,
    has_even_pages: bool,
    has_first_page: bool,
}

struct Margin {
    text: String,
    is_shown: bool,
}

fn margin_text(coded: &str) -> String {
    let mut text = String::new();
    let mut letters = coded.chars().peekable();
    while let Some(letter) = letters.next() {
        if letter != '&' {
            text.push(letter);
            continue;
        }
        match letters.next() {
            Some('&') => text.push('&'),
            Some('L' | 'C' | 'R') => text.push('\n'),
            Some('"') => {
                letters.by_ref().find(|letter| *letter == '"');
            }
            Some('K') => {
                for _ in 0..LONGEST_COLOR {
                    letters.next_if(|letter| letter.is_ascii_hexdigit() || ['+', '-'].contains(letter));
                }
            }
            Some('0'..='9') => while letters.next_if(char::is_ascii_digit).is_some() {},
            _ => {}
        }
    }
    let lines = text.lines().map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "));
    lines.filter(|line| !line.is_empty()).collect::<Vec<_>>().join("\n")
}

fn is_set(tag: &Tag, name: &str) -> bool {
    tag.own(name).is_some_and(|value| is_on(Some(value)))
}

fn is_zero(tag: &Tag, name: &str) -> bool {
    tag.own(name).and_then(|size| size.parse::<f64>().ok()) == Some(0.0)
}

fn column_of(place: &str) -> Option<usize> {
    let letters = place.bytes().take_while(u8::is_ascii_alphabetic).take(4);
    let column = letters.fold(0, |sum, letter| {
        sum * 26 + usize::from(letter.to_ascii_uppercase() - b'A') + 1
    });
    (1..=MOST_COLUMNS).contains(&column).then(|| column - 1)
}

fn row_of(place: &str) -> Option<usize> {
    let row = place.trim_start_matches(|ch: char| ch.is_ascii_alphabetic());
    row.parse::<u32>().ok().map(|row| row as usize)
}

impl MergedCells {
    fn of(text: &str) -> Result<Self, Problem> {
        let mut merged = Self {
            steps: Vec::new(),
            done: 0,
            row: 0,
            covering: vec![0; MOST_COLUMNS],
        };
        if !text.contains("mergeCell") {
            return Ok(merged);
        }
        let mut columns = 0;
        let mut xml = Xml::new(text);
        loop {
            let tag = match xml.next()? {
                Piece::Open(tag) if tag.name == "mergeCell" => tag,
                Piece::End => break,
                _ => continue,
            };
            let area = tag.own("ref").unwrap_or_default().replace('$', "");
            let Some((from, to)) = area.split_once(':') else {
                continue;
            };
            let (Some(left), Some(right)) = (column_of(from), column_of(to)) else {
                continue;
            };
            let (Some(top), Some(bottom)) = (row_of(from), row_of(to)) else {
                continue;
            };
            let (left, right) = (left.min(right), left.max(right));
            let (top, bottom) = (top.min(bottom), top.max(bottom));
            columns += right - left + 1;
            if columns > MOST_MERGED_COLUMNS {
                return Err(Problem::TooBig);
            }
            merged.steps.push(Step {
                row: top,
                columns: left + 1..right + 1,
                change: 1,
            });
            merged.steps.push(Step {
                row: top + 1,
                columns: left..left + 1,
                change: 1,
            });
            merged.steps.push(Step {
                row: bottom + 1,
                columns: left..right + 1,
                change: -1,
            });
        }
        merged.steps.sort_by_key(|step| step.row);
        Ok(merged)
    }

    fn go_to(&mut self, row: usize) -> Result<(), Problem> {
        if row < self.row && !self.steps.is_empty() {
            return Err(Problem::Damaged);
        }
        self.row = row;
        while let Some(step) = self.steps.get(self.done).filter(|step| step.row <= row) {
            for covering in &mut self.covering[step.columns.clone()] {
                *covering += step.change;
            }
            self.done += 1;
        }
        Ok(())
    }

    fn cover(&self, column: usize) -> bool {
        self.covering
            .get(column)
            .is_some_and(|covering| *covering > 0)
    }
}

fn shows_date(code: &str) -> bool {
    let mut chars = code.chars();
    let mut is_quoted = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => is_quoted = !is_quoted,
            _ if is_quoted => {}
            '\\' | '_' | '*' => {
                chars.next();
            }
            '[' => {
                let inside: String = chars.by_ref().take_while(|ch| *ch != ']').collect();
                if inside.starts_with(['h', 'H', 'm', 's', 'S']) {
                    return false;
                }
            }
            ';' => return false,
            'd' | 'D' | 'm' | 'M' | 'y' | 'Y' | 'h' | 'H' | 's' | 'S' => return true,
            _ => {}
        }
    }
    false
}

fn sections(code: &str) -> (Vec<bool>, bool) {
    let mut blank = vec![true];
    let mut has_condition = false;
    let mut is_quoted = false;
    let mut chars = code.chars();
    while let Some(ch) = chars.next() {
        let shows = match ch {
            '"' => {
                is_quoted = !is_quoted;
                false
            }
            ';' if !is_quoted => {
                blank.push(true);
                false
            }
            '_' if !is_quoted => {
                chars.next();
                false
            }
            '\\' | '*' if !is_quoted => chars.next().is_some_and(|ch| !ch.is_whitespace()),
            '[' if !is_quoted => {
                let inside: String = chars.by_ref().take_while(|ch| *ch != ']').collect();
                has_condition |= inside.starts_with(['<', '>', '=']);
                true
            }
            _ => !ch.is_whitespace(),
        };
        if let Some(last) = blank.last_mut() {
            *last &= !shows;
        }
    }
    (blank, has_condition)
}

impl Format {
    fn of(code: &str) -> Self {
        let is_date = shows_date(code);
        let lowered = code.to_ascii_lowercase();
        let is_color_unchecked = ["[white]", "[color"].iter().any(|name| lowered.contains(name));
        if code.trim().is_empty() {
            return Self { is_date, is_color_unchecked, ..Self::default() };
        }
        let (blank, has_condition) = sections(code);
        let numbers = &blank[..blank.len().min(3)];
        let hides = |at: usize| match has_condition {
            true => numbers.iter().all(|is_blank| *is_blank),
            false => numbers.get(at).copied().unwrap_or(numbers[0]),
        };
        Self {
            is_date,
            is_color_unchecked,
            is_camouflaged: false,
            hides_more: hides(0),
            hides_less: hides(1),
            hides_zero: hides(2),
            hides_text: blank.get(3).copied().unwrap_or_default(),
            ..Self::default()
        }
    }

    fn numbered(id: usize) -> Self {
        Self { is_date: is_date_number(id), ..Self::default() }
    }

    fn hides(&self, kind: &str, value: &str) -> bool {
        match (kind, value.trim().parse::<f64>()) {
            ("e", _) => false,
            ("n", Ok(number)) if number < 0.0 => self.hides_less,
            ("n", Ok(0.0)) => self.hides_zero,
            ("n", Ok(_)) | ("d", _) => self.hides_more,
            _ => self.hides_text,
        }
    }
}

fn is_date_number(number: usize) -> bool {
    matches!(number, 14..=22 | 27..=36 | 45 | 47 | 50..=58)
}

fn shown_date(serial: f64, starts_in_1904: bool) -> Option<String> {
    if !(0.0..LAST_DAY).contains(&serial) {
        return None;
    }
    let seconds = (serial.fract() * SECONDS_IN_DAY).round() as i64;
    let days = serial.trunc() as i64;
    let first = match (starts_in_1904, days) {
        (true, _) => NaiveDate::from_ymd_opt(1904, 1, 1)?,
        (false, DAY_THAT_NEVER_WAS) => return Some("1900-02-29".to_string()),
        (false, 0..DAY_THAT_NEVER_WAS) => NaiveDate::from_ymd_opt(1899, 12, 31)?,
        (false, _) => NaiveDate::from_ymd_opt(1899, 12, 30)?,
    };
    let at: NaiveDateTime = first.and_hms_opt(0, 0, 0)? + Duration::days(days) + Duration::seconds(seconds);
    let shape = match (days, seconds) {
        (_, 0) => "%Y-%m-%d",
        (0, _) if !starts_in_1904 => "%H:%M:%S",
        _ => "%Y-%m-%d %H:%M:%S",
    };
    Some(at.format(shape).to_string())
}

impl Book {
    fn of(text: &str) -> Result<Self, Problem> {
        let mut book = Self::default();
        let mut xml = Xml::new(text);
        loop {
            let tag = match xml.next()? {
                Piece::Open(tag) => tag,
                Piece::End => return Ok(book),
                _ => continue,
            };
            match tag.name.as_str() {
                "workbookPr" => book.starts_in_1904 = is_set(&tag, "date1904"),
                "sheet" => book.sheets.push(Sheet {
                    name: tag.own("name").unwrap_or_default().to_string(),
                    id: tag.linked("id").unwrap_or_default().to_string(),
                    is_hidden: !matches!(tag.own("state"), None | Some("visible")),
                }),
                _ => {}
            }
        }
    }

    fn read_strings(&mut self, text: &str, output: &mut Output) -> Result<(), Problem> {
        let mut xml = Xml::new(text);
        let mut is_text = false;
        loop {
            match xml.next()? {
                Piece::Open(tag) => match tag.name.as_str() {
                    "si" => self.strings.push(vec![Run::default()]),
                    "r" if xml.is_in(&["si"]) => {
                        if let Some(string) = self.strings.last_mut() {
                            string.push(Run::default());
                        }
                    }
                    "color" if xml.is_in(&["si", "r", "rPr"]) => {
                        if let Some(run) = self.strings.last_mut().and_then(|string| string.last_mut()) {
                            run.ink = Some(Tone::of(&tag));
                        }
                    }
                    "rPh" => note_hint(&mut xml, output)?,
                    "t" => is_text = true,
                    _ => {}
                },
                Piece::Close(name) if name == "t" => is_text = false,
                Piece::Text(text) if is_text => {
                    if let Some(run) = self.strings.last_mut().and_then(|string| string.last_mut()) {
                        run.text.push_str(&text);
                    }
                }
                Piece::End => return Ok(()),
                _ => {}
            }
        }
    }

    fn read_styles(&mut self, text: &str) -> Result<(), Problem> {
        let mut xml = Xml::new(text);
        let mut codes: HashMap<usize, Format> = HashMap::new();
        let mut fonts: Vec<Tone> = Vec::new();
        let mut fills: Vec<Tone> = Vec::new();
        let mut is_solid = false;
        let number = |tag: &Tag| tag.own("numFmtId").and_then(|id| id.parse::<usize>().ok());
        loop {
            match xml.next()? {
                Piece::Open(tag) if tag.name == "numFmt" => {
                    if let (Some(id), Some(code)) = (number(&tag), tag.own("formatCode")) {
                        codes.insert(id, Format::of(code));
                    }
                }
                Piece::Open(tag) if tag.name == "font" && xml.is_in(&["fonts"]) => fonts.push(Tone::Solid(BLACK)),
                Piece::Open(tag) if tag.name == "color" && xml.is_in(&["fonts", "font"]) => {
                    if let Some(font) = fonts.last_mut() {
                        *font = Tone::of(&tag);
                    }
                }
                Piece::Open(tag) if tag.name == "fill" && xml.is_in(&["fills"]) => fills.push(Tone::Solid(WHITE)),
                Piece::Open(tag) if tag.name == "patternFill" && xml.is_in(&["fills", "fill"]) => {
                    is_solid = tag.own("patternType") == Some("solid");
                    if let Some(fill) = fills.last_mut().filter(|_| !matches!(tag.own("patternType"), None | Some("none"))) {
                        *fill = Tone::Unknown;
                    }
                }
                Piece::Open(tag) if tag.name == "fgColor" && is_solid && xml.is_in(&["fill", "patternFill"]) => {
                    if let Some(fill) = fills.last_mut() {
                        *fill = Tone::of(&tag);
                    }
                }
                Piece::Open(tag) if tag.name == "gradientFill" && xml.is_in(&["fills", "fill"]) => {
                    if let Some(fill) = fills.last_mut() {
                        *fill = Tone::Unknown;
                    }
                }
                Piece::Open(tag) if tag.name == "xf" && xml.is_in(&["cellXfs"]) => {
                    let id = number(&tag).unwrap_or_default();
                    let at = |name: &str| tag.own(name).and_then(|at| at.parse::<usize>().ok()).unwrap_or_default();
                    let ink = fonts.get(at("fontId")).copied().unwrap_or(Tone::Solid(BLACK));
                    let ground = fills.get(at("fillId")).copied().unwrap_or(Tone::Solid(WHITE));
                    let same = ink.matches(ground);
                    let mut format = codes.get(&id).copied().unwrap_or_else(|| Format::numbered(id));
                    format.colors = Some((ink, ground));
                    format.is_camouflaged = same == Some(true);
                    format.is_color_unchecked |= same.is_none();
                    self.styles.push(format);
                }
                Piece::End => return Ok(()),
                _ => {}
            }
        }
    }
}

impl Reading<'_, '_> {
    fn set_columns(&mut self, tag: &Tag) -> Result<(), Problem> {
        let has_no_width = is_zero(tag, "width") || self.are_columns_hidden && tag.own("width").is_none();
        let is_hidden = is_set(tag, "hidden") || has_no_width;
        if is_hidden == self.are_columns_hidden {
            return Ok(());
        }
        self.column_ranges += 1;
        if self.column_ranges > MOST_COLUMN_RANGES {
            return Err(Problem::Damaged);
        }
        let end = |name: &str| tag.own(name).and_then(|at| at.parse::<usize>().ok()).unwrap_or_default();
        let last = end("max").min(MOST_COLUMNS);
        for column in end("min").max(1)..=last {
            self.hidden_columns[column - 1] = is_hidden;
        }
        Ok(())
    }

    fn open_cell(&mut self, tag: &Tag) -> Result<(), Problem> {
        if let Some(row) = tag.own("r").and_then(row_of) {
            self.merged.go_to(row)?;
        }
        let column = tag.own("r").and_then(column_of).unwrap_or(self.next_column);
        let style = tag.own("s").and_then(|style| style.parse::<usize>().ok()).unwrap_or_default();
        self.next_column = column + 1;
        self.cell = Cell {
            column,
            kind: tag.own("t").unwrap_or("n").to_string(),
            format: self.book.styles.get(style).copied().unwrap_or_default(),
            value: String::new(),
            runs: Vec::new(),
        };
        Ok(())
    }

    fn sift(&self, runs: &[Run]) -> Shown {
        let (own, ground) = self.cell.format.colors.unwrap_or((Tone::Solid(BLACK), Tone::Solid(WHITE)));
        let is_rich = runs.iter().any(|run| run.ink.is_some());
        let (mut text, mut unseen, mut is_color_unchecked) = (String::new(), String::new(), false);
        for run in runs {
            let same = run.ink.unwrap_or(own).matches(ground).filter(|_| is_rich);
            is_color_unchecked |= is_rich && same.is_none();
            if same == Some(true) && !self.is_repainted {
                unseen.push_str(&run.text);
            } else {
                text.push_str(&run.text);
            }
        }
        let (text, is_cut) = tidy(&text);
        let (unseen, is_unseen_cut) = tidy(&unseen);
        Shown { text, unseen, is_cut: is_cut || is_unseen_cut, is_rich, is_color_unchecked }
    }

    fn shown(&self) -> Shown {
        let value = self.cell.value.trim();
        let whole = match self.cell.kind.as_str() {
            "s" => {
                let at = value.parse::<usize>().ok();
                return self.sift(at.and_then(|at| self.book.strings.get(at)).map(Vec::as_slice).unwrap_or_default());
            }
            "inlineStr" if !self.cell.runs.is_empty() => return self.sift(&self.cell.runs),
            "b" if value == "1" => "TRUE".to_string(),
            "b" => "FALSE".to_string(),
            "n" if self.cell.format.is_date => {
                let serial = value.parse().ok();
                let date = serial.and_then(|serial| shown_date(serial, self.book.starts_in_1904));
                date.unwrap_or_else(|| value.to_string())
            }
            _ => value.to_string(),
        };
        let (text, is_cut) = tidy(&whole);
        Shown { text, unseen: String::new(), is_cut, is_rich: false, is_color_unchecked: false }
    }

    fn close_cell(&mut self) {
        let Shown { text: shown, unseen, is_cut, is_rich, is_color_unchecked } = self.shown();
        self.output.is_unchecked |= is_cut;
        self.output.colors_unchecked |= is_color_unchecked;
        if !unseen.is_empty() {
            self.output.hide(&unseen);
            self.output.hide("\t");
        }
        if shown.is_empty() {
            return;
        }
        let column = self.cell.column;
        let is_column_hidden = self.hidden_columns.get(column).copied().unwrap_or_default();
        let is_blank = self.cell.format.hides(&self.cell.kind, &self.cell.value);
        let is_covered = self.merged.cover(column);
        self.output.left_out |= is_covered;
        let is_camouflaged = !is_rich && self.cell.format.is_camouflaged && !self.is_repainted;
        self.output.colors_unchecked |= self.cell.format.is_color_unchecked || self.is_repainted;
        if self.is_sheet_hidden || self.is_row_hidden || is_column_hidden || is_covered || is_blank || is_camouflaged
        {
            self.output.hide(&shown);
            self.output.hide("\t");
            return;
        }
        let gap = column.saturating_sub(self.last_written.unwrap_or_default());
        let gap = if self.last_written.is_some() { gap.max(1) } else { gap };
        self.output.push(&"\t".repeat(gap.min(MOST_GAP)));
        self.output.push(&shown);
        self.last_written = Some(column);
    }

    fn open(&mut self, tag: &Tag, xml: &mut Xml<'_>) -> Result<(), Problem> {
        match tag.name.as_str() {
            "sheetFormatPr" if !self.are_columns_hidden && is_zero(tag, "defaultColWidth") => {
                self.are_columns_hidden = true;
                self.hidden_columns.fill(true);
            }
            "col" => self.set_columns(tag)?,
            "row" => {
                self.is_row_hidden = is_set(tag, "hidden") || is_zero(tag, "ht");
                let row = tag.own("r").and_then(row_of).unwrap_or(self.merged.row + 1);
                self.merged.go_to(row)?;
                self.next_column = 0;
                self.last_written = None;
            }
            "c" => self.open_cell(tag)?,
            "rPh" => note_hint(xml, self.output)?,
            "r" if xml.is_in(&["c", "is"]) => self.cell.runs.push(Run::default()),
            "color" if xml.is_in(&["is", "r", "rPr"]) => {
                if let Some(run) = self.cell.runs.last_mut() {
                    run.ink = Some(Tone::of(tag));
                }
            }
            "headerFooter" => {
                self.has_even_pages = is_set(tag, "differentOddEven");
                self.has_first_page = is_set(tag, "differentFirst");
            }
            name if MARGINS.contains(&name) && xml.is_in(&["headerFooter"]) => {
                let is_shown = match name {
                    "evenHeader" | "evenFooter" => self.has_even_pages,
                    "firstHeader" | "firstFooter" => self.has_first_page,
                    _ => true,
                };
                self.margin = Some(Margin { text: String::new(), is_shown });
            }
            "v" if xml.is_in(&["c"]) => self.is_value = true,
            "t" if xml.is_in(&["is"]) || xml.is_in(&["is", "r"]) => self.is_value = true,
            _ => {}
        }
        Ok(())
    }

    fn close_margin(&mut self) {
        let Some(Margin { text, is_shown }) = self.margin.take() else {
            return;
        };
        self.output.colors_unchecked |= text.replace("&K000000", "").contains("&K");
        let text = margin_text(&text);
        if !text.is_empty() && !self.margins.iter().any(|known| known.text == text && known.is_shown == is_shown) {
            self.margins.push(Margin { text, is_shown });
        }
    }

    fn read(mut self, text: &str) -> Result<Vec<Margin>, Problem> {
        let mut xml = Xml::new(text);
        while !(self.output.is_cut || self.is_sheet_hidden && self.output.is_unseen_full()) {
            match xml.next()? {
                Piece::Open(tag) => self.open(&tag, &mut xml)?,
                Piece::Close(name) => match name.as_str() {
                    "v" | "t" => self.is_value = false,
                    "c" => self.close_cell(),
                    "row" => self.output.end_line(),
                    name if MARGINS.contains(&name) => self.close_margin(),
                    _ => {}
                },
                Piece::Text(text) if self.is_value => {
                    if let Some(run) = self.cell.runs.last_mut() {
                        run.text.push_str(&text);
                    }
                    self.cell.value.push_str(&text);
                }
                Piece::Text(text) => {
                    if let Some(margin) = &mut self.margin {
                        margin.text.push_str(&text);
                    }
                }
                Piece::Unused(text) => self.output.hide(&text),
                Piece::End => return Ok(self.margins),
            }
        }
        self.output.is_unchecked = true;
        Ok(self.margins)
    }
}

fn note_hint(xml: &mut Xml<'_>, output: &mut Output) -> Result<(), Problem> {
    xml.pass(0, |piece| note_piece(piece, output))?;
    output.note("\t");
    Ok(())
}

fn part_of_kind(package: &mut Package<'_>, links: &[Link], kind: &str) -> Result<Option<String>, Problem> {
    match links.iter().find(|link| link.kind == kind) {
        Some(link) => text_part(package, &link.part),
        None => Ok(None),
    }
}

fn tell_margins(margins: &[Margin], sheet: &Sheet, output: &mut Output) {
    output.head(format!("Header and footer of {}:", sheet.name));
    let (shown, hidden): (Vec<_>, Vec<_>) = margins.iter().partition(|margin| margin.is_shown && !sheet.is_hidden);
    for margin in shown {
        output.push(&margin.text);
        output.end_line();
    }
    for margin in hidden {
        output.hide(&margin.text);
        output.end_line();
    }
}

fn tell_shapes(package: &mut Package<'_>, part: &str, sheet: &Sheet, output: &mut Output) -> Result<(), Problem> {
    let text = text_part(package, part)?.ok_or(Problem::Damaged)?;
    if sheet.is_hidden {
        let mut hidden = Output::default();
        let told = slides::tell(&text, None, &mut hidden);
        output.hide_output(hidden);
        told?;
    } else {
        output.head(format!("Text boxes in {}:", sheet.name));
        slides::tell(&text, None, output)?;
    }
    for link in links(package, part)? {
        if UNREAD_IN_DRAWINGS.contains(&link.kind.as_str()) {
            hide_part(package, &link.part, output);
        }
    }
    Ok(())
}

pub(super) fn read(package: &mut Package<'_>, main: &str, text: &str) -> Reply {
    let parts = links(package, main)?;
    let mut book = Book::of(text)?;
    let mut output = Output::default();
    if let Some(strings) = part_of_kind(package, &parts, "sharedStrings")? {
        book.read_strings(&strings, &mut output)?;
    } else if parts.iter().any(|link| link.kind == "sharedStrings") {
        output.miss();
    }
    if let Some(styles) = part_of_kind(package, &parts, "styles")? {
        book.read_styles(&styles)?;
    }
    for sheet in &book.sheets {
        if output.is_cut {
            break;
        }
        output.left_out |= sheet.is_hidden;
        let Some(link) = parts.iter().find(|link| link.id == sheet.id) else {
            output.miss();
            continue;
        };
        let text = text_part(package, &link.part)?.ok_or(Problem::Damaged)?;
        if !sheet.is_hidden {
            output.head(format!("Sheet {}:", sheet.name));
        }
        let margins = Reading {
            book: &book,
            output: &mut output,
            hidden_columns: vec![false; MOST_COLUMNS],
            merged: MergedCells::of(&text)?,
            are_columns_hidden: false,
            column_ranges: 0,
            is_sheet_hidden: sheet.is_hidden,
            is_repainted: ["conditionalFormatting", "tablePart"].iter().any(|name| text.contains(name)),
            is_row_hidden: false,
            next_column: 0,
            last_written: None,
            cell: Cell::default(),
            is_value: false,
            margin: None,
            margins: Vec::new(),
            has_even_pages: false,
            has_first_page: false,
        }
        .read(&text)?;
        tell_margins(&margins, sheet, &mut output);
        for link in links(package, &link.part)? {
            if UNREAD.contains(&link.kind.as_str()) {
                hide_part(package, &link.part, &mut output);
            }
            if link.kind == "drawing" && tell_shapes(package, &link.part, sheet, &mut output).is_err() {
                output.miss();
            }
        }
    }
    output.finish(Family::Sheet)
}
