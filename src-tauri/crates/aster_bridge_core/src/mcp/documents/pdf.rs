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
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hayro_interpret::font::{Glyph, GlyphRun, PositionedGlyph};
use hayro_interpret::hayro_cmap::{BfString, WritingMode};
use hayro_interpret::hayro_syntax::object::dict::keys::{
    ACRO_FORM, ANNOTS, AP, AS, BASE_STATE, CONTENTS, D, F, FIELDS, KIDS, N, OCGS, OCPROPERTIES, OFF, ON, PARENT,
    RECT, V,
};
use hayro_interpret::hayro_syntax::object::{Array, Dict, Name, Object, ObjectIdentifier, Stream};
use hayro_interpret::hayro_syntax::page::Page;
use hayro_interpret::hayro_syntax::{LoadPdfError, Pdf};
use hayro_interpret::kurbo::{Affine, BezPath, Point, Rect, Shape, Vec2};
use hayro_interpret::{
    interpret_page, BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, InterpreterWarning, Paint, SoftMask, TransformExt,
};

use super::super::colors::{blends, WHITE};
use super::office::Output;
use super::{Family, Problem, Reply};

const MOST_PAGES: usize = 2_000;
const MOST_LETTERS: usize = 500_000;
const UNITS: f64 = 1000.0;
const SMALLEST: f64 = 0.5;
const USUAL_WIDTH: f64 = 0.5;
const NEW_LINE: f64 = 0.5;
const NEW_PART: f64 = 1.9;
const WORD_GAP: f64 = 0.15;
const COLUMN_GAP: f64 = 2.0;
const DRAWN_AGAIN: usize = 300;
const SAME_PLACE: f64 = 0.05;
const BELOW_LINE: f64 = 0.25;
const MOST_FIELDS: usize = 20_000;
const DEEPEST_FIELD: usize = 32;
const OFF_STATE: &[u8] = b"Off";
const SCAN_NOTE: &str = "This page's text is invisible on the page. It may come from a scan.";
const NOT_VIEWED: u32 = 1 << 1 | 1 << 5;

struct Letter {
    text: String,
    start: Point,
    end: Point,
    ahead: Vec2,
    size: f64,
    is_pale: bool,
}

#[derive(Default)]
struct Letters {
    all: Vec<Letter>,
    recent: VecDeque<(Point, u32)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Look {
    Seen,
    Unseen,
    Dropped,
}

struct Group {
    opacity: f32,
    is_masked: bool,
}

struct Sight {
    bounds: Rect,
    seen: Letters,
    unseen: Letters,
    dropped: Letters,
    groups: Vec<Group>,
    clips: Vec<Rect>,
    left_out: bool,
    has_picture: bool,
    has_painting: bool,
    has_pattern_text: bool,
    is_full: bool,
    is_unchecked: bool,
}

impl Letters {
    fn is_drawn_again(&mut self, start: Point, code: u32, size: f64) -> bool {
        let is_known = self
            .recent
            .iter()
            .any(|(at, other)| *other == code && at.distance(start) < size * SAME_PLACE);
        if self.recent.len() == DRAWN_AGAIN {
            self.recent.pop_front();
        }
        self.recent.push_back((start, code));
        is_known
    }

    fn hide(&self, output: &mut Output) {
        let mut hidden = Output::default();
        self.write(&mut hidden);
        output.is_unchecked |= hidden.is_cut;
        output.hide(&hidden.into_text());
        output.end_line();
    }

    fn write(&self, output: &mut Output) {
        let mut before: Option<&Letter> = None;
        for letter in &self.all {
            if let Some(before) = before {
                let gap = gap_between(before, letter);
                if gap.starts_with('\n') {
                    output.end_line();
                }
                if gap == "\n\n" {
                    output.end_line();
                }
                let has_space = before.text.ends_with(char::is_whitespace) || letter.text.trim().is_empty();
                if !gap.starts_with('\n') && !has_space {
                    output.push(gap);
                }
            }
            output.push(&letter.text);
            before = Some(letter);
        }
        output.end_line();
    }
}

fn gap_between(before: &Letter, letter: &Letter) -> &'static str {
    let size = before.size.max(letter.size);
    let step = letter.start - before.end;
    let along = step.dot(before.ahead) / size;
    let across = step.cross(before.ahead).abs() / size;
    let is_turned = before.ahead.dot(letter.ahead) < 0.9;
    match () {
        _ if across > NEW_PART => "\n\n",
        _ if across > NEW_LINE || is_turned => "\n",
        _ if along > COLUMN_GAP => "\t",
        _ if !(-1.0..=WORD_GAP).contains(&along) => " ",
        _ => "",
    }
}

fn text_of(glyph: &PositionedGlyph<'_>) -> Option<String> {
    let text = match glyph.as_unicode()? {
        BfString::Char(ch) => ch.to_string(),
        BfString::String(text) => text,
    };
    Some(text.chars().filter(|ch| !ch.is_control() || *ch == '\t').collect())
}

fn width_of(glyph: &PositionedGlyph<'_>) -> f64 {
    let width = match &**glyph {
        Glyph::Outline(glyph) => glyph.advance_width(),
        Glyph::Type3(glyph) => glyph.advance_width(),
    };
    width.map_or(USUAL_WIDTH, |width| f64::from(width) / UNITS)
}

const FAINTEST: u8 = 12;

fn is_clear(paint: &Paint<'_>) -> bool {
    matches!(paint, Paint::Color(color) if color.to_rgba().to_rgba8()[3] <= FAINTEST)
}

fn is_pale(paint: &Paint<'_>) -> bool {
    let Paint::Color(color) = paint else {
        return false;
    };
    let [red, green, blue, _] = color.to_rgba().to_rgba8();
    blends([red, green, blue], WHITE)
}

fn has_overlap(one: Rect, other: Rect) -> bool {
    one.x0 < other.x1 && one.x1 > other.x0 && one.y0 < other.y1 && one.y1 > other.y0
}

impl Sight {
    fn clip(&self) -> Rect {
        self.clips.last().copied().unwrap_or(self.bounds)
    }

    fn shows(&self, start: Point, along: Vec2, up: Vec2) -> bool {
        let clip = self.clip();
        let low = start - up * BELOW_LINE;
        let place = Rect::from_points(low, start + along + up)
            .union(Rect::from_points(low + along, start + up));
        self.bounds.contains(start) && clip.area() > 0.0 && has_overlap(place, clip)
    }

    fn see(&mut self, glyph: &PositionedGlyph<'_>, place: Affine, mode: WritingMode, look: Look, is_pale: bool) {
        let Some(text) = text_of(glyph).filter(|text| !text.is_empty()) else {
            self.left_out = true;
            return;
        };
        let start = place * Point::ORIGIN;
        let up = place * Point::new(0.0, UNITS) - start;
        let right = place * Point::new(UNITS, 0.0) - start;
        let size = up.hypot();
        let (ahead, length) = match mode {
            WritingMode::Horizontal => (right, right.hypot() * width_of(glyph)),
            WritingMode::Vertical => (-up, size),
        };
        let is_blank = text.trim().is_empty();
        let has_place = size.is_finite() && size > 0.0 && ahead.hypot() > 0.0 && start.is_finite();
        let along = if has_place { ahead.normalize() * length } else { Vec2::ZERO };
        let look = match has_place && size >= SMALLEST && self.shows(start, along, up) {
            true => look,
            false => Look::Dropped,
        };
        self.left_out |= look == Look::Dropped && !is_blank;
        if !has_place {
            self.is_unchecked |= !is_blank;
            return;
        }
        let ahead = ahead.normalize();
        let end = start + along;
        let letters = match look {
            Look::Seen => &mut self.seen,
            Look::Unseen => &mut self.unseen,
            Look::Dropped => &mut self.dropped,
        };
        if letters.all.len() == MOST_LETTERS {
            self.is_full |= look != Look::Dropped;
            self.is_unchecked = true;
            return;
        }
        if !letters.is_drawn_again(start, glyph.char_code(), size) {
            letters.all.push(Letter { text, start, end, ahead, size, is_pale });
        }
    }
}

impl<'a> Device<'a> for Sight {
    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {
        self.has_painting = true;
    }

    fn push_clip_path(&mut self, clip: &ClipPath) {
        self.push_clip_rect(&clip.path.bounding_box());
    }

    fn push_clip_rect(&mut self, clip: &Rect) {
        self.clips.push(self.clip().intersect(*clip));
    }

    fn push_transparency_group(&mut self, opacity: f32, mask: Option<SoftMask<'a>>, _: BlendMode, _: bool, _: bool) {
        self.groups.push(Group { opacity, is_masked: mask.is_some() });
    }

    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, mode: &DrawMode) {
        let is_dropped = is_clear(&props.paint) || self.groups.iter().any(|group| group.opacity <= 0.0);
        let look = match mode {
            _ if is_dropped => Look::Dropped,
            DrawMode::Invisible => Look::Unseen,
            _ => Look::Seen,
        };
        let is_masked = props.soft_mask.is_some() || self.groups.iter().any(|group| group.is_masked);
        let has_text = |glyph| text_of(glyph).is_none_or(|text| !text.trim().is_empty());
        self.left_out |= is_dropped || is_masked && run.glyphs().iter().any(has_text);
        self.has_pattern_text |= !matches!(props.paint, Paint::Color(_));
        let is_pale = is_pale(&props.paint);
        for glyph in run.glyphs() {
            self.see(glyph, props.transform * glyph.transform(), run.writing_mode(), look, is_pale);
        }
    }

    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {
        self.has_picture = true;
    }

    fn pop_clip(&mut self) {
        self.clips.pop();
    }

    fn pop_transparency_group(&mut self) {
        self.groups.pop();
    }
}

fn has_layer_off(catalog: &Dict<'_>) -> bool {
    let Some(layers) = catalog.get::<Dict<'_>>(OCPROPERTIES) else {
        return false;
    };
    let Some(settings) = layers.get::<Dict<'_>>(D) else {
        return false;
    };
    let named = |from: &Dict<'_>, key: &[u8]| -> HashSet<ObjectIdentifier> {
        let list = from.get::<Array<'_>>(key).unwrap_or_default();
        list.raw_iter().filter_map(|layer| layer.as_obj_ref()).map(Into::into).collect()
    };
    let starts_off = settings.get::<Name<'_>>(BASE_STATE).is_some_and(|state| *state == *b"OFF");
    !named(&settings, OFF).is_empty() || starts_off && !named(&layers, OCGS).is_subset(&named(&settings, ON))
}

fn has_words(object: &Object<'_>) -> bool {
    match object {
        Object::String(text) => {
            text.as_bytes().iter().any(|byte| !byte.is_ascii_whitespace() && ![0, 0xfe, 0xff].contains(byte))
        }
        Object::Stream(_) => true,
        _ => false,
    }
}

fn says(dict: &Dict<'_>, key: &[u8]) -> bool {
    match dict.get::<Object<'_>>(key) {
        Some(Object::Array(list)) => list.iter::<Object<'_>>().any(|object| has_words(&object)),
        Some(object) => has_words(&object),
        None => false,
    }
}

fn has_value(field: &Dict<'_>) -> bool {
    let mut field = field.clone();
    for _ in 0..DEEPEST_FIELD {
        if field.contains_key(V) {
            return says(&field, V);
        }
        match field.get::<Dict<'_>>(PARENT) {
            Some(parent) => field = parent,
            None => return false,
        }
    }
    true
}

fn is_drawn(note: &Dict<'_>) -> bool {
    if note.get::<u32>(F).unwrap_or_default() & NOT_VIEWED != 0 || !note.contains_key(RECT) {
        return false;
    }
    match note.get::<Dict<'_>>(AP).and_then(|looks| looks.get::<Object<'_>>(N)) {
        Some(Object::Stream(_)) => true,
        Some(Object::Dict(states)) => {
            let state = note.get::<Name<'_>>(AS).and_then(|state| states.get::<Stream<'_>>(state));
            state.or_else(|| states.get::<Stream<'_>>(OFF_STATE)).is_some()
        }
        _ => false,
    }
}

fn is_unread(note: &Dict<'_>) -> bool {
    !is_drawn(note) && (says(note, CONTENTS) || has_value(note))
}

fn has_unread_note(page: &Page<'_>) -> bool {
    let notes = page.raw().get::<Array<'_>>(ANNOTS).unwrap_or_default();
    notes.filter_iter::<Dict<'_>>().any(|note| is_unread(&note))
}

fn has_unread_field(catalog: &Dict<'_>) -> bool {
    let Some(form) = catalog.get::<Dict<'_>>(ACRO_FORM) else {
        return false;
    };
    let mut lists = vec![(form.get::<Array<'_>>(FIELDS).unwrap_or_default(), 0)];
    let mut count = 0;
    while let Some((fields, depth)) = lists.pop() {
        for field in fields.filter_iter::<Dict<'_>>() {
            count += 1;
            if count > MOST_FIELDS || depth > DEEPEST_FIELD {
                return true;
            }
            match field.get::<Array<'_>>(KIDS).filter(|kids| kids.raw_iter().next().is_some()) {
                Some(kids) => lists.push((kids, depth + 1)),
                None if is_unread(&field) => return true,
                None => {}
            }
        }
    }
    false
}

fn read_page<'a>(pdf: &'a Pdf, page: &'a Page<'a>, cache: &InterpreterCache<'a>, output: &mut Output) {
    let (width, height) = page.render_dimensions();
    let bounds = Rect::new(0.0, 0.0, f64::from(width), f64::from(height));
    let start = page.initial_transform(true).to_kurbo();
    let has_unread_part = Arc::new(AtomicBool::new(false));
    let is_unread = Arc::clone(&has_unread_part);
    let settings = InterpreterSettings {
        warning_sink: Arc::new(move |warning| {
            if matches!(
                warning,
                InterpreterWarning::UnsupportedFont | InterpreterWarning::UnresolvedAnnotationAppearance
            ) {
                is_unread.store(true, Ordering::Relaxed);
            }
        }),
        ..Default::default()
    };
    let mut context = Context::new(start, bounds, cache, pdf.xref(), settings);
    let mut sight = Sight {
        bounds,
        seen: Letters::default(),
        unseen: Letters::default(),
        dropped: Letters::default(),
        groups: Vec::new(),
        clips: Vec::new(),
        left_out: false,
        has_picture: false,
        has_painting: false,
        has_pattern_text: false,
        is_full: false,
        is_unchecked: false,
    };
    interpret_page(page, &mut context, &mut sight);
    if has_unread_part.load(Ordering::Relaxed) {
        output.miss();
    }
    let has_text = |letters: &Letters| letters.all.iter().any(|letter| !letter.text.trim().is_empty());
    let (is_seen, is_unseen) = (has_text(&sight.seen), has_text(&sight.unseen));
    output.left_out |= sight.left_out || is_seen && is_unseen || !is_seen && !is_unseen && sight.has_picture;
    output.is_cut |= sight.is_full;
    let has_unread_note = has_unread_note(page);
    output.left_out |= has_unread_note;
    output.is_unchecked |= sight.is_unchecked || has_unread_note;
    if !is_seen && is_unseen && sight.has_picture {
        output.push(SCAN_NOTE);
        output.end_line();
        sight.unseen.write(output);
    } else {
        let is_plain = !sight.has_painting && !sight.has_picture;
        output.colors_unchecked |= is_seen && (!is_plain || sight.has_pattern_text);
        if is_plain {
            let (pale, seen) = std::mem::take(&mut sight.seen.all).into_iter().partition(|letter| letter.is_pale);
            sight.seen.all = seen;
            Letters { all: pale, ..Letters::default() }.hide(output);
        }
        sight.seen.write(output);
        sight.unseen.hide(output);
    }
    sight.dropped.hide(output);
}

pub(super) fn read(data: Vec<u8>) -> Reply {
    let pdf = Pdf::new(data).map_err(|error| match error {
        LoadPdfError::Decryption(_) => Problem::Locked,
        LoadPdfError::Invalid => Problem::Damaged,
    })?;
    let cache = InterpreterCache::new();
    let mut output = Output::default();
    let catalog = pdf.xref().get::<Dict<'_>>(pdf.xref().root_id()).unwrap_or_default();
    if has_layer_off(&catalog) || has_unread_field(&catalog) {
        output.miss();
    }
    for (at, page) in pdf.pages().iter().enumerate() {
        if at == MOST_PAGES || output.is_cut {
            output.is_cut = true;
            break;
        }
        output.head(format!("Page {}:", at + 1));
        read_page(&pdf, page, &cache, &mut output);
    }
    output.finish(Family::Pdf)
}
