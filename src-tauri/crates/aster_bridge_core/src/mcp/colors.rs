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
pub(super) type Rgb = [u8; 3];

pub(super) const BLACK: Rgb = [0, 0, 0];
pub(super) const WHITE: Rgb = [255, 255, 255];
const LINK: Rgb = [0, 0, 238];
const YELLOW: Rgb = [255, 255, 0];
const CLOSEST: u8 = 12;
const LEAST_CONTRAST: f64 = 1.5;

const NAMED: &[(&str, Rgb)] = &[
    ("aliceblue", [240, 248, 255]),
    ("black", BLACK),
    ("blue", [0, 0, 255]),
    ("floralwhite", [255, 250, 240]),
    ("ghostwhite", [248, 248, 255]),
    ("gray", [128, 128, 128]),
    ("green", [0, 128, 0]),
    ("grey", [128, 128, 128]),
    ("ivory", [255, 255, 240]),
    ("mintcream", [245, 255, 250]),
    ("navy", [0, 0, 128]),
    ("red", [255, 0, 0]),
    ("silver", [192, 192, 192]),
    ("snow", [255, 250, 250]),
    ("white", WHITE),
    ("whitesmoke", [245, 245, 245]),
    ("yellow", YELLOW),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Shade {
    Known(Rgb),
    Unknown,
}

impl Shade {
    pub(super) const LINK: Self = Self::Known(LINK);
    pub(super) const MARK: Self = Self::Known(YELLOW);

    pub(super) fn css(value: &str) -> Self {
        css(value).map_or(Self::Unknown, Self::Known)
    }

    pub(super) fn attribute(value: &str) -> Self {
        let value = value.trim().to_ascii_lowercase();
        css(&value).or_else(|| hex(&value)).map_or(Self::Unknown, Self::Known)
    }
}

pub(super) fn blends(one: Rgb, other: Rgb) -> bool {
    one.iter().zip(other).all(|(one, other)| one.abs_diff(other) <= CLOSEST)
}

pub(super) fn is_faint(one: Rgb, other: Rgb) -> bool {
    let (one, other) = (brightness(one), brightness(other));
    (one.max(other) + 0.05) / (one.min(other) + 0.05) < LEAST_CONTRAST
}

fn brightness(color: Rgb) -> f64 {
    let [red, green, blue] = color.map(|channel| (f64::from(channel) / 255.0).powf(2.2));
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

pub(super) fn hex(digits: &str) -> Option<Rgb> {
    if !digits.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let byte = |at: usize| u8::from_str_radix(&digits[at..at + 2], 16).ok();
    let single = |at: usize| u8::from_str_radix(&digits[at..at + 1], 16).ok().map(|value| value * 17);
    match digits.len() {
        3 => Some([single(0)?, single(1)?, single(2)?]),
        4 if single(3)? == 255 => Some([single(0)?, single(1)?, single(2)?]),
        6 => Some([byte(0)?, byte(2)?, byte(4)?]),
        8 if byte(6)? == 255 => Some([byte(0)?, byte(2)?, byte(4)?]),
        _ => None,
    }
}

fn css(value: &str) -> Option<Rgb> {
    let value = value.trim();
    if let Some(digits) = value.strip_prefix('#') {
        return hex(digits);
    }
    if let Some((_, color)) = NAMED.iter().find(|(name, _)| *name == value) {
        return Some(*color);
    }
    let inside = value.strip_prefix("rgba(").or_else(|| value.strip_prefix("rgb("))?.strip_suffix(')')?;
    let parts: Vec<&str> = inside
        .split(|ch: char| ch == ',' || ch == '/' || ch.is_whitespace())
        .filter(|part| !part.is_empty())
        .collect();
    let channel = |part: &str| part.parse::<f64>().ok().map(|number| number.clamp(0.0, 255.0).round() as u8);
    let is_solid = parts.get(3).is_none_or(|alpha| matches!(*alpha, "1" | "1.0" | "100%"));
    match (parts.len(), is_solid) {
        (3 | 4, true) => Some([channel(parts[0])?, channel(parts[1])?, channel(parts[2])?]),
        _ => None,
    }
}
