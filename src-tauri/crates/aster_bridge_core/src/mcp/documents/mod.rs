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
use serde::{Deserialize, Serialize};

mod budget;
mod child;
mod launch;
mod limits;
mod office;
mod pdf;
mod sheets;
mod slides;
mod words;
mod xml;
mod zip;

pub(super) use budget::{Budget, LONGEST_CALL};
pub use child::{asked, serve, CHILD_ARGUMENT};
#[cfg(test)]
pub(super) use launch::{ask_in_turn, Turns};
#[cfg(all(test, unix))]
pub(super) use launch::ask_with;

const MOST_BYTES: usize = 32 << 20;
const MOST_TEXT: usize = 2_000_000;
const PDF_START_WITHIN: usize = 1024;
const PDF_START: &[u8] = b"%PDF-";
const ZIP_START: &[u8] = b"PK\x03\x04";
const OLD_OFFICE_START: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Family {
    Pdf,
    Word,
    Sheet,
    Slides,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contents {
    pub family: Family,
    pub text: String,
    pub unseen: String,
    pub left_out: bool,
    pub cut: bool,
    pub unchecked: bool,
    pub colors_unchecked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Problem {
    Locked,
    NoText,
    Unsupported,
    Mismatch,
    Damaged,
    TooBig,
    OutOfTime,
    Failed,
}

pub(super) type Reply = Result<Contents, Problem>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Pdf,
    Zip,
    OldOffice,
}

fn claimed_by_name(ending: &str) -> Option<Family> {
    match ending {
        "pdf" => Some(Family::Pdf),
        "docx" | "docm" | "dotx" | "dotm" => Some(Family::Word),
        "xlsx" | "xlsm" | "xltx" | "xltm" => Some(Family::Sheet),
        "pptx" | "pptm" | "ppsx" | "ppsm" | "potx" | "potm" => Some(Family::Slides),
        _ => None,
    }
}

fn claimed_by_type(content_type: &str) -> Option<Family> {
    let content_type = content_type.to_ascii_lowercase();
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    let starts = |start: &str| essence.starts_with(start);
    match essence {
        "application/pdf" | "application/x-pdf" => Some(Family::Pdf),
        _ if starts("application/vnd.openxmlformats-officedocument.wordprocessingml.") => Some(Family::Word),
        _ if starts("application/vnd.openxmlformats-officedocument.spreadsheetml.") => Some(Family::Sheet),
        _ if starts("application/vnd.openxmlformats-officedocument.presentationml.") => Some(Family::Slides),
        _ if !essence.ends_with(".macroenabled.12") => None,
        _ if starts("application/vnd.ms-word.") => Some(Family::Word),
        _ if starts("application/vnd.ms-excel.") => Some(Family::Sheet),
        _ if starts("application/vnd.ms-powerpoint.") => Some(Family::Slides),
        _ => None,
    }
}

fn shape_of(data: &[u8], pdf_start_within: usize) -> Option<Shape> {
    let start = &data[..data.len().min(pdf_start_within)];
    if data.starts_with(ZIP_START) {
        Some(Shape::Zip)
    } else if data.starts_with(OLD_OFFICE_START) {
        Some(Shape::OldOffice)
    } else if start.windows(PDF_START.len()).any(|part| part == PDF_START) {
        Some(Shape::Pdf)
    } else {
        None
    }
}

pub(super) fn read(
    ending: &str,
    content_type: &str,
    is_text: bool,
    data: &[u8],
    budget: &mut Budget,
) -> Option<Reply> {
    let claim = claimed_by_name(ending).or_else(|| claimed_by_type(content_type).filter(|_| !is_text));
    let Some(claim) = claim else {
        return read_unclaimed(ending, is_text, data, budget);
    };
    if data.is_empty() {
        return Some(Err(Problem::Damaged));
    }
    let fits = match shape_of(data, PDF_START_WITHIN) {
        Some(Shape::Pdf) => claim == Family::Pdf,
        Some(Shape::Zip | Shape::OldOffice) => claim != Family::Pdf,
        None => false,
    };
    if !fits {
        return Some(Err(Problem::Mismatch));
    }
    Some(launch::ask(data, budget).and_then(|contents| match contents.family == claim {
        true => Ok(contents),
        false => Err(Problem::Mismatch),
    }))
}

fn read_unclaimed(ending: &str, is_text: bool, data: &[u8], budget: &mut Budget) -> Option<Reply> {
    if is_text {
        return shape_of(data, PDF_START.len()).map(|_| Err(Problem::Mismatch));
    }
    match (shape_of(data, PDF_START_WITHIN)?, ending.is_empty()) {
        (_, true) => Some(launch::ask(data, budget)),
        (Shape::Pdf, false) => Some(Err(Problem::Mismatch)),
        (Shape::Zip | Shape::OldOffice, false) => None,
    }
}
