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

use miniz_oxide::inflate::{decompress_to_vec_with_limit, TINFLStatus};

use super::Problem;

const MOST_PARTS: usize = 5_000;
const MOST_PART_BYTES: usize = 48 << 20;
const MOST_ALL_BYTES: usize = 128 << 20;
const LONGEST_COMMENT: usize = 65_535;
const END_SIZE: usize = 22;
const ENTRY_SIZE: usize = 46;
const HEADER_SIZE: usize = 30;
const LOCKED_FLAG: usize = 1;
const STORED: usize = 0;
const DEFLATED: usize = 8;

struct Part {
    at: usize,
    packed: usize,
    method: usize,
    is_locked: bool,
}

pub(super) struct Package<'a> {
    data: &'a [u8],
    parts: HashMap<String, Part>,
    left: usize,
}

fn bytes_at(data: &[u8], at: usize, count: usize) -> Result<&[u8], Problem> {
    let end = at.checked_add(count).ok_or(Problem::Damaged)?;
    data.get(at..end).ok_or(Problem::Damaged)
}

fn number(data: &[u8], at: usize, count: usize) -> Result<usize, Problem> {
    let bytes = bytes_at(data, at, count)?;
    Ok(bytes.iter().rev().fold(0, |sum, byte| sum << 8 | usize::from(*byte)))
}

pub(super) fn plain_name(name: &str) -> String {
    name.replace('\\', "/").trim_start_matches('/').to_lowercase()
}

fn end_of(data: &[u8]) -> Result<usize, Problem> {
    let last = data.len().checked_sub(END_SIZE).ok_or(Problem::Damaged)?;
    let first = last.saturating_sub(LONGEST_COMMENT);
    (first..=last)
        .rev()
        .find(|at| {
            data[*at..].starts_with(b"PK\x05\x06")
                && number(data, at + 20, 2).is_ok_and(|comment| at + END_SIZE + comment == data.len())
        })
        .ok_or(Problem::Damaged)
}

impl<'a> Package<'a> {
    pub(super) fn open(data: &'a [u8]) -> Result<Self, Problem> {
        let end = end_of(data)?;
        let count = number(data, end + 10, 2)?;
        if count > MOST_PARTS {
            return Err(Problem::TooBig);
        }
        let mut at = number(data, end + 16, 4)?;
        let mut parts = HashMap::new();
        for _ in 0..count {
            if bytes_at(data, at, ENTRY_SIZE)?[..4] != *b"PK\x01\x02" {
                return Err(Problem::Damaged);
            }
            let name_size = number(data, at + 28, 2)?;
            let name = String::from_utf8_lossy(bytes_at(data, at + ENTRY_SIZE, name_size)?);
            let part = Part {
                at: number(data, at + 42, 4)?,
                packed: number(data, at + 20, 4)?,
                method: number(data, at + 10, 2)?,
                is_locked: number(data, at + 8, 2)? & LOCKED_FLAG != 0,
            };
            if parts.insert(plain_name(&name), part).is_some() {
                return Err(Problem::Damaged);
            }
            at += ENTRY_SIZE + name_size + number(data, at + 30, 2)? + number(data, at + 32, 2)?;
        }
        Ok(Self { data, parts, left: MOST_ALL_BYTES })
    }

    pub(super) fn part(&mut self, name: &str) -> Result<Option<Vec<u8>>, Problem> {
        let Some(part) = self.parts.get(name) else {
            return Ok(None);
        };
        if part.is_locked {
            return Err(Problem::Locked);
        }
        if bytes_at(self.data, part.at, HEADER_SIZE)?[..4] != *b"PK\x03\x04" {
            return Err(Problem::Damaged);
        }
        let extra = number(self.data, part.at + 26, 2)? + number(self.data, part.at + 28, 2)?;
        let packed = bytes_at(self.data, part.at + HEADER_SIZE + extra, part.packed)?;
        let most = self.left.min(MOST_PART_BYTES);
        let bytes = match part.method {
            STORED if packed.len() > most => return Err(Problem::TooBig),
            STORED => packed.to_vec(),
            DEFLATED => decompress_to_vec_with_limit(packed, most).map_err(|error| match error.status {
                TINFLStatus::HasMoreOutput => Problem::TooBig,
                _ => Problem::Damaged,
            })?,
            _ => return Err(Problem::Unsupported),
        };
        self.left -= bytes.len();
        Ok(Some(bytes))
    }
}
