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
//
use std::fmt;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

mod civil;
mod lexer;
mod limits;
mod mapping;
mod merge;
mod parse;
mod rrule;
mod select;
mod timerange;
mod tz;
mod windows_zones;
mod write;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IcsError {
    #[error("valid-calendar-data")]
    ValidCalendarData,
    #[error("valid-calendar-object-resource")]
    ValidObjectResource,
    #[error("supported-calendar-component")]
    SupportedComponent,
    #[error("max-resource-size")]
    MaxResourceSize,
    #[error("min-date-time")]
    MinDateTime,
    #[error("max-date-time")]
    MaxDateTime,
    #[error("max-instances")]
    MaxInstances,
    #[error("max-attendees-per-instance")]
    MaxAttendees,
    #[error("unsupported")]
    Unsupported,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Component {
    pub uid: String,
    pub recurrence_id: Option<String>,
    pub body: Zeroizing<String>,
}

impl fmt::Debug for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Component")
            .field("uid", &"[redacted]")
            .field("recurrence_id", &self.recurrence_id.as_ref().map(|_| "[redacted]"))
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Resource {
    pub uid: String,
    pub components: Vec<Component>,
}

impl fmt::Debug for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resource")
            .field("uid", &"[redacted]")
            .field("components", &self.components)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub uid: Option<String>,
    pub recurrence_id: Option<String>,
    pub is_task: bool,
    pub dav_name: Option<String>,
    pub starts_ms: i64,
    pub ends_ms: i64,
    pub recurring: bool,
    pub trashed: bool,
}

impl fmt::Debug for IndexEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexEntry")
            .field("uid", &self.uid.as_ref().map(|_| "[redacted]"))
            .field("recurrence_id", &self.recurrence_id.as_ref().map(|_| "[redacted]"))
            .field("is_task", &self.is_task)
            .field("dav_name", &self.dav_name.as_ref().map(|_| "[redacted]"))
            .field("recurring", &self.recurring)
            .field("trashed", &self.trashed)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchMode {
    Contains,
    Equals,
    StartsWith,
    EndsWith,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectedProp {
    pub name: String,
    pub novalue: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    pub name: String,
    pub all_props: bool,
    pub props: Vec<SelectedProp>,
    pub all_comps: bool,
    pub comps: Vec<Selection>,
}

pub fn index(blob: &Map<String, Value>) -> Result<IndexEntry, IcsError> {
    write::index(blob)
}

pub fn valid_dav_name(name: &str) -> bool {
    write::valid_dav_name(name)
}

pub fn render_resource(
    members: &[&Map<String, Value>],
    uid_override: Option<&str>,
    stamps: &[(i64, i64)],
) -> Result<Zeroizing<String>, IcsError> {
    write::render_resource(members, uid_override, stamps)
}

pub fn check_resource(
    members: &[&Map<String, Value>],
    uid_override: Option<&str>,
    stamps: &[(i64, i64)],
) -> Result<(), IcsError> {
    write::check_resource(members, uid_override, stamps)
}

pub fn parse_resource(body: &[u8]) -> Result<Resource, IcsError> {
    mapping::parse_resource(body)
}

pub fn parse_component(body: &str) -> Result<Component, IcsError> {
    mapping::parse_component(body)
}

pub fn merge_component(existing: Option<&Map<String, Value>>, component: &Component) -> Result<Map<String, Value>, IcsError> {
    merge::merge_component(existing, component)
}

pub fn overlaps(members: &[&Map<String, Value>], start_ms: Option<i64>, end_ms: Option<i64>) -> bool {
    timerange::overlaps(members, start_ms, end_ms)
}

pub fn select(ics: &str, selection: &Selection) -> Result<Zeroizing<String>, IcsError> {
    select::select(ics, selection)
}

pub fn text_match(members: &[&Map<String, Value>], prop: &str, needle: &str, mode: MatchMode, negate: bool) -> bool {
    select::text_match(members, prop, needle, mode, negate)
}

pub fn recurrence_matches(stored: &Map<String, Value>, incoming: Option<&str>) -> bool {
    write::recurrence_matches(stored, incoming)
}

pub fn prop_values(blob: &Map<String, Value>, prop: &str) -> Vec<String> {
    select::values_of(blob, prop)
}
