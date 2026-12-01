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
use std::ops::{Deref, DerefMut};

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

pub type BlobMap = serde_json::Map<String, serde_json::Value>;

pub const REV_AT_KEY: &str = "rev_at";

#[derive(Debug, Clone, PartialEq, Eq)]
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

pub struct ParsedComponent {
    pub recurrence_id: Option<String>,
    pub uid: String,
    pub body: Zeroizing<String>,
}

pub struct ParsedResource {
    pub uid: String,
    pub components: Vec<ParsedComponent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimeRange {
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RowStamps {
    pub created_ms: i64,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    ValidCalendarData,
    ValidObjectResource,
    SupportedComponent,
    MaxResourceSize,
    MinDateTime,
    MaxDateTime,
    MaxInstances,
    MaxAttendees,
    Unsupported,
}

impl CodecError {
    pub fn precondition(&self) -> &'static str {
        match self {
            CodecError::ValidCalendarData => "valid-calendar-data",
            CodecError::ValidObjectResource => "valid-calendar-object-resource",
            CodecError::SupportedComponent => "supported-calendar-component",
            CodecError::MaxResourceSize => "max-resource-size",
            CodecError::MinDateTime => "min-date-time",
            CodecError::MaxDateTime => "max-date-time",
            CodecError::MaxInstances => "max-instances",
            CodecError::MaxAttendees => "max-attendees-per-instance",
            CodecError::Unsupported => "supported-calendar-data",
        }
    }
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.precondition())
    }
}

impl std::error::Error for CodecError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropSelection {
    pub name: String,
    pub novalue: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompSelection {
    pub name: String,
    pub all_props: bool,
    pub props: Vec<PropSelection>,
    pub all_comps: bool,
    pub comps: Vec<CompSelection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataSelection {
    All,
    Comp(CompSelection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextCollation {
    AsciiCasemap,
    UnicodeCasemap,
}

impl TextCollation {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "i;ascii-casemap" => Some(TextCollation::AsciiCasemap),
            "i;unicode-casemap" => Some(TextCollation::UnicodeCasemap),
            _ => None,
        }
    }

    pub fn fold(&self, value: &str) -> String {
        match self {
            TextCollation::AsciiCasemap => value.to_ascii_lowercase(),
            TextCollation::UnicodeCasemap => value.to_lowercase(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchType {
    Contains,
    Equals,
    StartsWith,
    EndsWith,
}

impl MatchType {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "contains" => Some(MatchType::Contains),
            "equals" => Some(MatchType::Equals),
            "starts-with" => Some(MatchType::StartsWith),
            "ends-with" => Some(MatchType::EndsWith),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterProp {
    Uid,
    Summary,
    Location,
    Description,
    Categories,
}

impl FilterProp {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "UID" => Some(FilterProp::Uid),
            "SUMMARY" => Some(FilterProp::Summary),
            "LOCATION" => Some(FilterProp::Location),
            "DESCRIPTION" => Some(FilterProp::Description),
            "CATEGORIES" => Some(FilterProp::Categories),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMatch {
    pub text: String,
    pub collation: TextCollation,
    pub match_type: MatchType,
    pub negate: bool,
}

impl TextMatch {
    pub fn matches(&self, value: &str) -> bool {
        let needle = self.collation.fold(&self.text);
        let haystack = self.collation.fold(value);
        let hit = match self.match_type {
            MatchType::Contains => haystack.contains(&needle),
            MatchType::Equals => haystack == needle,
            MatchType::StartsWith => haystack.starts_with(&needle),
            MatchType::EndsWith => haystack.ends_with(&needle),
        };
        hit != self.negate
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropTest {
    IsNotDefined,
    Text(TextMatch),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropTextFilter {
    pub prop: FilterProp,
    pub test: PropTest,
}

pub trait CalendarCodec: Send + Sync + 'static {
    fn index(&self, blob: &BlobMap) -> Result<IndexEntry, CodecError>;
    fn render(
        &self,
        members: &[&BlobMap],
        uid_override: Option<&str>,
        stamps: &[RowStamps],
    ) -> Result<Zeroizing<String>, CodecError>;
    fn fits(&self, members: &[&BlobMap], uid_override: Option<&str>, stamps: &[RowStamps]) -> Result<(), CodecError> {
        self.render(members, uid_override, stamps).map(|_| ())
    }
    fn parse(&self, body: &[u8]) -> Result<ParsedResource, CodecError>;
    fn merge(
        &self,
        existing: Option<&BlobMap>,
        incoming: &ParsedComponent,
    ) -> Result<BlobMap, CodecError>;
    fn overlaps(&self, members: &[&BlobMap], range: &TimeRange) -> bool;
    fn select(&self, ics: &str, selection: &DataSelection) -> Result<Zeroizing<String>, CodecError>;
    fn text_match(&self, members: &[&BlobMap], filter: &PropTextFilter) -> bool;
    fn same_recurrence(&self, stored: &BlobMap, incoming: Option<&str>) -> bool {
        let stored = stored
            .get("recurrence_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty());
        stored == incoming
    }
}

fn wipe_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => {
            for item in items.iter_mut() {
                wipe_value(item);
            }
            items.clear();
        }
        Value::Object(map) => wipe_map(map),
        Value::Number(_) | Value::Bool(_) | Value::Null => {}
    }
    *value = Value::Null;
}

pub fn wipe_map(map: &mut BlobMap) {
    let taken = std::mem::take(map);
    for (mut key, mut value) in taken {
        wipe_value(&mut value);
        key.zeroize();
    }
}

#[derive(Default)]
pub struct SecretBlob(BlobMap);

impl SecretBlob {
    pub fn new(map: BlobMap) -> Self {
        Self(map)
    }

    pub fn into_inner(mut self) -> BlobMap {
        std::mem::take(&mut self.0)
    }
}

impl Deref for SecretBlob {
    type Target = BlobMap;

    fn deref(&self) -> &BlobMap {
        &self.0
    }
}

impl DerefMut for SecretBlob {
    fn deref_mut(&mut self) -> &mut BlobMap {
        &mut self.0
    }
}

impl Drop for SecretBlob {
    fn drop(&mut self) {
        wipe_map(&mut self.0);
    }
}

impl std::fmt::Debug for SecretBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBlob({} keys)", self.0.len())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadError {
    NotJson,
    NotObject,
    MissingField,
}

impl std::fmt::Display for PayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            PayloadError::NotJson => "calendar payload is not JSON",
            PayloadError::NotObject => "calendar payload is not an object",
            PayloadError::MissingField => "calendar payload lacks a required field",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PayloadError {}

fn parse_object(plaintext: &[u8]) -> Result<SecretBlob, PayloadError> {
    let value: Value = serde_json::from_slice(plaintext).map_err(|_| PayloadError::NotJson)?;
    match value {
        Value::Object(map) => Ok(SecretBlob::new(map)),
        mut other => {
            wipe_value(&mut other);
            Err(PayloadError::NotObject)
        }
    }
}

fn has_string(map: &BlobMap, key: &str) -> bool {
    matches!(map.get(key), Some(Value::String(_)))
}

pub fn decode_event_payload(plaintext: &[u8]) -> Result<SecretBlob, PayloadError> {
    let blob = parse_object(plaintext)?;
    if !has_string(&blob, "starts_at") || !has_string(&blob, "ends_at") {
        return Err(PayloadError::MissingField);
    }
    Ok(blob)
}

pub fn decode_calendar_payload(plaintext: &[u8]) -> Result<SecretBlob, PayloadError> {
    let blob = parse_object(plaintext)?;
    if !has_string(&blob, "name") {
        return Err(PayloadError::MissingField);
    }
    Ok(blob)
}

struct WipingWriter(Zeroizing<Vec<u8>>);

impl std::io::Write for WipingWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let needed = self.0.len().saturating_add(bytes.len());
        if needed > self.0.capacity() {
            let mut grown =
                Zeroizing::new(Vec::with_capacity(needed.max(self.0.capacity().saturating_mul(2))));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn encode_payload(blob: &BlobMap) -> Zeroizing<Vec<u8>> {
    let mut out = WipingWriter(Zeroizing::new(Vec::with_capacity(4096)));
    serde_json::to_writer(&mut out, blob).unwrap_or_default();
    out.0
}

pub fn read_revision(value: Option<&Value>) -> i64 {
    match value.and_then(Value::as_f64) {
        Some(number) if number.is_finite() && number > 0.0 => {
            let floored = number.floor();
            if floored >= i64::MAX as f64 {
                i64::MAX
            } else {
                floored as i64
            }
        }
        _ => 0,
    }
}

pub fn blob_revision(blob: &BlobMap) -> i64 {
    read_revision(blob.get(REV_AT_KEY))
}

pub fn next_revision(now_ms: i64, previous: i64) -> i64 {
    now_ms.max(previous.saturating_add(1))
}

pub fn stamp_revision(blob: &mut BlobMap, now_ms: i64, previous: i64) -> i64 {
    let revision = next_revision(now_ms, previous);
    blob.insert(REV_AT_KEY.to_string(), Value::from(revision));
    revision
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(value: Value) -> BlobMap {
        match value {
            Value::Object(map) => map,
            _ => panic!("not an object"),
        }
    }

    #[test]
    fn event_payload_needs_string_times() {
        assert!(decode_event_payload(br#"{"starts_at":"a","ends_at":"b"}"#).is_ok());
        assert_eq!(
            decode_event_payload(br#"{"starts_at":"a"}"#).err(),
            Some(PayloadError::MissingField)
        );
        assert_eq!(
            decode_event_payload(br#"{"starts_at":1,"ends_at":"b"}"#).err(),
            Some(PayloadError::MissingField)
        );
        assert_eq!(
            decode_event_payload(br#"{"starts_at":null,"ends_at":"b"}"#).err(),
            Some(PayloadError::MissingField)
        );
        assert_eq!(decode_event_payload(b"[1]").err(), Some(PayloadError::NotObject));
        assert_eq!(decode_event_payload(b"\"x\"").err(), Some(PayloadError::NotObject));
        assert_eq!(decode_event_payload(b"null").err(), Some(PayloadError::NotObject));
        assert_eq!(decode_event_payload(b"{").err(), Some(PayloadError::NotJson));
        assert_eq!(decode_event_payload(b"").err(), Some(PayloadError::NotJson));
        assert_eq!(decode_event_payload(&[0xff, 0xfe]).err(), Some(PayloadError::NotJson));
    }

    #[test]
    fn calendar_payload_needs_string_name() {
        assert!(decode_calendar_payload(br#"{"name":""}"#).is_ok());
        assert_eq!(
            decode_calendar_payload(br#"{"name":5}"#).err(),
            Some(PayloadError::MissingField)
        );
        assert_eq!(decode_calendar_payload(b"{}").err(), Some(PayloadError::MissingField));
    }

    #[test]
    fn unknown_keys_survive_a_roundtrip() {
        let source = json!({
            "starts_at": "2026-01-01T00:00:00.000Z",
            "ends_at": "2026-01-01T01:00:00.000Z",
            "future_field": {"nested": [1, "two", null]},
            "ics_extra": {"v": 1, "props": ["X-FOO:bar"]}
        });
        let bytes = serde_json::to_vec(&source).unwrap();
        let blob = decode_event_payload(&bytes).unwrap();
        let encoded = encode_payload(&blob);
        let back: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(back, source);
    }

    #[test]
    fn large_payloads_encode_intact() {
        let source = json!({
            "starts_at": "2026-01-01T00:00:00.000Z",
            "ends_at": "2026-01-01T01:00:00.000Z",
            "description": "x".repeat(50_000)
        });
        let bytes = serde_json::to_vec(&source).unwrap();
        let blob = decode_event_payload(&bytes).unwrap();
        let encoded = encode_payload(&blob);
        assert_eq!(encoded.len(), bytes.len());
        let back: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(back, source);
    }

    #[test]
    fn revision_reader_matches_web() {
        assert_eq!(read_revision(None), 0);
        assert_eq!(read_revision(Some(&json!(null))), 0);
        assert_eq!(read_revision(Some(&json!("5"))), 0);
        assert_eq!(read_revision(Some(&json!(-3))), 0);
        assert_eq!(read_revision(Some(&json!(0))), 0);
        assert_eq!(read_revision(Some(&json!(0.5))), 0);
        assert_eq!(read_revision(Some(&json!(12.9))), 12);
        assert_eq!(read_revision(Some(&json!(1_790_000_000_000i64))), 1_790_000_000_000);
        assert_eq!(read_revision(Some(&json!(1e300))), i64::MAX);
        assert_eq!(read_revision(Some(&json!(true))), 0);
    }

    #[test]
    fn next_revision_never_goes_back() {
        assert_eq!(next_revision(100, 0), 100);
        assert_eq!(next_revision(100, 100), 101);
        assert_eq!(next_revision(100, 500), 501);
        assert_eq!(next_revision(0, i64::MAX), i64::MAX);
        let mut blob = map(json!({"rev_at": 900}));
        let previous = blob_revision(&blob);
        assert_eq!(stamp_revision(&mut blob, 10, previous), 901);
        assert_eq!(blob_revision(&blob), 901);
    }

    #[test]
    fn wipe_clears_every_value() {
        let mut blob = map(json!({"a": "secret", "b": ["x", {"c": "y"}], "d": 1}));
        wipe_map(&mut blob);
        assert!(blob.is_empty());
        let secret = SecretBlob::new(map(json!({"title": "t"})));
        assert_eq!(format!("{:?}", secret), "SecretBlob(1 keys)");
        let inner = secret.into_inner();
        assert_eq!(inner.get("title"), Some(&json!("t")));
    }

    #[test]
    fn text_match_follows_collation_and_negation() {
        let base = TextMatch {
            text: "MeEt".into(),
            collation: TextCollation::AsciiCasemap,
            match_type: MatchType::Contains,
            negate: false,
        };
        assert!(base.matches("team meeting"));
        assert!(!base.matches("lunch"));
        let negated = TextMatch {
            negate: true,
            ..base.clone()
        };
        assert!(negated.matches("lunch"));
        let equals = TextMatch {
            match_type: MatchType::Equals,
            ..base.clone()
        };
        assert!(equals.matches("MEET"));
        assert!(!equals.matches("meets"));
        let starts = TextMatch {
            match_type: MatchType::StartsWith,
            ..base.clone()
        };
        assert!(starts.matches("meeting"));
        let ends = TextMatch {
            match_type: MatchType::EndsWith,
            ..base.clone()
        };
        assert!(ends.matches("a meet"));
        let ascii = TextMatch {
            text: "\u{c9}t\u{c9}".into(),
            ..base.clone()
        };
        assert!(!ascii.matches("\u{e9}t\u{e9}"));
        let unicode = TextMatch {
            collation: TextCollation::UnicodeCasemap,
            ..ascii
        };
        assert!(unicode.matches("\u{e9}t\u{e9}"));
    }

    #[test]
    fn names_parse_strictly() {
        assert_eq!(TextCollation::from_name("i;octet"), None);
        assert_eq!(MatchType::from_name("regex"), None);
        assert_eq!(FilterProp::from_name("summary"), Some(FilterProp::Summary));
        assert_eq!(FilterProp::from_name("DTSTART"), None);
        assert_eq!(CodecError::MaxAttendees.precondition(), "max-attendees-per-instance");
    }
}
