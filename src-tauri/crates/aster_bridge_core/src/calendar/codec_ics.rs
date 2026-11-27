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
use zeroize::Zeroizing;

use super::codec::{
    BlobMap, CalendarCodec, CodecError, CompSelection, DataSelection, FilterProp, IndexEntry, ParsedComponent,
    ParsedResource, PropTest, PropTextFilter, RowStamps, TimeRange,
};
use crate::ics::{self, IcsError, SelectedProp, Selection};

pub struct IcsCodec;

fn codec_error(error: IcsError) -> CodecError {
    match error {
        IcsError::ValidCalendarData => CodecError::ValidCalendarData,
        IcsError::ValidObjectResource => CodecError::ValidObjectResource,
        IcsError::SupportedComponent => CodecError::SupportedComponent,
        IcsError::MaxResourceSize => CodecError::MaxResourceSize,
        IcsError::MinDateTime => CodecError::MinDateTime,
        IcsError::MaxDateTime => CodecError::MaxDateTime,
        IcsError::MaxInstances => CodecError::MaxInstances,
        IcsError::MaxAttendees => CodecError::MaxAttendees,
        IcsError::Unsupported => CodecError::Unsupported,
    }
}

fn selection_of(comp: &CompSelection) -> Selection {
    Selection {
        name: comp.name.clone(),
        all_props: comp.all_props,
        props: comp
            .props
            .iter()
            .map(|prop| SelectedProp { name: prop.name.clone(), novalue: prop.novalue })
            .collect(),
        all_comps: comp.all_comps,
        comps: comp.comps.iter().map(selection_of).collect(),
    }
}

fn prop_name(prop: FilterProp) -> &'static str {
    match prop {
        FilterProp::Uid => "UID",
        FilterProp::Summary => "SUMMARY",
        FilterProp::Location => "LOCATION",
        FilterProp::Description => "DESCRIPTION",
        FilterProp::Categories => "CATEGORIES",
    }
}

impl CalendarCodec for IcsCodec {
    fn index(&self, blob: &BlobMap) -> Result<IndexEntry, CodecError> {
        let entry = ics::index(blob).map_err(codec_error)?;
        Ok(IndexEntry {
            uid: entry.uid,
            recurrence_id: entry.recurrence_id,
            is_task: entry.is_task,
            dav_name: entry.dav_name,
            starts_ms: entry.starts_ms,
            ends_ms: entry.ends_ms,
            recurring: entry.recurring,
            trashed: entry.trashed,
        })
    }

    fn render(
        &self,
        members: &[&BlobMap],
        uid_override: Option<&str>,
        stamps: &[RowStamps],
    ) -> Result<Zeroizing<String>, CodecError> {
        let pairs: Vec<(i64, i64)> = stamps.iter().map(|s| (s.created_ms, s.updated_ms)).collect();
        ics::render_resource(members, uid_override, &pairs).map_err(codec_error)
    }

    fn fits(&self, members: &[&BlobMap], uid_override: Option<&str>, stamps: &[RowStamps]) -> Result<(), CodecError> {
        let pairs: Vec<(i64, i64)> = stamps.iter().map(|s| (s.created_ms, s.updated_ms)).collect();
        ics::check_resource(members, uid_override, &pairs).map_err(codec_error)
    }

    fn parse(&self, body: &[u8]) -> Result<ParsedResource, CodecError> {
        let resource = ics::parse_resource(body).map_err(codec_error)?;
        Ok(ParsedResource {
            uid: resource.uid,
            components: resource
                .components
                .into_iter()
                .map(|c| ParsedComponent { recurrence_id: c.recurrence_id, uid: c.uid, body: c.body })
                .collect(),
        })
    }

    fn merge(&self, existing: Option<&BlobMap>, incoming: &ParsedComponent) -> Result<BlobMap, CodecError> {
        let component = ics::Component {
            uid: incoming.uid.clone(),
            recurrence_id: incoming.recurrence_id.clone(),
            body: incoming.body.clone(),
        };
        ics::merge_component(existing, &component).map_err(codec_error)
    }

    fn overlaps(&self, members: &[&BlobMap], range: &TimeRange) -> bool {
        ics::overlaps(members, range.start_ms, range.end_ms)
    }

    fn select(&self, ics_text: &str, selection: &DataSelection) -> Result<Zeroizing<String>, CodecError> {
        match selection {
            DataSelection::All => Ok(Zeroizing::new(ics_text.to_string())),
            DataSelection::Comp(comp) => ics::select(ics_text, &selection_of(comp)).map_err(codec_error),
        }
    }

    fn same_recurrence(&self, stored: &BlobMap, incoming: Option<&str>) -> bool {
        ics::recurrence_matches(stored, incoming)
    }

    fn text_match(&self, members: &[&BlobMap], filter: &PropTextFilter) -> bool {
        let name = prop_name(filter.prop);
        match &filter.test {
            PropTest::IsNotDefined => members
                .iter()
                .all(|blob| ics::prop_values(blob, name).iter().all(|v| v.is_empty())),
            PropTest::Text(tm) => {
                let positive = super::codec::TextMatch { negate: false, ..tm.clone() };
                let hit = members.iter().any(|blob| {
                    ics::prop_values(blob, name)
                        .iter()
                        .filter(|v| !v.is_empty())
                        .any(|v| positive.matches(v))
                });
                hit != tm.negate
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::codec::{MatchType, TextCollation, TextMatch};
    use serde_json::json;

    fn blob(value: serde_json::Value) -> BlobMap {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn text_match_respects_negate_and_collation() {
        let b = blob(json!({"uid": "a@x", "title": "Team Standup", "starts_at": "2026-01-01T10:00:00Z", "ends_at": "2026-01-01T11:00:00Z"}));
        let codec = IcsCodec;
        let filter = |text: &str, negate: bool| PropTextFilter {
            prop: FilterProp::Summary,
            test: PropTest::Text(TextMatch {
                text: text.to_string(),
                collation: TextCollation::AsciiCasemap,
                match_type: MatchType::Contains,
                negate,
            }),
        };
        assert!(codec.text_match(&[&b], &filter("standup", false)));
        assert!(!codec.text_match(&[&b], &filter("standup", true)));
        assert!(codec.text_match(&[&b], &filter("retro", true)));
        let undefined = PropTextFilter { prop: FilterProp::Location, test: PropTest::IsNotDefined };
        assert!(codec.text_match(&[&b], &undefined));
        let defined = PropTextFilter { prop: FilterProp::Summary, test: PropTest::IsNotDefined };
        assert!(!codec.text_match(&[&b], &defined));
    }

    #[test]
    fn select_all_returns_input() {
        let out = IcsCodec.select("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", &DataSelection::All).unwrap();
        assert!(out.starts_with("BEGIN:VCALENDAR"));
    }
}
