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
use aster_bridge_core::ics::{merge_component, parse_resource, render_resource};
use serde_json::{Map, Value};

fn blobs_of(body: &str) -> Vec<Map<String, Value>> {
    let resource = parse_resource(body.as_bytes()).expect("body accepted");
    resource.components.iter().map(|c| merge_component(None, c).expect("merge")).collect()
}

fn zoned_series(rule: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:vtz-1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=America/New_York:20260105T100000\r\nDTEND;TZID=America/New_York:20260105T110000\r\nRRULE:{rule}\r\nSUMMARY:Anniversary\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

#[test]
fn long_zoned_series_reads_back() {
    let rules = [
        "FREQ=YEARLY;UNTIL=20991231T000000Z",
        "FREQ=YEARLY;COUNT=100",
        "FREQ=MONTHLY;UNTIL=20601231T000000Z",
        "FREQ=WEEKLY;UNTIL=20460101T000000Z",
    ];
    for rule in rules {
        let blobs = blobs_of(&zoned_series(rule));
        let refs: Vec<&Map<String, Value>> = blobs.iter().collect();
        let rendered = render_resource(&refs, None, &[]).expect("render");
        assert!(rendered.contains("BEGIN:VTIMEZONE"), "{rule}");
        let back = parse_resource(rendered.as_bytes());
        assert!(back.is_ok(), "{rule}: {:?}", back.err());
    }
}
