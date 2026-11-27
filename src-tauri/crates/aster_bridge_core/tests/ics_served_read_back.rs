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
use aster_bridge_core::ics::{check_resource, merge_component, parse_resource, render_resource, IcsError};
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

fn wide_series(attendees: usize) -> String {
    let mut events = String::new();
    for k in 0..50 {
        events.push_str("BEGIN:VEVENT\r\nUID:wide-1\r\nDTSTAMP:20260101T000000Z\r\n");
        if k == 0 {
            events.push_str("DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\nRRULE:FREQ=DAILY\r\n");
        } else {
            events.push_str(&format!(
                "RECURRENCE-ID:2026{:02}{:02}T100000Z\r\nDTSTART:2026{:02}{:02}T120000Z\r\n",
                1 + k / 25,
                1 + k % 25,
                1 + k / 25,
                1 + k % 25
            ));
        }
        for a in 0..attendees {
            events.push_str(&format!("ATTENDEE:mailto:a{a}@x.io\r\n"));
        }
        events.push_str("END:VEVENT\r\n");
    }
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n{events}END:VCALENDAR\r\n")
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
        assert_eq!(check_resource(&refs, None, &[]), Ok(()), "{rule}");
        let rendered = render_resource(&refs, None, &[]).expect("render");
        assert!(rendered.contains("BEGIN:VTIMEZONE"), "{rule}");
        let back = parse_resource(rendered.as_bytes());
        assert!(back.is_ok(), "{rule}: {:?}", back.err());
    }
}

#[test]
fn wide_series_is_checked_before_it_is_stored() {
    let blobs = blobs_of(&wide_series(190));
    let refs: Vec<&Map<String, Value>> = blobs.iter().collect();
    assert_eq!(check_resource(&refs, None, &[]), Err(IcsError::MaxResourceSize));
    assert_eq!(render_resource(&refs, None, &[]).err(), Some(IcsError::MaxResourceSize));

    let blobs = blobs_of(&wide_series(150));
    let refs: Vec<&Map<String, Value>> = blobs.iter().collect();
    assert_eq!(check_resource(&refs, None, &[]), Ok(()));
    let rendered = render_resource(&refs, None, &[]).expect("render");
    let back = parse_resource(rendered.as_bytes()).expect("read back");
    assert_eq!(back.components.len(), 50);
}
