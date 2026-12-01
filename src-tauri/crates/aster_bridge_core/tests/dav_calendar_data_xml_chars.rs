//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use aster_bridge_core::dav::caldav::props::calendar_data_xml;
use aster_bridge_core::ics::{merge_component, parse_resource, render_resource};
use serde_json::Value;

fn xml10_char(c: char) -> bool {
    matches!(c as u32, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
}

fn body(summary: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:xml-chars-1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn illegal(xml: &str) -> Vec<String> {
    xml.chars()
        .filter(|c| !xml10_char(*c))
        .map(|c| format!("U+{:04X}", c as u32))
        .collect()
}

#[test]
fn a_put_carrying_xml_noncharacters_is_refused() {
    for bad in ['\u{FFFE}', '\u{FFFF}'] {
        assert!(parse_resource(body(&format!("a{bad}b")).as_bytes()).is_err());
    }
}

#[test]
fn stored_xml_noncharacters_never_reach_calendar_data() {
    let resource = parse_resource(body("plain").as_bytes()).expect("clean body accepted");
    let clean = merge_component(None, &resource.components[0]).expect("merged");
    for bad in ['\u{FFFE}', '\u{FFFF}'] {
        let mut blob = clean.clone();
        for field in ["title", "description", "location"] {
            blob.insert(field.to_string(), Value::from(format!("a{bad}b")));
        }
        let ics = render_resource(&[&blob], None, &[]).expect("rendered");
        let xml = calendar_data_xml(&ics);
        assert!(illegal(&xml).is_empty(), "calendar-data carries {:?}", illegal(&xml));
        assert!(xml.contains("SUMMARY:ab"));
        let mut named = clean.clone();
        named.insert("uid".to_string(), Value::from(format!("xml{bad}chars")));
        assert!(render_resource(&[&named], None, &[]).is_err());
    }
}
