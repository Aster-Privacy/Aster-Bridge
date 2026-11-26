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
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use super::xml::{APPLE_ICAL_NS, CALDAV_NS};
use crate::calendar::store::{CalendarView, MAX_OBJECT_BYTES};
use crate::dav::xml::{escape_xml, PropRequest, QName, CALENDARSERVER_NS, DAV_NS};

pub const PRINCIPAL_HREF: &str = "/principals/user/";
pub const HOME_DISPLAY_NAME: &str = "Calendars";
pub const OBJECT_CONTENT_TYPE: &str = "text/calendar; charset=utf-8; component=vevent";
pub const MIN_DATE_TIME: &str = "19000101T000000Z";
pub const MAX_DATE_TIME: &str = "22001231T235959Z";
pub const MAX_INSTANCES: usize = 10_000;
pub const MAX_ATTENDEES_PER_INSTANCE: usize = 200;
pub const STATUS_OK: &str = "HTTP/1.1 200 OK";
pub const STATUS_NOT_FOUND: &str = "HTTP/1.1 404 Not Found";
pub const STATUS_FORBIDDEN: &str = "HTTP/1.1 403 Forbidden";
pub const STATUS_FAILED_DEPENDENCY: &str = "HTTP/1.1 424 Failed Dependency";
pub const STATUS_INSUFFICIENT_STORAGE: &str = "HTTP/1.1 507 Insufficient Storage";
pub const STATUS_SERVER_ERROR: &str = "HTTP/1.1 500 Internal Server Error";
const NAMESPACES: &str = r#"xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CS="http://calendarserver.org/ns/" xmlns:ICAL="http://apple.com/ns/ical/""#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prop {
    pub ns: &'static str,
    pub local: &'static str,
    pub xml: String,
}

fn prop(ns: &'static str, local: &'static str, xml: String) -> Prop {
    Prop { ns, local, xml }
}

pub fn namespace_prefix(ns: &str) -> Option<&'static str> {
    match ns {
        DAV_NS => Some("D"),
        CALDAV_NS => Some("C"),
        CALENDARSERVER_NS => Some("CS"),
        APPLE_ICAL_NS => Some("ICAL"),
        _ => None,
    }
}

pub fn empty_element(name: &QName) -> String {
    let local = escape_xml(&name.local);
    match namespace_prefix(&name.ns) {
        Some(prefix) => format!("<{}:{}/>", prefix, local),
        None if name.ns.is_empty() => format!("<{} xmlns=\"\"/>", local),
        None => format!("<X:{} xmlns:X=\"{}\"/>", local, escape_xml(&name.ns)),
    }
}

pub fn propstat(inner: &str, status_line: &str) -> String {
    if inner.is_empty() {
        format!("<D:propstat><D:prop/><D:status>{}</D:status></D:propstat>", status_line)
    } else {
        format!(
            "<D:propstat><D:prop>{}</D:prop><D:status>{}</D:status></D:propstat>",
            inner, status_line
        )
    }
}

pub fn render_propstats(request: &PropRequest, available: &[Prop]) -> String {
    let mut found = String::new();
    let mut missing = String::new();
    if request.propname {
        for item in available {
            found.push_str(&empty_element(&QName::new(item.ns, item.local)));
        }
    } else if request.allprop {
        for item in available {
            found.push_str(&item.xml);
        }
        for name in &request.names {
            if !available.iter().any(|item| name.is(item.ns, item.local)) {
                missing.push_str(&empty_element(name));
            }
        }
    } else {
        for name in &request.names {
            match available.iter().find(|item| name.is(item.ns, item.local)) {
                Some(item) => found.push_str(&item.xml),
                None => missing.push_str(&empty_element(name)),
            }
        }
    }
    let mut out = String::new();
    if !found.is_empty() {
        out.push_str(&propstat(&found, STATUS_OK));
    }
    if !missing.is_empty() {
        out.push_str(&propstat(&missing, STATUS_NOT_FOUND));
    }
    if out.is_empty() {
        out.push_str(&propstat("", STATUS_OK));
    }
    out
}

pub fn unavailable_propstats(request: &PropRequest) -> String {
    let mut names: Vec<QName> = Vec::new();
    if request.allprop || request.propname {
        names.push(QName::new(DAV_NS, "getetag"));
        names.push(QName::new(DAV_NS, "getcontentlength"));
    }
    for name in &request.names {
        if !names.iter().any(|seen| seen.is(&name.ns, &name.local)) {
            names.push(name.clone());
        }
    }
    let inner: String = names.iter().map(empty_element).collect();
    propstat(&inner, STATUS_SERVER_ERROR)
}

pub fn response_block(href: &str, propstats: &str) -> String {
    format!(
        "<D:response><D:href>{}</D:href>{}</D:response>",
        escape_xml(href),
        propstats
    )
}

pub fn status_response(href: &str, status_line: &str) -> String {
    format!(
        "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
        escape_xml(href),
        status_line
    )
}

pub fn multistatus(body: &str) -> Response {
    multistatus_with_token(body, None)
}

pub fn multistatus_with_token(body: &str, token: Option<&str>) -> Response {
    let token = token
        .map(|t| format!("<D:sync-token>{}</D:sync-token>", escape_xml(t)))
        .unwrap_or_default();
    (
        StatusCode::MULTI_STATUS,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        )],
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus {}>{}{}</D:multistatus>",
            NAMESPACES, body, token
        ),
    )
        .into_response()
}

fn privileges(names: &[&str]) -> String {
    let inner: String = names
        .iter()
        .map(|name| format!("<D:privilege><D:{}/></D:privilege>", name))
        .collect();
    format!("<D:current-user-privilege-set>{}</D:current-user-privilege-set>", inner)
}

fn href_prop(local: &'static str, href: &str) -> Prop {
    prop(
        DAV_NS,
        local,
        format!("<D:{0}><D:href>{1}</D:href></D:{0}>", local, escape_xml(href)),
    )
}

pub fn common_props() -> Vec<Prop> {
    vec![
        href_prop("current-user-principal", PRINCIPAL_HREF),
        href_prop("principal-URL", PRINCIPAL_HREF),
        href_prop("owner", PRINCIPAL_HREF),
    ]
}

pub fn home_props() -> Vec<Prop> {
    let mut props = vec![
        prop(DAV_NS, "resourcetype", "<D:resourcetype><D:collection/></D:resourcetype>".into()),
        prop(
            DAV_NS,
            "displayname",
            format!("<D:displayname>{}</D:displayname>", HOME_DISPLAY_NAME),
        ),
        prop(DAV_NS, "current-user-privilege-set", privileges(&["read"])),
    ];
    props.extend(common_props());
    props
}

pub fn normalize_color(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix('#')?;
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let six = match hex.len() {
        3 => hex.chars().flat_map(|c| [c, c]).collect::<String>(),
        6 => hex.to_string(),
        8 => hex[..6].to_string(),
        _ => return None,
    };
    Some(format!("#{}", six.to_ascii_uppercase()))
}

fn supported_reports() -> String {
    let report = |element: &str| {
        format!(
            "<D:supported-report><D:report><{}/></D:report></D:supported-report>",
            element
        )
    };
    format!(
        "<D:supported-report-set>{}{}{}</D:supported-report-set>",
        report("C:calendar-query"),
        report("C:calendar-multiget"),
        report("D:sync-collection")
    )
}

pub fn calendar_props(view: &CalendarView) -> Vec<Prop> {
    let privilege_names: &[&str] = if view.writable {
        &["read", "write-content", "bind", "unbind"]
    } else {
        &["read"]
    };
    let mut props = vec![
        prop(
            DAV_NS,
            "resourcetype",
            "<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>".into(),
        ),
        prop(
            DAV_NS,
            "displayname",
            format!("<D:displayname>{}</D:displayname>", escape_xml(&view.name)),
        ),
        prop(DAV_NS, "current-user-privilege-set", privileges(privilege_names)),
        prop(DAV_NS, "supported-report-set", supported_reports()),
        prop(
            DAV_NS,
            "sync-token",
            format!("<D:sync-token>{}</D:sync-token>", escape_xml(&view.sync_token)),
        ),
        prop(
            CALENDARSERVER_NS,
            "getctag",
            format!("<CS:getctag>{}</CS:getctag>", escape_xml(&view.ctag)),
        ),
        prop(
            CALDAV_NS,
            "supported-calendar-component-set",
            "<C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set>".into(),
        ),
        prop(
            CALDAV_NS,
            "supported-calendar-data",
            "<C:supported-calendar-data><C:calendar-data content-type=\"text/calendar\" version=\"2.0\"/></C:supported-calendar-data>".into(),
        ),
        prop(
            CALDAV_NS,
            "max-resource-size",
            format!("<C:max-resource-size>{}</C:max-resource-size>", MAX_OBJECT_BYTES),
        ),
        prop(
            CALDAV_NS,
            "min-date-time",
            format!("<C:min-date-time>{}</C:min-date-time>", MIN_DATE_TIME),
        ),
        prop(
            CALDAV_NS,
            "max-date-time",
            format!("<C:max-date-time>{}</C:max-date-time>", MAX_DATE_TIME),
        ),
        prop(
            CALDAV_NS,
            "max-instances",
            format!("<C:max-instances>{}</C:max-instances>", MAX_INSTANCES),
        ),
        prop(
            CALDAV_NS,
            "max-attendees-per-instance",
            format!(
                "<C:max-attendees-per-instance>{}</C:max-attendees-per-instance>",
                MAX_ATTENDEES_PER_INSTANCE
            ),
        ),
        prop(
            APPLE_ICAL_NS,
            "calendar-order",
            format!("<ICAL:calendar-order>{}</ICAL:calendar-order>", view.order),
        ),
    ];
    if let Some(color) = view.color.as_deref().and_then(normalize_color) {
        props.push(prop(
            APPLE_ICAL_NS,
            "calendar-color",
            format!("<ICAL:calendar-color>{}</ICAL:calendar-color>", color),
        ));
    }
    props.extend(common_props());
    props
}

pub fn calendar_data_xml(ics: &str) -> String {
    format!(
        "<C:calendar-data>{}</C:calendar-data>",
        escape_xml(ics).replace('\r', "&#13;")
    )
}

pub fn object_props(etag: &str, length: Option<usize>, writable: bool, calendar_data: Option<String>) -> Vec<Prop> {
    let privilege_names: &[&str] = if writable { &["read", "write-content"] } else { &["read"] };
    let mut props = vec![
        prop(DAV_NS, "resourcetype", "<D:resourcetype/>".into()),
        prop(
            DAV_NS,
            "getetag",
            format!("<D:getetag>{}</D:getetag>", escape_xml(etag)),
        ),
        prop(
            DAV_NS,
            "getcontenttype",
            format!("<D:getcontenttype>{}</D:getcontenttype>", OBJECT_CONTENT_TYPE),
        ),
        prop(DAV_NS, "current-user-privilege-set", privileges(privilege_names)),
    ];
    if let Some(length) = length {
        props.push(prop(
            DAV_NS,
            "getcontentlength",
            format!("<D:getcontentlength>{}</D:getcontentlength>", length),
        ));
    }
    if let Some(data) = calendar_data {
        props.push(prop(CALDAV_NS, "calendar-data", data));
    }
    props.extend(common_props());
    props
}

pub fn wants_length(request: &PropRequest) -> bool {
    request.allprop || request.propname || request.names.iter().any(|n| n.is(DAV_NS, "getcontentlength"))
}

pub fn wants_calendar_data(request: &PropRequest) -> bool {
    request.names.iter().any(|n| n.is(CALDAV_NS, "calendar-data"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn named(names: &[(&str, &str)]) -> PropRequest {
        PropRequest {
            names: names.iter().map(|(ns, local)| QName::new(ns, local)).collect(),
            allprop: false,
            propname: false,
        }
    }

    fn view(writable: bool) -> CalendarView {
        CalendarView {
            id: Uuid::nil(),
            name: "Work <team>".into(),
            color: Some("#3b82f6cc".into()),
            readable: true,
            writable,
            ctag: "\"c1\"".into(),
            sync_token: "https://aster.invalid/ns/sync/ab-1".into(),
            order: 2,
        }
    }

    #[test]
    fn unknown_properties_keep_their_namespace() {
        let request = named(&[(DAV_NS, "displayname"), ("urn:x-example", "weird"), (CALDAV_NS, "calendar-data")]);
        let out = render_propstats(&request, &object_props("\"e\"", None, true, None));
        assert!(out.contains("<X:weird xmlns:X=\"urn:x-example\"/>"));
        assert!(out.contains("<D:displayname/>"));
        assert!(out.contains("<C:calendar-data/>"));
        assert!(out.contains(STATUS_NOT_FOUND));
        assert!(!out.contains(STATUS_OK));
    }

    #[test]
    fn calendar_props_follow_the_write_key() {
        let request = named(&[(DAV_NS, "current-user-privilege-set")]);
        let writable = render_propstats(&request, &calendar_props(&view(true)));
        assert!(writable.contains("<D:bind/>") && writable.contains("<D:write-content/>"));
        let read_only = render_propstats(&request, &calendar_props(&view(false)));
        assert!(read_only.contains("<D:read/>") && !read_only.contains("<D:bind/>"));
    }

    #[test]
    fn calendar_props_escape_names_and_normalize_color() {
        let request = named(&[(DAV_NS, "displayname"), (APPLE_ICAL_NS, "calendar-color"), (APPLE_ICAL_NS, "calendar-order")]);
        let out = render_propstats(&request, &calendar_props(&view(true)));
        assert!(out.contains("<D:displayname>Work &lt;team&gt;</D:displayname>"));
        assert!(out.contains("<ICAL:calendar-color>#3B82F6</ICAL:calendar-color>"));
        assert!(out.contains("<ICAL:calendar-order>2</ICAL:calendar-order>"));
    }

    #[test]
    fn colors_normalize_to_six_digits() {
        assert_eq!(normalize_color("#00f").as_deref(), Some("#0000FF"));
        assert_eq!(normalize_color("#112233").as_deref(), Some("#112233"));
        assert_eq!(normalize_color("#11223344").as_deref(), Some("#112233"));
        assert_eq!(normalize_color("blue"), None);
        assert_eq!(normalize_color("#12345"), None);
        assert_eq!(normalize_color("#zzzzzz"), None);
    }

    #[test]
    fn propname_lists_names_without_values() {
        let request = PropRequest { names: vec![], allprop: false, propname: true };
        let out = render_propstats(&request, &calendar_props(&view(true)));
        assert!(out.contains("<CS:getctag/>"));
        assert!(!out.contains("\"c1\""));
    }

    #[test]
    fn calendar_data_keeps_carriage_returns() {
        let xml = calendar_data_xml("BEGIN:VCALENDAR\r\nSUMMARY:a&b\r\n");
        assert_eq!(xml, "<C:calendar-data>BEGIN:VCALENDAR&#13;\nSUMMARY:a&amp;b&#13;\n</C:calendar-data>");
    }

    #[test]
    fn an_unreadable_member_reports_server_error_without_an_etag() {
        let wanted = named(&[(DAV_NS, "getetag"), (CALDAV_NS, "calendar-data"), (DAV_NS, "getetag")]);
        let block = unavailable_propstats(&wanted);
        assert_eq!(
            block,
            "<D:propstat><D:prop><D:getetag/><C:calendar-data/></D:prop><D:status>HTTP/1.1 500 Internal Server Error</D:status></D:propstat>"
        );
        assert!(!block.contains(STATUS_NOT_FOUND));
        let everything = PropRequest {
            names: vec![QName::new(CALDAV_NS, "calendar-data")],
            allprop: true,
            propname: false,
        };
        let block = unavailable_propstats(&everything);
        assert!(block.contains("<D:getetag/><D:getcontentlength/><C:calendar-data/>"));
        assert!(block.ends_with("<D:status>HTTP/1.1 500 Internal Server Error</D:status></D:propstat>"));
        let odd = named(&[("urn:x&y", "a<b")]);
        let block = unavailable_propstats(&odd);
        assert!(block.contains("xmlns:X=\"urn:x&amp;y\""));
        assert!(!block.contains("a<b"));
    }
}
