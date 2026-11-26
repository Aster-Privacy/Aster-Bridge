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
use uuid::Uuid;

use crate::calendar::cache::valid_object_name;
use crate::dav::http_util::decode_segment;

pub const CALENDARS_TOP: &str = "/calendars/";
pub const CALENDAR_HOME: &str = "/calendars/user/";
pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_SEGMENTS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalPath {
    Top,
    Home,
    Calendar(Uuid),
    Object(Uuid, String),
}

impl CalPath {
    pub fn is_collection(&self) -> bool {
        !matches!(self, CalPath::Object(..))
    }

    pub fn href(&self) -> String {
        match self {
            CalPath::Top => CALENDARS_TOP.to_string(),
            CalPath::Home => CALENDAR_HOME.to_string(),
            CalPath::Calendar(id) => calendar_href(*id),
            CalPath::Object(id, name) => object_href(*id, name),
        }
    }
}

pub fn calendar_href(id: Uuid) -> String {
    format!("{}{}/", CALENDAR_HOME, id)
}

pub fn object_href(id: Uuid, name: &str) -> String {
    format!("{}{}/{}", CALENDAR_HOME, id, name)
}

fn parse_calendar_id(raw: &str) -> Option<Uuid> {
    let decoded = decode_segment(raw)?;
    let id = Uuid::parse_str(&decoded).ok()?;
    (id.to_string() == decoded).then_some(id)
}

fn parse_object_name(raw: &str) -> Option<String> {
    let decoded = decode_segment(raw)?;
    valid_object_name(&decoded).then_some(decoded)
}

pub fn parse_calendar_path(raw: &str) -> Option<CalPath> {
    if raw.len() > MAX_PATH_BYTES || !raw.starts_with('/') {
        return None;
    }
    let trailing = raw.ends_with('/') && raw.len() > 1;
    let body = &raw[1..];
    let body = if trailing { &body[..body.len() - 1] } else { body };
    let segments: Vec<&str> = body.split('/').collect();
    if segments.len() > MAX_SEGMENTS || segments.iter().any(|s| s.is_empty()) {
        return None;
    }
    match segments.as_slice() {
        ["calendars"] => Some(CalPath::Top),
        ["calendars", "user"] => Some(CalPath::Home),
        ["calendars", "user", id] => parse_calendar_id(id).map(CalPath::Calendar),
        ["calendars", "user", id, name] if !trailing => {
            let id = parse_calendar_id(id)?;
            parse_object_name(name).map(|name| CalPath::Object(id, name))
        }
        _ => None,
    }
}

pub fn unusable_object_name(raw: &str) -> Option<Uuid> {
    if parse_calendar_path(raw).is_some() || raw.len() > MAX_PATH_BYTES || raw.ends_with('/') {
        return None;
    }
    let rest = raw.strip_prefix(CALENDAR_HOME)?;
    let (id, name) = rest.split_once('/')?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    parse_calendar_id(id)
}

fn strip_authority<'a>(href: &'a str, authority_ok: &dyn Fn(&str) -> bool) -> Option<&'a str> {
    let lower = href.get(..8).map(str::to_ascii_lowercase).unwrap_or_default();
    let rest = if lower.starts_with("https://") {
        &href[8..]
    } else if lower.starts_with("http://") {
        &href[7..]
    } else {
        return Some(href);
    };
    let slash = rest.find('/')?;
    let (authority, path) = rest.split_at(slash);
    if authority.is_empty() || authority.contains('@') || !authority_ok(authority) {
        return None;
    }
    Some(path)
}

pub fn parse_href_in_collection(
    href: &str,
    calendar_id: Uuid,
    authority_ok: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let href = href.trim();
    if href.contains(['?', '#']) {
        return None;
    }
    let path = strip_authority(href, authority_ok)?;
    match parse_calendar_path(path)? {
        CalPath::Object(id, name) if id == calendar_id => Some(name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0b6f2a8e-5d2c-4f0e-9a51-3c1d2e4f5a6b";

    fn id() -> Uuid {
        Uuid::parse_str(ID).unwrap()
    }

    fn any_host(_: &str) -> bool {
        true
    }

    #[test]
    fn parses_the_calendar_tree() {
        assert_eq!(parse_calendar_path("/calendars"), Some(CalPath::Top));
        assert_eq!(parse_calendar_path("/calendars/"), Some(CalPath::Top));
        assert_eq!(parse_calendar_path("/calendars/user/"), Some(CalPath::Home));
        assert_eq!(parse_calendar_path("/calendars/user"), Some(CalPath::Home));
        assert_eq!(
            parse_calendar_path(&format!("/calendars/user/{}/", ID)),
            Some(CalPath::Calendar(id()))
        );
        assert_eq!(
            parse_calendar_path(&format!("/calendars/user/{}/event-1.ics", ID)),
            Some(CalPath::Object(id(), "event-1.ics".to_string()))
        );
        assert_eq!(
            parse_calendar_path(&format!("/calendars/user/{}/a%40b.ics", ID)),
            Some(CalPath::Object(id(), "a@b.ics".to_string()))
        );
    }

    #[test]
    fn unusable_names_are_told_apart_from_missing_paths() {
        for name in ["noext", "a%20b.ics", "Event.ICS", "caf%C3%A9.ics", ".hidden.ics", "a%2Fb.ics", "%2e%2e", "a%00.ics", "%ZZ.ics"] {
            assert_eq!(
                unusable_object_name(&format!("/calendars/user/{}/{}", ID, name)),
                Some(id()),
                "{}",
                name
            );
        }
        for raw in [
            format!("/calendars/user/{}/event-1.ics", ID),
            format!("/calendars/user/{}/", ID),
            format!("/calendars/user/{}", ID),
            format!("/calendars/user/{}/noext/", ID),
            format!("/calendars/user/{}/a/b.ics", ID),
            format!("/calendars/user/{}/", ID.to_ascii_uppercase()) + "noext",
            "/calendars/user/not-a-uuid/noext".to_string(),
            format!("/calendars/other/{}/noext", ID),
            format!("/calendars/user/{}/{}", ID, "x".repeat(MAX_PATH_BYTES)),
            "/calendars/user//noext".to_string(),
        ] {
            assert_eq!(unusable_object_name(&raw), None, "{}", raw);
        }
    }

    #[test]
    fn uppercase_or_unhyphenated_ids_are_not_found() {
        let upper = ID.to_ascii_uppercase();
        assert_eq!(parse_calendar_path(&format!("/calendars/user/{}/", upper)), None);
        let simple = ID.replace('-', "");
        assert_eq!(parse_calendar_path(&format!("/calendars/user/{}/", simple)), None);
        assert_eq!(parse_calendar_path("/calendars/user/not-a-uuid/"), None);
    }

    #[test]
    fn rejects_bad_object_names() {
        for name in [
            "a%2Fb.ics",
            "%2e%2e",
            "..",
            ".hidden.ics",
            "a%00.ics",
            "a%252F.ics",
            "a%5Cb.ics",
            "caf%C3%A9.ics",
            "noext",
            "a b.ics",
            ".ics",
        ] {
            assert_eq!(
                parse_calendar_path(&format!("/calendars/user/{}/{}", ID, name)),
                None,
                "{}",
                name
            );
        }
        let long = format!("{}.ics", "a".repeat(300));
        assert_eq!(parse_calendar_path(&format!("/calendars/user/{}/{}", ID, long)), None);
    }

    #[test]
    fn rejects_bad_shapes() {
        assert_eq!(parse_calendar_path(&format!("/calendars//user/{}/", ID)), None);
        assert_eq!(parse_calendar_path(&format!("/calendars/user/{}/x.ics/", ID)), None);
        assert_eq!(parse_calendar_path(&format!("/calendars/user/{}/x.ics/y", ID)), None);
        assert_eq!(parse_calendar_path("/calendars/other/"), None);
        assert_eq!(parse_calendar_path("calendars/user/"), None);
        assert_eq!(parse_calendar_path(&format!("/{}", "a/".repeat(600))), None);
    }

    #[test]
    fn hrefs_must_be_direct_children_of_the_collection() {
        let good = format!("/calendars/user/{}/e.ics", ID);
        assert_eq!(parse_href_in_collection(&good, id(), &any_host), Some("e.ics".to_string()));
        let absolute = format!("http://127.0.0.1:1080/calendars/user/{}/e.ics", ID);
        assert_eq!(parse_href_in_collection(&absolute, id(), &any_host), Some("e.ics".to_string()));
        let other = Uuid::new_v4();
        assert_eq!(parse_href_in_collection(&format!("/calendars/user/{}/e.ics", other), id(), &any_host), None);
        assert_eq!(parse_href_in_collection("/addressbooks/user/contacts/e.vcf", id(), &any_host), None);
        assert_eq!(parse_href_in_collection(&format!("/calendars/user/{}/", ID), id(), &any_host), None);
        assert_eq!(parse_href_in_collection(&format!("{}?x=1", good), id(), &any_host), None);
    }

    #[test]
    fn absolute_hrefs_need_an_allowed_authority() {
        let deny = |_: &str| false;
        let absolute = format!("https://evil.example/calendars/user/{}/e.ics", ID);
        assert_eq!(parse_href_in_collection(&absolute, id(), &deny), None);
        let userinfo = format!("http://u@127.0.0.1/calendars/user/{}/e.ics", ID);
        assert_eq!(parse_href_in_collection(&userinfo, id(), &any_host), None);
    }
}
