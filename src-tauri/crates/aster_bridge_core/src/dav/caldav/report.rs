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
use super::xml::{parse_document, Node, CALDAV_NS};
use crate::calendar::codec::{
    CompSelection, DataSelection, FilterProp, MatchType, PropSelection, PropTest, PropTextFilter, TextCollation,
    TextMatch, TimeRange,
};
use crate::dav::http_util::{MAX_HREFS, MAX_PROPS};
use crate::dav::xml::{PropRequest, QName, DAV_NS, MAX_FILTER_DEPTH, MAX_FILTER_ELEMENTS};

pub const MAX_FILTER_TEXT: usize = 1024;
pub const MAX_SYNC_RESULTS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportError {
    Bad,
    Dav(&'static str),
    Caldav(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryKind {
    All,
    Events,
    Nothing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryFilter {
    pub kind: QueryKind,
    pub time_range: Option<TimeRange>,
    pub props: Vec<PropTextFilter>,
    pub no_alarm: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Report {
    Multiget {
        props: PropRequest,
        data: DataSelection,
        hrefs: Vec<String>,
    },
    Query {
        props: PropRequest,
        data: DataSelection,
        filter: QueryFilter,
    },
    Sync {
        props: PropRequest,
        data: DataSelection,
        token: String,
        limit: Option<usize>,
    },
}

const UNSUPPORTED_FILTER: ReportError = ReportError::Caldav("supported-filter");
pub const MAX_TIMEZONE_ID_CHARS: usize = 64;

fn valid_timezone_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TIMEZONE_ID_CHARS
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
        && !value.split('/').any(|part| part.is_empty() || part == "." || part == "..")
}

fn valid_timezone_object(value: &str) -> bool {
    let unfolded = value.replace("\r\n", "\n");
    let lines: Vec<&str> = unfolded.lines().map(str::trim_end).filter(|line| !line.is_empty()).collect();
    lines.first().is_some_and(|line| line.eq_ignore_ascii_case("BEGIN:VCALENDAR"))
        && lines.last().is_some_and(|line| line.eq_ignore_ascii_case("END:VCALENDAR"))
        && lines.iter().filter(|line| line.eq_ignore_ascii_case("BEGIN:VTIMEZONE")).count() == 1
        && lines.iter().filter(|line| line.eq_ignore_ascii_case("END:VTIMEZONE")).count() == 1
        && !value.contains('\0')
        && !lines.iter().any(|line| {
            let upper = line.to_ascii_uppercase();
            upper.starts_with("BEGIN:VEVENT") || upper.starts_with("BEGIN:VTODO") || upper.starts_with("BEGIN:VJOURNAL")
        })
}

fn check_query_timezone(root: &Node) -> Result<(), ReportError> {
    let objects: Vec<&Node> = root.children_named(CALDAV_NS, "timezone").collect();
    let ids: Vec<&Node> = root.children_named(CALDAV_NS, "timezone-id").collect();
    if objects.len() + ids.len() > 1 {
        return Err(ReportError::Bad);
    }
    if let Some(object) = objects.first() {
        if !valid_timezone_object(&object.text) {
            return Err(ReportError::Caldav("valid-calendar-data"));
        }
    }
    if let Some(id) = ids.first() {
        if !valid_timezone_id(id.trimmed_text()) {
            return Err(ReportError::Caldav("valid-timezone"));
        }
    }
    Ok(())
}
const UNSUPPORTED_DATA: ReportError = ReportError::Caldav("supported-calendar-data");

pub fn parse_report(body: &str) -> Result<Report, ReportError> {
    let root = parse_document(body).map_err(|_| ReportError::Bad)?.ok_or(ReportError::Bad)?;
    if root.is_caldav("calendar-multiget") {
        let (props, data) = prop_request(&root)?;
        let hrefs: Vec<String> = root
            .children_named(DAV_NS, "href")
            .map(|node| node.trimmed_text().to_string())
            .collect();
        if hrefs.len() > MAX_HREFS {
            return Err(ReportError::Dav("number-of-matches-within-limits"));
        }
        return Ok(Report::Multiget { props, data, hrefs });
    }
    if root.is_caldav("calendar-query") {
        let (props, data) = prop_request(&root)?;
        check_query_timezone(&root)?;
        let filter = root.child(CALDAV_NS, "filter").ok_or(ReportError::Bad)?;
        return Ok(Report::Query {
            props,
            data,
            filter: parse_filter(filter)?,
        });
    }
    if root.is_dav("sync-collection") {
        let (props, data) = prop_request(&root)?;
        let token = root
            .child(DAV_NS, "sync-token")
            .ok_or(ReportError::Bad)?
            .trimmed_text()
            .to_string();
        if let Some(level) = root.child(DAV_NS, "sync-level") {
            let level = level.trimmed_text();
            if level != "1" && !level.eq_ignore_ascii_case("infinite") && !level.eq_ignore_ascii_case("infinity") {
                return Err(ReportError::Bad);
            }
        }
        let limit = match root.child(DAV_NS, "limit") {
            None => None,
            Some(limit) => {
                let count = limit.child(DAV_NS, "nresults").ok_or(ReportError::Bad)?;
                let value: usize = count.trimmed_text().parse().map_err(|_| ReportError::Bad)?;
                if value == 0 {
                    return Err(ReportError::Bad);
                }
                Some(value.min(MAX_SYNC_RESULTS))
            }
        };
        return Ok(Report::Sync { props, data, token, limit });
    }
    Err(ReportError::Dav("supported-report"))
}

fn prop_request(root: &Node) -> Result<(PropRequest, DataSelection), ReportError> {
    let mut request = PropRequest::default();
    let mut data = DataSelection::All;
    if let Some(prop) = root.child(DAV_NS, "prop") {
        if prop.children.len() > MAX_PROPS {
            return Err(ReportError::Bad);
        }
        for child in &prop.children {
            if child.is_caldav("calendar-data") {
                data = calendar_data(child)?;
            }
            if !request.names.contains(&child.name) {
                request.names.push(QName::new(&child.name.ns, &child.name.local));
            }
        }
    } else if root.child(DAV_NS, "propname").is_some() {
        request.propname = true;
    } else {
        request.allprop = true;
    }
    Ok((request, data))
}

fn calendar_data(node: &Node) -> Result<DataSelection, ReportError> {
    let content_type = node.attr("content-type").unwrap_or("text/calendar");
    let version = node.attr("version").unwrap_or("2.0");
    if !content_type.trim().eq_ignore_ascii_case("text/calendar") || version.trim() != "2.0" {
        return Err(UNSUPPORTED_DATA);
    }
    let mut selection = None;
    for child in &node.children {
        if !child.name.ns.eq(CALDAV_NS) {
            return Err(ReportError::Bad);
        }
        match child.name.local.as_str() {
            "expand" | "limit-recurrence-set" | "limit-freebusy-set" => return Err(UNSUPPORTED_DATA),
            "comp" if selection.is_none() => {
                let mut budget = MAX_FILTER_ELEMENTS;
                selection = Some(comp_selection(child, 1, &mut budget)?);
            }
            _ => return Err(ReportError::Bad),
        }
    }
    Ok(selection.map(DataSelection::Comp).unwrap_or(DataSelection::All))
}

fn spend(budget: &mut usize) -> Result<(), ReportError> {
    if *budget == 0 {
        return Err(ReportError::Bad);
    }
    *budget -= 1;
    Ok(())
}

fn component_name(node: &Node) -> Result<String, ReportError> {
    let name = node.attr("name").ok_or(ReportError::Bad)?.trim();
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(ReportError::Bad);
    }
    Ok(name.to_ascii_uppercase())
}

fn comp_selection(node: &Node, depth: usize, budget: &mut usize) -> Result<CompSelection, ReportError> {
    spend(budget)?;
    if depth > MAX_FILTER_DEPTH {
        return Err(ReportError::Bad);
    }
    let mut selection = CompSelection {
        name: component_name(node)?,
        all_props: false,
        props: Vec::new(),
        all_comps: false,
        comps: Vec::new(),
    };
    for child in &node.children {
        if !child.name.ns.eq(CALDAV_NS) {
            return Err(ReportError::Bad);
        }
        match child.name.local.as_str() {
            "allprop" => selection.all_props = true,
            "allcomp" => selection.all_comps = true,
            "prop" => {
                spend(budget)?;
                selection.props.push(PropSelection {
                    name: component_name(child)?,
                    novalue: child.attr("novalue").is_some_and(|v| v.trim().eq_ignore_ascii_case("yes")),
                });
            }
            "comp" => selection.comps.push(comp_selection(child, depth + 1, budget)?),
            _ => return Err(ReportError::Bad),
        }
    }
    Ok(selection)
}

fn filter_shape(node: &Node, depth: usize, budget: &mut usize) -> Result<(), ReportError> {
    spend(budget)?;
    if depth > MAX_FILTER_DEPTH {
        return Err(ReportError::Bad);
    }
    for child in &node.children {
        filter_shape(child, depth + 1, budget)?;
    }
    Ok(())
}

fn parse_filter(filter: &Node) -> Result<QueryFilter, ReportError> {
    let mut budget = MAX_FILTER_ELEMENTS;
    filter_shape(filter, 1, &mut budget)?;
    let mut comps = filter.children.iter();
    let calendar = match (comps.next(), comps.next()) {
        (Some(node), None) if node.is_caldav("comp-filter") => node,
        _ => return Err(UNSUPPORTED_FILTER),
    };
    if component_name(calendar)? != "VCALENDAR" {
        return Err(UNSUPPORTED_FILTER);
    }
    let mut out = QueryFilter {
        kind: QueryKind::All,
        time_range: None,
        props: Vec::new(),
        no_alarm: false,
    };
    let mut inner: Option<&Node> = None;
    for child in &calendar.children {
        if child.is_caldav("is-not-defined") {
            out.kind = QueryKind::Nothing;
        } else if child.is_caldav("comp-filter") && inner.is_none() {
            inner = Some(child);
        } else {
            return Err(UNSUPPORTED_FILTER);
        }
    }
    let Some(inner) = inner else {
        return Ok(out);
    };
    if out.kind == QueryKind::Nothing {
        return Err(UNSUPPORTED_FILTER);
    }
    match component_name(inner)?.as_str() {
        "VEVENT" => out.kind = QueryKind::Events,
        "VTODO" | "VJOURNAL" => {
            out.kind = QueryKind::Nothing;
            return Ok(out);
        }
        _ => return Err(UNSUPPORTED_FILTER),
    }
    for child in &inner.children {
        if !child.name.ns.eq(CALDAV_NS) {
            return Err(UNSUPPORTED_FILTER);
        }
        match child.name.local.as_str() {
            "is-not-defined" => out.kind = QueryKind::Nothing,
            "time-range" if out.time_range.is_none() => out.time_range = Some(time_range(child)?),
            "prop-filter" => out.props.push(prop_filter(child)?),
            "comp-filter" => {
                if component_name(child)? != "VALARM" {
                    return Err(UNSUPPORTED_FILTER);
                }
                match child.children.as_slice() {
                    [only] if only.is_caldav("is-not-defined") && only.children.is_empty() => out.no_alarm = true,
                    _ => return Err(UNSUPPORTED_FILTER),
                }
            }
            _ => return Err(UNSUPPORTED_FILTER),
        }
    }
    Ok(out)
}

fn prop_filter(node: &Node) -> Result<PropTextFilter, ReportError> {
    let name = node.attr("name").ok_or(ReportError::Bad)?;
    let prop = FilterProp::from_name(name.trim()).ok_or(UNSUPPORTED_FILTER)?;
    let test = match node.children.as_slice() {
        [only] if only.is_caldav("is-not-defined") && only.children.is_empty() => PropTest::IsNotDefined,
        [only] if only.is_caldav("text-match") && only.children.is_empty() => PropTest::Text(text_match(only)?),
        _ => return Err(UNSUPPORTED_FILTER),
    };
    Ok(PropTextFilter { prop, test })
}

fn text_match(node: &Node) -> Result<TextMatch, ReportError> {
    if node.text.len() > MAX_FILTER_TEXT {
        return Err(ReportError::Bad);
    }
    let collation = match node.attr("collation") {
        None => TextCollation::AsciiCasemap,
        Some(name) => TextCollation::from_name(name.trim()).ok_or(ReportError::Caldav("supported-collation"))?,
    };
    let negate = match node.attr("negate-condition").map(str::trim) {
        None | Some("no") => false,
        Some("yes") => true,
        Some(_) => return Err(ReportError::Bad),
    };
    let match_type = match node.attr("match-type") {
        None => MatchType::Contains,
        Some(name) => MatchType::from_name(name.trim()).ok_or(ReportError::Bad)?,
    };
    Ok(TextMatch {
        text: node.text.clone(),
        collation,
        match_type,
        negate,
    })
}

fn time_range(node: &Node) -> Result<TimeRange, ReportError> {
    if !node.children.is_empty() {
        return Err(ReportError::Bad);
    }
    let start_ms = node.attr("start").map(parse_utc).transpose()?;
    let end_ms = node.attr("end").map(parse_utc).transpose()?;
    match (start_ms, end_ms) {
        (None, None) => Err(ReportError::Bad),
        (Some(start), Some(end)) if start >= end => Err(ReportError::Bad),
        _ => Ok(TimeRange { start_ms, end_ms }),
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * month_index + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

pub fn parse_utc(raw: &str) -> Result<i64, ReportError> {
    let value = raw.trim().as_bytes();
    if value.len() != 16 || value[8] != b'T' || !value[15].eq_ignore_ascii_case(&b'Z') {
        return Err(ReportError::Bad);
    }
    let digits = |range: std::ops::Range<usize>| -> Result<i64, ReportError> {
        let slice = &value[range];
        if !slice.iter().all(u8::is_ascii_digit) {
            return Err(ReportError::Bad);
        }
        Ok(slice.iter().fold(0i64, |acc, b| acc * 10 + i64::from(b - b'0')))
    };
    let (year, month, day) = (digits(0..4)?, digits(4..6)?, digits(6..8)?);
    let (hour, minute, second) = (digits(9..11)?, digits(11..13)?, digits(13..15)?);
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(ReportError::Bad);
    }
    let days = days_from_civil(year, month, day);
    Ok(((days * 24 + hour) * 60 + minute) * 60_000 + second.min(59) * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = r#"xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav""#;

    fn query(filter: &str) -> String {
        format!(
            r#"<?xml version="1.0"?><C:calendar-query {}><D:prop><D:getetag/></D:prop><C:filter>{}</C:filter></C:calendar-query>"#,
            NS, filter
        )
    }

    fn filter_of(body: &str) -> Result<QueryFilter, ReportError> {
        match parse_report(body)? {
            Report::Query { filter, .. } => Ok(filter),
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn parses_a_time_range_query() {
        let body = query(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260101T000000Z" end="20260201T000000Z"/></C:comp-filter></C:comp-filter>"#);
        let filter = filter_of(&body).unwrap();
        assert_eq!(filter.kind, QueryKind::Events);
        let range = filter.time_range.unwrap();
        assert_eq!(range.start_ms, Some(1_767_225_600_000));
        assert_eq!(range.end_ms, Some(1_769_904_000_000));
    }

    #[test]
    fn open_ended_ranges_and_todo_probes() {
        let body = query(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260101T000000Z"/></C:comp-filter></C:comp-filter>"#);
        assert_eq!(filter_of(&body).unwrap().time_range.unwrap().end_ms, None);
        let todo = query(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO"/></C:comp-filter>"#);
        assert_eq!(filter_of(&todo).unwrap().kind, QueryKind::Nothing);
        let all = query(r#"<C:comp-filter name="VCALENDAR"/>"#);
        assert_eq!(filter_of(&all).unwrap().kind, QueryKind::All);
    }

    fn query_with(extra: &str) -> String {
        format!(
            r#"<?xml version="1.0"?><C:calendar-query {}><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260101T000000Z" end="20260201T000000Z"/></C:comp-filter></C:comp-filter></C:filter>{}</C:calendar-query>"#,
            NS, extra
        )
    }

    #[test]
    fn a_query_timezone_is_accepted_when_well_formed() {
        let zone = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let ok = filter_of(&query_with(&format!("<C:timezone>{}</C:timezone>", zone))).unwrap();
        assert!(ok.time_range.is_some());
        let lf = zone.replace("\r\n", "\n");
        assert!(filter_of(&query_with(&format!("<C:timezone>{}</C:timezone>", lf))).is_ok());
        for id in ["Europe/Berlin", "UTC", "America/Argentina/Buenos_Aires", "Etc/GMT+5", "America/Port-au-Prince"] {
            assert!(filter_of(&query_with(&format!("<C:timezone-id> {} </C:timezone-id>", id))).is_ok(), "{}", id);
        }
    }

    #[test]
    fn a_malformed_query_timezone_is_refused() {
        let zone = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:X\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let invalid_data = Err(ReportError::Caldav("valid-calendar-data"));
        for bad in [
            "",
            "Europe/Berlin",
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
            "BEGIN:VTIMEZONE\r\nTZID:X\r\nEND:VTIMEZONE\r\n",
            "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:X\r\nEND:VTIMEZONE\r\nBEGIN:VTIMEZONE\r\nTZID:Y\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:X\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:X\r\nEND:VCALENDAR\r\n",
        ] {
            assert_eq!(filter_of(&query_with(&format!("<C:timezone>{}</C:timezone>", bad))), invalid_data, "{:?}", bad);
        }
        let invalid_id = Err(ReportError::Caldav("valid-timezone"));
        let long = "A".repeat(MAX_TIMEZONE_ID_CHARS + 1);
        for bad in ["", "Europe/../etc", "/Berlin", "Europe//Berlin", "Europe Berlin", "<x>", long.as_str(), "Z\u{00FC}rich"] {
            let body = query_with(&format!("<C:timezone-id>{}</C:timezone-id>", crate::dav::xml::escape_xml(bad)));
            assert_eq!(filter_of(&body), invalid_id, "{:?}", bad);
        }
        let both = query_with(&format!("<C:timezone>{}</C:timezone><C:timezone-id>UTC</C:timezone-id>", zone));
        assert_eq!(filter_of(&both), Err(ReportError::Bad));
        let twice = query_with("<C:timezone-id>UTC</C:timezone-id><C:timezone-id>UTC</C:timezone-id>");
        assert_eq!(filter_of(&twice), Err(ReportError::Bad));
        assert!(!valid_timezone_id("Europe/Berlin\u{0007}"));
        assert!(!valid_timezone_id("Europe/Berlin\n"));
        assert!(!valid_timezone_id("./UTC"));
        assert!(valid_timezone_id(&"A".repeat(MAX_TIMEZONE_ID_CHARS)));
        assert!(!valid_timezone_object("BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:X\0\r\nEND:VTIMEZONE\r\nEND:VCALENDAR"));
        let huge = query_with(&format!("<C:timezone>{}{}</C:timezone>", zone, "X".repeat(9000)));
        assert!(filter_of(&huge).is_err());
    }

    #[test]
    fn x1_unsupported_filters_are_refused() {
        for filter in [
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VFREEBUSY"/></C:comp-filter>"#,
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/><C:comp-filter name="VTODO"/></C:comp-filter>"#,
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="ATTENDEE"><C:is-not-defined/></C:prop-filter></C:comp-filter></C:comp-filter>"#,
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="SUMMARY"><C:param-filter name="X"/></C:prop-filter></C:comp-filter></C:comp-filter>"#,
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:comp-filter name="VALARM"><C:time-range start="20260101T000000Z"/></C:comp-filter></C:comp-filter></C:comp-filter>"#,
            r#"<C:comp-filter name="VTIMEZONE"/>"#,
        ] {
            assert_eq!(filter_of(&query(filter)), Err(UNSUPPORTED_FILTER), "{}", filter);
        }
    }

    #[test]
    fn x2_text_match_options() {
        let body = query(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="summary"><C:text-match collation="i;unicode-casemap" negate-condition="yes" match-type="starts-with">Plan</C:text-match></C:prop-filter><C:comp-filter name="VALARM"><C:is-not-defined/></C:comp-filter></C:comp-filter></C:comp-filter>"#);
        let filter = filter_of(&body).unwrap();
        assert!(filter.no_alarm);
        assert_eq!(filter.props.len(), 1);
        assert_eq!(filter.props[0].prop, FilterProp::Summary);
        let PropTest::Text(tm) = &filter.props[0].test else { panic!() };
        assert_eq!(tm.text, "Plan");
        assert!(tm.negate);
        assert_eq!(tm.match_type, MatchType::StartsWith);
        assert_eq!(tm.collation, TextCollation::UnicodeCasemap);
        let bad = query(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="UID"><C:text-match collation="i;octet">a</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>"#);
        assert_eq!(filter_of(&bad), Err(ReportError::Caldav("supported-collation")));
        let long = query(&format!(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="UID"><C:text-match>{}</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>"#, "a".repeat(MAX_FILTER_TEXT + 1)));
        assert_eq!(filter_of(&long), Err(ReportError::Bad));
    }

    #[test]
    fn x3_filter_size_and_depth_are_capped() {
        let props: String = (0..MAX_FILTER_ELEMENTS)
            .map(|_| r#"<C:prop-filter name="UID"><C:is-not-defined/></C:prop-filter>"#)
            .collect();
        let wide = query(&format!(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{}</C:comp-filter></C:comp-filter>"#, props));
        assert_eq!(filter_of(&wide), Err(ReportError::Bad));
        let deep = format!("{}{}", r#"<C:comp-filter name="X">"#.repeat(MAX_FILTER_DEPTH + 1), "</C:comp-filter>".repeat(MAX_FILTER_DEPTH + 1));
        assert_eq!(filter_of(&query(&deep)), Err(ReportError::Bad));
    }

    #[test]
    fn bad_time_ranges_are_rejected() {
        for range in [
            r#"<C:time-range/>"#,
            r#"<C:time-range start="2026-01-01T00:00:00Z"/>"#,
            r#"<C:time-range start="20260101T000000"/>"#,
            r#"<C:time-range start="20260231T000000Z"/>"#,
            r#"<C:time-range start="20260201T000000Z" end="20260101T000000Z"/>"#,
        ] {
            let body = query(&format!(r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{}</C:comp-filter></C:comp-filter>"#, range));
            assert_eq!(filter_of(&body), Err(ReportError::Bad), "{}", range);
        }
    }

    #[test]
    fn calendar_data_selection_and_expand() {
        let body = format!(
            r#"<C:calendar-multiget {}><D:prop><D:getetag/><C:calendar-data><C:comp name="VCALENDAR"><C:prop name="VERSION"/><C:comp name="VEVENT"><C:prop name="SUMMARY"/><C:prop name="UID" novalue="yes"/></C:comp></C:comp></C:calendar-data></D:prop><D:href>/calendars/user/x/a.ics</D:href><D:href>/b.ics</D:href></C:calendar-multiget>"#,
            NS
        );
        let Report::Multiget { props, data, hrefs } = parse_report(&body).unwrap() else { panic!() };
        assert_eq!(hrefs.len(), 2);
        assert!(props.names.iter().any(|n| n.is(CALDAV_NS, "calendar-data")));
        let DataSelection::Comp(comp) = data else { panic!() };
        assert_eq!(comp.name, "VCALENDAR");
        assert_eq!(comp.comps[0].props[1].name, "UID");
        assert!(comp.comps[0].props[1].novalue);
        let expand = format!(
            r#"<C:calendar-multiget {}><D:prop><C:calendar-data><C:expand start="20260101T000000Z" end="20260201T000000Z"/></C:calendar-data></D:prop></C:calendar-multiget>"#,
            NS
        );
        assert_eq!(parse_report(&expand), Err(UNSUPPORTED_DATA));
        let version = format!(r#"<C:calendar-multiget {}><D:prop><C:calendar-data version="1.0"/></D:prop></C:calendar-multiget>"#, NS);
        assert_eq!(parse_report(&version), Err(UNSUPPORTED_DATA));
    }

    #[test]
    fn multiget_href_count_is_capped() {
        let hrefs: String = (0..=MAX_HREFS).map(|i| format!("<D:href>/{}.ics</D:href>", i)).collect();
        let body = format!(r#"<C:calendar-multiget {}><D:prop><D:getetag/></D:prop>{}</C:calendar-multiget>"#, NS, hrefs);
        assert_eq!(parse_report(&body), Err(ReportError::Dav("number-of-matches-within-limits")));
    }

    #[test]
    fn sync_collection_tokens_and_limits() {
        let body = format!(
            r#"<D:sync-collection {}><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults>5000</D:nresults></D:limit><D:prop><D:getetag/></D:prop></D:sync-collection>"#,
            NS
        );
        let Report::Sync { token, limit, .. } = parse_report(&body).unwrap() else { panic!() };
        assert_eq!(token, "");
        assert_eq!(limit, Some(MAX_SYNC_RESULTS));
        let missing = format!(r#"<D:sync-collection {}><D:prop><D:getetag/></D:prop></D:sync-collection>"#, NS);
        assert_eq!(parse_report(&missing), Err(ReportError::Bad));
    }

    #[test]
    fn other_reports_are_unsupported() {
        let body = format!(r#"<C:free-busy-query {}><C:time-range start="20260101T000000Z"/></C:free-busy-query>"#, NS);
        assert_eq!(parse_report(&body), Err(ReportError::Dav("supported-report")));
        assert_eq!(parse_report(""), Err(ReportError::Bad));
        assert_eq!(parse_report("<not xml"), Err(ReportError::Bad));
    }

    #[test]
    fn parse_utc_handles_leap_days() {
        assert_eq!(parse_utc("19700101T000000Z"), Ok(0));
        assert!(parse_utc("20240229T120000Z").is_ok());
        assert_eq!(parse_utc("20250229T120000Z"), Err(ReportError::Bad));
    }
}
