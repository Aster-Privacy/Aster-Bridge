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
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::NsReader;

use super::http_util::{
    MAX_HREFS, MAX_PROPS, MAX_XML_ATTRIBUTES, MAX_XML_DEPTH, MAX_XML_ELEMENTS, MAX_XML_TEXT,
};

pub const DAV_NS: &str = "DAV:";
pub const CARDDAV_NS: &str = "urn:ietf:params:xml:ns:carddav";
pub const CALENDARSERVER_NS: &str = "http://calendarserver.org/ns/";
pub const MAX_FILTER_DEPTH: usize = 8;
pub const MAX_FILTER_ELEMENTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QName {
    pub ns: String,
    pub local: String,
}

impl QName {
    pub fn new(ns: &str, local: &str) -> Self {
        Self {
            ns: ns.to_string(),
            local: local.to_string(),
        }
    }

    pub fn is(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct PropRequest {
    pub names: Vec<QName>,
    pub allprop: bool,
    pub propname: bool,
}

impl PropRequest {
    pub fn wants(&self, ns: &str, local: &str) -> bool {
        self.allprop || self.names.iter().any(|n| n.is(ns, local))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ReportRequest {
    Multiget {
        props: PropRequest,
        hrefs: Vec<String>,
    },
    Query {
        props: PropRequest,
        filtered: bool,
    },
    Unsupported,
}

pub fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn is_predefined_entity(name: &str) -> bool {
    if matches!(name, "amp" | "lt" | "gt" | "quot" | "apos") {
        return true;
    }
    if let Some(digits) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
        return !digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit());
    }
    if let Some(digits) = name.strip_prefix('#') {
        return !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit());
    }
    false
}

pub(crate) fn reject_unknown_entities(body: &str) -> Result<(), String> {
    let mut index = 0;
    while let Some(offset) = body[index..].find('&') {
        let start = index + offset + 1;
        let end = match body[start..].find(';') {
            Some(found) => start + found,
            None => return Err("unterminated entity reference".to_string()),
        };
        if !is_predefined_entity(&body[start..end]) {
            return Err("unresolvable entity reference".to_string());
        }
        index = end + 1;
    }
    Ok(())
}

pub(crate) fn qualified(resolved: ResolveResult, start: &BytesStart) -> Result<QName, String> {
    let ns = match resolved {
        ResolveResult::Bound(ns) => String::from_utf8(ns.0.to_vec())
            .map_err(|_| "namespace is not utf-8".to_string())?,
        ResolveResult::Unbound => String::new(),
        ResolveResult::Unknown(_) => return Err("undeclared namespace prefix".to_string()),
    };
    let local = std::str::from_utf8(start.local_name().as_ref())
        .map_err(|_| "element name is not utf-8".to_string())?
        .to_string();
    Ok(QName { ns, local })
}

pub(crate) fn attribute_count(start: &BytesStart) -> Result<usize, String> {
    let mut count = 0;
    for attribute in start.attributes() {
        attribute.map_err(|_| "malformed attribute".to_string())?;
        count += 1;
        if count > MAX_XML_ATTRIBUTES {
            return Err("too many attributes".to_string());
        }
    }
    Ok(count)
}

#[derive(Default)]
struct Collector {
    stack: Vec<QName>,
    elements: usize,
    root: Option<QName>,
    props: PropRequest,
    hrefs: Vec<String>,
    href_text: Option<String>,
    text_len: usize,
    filter_at: Option<usize>,
    filter_elements: usize,
    filtered: bool,
}

impl Collector {
    fn open(&mut self, name: QName) -> Result<(), String> {
        self.elements += 1;
        if self.elements > MAX_XML_ELEMENTS {
            return Err("too many elements".to_string());
        }
        if self.stack.len() >= MAX_XML_DEPTH {
            return Err("document nested too deeply".to_string());
        }
        self.text_len = 0;
        let depth = self.stack.len();

        if let Some(base) = self.filter_at {
            self.filtered = true;
            self.filter_elements += 1;
            if self.filter_elements > MAX_FILTER_ELEMENTS {
                return Err("too many filter elements".to_string());
            }
            if depth - base > MAX_FILTER_DEPTH {
                return Err("filter nested too deeply".to_string());
            }
        }

        if depth == 0 {
            self.root = Some(name.clone());
        }

        let parent_is_prop = self.stack.last().is_some_and(|p| p.is(DAV_NS, "prop"));
        if parent_is_prop {
            if !self.props.names.contains(&name) {
                if self.props.names.len() >= MAX_PROPS {
                    return Err("too many properties".to_string());
                }
                self.props.names.push(name.clone());
            }
        } else if depth == 1 {
            if name.is(DAV_NS, "allprop") {
                self.props.allprop = true;
            } else if name.is(DAV_NS, "propname") {
                self.props.propname = true;
            } else if name.is(DAV_NS, "href") {
                self.href_text = Some(String::new());
            } else if name.is(CARDDAV_NS, "filter") {
                self.filter_at = Some(depth);
            }
        }

        self.stack.push(name);
        Ok(())
    }

    fn close(&mut self) -> Result<(), String> {
        self.stack.pop();
        self.text_len = 0;
        let depth = self.stack.len();
        if self.filter_at == Some(depth) {
            self.filter_at = None;
        }
        if depth == 1 {
            if let Some(text) = self.href_text.take() {
                let href = text.trim();
                if !href.is_empty() {
                    if self.hrefs.len() >= MAX_HREFS {
                        return Err("too many hrefs".to_string());
                    }
                    self.hrefs.push(href.to_string());
                }
            }
        }
        Ok(())
    }

    fn text(&mut self, chunk: &str) -> Result<(), String> {
        self.text_len += chunk.len();
        if self.text_len > MAX_XML_TEXT {
            return Err("text too long".to_string());
        }
        if self.stack.len() == 2 {
            if let Some(text) = self.href_text.as_mut() {
                text.push_str(chunk);
            }
        }
        Ok(())
    }
}

fn collect(body: &str) -> Result<Collector, String> {
    reject_unknown_entities(body)?;

    let mut reader = NsReader::from_str(body);
    let mut collector = Collector::default();
    let mut buffer = Vec::new();

    loop {
        buffer.clear();
        let (resolved, event) = reader
            .read_resolved_event_into(&mut buffer)
            .map_err(|_| "malformed xml".to_string())?;
        match event {
            Event::Start(start) => {
                attribute_count(&start)?;
                collector.open(qualified(resolved, &start)?)?;
            }
            Event::Empty(start) => {
                attribute_count(&start)?;
                collector.open(qualified(resolved, &start)?)?;
                collector.close()?;
            }
            Event::End(_) => collector.close()?,
            Event::Text(text) => {
                let decoded = text
                    .xml10_content()
                    .map_err(|_| "text could not be decoded".to_string())?;
                collector.text(&decoded)?;
            }
            Event::CData(data) => {
                let decoded = std::str::from_utf8(data.as_ref())
                    .map_err(|_| "text could not be decoded".to_string())?
                    .to_string();
                collector.text(&decoded)?;
            }
            Event::GeneralRef(reference) => {
                if let Some(ch) = reference
                    .resolve_char_ref()
                    .map_err(|_| "unresolvable entity reference".to_string())?
                {
                    collector.text(ch.encode_utf8(&mut [0u8; 4]))?;
                } else {
                    let name = reference
                        .decode()
                        .map_err(|_| "unresolvable entity reference".to_string())?;
                    let value = resolve_predefined_entity(&name)
                        .ok_or_else(|| "unresolvable entity reference".to_string())?;
                    collector.text(value)?;
                }
            }
            Event::DocType(_) => return Err("doctype declarations are not accepted".to_string()),
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }

    if !collector.stack.is_empty() {
        return Err("malformed xml".to_string());
    }
    Ok(collector)
}

pub fn parse_propfind(body: &str) -> Result<PropRequest, String> {
    if body.trim().is_empty() {
        return Ok(PropRequest {
            names: Vec::new(),
            allprop: true,
            propname: false,
        });
    }

    let mut props = collect(body)?.props;
    if props.names.is_empty() && !props.propname {
        props.allprop = true;
    }

    Ok(props)
}

pub fn parse_report(body: &str) -> Result<ReportRequest, String> {
    if body.trim().is_empty() {
        return Ok(ReportRequest::Unsupported);
    }

    let collected = collect(body)?;
    let Some(root) = collected.root else {
        return Ok(ReportRequest::Unsupported);
    };

    if root.is(CARDDAV_NS, "addressbook-multiget") {
        Ok(ReportRequest::Multiget {
            props: collected.props,
            hrefs: collected.hrefs,
        })
    } else if root.is(CARDDAV_NS, "addressbook-query") {
        Ok(ReportRequest::Query {
            props: collected.props,
            filtered: collected.filtered,
        })
    } else {
        Ok(ReportRequest::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn propfind_with(inner: &str) -> String {
        format!(r#"<D:propfind xmlns:D="DAV:">{}</D:propfind>"#, inner)
    }

    fn query_with_filter(inner: &str) -> String {
        format!(
            r#"<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/></D:prop><C:filter>{}</C:filter></C:addressbook-query>"#,
            inner
        )
    }

    fn nested(depth: usize) -> String {
        format!("{}{}", "<D:a>".repeat(depth), "</D:a>".repeat(depth))
    }

    #[test]
    fn escapes_markup_and_drops_control_characters() {
        assert_eq!(escape_xml("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
        assert_eq!(escape_xml("ok\u{7}bad"), "okbad");
        assert_eq!(escape_xml("keep\nnewlines"), "keep\nnewlines");
        assert_eq!(escape_xml("a\u{fffe}b\u{ffff}c\u{fffd}"), "abc\u{fffd}");
    }

    #[test]
    fn parses_a_prop_list_from_propfind() {
        let body = r#"<?xml version="1.0"?>
            <D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/">
              <D:prop><D:getetag/><D:resourcetype/><CS:getctag/></D:prop>
            </D:propfind>"#;
        let props = parse_propfind(body).unwrap();

        assert!(!props.allprop);
        assert!(props.wants(DAV_NS, "getetag"));
        assert!(props.wants(DAV_NS, "resourcetype"));
        assert!(props.wants(CALENDARSERVER_NS, "getctag"));
        assert!(!props.wants(DAV_NS, "getctag"));
        assert!(!props.wants(DAV_NS, "displayname"));
    }

    #[test]
    fn an_empty_body_means_allprop() {
        let props = parse_propfind("").unwrap();

        assert!(props.allprop);
        assert!(props.wants(DAV_NS, "anything"));
    }

    #[test]
    fn recognizes_allprop_and_propname() {
        assert!(parse_propfind(r#"<propfind xmlns="DAV:"><allprop/></propfind>"#)
            .unwrap()
            .allprop);
        assert!(parse_propfind(r#"<propfind xmlns="DAV:"><propname/></propfind>"#)
            .unwrap()
            .propname);
    }

    #[test]
    fn a_default_namespace_resolves_prop_names() {
        let props =
            parse_propfind(r#"<propfind xmlns="DAV:"><prop><getetag/></prop></propfind>"#).unwrap();
        assert_eq!(props.names, vec![QName::new(DAV_NS, "getetag")]);
    }

    #[test]
    fn a_prop_in_another_namespace_is_not_the_dav_prop() {
        let body = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:other"><X:prop><D:getetag/></X:prop></D:propfind>"#;
        let props = parse_propfind(body).unwrap();
        assert!(props.names.is_empty());

        let body = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:other"><D:prop><X:getetag/></D:prop></D:propfind>"#;
        let props = parse_propfind(body).unwrap();
        assert_eq!(props.names, vec![QName::new("urn:other", "getetag")]);
        assert!(!props.wants(DAV_NS, "getetag"));
    }

    #[test]
    fn a_report_root_in_another_namespace_is_unsupported() {
        let body = r#"<X:addressbook-multiget xmlns:X="urn:other" xmlns:D="DAV:"><D:href>/a.vcf</D:href></X:addressbook-multiget>"#;
        assert_eq!(parse_report(body).unwrap(), ReportRequest::Unsupported);
    }

    #[test]
    fn element_names_keep_their_case() {
        let body = propfind_with("<D:prop><D:principal-URL/></D:prop>");
        let props = parse_propfind(&body).unwrap();
        assert!(props.wants(DAV_NS, "principal-URL"));
        assert!(!props.wants(DAV_NS, "principal-url"));
    }

    #[test]
    fn an_undeclared_prefix_is_rejected() {
        assert!(parse_propfind("<D:propfind><D:prop/></D:propfind>").is_err());
    }

    #[test]
    fn parses_addressbook_multiget_hrefs() {
        let body = r#"<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
            <D:prop><D:getetag/><C:address-data/></D:prop>
            <D:href>/addressbooks/u/contacts/a.vcf</D:href>
            <D:href>/addressbooks/u/contacts/b&amp;c.vcf</D:href>
          </C:addressbook-multiget>"#;

        match parse_report(body).unwrap() {
            ReportRequest::Multiget { props, hrefs } => {
                assert!(props.wants(CARDDAV_NS, "address-data"));
                assert_eq!(
                    hrefs,
                    vec![
                        "/addressbooks/u/contacts/a.vcf".to_string(),
                        "/addressbooks/u/contacts/b&c.vcf".to_string()
                    ]
                );
            }
            other => panic!("expected multiget, got {:?}", other),
        }
    }

    #[test]
    fn parses_addressbook_query_with_an_empty_filter() {
        let body = r#"<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
            <D:prop><D:getetag/></D:prop>
            <C:filter/>
          </C:addressbook-query>"#;

        assert!(matches!(
            parse_report(body).unwrap(),
            ReportRequest::Query { filtered: false, .. }
        ));
    }

    #[test]
    fn a_query_with_conditions_is_marked_filtered() {
        let body = query_with_filter(r#"<C:prop-filter name="FN"><C:text-match>ada</C:text-match></C:prop-filter>"#);
        assert!(matches!(
            parse_report(&body).unwrap(),
            ReportRequest::Query { filtered: true, .. }
        ));
    }

    #[test]
    fn unknown_reports_are_reported_as_unsupported() {
        let body = r#"<D:sync-collection xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:sync-collection>"#;

        assert_eq!(parse_report(body).unwrap(), ReportRequest::Unsupported);
    }

    #[test]
    fn rejects_a_doctype_declaration() {
        let body = r#"<!DOCTYPE propfind [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>"#;

        assert!(parse_propfind(body).is_err());
    }

    #[test]
    fn rejects_billion_laughs() {
        let body = r#"<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
]>
<D:propfind xmlns:D="DAV:"><D:prop><D:displayname>&lol2;</D:displayname></D:prop></D:propfind>"#;
        assert!(parse_propfind(body).is_err());
        assert!(parse_report(body).is_err());
    }

    #[test]
    fn rejects_a_parameter_entity() {
        let body = r#"<!DOCTYPE x [<!ENTITY % remote SYSTEM "http://example.invalid/x.dtd">%remote;]>
<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;
        assert!(parse_propfind(body).is_err());
    }

    #[test]
    fn rejects_malformed_xml() {
        assert!(parse_propfind("<propfind><prop></propfind>").is_err());
        assert!(parse_propfind(r#"<D:propfind xmlns:D="DAV:"><D:prop>"#).is_err());
    }

    #[test]
    fn accepts_predefined_and_numeric_character_references() {
        let body = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:displayname>&amp;&lt;&gt;&quot;&apos;&#65;&#x42;</D:displayname></D:prop></D:propfind>"#;

        assert!(parse_propfind(body).unwrap().wants(DAV_NS, "displayname"));
    }

    #[test]
    fn rejects_an_unterminated_entity_reference() {
        let body = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:displayname>a &amp b</D:displayname></D:prop></D:propfind>"#;

        assert!(parse_propfind(body).is_err());
    }

    #[test]
    fn does_not_expand_external_entities() {
        let body = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:displayname>&xxe;</D:displayname></D:prop></D:propfind>"#;

        assert!(parse_propfind(body).is_err());
    }

    #[test]
    fn depth_is_capped() {
        assert!(parse_propfind(&propfind_with(&nested(MAX_XML_DEPTH - 1))).is_ok());
        assert!(parse_propfind(&propfind_with(&nested(MAX_XML_DEPTH))).is_err());
    }

    #[test]
    fn total_elements_are_capped() {
        let at = propfind_with(&"<D:x/>".repeat(MAX_XML_ELEMENTS - 1));
        assert!(parse_propfind(&at).is_ok());
        let over = propfind_with(&"<D:x/>".repeat(MAX_XML_ELEMENTS));
        assert!(parse_propfind(&over).is_err());
    }

    #[test]
    fn attributes_per_element_are_capped() {
        let attrs = |n: usize| (0..n).map(|i| format!(r#" a{}="v""#, i)).collect::<String>();
        let at = propfind_with(&format!("<D:x{}/>", attrs(MAX_XML_ATTRIBUTES)));
        assert!(parse_propfind(&at).is_ok());
        let over = propfind_with(&format!("<D:x{}/>", attrs(MAX_XML_ATTRIBUTES + 1)));
        assert!(parse_propfind(&over).is_err());
    }

    #[test]
    fn text_nodes_are_capped() {
        let text = |n: usize| format!("<D:href>{}</D:href>", "a".repeat(n));
        assert!(parse_propfind(&propfind_with(&text(MAX_XML_TEXT))).is_ok());
        assert!(parse_propfind(&propfind_with(&text(MAX_XML_TEXT + 1))).is_err());
        let entities = format!("<D:href>{}</D:href>", "&amp;".repeat(MAX_XML_TEXT + 1));
        assert!(parse_propfind(&propfind_with(&entities)).is_err());
    }

    #[test]
    fn prop_children_are_capped() {
        let names = |n: usize| (0..n).map(|i| format!("<D:p{}/>", i)).collect::<String>();
        let at = propfind_with(&format!("<D:prop>{}</D:prop>", names(MAX_PROPS)));
        assert_eq!(parse_propfind(&at).unwrap().names.len(), MAX_PROPS);
        let over = propfind_with(&format!("<D:prop>{}</D:prop>", names(MAX_PROPS + 1)));
        assert!(parse_propfind(&over).is_err());
        let repeated = propfind_with(&format!("<D:prop>{}</D:prop>", "<D:getetag/>".repeat(MAX_PROPS + 10)));
        assert_eq!(parse_propfind(&repeated).unwrap().names.len(), 1);
    }

    #[test]
    fn hrefs_are_capped() {
        let body = |n: usize| {
            format!(
                r#"<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/></D:prop>{}</C:addressbook-multiget>"#,
                (0..n).map(|i| format!("<D:href>/c/{}.vcf</D:href>", i)).collect::<String>()
            )
        };
        match parse_report(&body(MAX_HREFS)).unwrap() {
            ReportRequest::Multiget { hrefs, .. } => assert_eq!(hrefs.len(), MAX_HREFS),
            other => panic!("expected multiget, got {:?}", other),
        }
        assert!(parse_report(&body(MAX_HREFS + 1)).is_err());
    }

    #[test]
    fn filter_depth_is_capped() {
        let chain = |n: usize| format!("{}{}", "<C:f>".repeat(n), "</C:f>".repeat(n));
        assert!(parse_report(&query_with_filter(&chain(MAX_FILTER_DEPTH))).is_ok());
        assert!(parse_report(&query_with_filter(&chain(MAX_FILTER_DEPTH + 1))).is_err());
    }

    #[test]
    fn filter_elements_are_capped() {
        assert!(parse_report(&query_with_filter(&"<C:f/>".repeat(MAX_FILTER_ELEMENTS))).is_ok());
        assert!(parse_report(&query_with_filter(&"<C:f/>".repeat(MAX_FILTER_ELEMENTS + 1))).is_err());
    }
}
