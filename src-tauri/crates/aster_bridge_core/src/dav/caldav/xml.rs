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
use quick_xml::{NsReader, XmlVersion};

use crate::dav::http_util::{MAX_XML_DEPTH, MAX_XML_ELEMENTS, MAX_XML_TEXT};
use crate::dav::xml::{attribute_count, qualified, reject_unknown_entities, QName, DAV_NS};

pub const CALDAV_NS: &str = "urn:ietf:params:xml:ns:caldav";
pub const APPLE_ICAL_NS: &str = "http://apple.com/ns/ical/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub name: QName,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
    pub text: String,
}

impl Node {
    fn new(name: QName, attrs: Vec<(String, String)>) -> Self {
        Self {
            name,
            attrs,
            children: Vec::new(),
            text: String::new(),
        }
    }

    pub fn is(&self, ns: &str, local: &str) -> bool {
        self.name.is(ns, local)
    }

    pub fn is_dav(&self, local: &str) -> bool {
        self.name.is(DAV_NS, local)
    }

    pub fn is_caldav(&self, local: &str) -> bool {
        self.name.is(CALDAV_NS, local)
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn child(&self, ns: &str, local: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.is(ns, local))
    }

    pub fn children_named<'a>(
        &'a self,
        ns: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.is(ns, local))
    }

    pub fn trimmed_text(&self) -> &str {
        self.text.trim()
    }
}

struct Builder {
    stack: Vec<Node>,
    root: Option<Node>,
    elements: usize,
}

impl Builder {
    fn open(&mut self, name: QName, attrs: Vec<(String, String)>) -> Result<(), XmlError> {
        self.elements += 1;
        if self.elements > MAX_XML_ELEMENTS || self.stack.len() >= MAX_XML_DEPTH {
            return Err(XmlError);
        }
        if self.stack.is_empty() && self.root.is_some() {
            return Err(XmlError);
        }
        self.stack.push(Node::new(name, attrs));
        Ok(())
    }

    fn close(&mut self) -> Result<(), XmlError> {
        let node = self.stack.pop().ok_or(XmlError)?;
        match self.stack.last_mut() {
            Some(parent) => parent.children.push(node),
            None => self.root = Some(node),
        }
        Ok(())
    }

    fn text(&mut self, chunk: &str) -> Result<(), XmlError> {
        match self.stack.last_mut() {
            Some(node) if !node.children.is_empty() && chunk.trim().is_empty() => Ok(()),
            Some(node) => {
                if node.text.len() + chunk.len() > MAX_XML_TEXT {
                    return Err(XmlError);
                }
                node.text.push_str(chunk);
                Ok(())
            }
            None if chunk.trim().is_empty() => Ok(()),
            None => Err(XmlError),
        }
    }
}

fn plain_attributes(start: &BytesStart) -> Result<Vec<(String, String)>, XmlError> {
    let mut out = Vec::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| XmlError)?;
        if attribute.key.as_namespace_binding().is_some() || attribute.key.prefix().is_some() {
            continue;
        }
        let key = std::str::from_utf8(attribute.key.local_name().as_ref())
            .map_err(|_| XmlError)?
            .to_string();
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| XmlError)?
            .into_owned();
        if value.len() > MAX_XML_TEXT {
            return Err(XmlError);
        }
        out.push((key, value));
    }
    Ok(out)
}

pub fn parse_document(body: &str) -> Result<Option<Node>, XmlError> {
    if body.trim().is_empty() {
        return Ok(None);
    }
    reject_unknown_entities(body).map_err(|_| XmlError)?;
    let mut reader = NsReader::from_str(body);
    let mut builder = Builder {
        stack: Vec::new(),
        root: None,
        elements: 0,
    };
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        let (resolved, event) = reader
            .read_resolved_event_into(&mut buffer)
            .map_err(|_| XmlError)?;
        match event {
            Event::Start(start) => {
                attribute_count(&start).map_err(|_| XmlError)?;
                let attrs = plain_attributes(&start)?;
                let name = qualified(resolved, &start).map_err(|_| XmlError)?;
                builder.open(name, attrs)?;
            }
            Event::Empty(start) => {
                attribute_count(&start).map_err(|_| XmlError)?;
                let attrs = plain_attributes(&start)?;
                let name = qualified(resolved, &start).map_err(|_| XmlError)?;
                builder.open(name, attrs)?;
                builder.close()?;
            }
            Event::End(_) => builder.close()?,
            Event::Text(text) => {
                let decoded = text.xml10_content().map_err(|_| XmlError)?;
                builder.text(&decoded)?;
            }
            Event::CData(data) => {
                let decoded = std::str::from_utf8(data.as_ref()).map_err(|_| XmlError)?;
                builder.text(decoded)?;
            }
            Event::GeneralRef(reference) => {
                if let Some(ch) = reference.resolve_char_ref().map_err(|_| XmlError)? {
                    let mut scratch = [0u8; 4];
                    builder.text(ch.encode_utf8(&mut scratch))?;
                } else {
                    let name = reference.decode().map_err(|_| XmlError)?;
                    let value = resolve_predefined_entity(&name).ok_or(XmlError)?;
                    builder.text(value)?;
                }
            }
            Event::DocType(_) => return Err(XmlError),
            Event::Eof => break,
            _ => {}
        }
    }
    if !builder.stack.is_empty() {
        return Err(XmlError);
    }
    builder.root.map(Some).ok_or(XmlError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_namespace_aware_tree() {
        let body = r#"<?xml version="1.0"?><C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>"#;
        let root = parse_document(body).unwrap().unwrap();
        assert!(root.is_caldav("calendar-query"));
        assert!(root
            .child(DAV_NS, "prop")
            .unwrap()
            .child(DAV_NS, "getetag")
            .is_some());
        let filter = root.child(CALDAV_NS, "filter").unwrap();
        assert_eq!(filter.children[0].attr("name"), Some("VCALENDAR"));
    }

    #[test]
    fn an_empty_body_has_no_root() {
        assert_eq!(parse_document("  \n").unwrap(), None);
    }

    #[test]
    fn rejects_a_doctype_and_entities() {
        let doctype = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><D:propfind xmlns:D="DAV:">&a;</D:propfind>"#;
        assert!(parse_document(doctype).is_err());
        let external = r#"<D:propfind xmlns:D="DAV:">&ext;</D:propfind>"#;
        assert!(parse_document(external).is_err());
    }

    #[test]
    fn accepts_predefined_and_numeric_references() {
        let body = r#"<D:href xmlns:D="DAV:">a&amp;b&#65;</D:href>"#;
        assert_eq!(parse_document(body).unwrap().unwrap().text, "a&bA");
    }

    #[test]
    fn a_prop_in_another_namespace_is_not_the_dav_prop() {
        let body = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:other"><X:prop><D:getetag/></X:prop></D:propfind>"#;
        let root = parse_document(body).unwrap().unwrap();
        assert!(root.child(DAV_NS, "prop").is_none());
        assert!(root.child("urn:other", "prop").is_some());
    }

    #[test]
    fn depth_is_capped_at_the_limit() {
        let at_limit = format!(
            "{}{}",
            "<a>".repeat(MAX_XML_DEPTH),
            "</a>".repeat(MAX_XML_DEPTH)
        );
        assert!(parse_document(&at_limit).is_ok());
        let over = format!(
            "{}{}",
            "<a>".repeat(MAX_XML_DEPTH + 1),
            "</a>".repeat(MAX_XML_DEPTH + 1)
        );
        assert!(parse_document(&over).is_err());
    }

    #[test]
    fn element_count_is_capped_at_the_limit() {
        let at_limit = format!("<r>{}</r>", "<a/>".repeat(MAX_XML_ELEMENTS - 1));
        assert!(parse_document(&at_limit).is_ok());
        let over = format!("<r>{}</r>", "<a/>".repeat(MAX_XML_ELEMENTS));
        assert!(parse_document(&over).is_err());
    }

    #[test]
    fn text_is_capped_at_the_limit() {
        let at_limit = format!("<r>{}</r>", "x".repeat(MAX_XML_TEXT));
        assert!(parse_document(&at_limit).is_ok());
        let over = format!("<r>{}</r>", "x".repeat(MAX_XML_TEXT + 1));
        assert!(parse_document(&over).is_err());
    }

    #[test]
    fn rejects_malformed_and_unclosed_documents() {
        assert!(parse_document("<a><b></a>").is_err());
        assert!(parse_document("<a>").is_err());
        assert!(parse_document("<a/><b/>").is_err());
        assert!(parse_document("<X:a/>").is_err());
    }
}
