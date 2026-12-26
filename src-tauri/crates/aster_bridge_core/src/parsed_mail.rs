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

use mail_parser::decoders::html::{html_to_text, text_to_html};
use mail_parser::{Message, MessageParser, PartType};
use std::ops::{Deref, DerefMut};

pub struct ParsedMail<'a>(Message<'a>);

pub fn parse_mail(bytes: &[u8]) -> Option<ParsedMail<'_>> {
    MessageParser::default().parse(bytes).map(ParsedMail)
}

fn body_parts<'m>(mail: &'m Message<'_>, ids: &[usize]) -> Vec<(&'m str, bool)> {
    let mut parts: Vec<(&str, bool)> = ids
        .iter()
        .filter_map(|id| match &mail.part(*id)?.body {
            PartType::Text(text) => Some((text.as_ref(), false)),
            PartType::Html(html) => Some((html.as_ref(), true)),
            _ => None,
        })
        .collect();
    if parts.len() > 1 {
        parts.retain(|(content, _)| !content.trim().is_empty());
    }
    parts
}

pub fn has_html_body(mail: &Message<'_>) -> bool {
    body_parts(mail, &mail.html_body)
        .iter()
        .any(|(_, is_html)| *is_html)
}

pub fn has_plain_body(mail: &Message<'_>) -> bool {
    body_parts(mail, &mail.text_body)
        .iter()
        .any(|(_, is_html)| !is_html)
}

pub fn joined_text(mail: &Message<'_>) -> Option<String> {
    let parts = body_parts(mail, &mail.text_body);
    let texts: Vec<String> = parts
        .iter()
        .map(|(content, is_html)| {
            if *is_html {
                html_to_text(content)
            } else {
                content.to_string()
            }
        })
        .collect();
    (!texts.is_empty()).then(|| texts.join("\r\n"))
}

pub fn joined_html(mail: &Message<'_>) -> Option<String> {
    let parts = body_parts(mail, &mail.html_body);
    if !parts.iter().any(|(_, is_html)| *is_html) {
        let texts: Vec<&str> = parts.iter().map(|(content, _)| *content).collect();
        return (!texts.is_empty()).then(|| text_to_html(&texts.join("\r\n")));
    }
    let pages: Vec<String> = parts
        .iter()
        .map(|(content, is_html)| {
            if *is_html {
                content.to_string()
            } else {
                text_to_html(content)
            }
        })
        .collect();
    Some(pages.join("<br>"))
}

impl<'a> Deref for ParsedMail<'a> {
    type Target = Message<'a>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ParsedMail<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ParsedMail<'_> {
    fn drop(&mut self) {
        let mut waiting = std::mem::take(&mut self.0.parts);
        while let Some(part) = waiting.pop() {
            if let PartType::Message(mut mail) = part.body {
                waiting.append(&mut mail.parts);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    pub const FIRST_TEXT: &str = "Content-Type: text/plain; charset=utf-8\r\n\r\nBefore the file.";
    pub const LAST_TEXT: &str = "Content-Type: text/plain; charset=utf-8\r\n\r\nAfter the file.";
    pub const HTML: &str = "Content-Type: text/html; charset=utf-8\r\n\r\n<p>Styled words.</p>";
    pub const PDF: &str = "Content-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8gcGRm";
    pub const IMAGE: &str = "Content-Type: image/png\r\nContent-Disposition: inline; filename=\"pic.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0=";
    pub const NOTES: &str = "Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n\r\nPrivate notes.";

    pub fn multipart(kind: &str, parts: &[&str]) -> Vec<u8> {
        let mut mail = format!(
            "From: sender@aster.test\r\nTo: rcpt@example.com\r\nSubject: parts\r\nMIME-Version: 1.0\r\nContent-Type: multipart/{kind}; boundary=\"b\"\r\n\r\n"
        );
        for part in parts {
            mail.push_str(&format!("--b\r\n{part}\r\n"));
        }
        mail.push_str("--b--\r\n");
        mail.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{multipart, FIRST_TEXT, HTML, LAST_TEXT, PDF};
    use super::*;

    #[test]
    fn mixed_formats_join_in_order_and_blank_parts_are_skipped() {
        let blank = "Content-Type: text/plain\r\n\r\n\r\n";
        let raw = multipart("mixed", &[HTML, PDF, blank, LAST_TEXT]);
        let mail = parse_mail(&raw).unwrap();
        assert_eq!(
            joined_html(&mail).unwrap(),
            "<p>Styled words.</p><br><html><body>After the file.</body></html>"
        );
        let raw = multipart("mixed", &[FIRST_TEXT, PDF, blank]);
        let mail = parse_mail(&raw).unwrap();
        assert_eq!(joined_text(&mail).unwrap(), "Before the file.");
    }

    #[test]
    fn a_single_part_is_returned_unchanged() {
        let mail = parse_mail(b"Subject: s\r\n\r\n  Just words.\r\n\r\n").unwrap();
        assert_eq!(joined_text(&mail).as_deref(), mail.body_text(0).as_deref());
        assert_eq!(joined_html(&mail).as_deref(), mail.body_html(0).as_deref());
        assert!(!has_html_body(&mail));
    }
}
