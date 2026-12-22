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
use base64::Engine;
use chrono::DateTime;

use super::blocks;
use super::text::{line, without_hidden};
use crate::smtp::reply_thread::BRIDGE_MESSAGE_ID_DOMAIN;

const SUBJECT_PLAIN_LIMIT: usize = 60;
const ENCODED_WORD_BYTES: usize = 42;
const PARAMETER_BYTES: usize = 54;
const BASE64_LINE: usize = 76;
const LONGEST_LOCAL_PART: usize = 64;
const LONGEST_ADDRESS: usize = 254;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Letter {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: String,
    pub answers: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    pub name: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

pub fn address(written: &str) -> Result<String, String> {
    read_address(written).ok_or_else(|| {
        format!(
            "\"{}\" isn't an email address. Write each one like name@example.com.",
            line(written, 80)
        )
    })
}

fn read_address(written: &str) -> Option<String> {
    let written = written.trim();
    if written.chars().any(char::is_control) {
        return None;
    }
    let bare = match written.strip_suffix('>') {
        Some(rest) => {
            let (name, bare) = rest.rsplit_once('<')?;
            if name.contains(['<', '>', '@']) {
                return None;
            }
            bare.trim()
        }
        None => written,
    };
    let (local, _) = bare.rsplit_once('@')?;
    let is_plain = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
    };
    if local.len() > LONGEST_LOCAL_PART || !local.split('.').all(is_plain) {
        return None;
    }
    blocks::sender_value(bare).filter(|address| address.len() <= LONGEST_ADDRESS)
}

impl Letter {
    pub fn recipients(&self) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        for address in self.to.iter().chain(&self.cc).chain(&self.bcc) {
            if !all.contains(address) {
                all.push(address.clone());
            }
        }
        all
    }

    pub fn to_send(&self, seed: &str, now: i64, files: &[Attached]) -> Vec<u8> {
        self.message(seed, now, files, false)
    }

    pub fn to_draft(&self, seed: &str, now: i64) -> Vec<u8> {
        self.message(seed, now, &[], true)
    }

    fn message(&self, seed: &str, now: i64, files: &[Attached], with_bcc: bool) -> Vec<u8> {
        let domain = self.from.rsplit('@').next().unwrap_or_default();
        let date = DateTime::from_timestamp(now, 0).unwrap_or_default();
        let mut mail = format!("From: {}\r\n", self.from);
        add_people(&mut mail, "To", &self.to);
        add_people(&mut mail, "Cc", &self.cc);
        if with_bcc {
            add_people(&mut mail, "Bcc", &self.bcc);
        }
        mail.push_str(&format!("Subject: {}\r\n", subject_header(&self.subject)));
        mail.push_str(&format!("Date: {}\r\n", date.to_rfc2822()));
        mail.push_str(&format!("Message-ID: <{seed}@{domain}>\r\n"));
        if let Some(id) = self.answers.as_deref().filter(|id| is_message_id(id)) {
            let parent = format!("<{id}@{BRIDGE_MESSAGE_ID_DOMAIN}>");
            mail.push_str(&format!("In-Reply-To: {parent}\r\nReferences: {parent}\r\n"));
        }
        mail.push_str("MIME-Version: 1.0\r\n");
        let body = body_text(&self.body);
        let (kind, body) = match with_bcc {
            true => ("html", as_html(&body)),
            false => ("plain", body),
        };
        let text = format!(
            "Content-Type: text/{kind}; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}",
            base64_lines(body.as_bytes())
        );
        if files.is_empty() {
            mail.push_str(&text);
            return mail.into_bytes();
        }
        let boundary = format!("=_{seed}");
        mail.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{text}"
        ));
        for file in files {
            mail.push_str(&format!(
                "--{boundary}\r\n\
                 Content-Type: {}\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 Content-Disposition: attachment{}\r\n\r\n{}",
                sent_type(file),
                file_name(&file.name),
                base64_lines(&file.data)
            ));
        }
        mail.push_str(&format!("--{boundary}--\r\n"));
        mail.into_bytes()
    }
}

fn add_people(mail: &mut String, header: &str, people: &[String]) {
    if !people.is_empty() {
        mail.push_str(&format!("{header}: {}\r\n", people.join(",\r\n ")));
    }
}

fn is_message_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn subject_text(subject: &str) -> String {
    let visible: String = without_hidden(subject)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    visible.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn body_text(body: &str) -> String {
    let lines = without_hidden(body)
        .replace("\r\n", "\n")
        .replace(['\r', '\u{2028}', '\u{2029}'], "\n");
    let mut text = String::with_capacity(lines.len());
    for c in lines.chars() {
        match c {
            '\n' => text.push_str("\r\n"),
            '\t' => text.push(c),
            c if c.is_control() => {}
            c => text.push(c),
        }
    }
    text
}

fn as_html(text: &str) -> String {
    let safe = text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace("\r\n", "<br>");
    format!("<div style=\"white-space: pre-wrap\">{safe}</div>")
}

fn subject_header(subject: &str) -> String {
    let subject = subject_text(subject);
    if subject.is_ascii() && subject.len() <= SUBJECT_PLAIN_LIMIT && !subject.contains("=?") {
        return subject;
    }
    let words: Vec<String> = pieces(&subject, ENCODED_WORD_BYTES, char::len_utf8)
        .into_iter()
        .map(|piece| {
            let encoded = base64::engine::general_purpose::STANDARD.encode(piece);
            format!("=?utf-8?B?{encoded}?=")
        })
        .collect();
    words.join("\r\n ")
}

fn pieces(text: &str, most: usize, size: impl Fn(char) -> usize) -> Vec<String> {
    let mut pieces = Vec::new();
    let (mut piece, mut used) = (String::new(), 0);
    for c in text.chars() {
        if used + size(c) > most {
            pieces.push(std::mem::take(&mut piece));
            used = 0;
        }
        used += size(c);
        piece.push(c);
    }
    pieces.push(piece);
    pieces
}

fn base64_lines(data: &[u8]) -> String {
    let mut lines = String::new();
    for chunk in data.chunks(BASE64_LINE / 4 * 3) {
        base64::engine::general_purpose::STANDARD.encode_string(chunk, &mut lines);
        lines.push_str("\r\n");
    }
    lines
}

fn sent_type(file: &Attached) -> String {
    let written = content_type(&file.content_type);
    match written.starts_with("text/") && std::str::from_utf8(&file.data).is_err() {
        true => "application/octet-stream".to_string(),
        false => written,
    }
}

fn content_type(written: &str) -> String {
    let is_token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    let written = written.trim().to_ascii_lowercase();
    if let Some(method) = written.strip_prefix("text/calendar; method=") {
        if matches!(method, "request" | "cancel" | "reply") {
            return format!("text/calendar; method={}", method.to_ascii_uppercase());
        }
    }
    match written.split_once('/') {
        Some((kind, rest))
            if is_token(kind) && is_token(rest) && !matches!(kind, "multipart" | "message") =>
        {
            written
        }
        _ => "application/octet-stream".to_string(),
    }
}

fn file_name(name: &str) -> String {
    let is_safe = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    let size = |c: char| {
        if c.is_ascii() && is_safe(c as u8) {
            1
        } else {
            c.len_utf8() * 3
        }
    };
    let mut header = String::new();
    for (number, piece) in pieces(&subject_text(name), PARAMETER_BYTES, size)
        .into_iter()
        .enumerate()
    {
        let charset = if number == 0 { "UTF-8''" } else { "" };
        header.push_str(&format!(";\r\n filename*{number}*={charset}"));
        for b in piece.bytes() {
            if is_safe(b) {
                header.push(char::from(b));
            } else {
                header.push_str(&format!("%{b:02X}"));
            }
        }
    }
    header
}
