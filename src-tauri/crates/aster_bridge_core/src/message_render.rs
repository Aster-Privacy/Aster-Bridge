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
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::db::{
    CachedAttachment, CachedMessage, ATTACHMENTS_FAILED, ATTACHMENTS_ON_DEMAND, ATTACHMENTS_PENDING,
};
use crate::imap::server::date_header_rfc2822;

const BASE64_LINE: usize = 76;
const LEGACY_NOTE_PREFIX: &str = "[This message has ";

#[derive(Debug, Clone, PartialEq)]
pub struct RenderedPart {
    pub section: String,
    pub header_start: usize,
    pub header_end: usize,
    pub body_start: usize,
    pub body_end: usize,
}

#[derive(Debug, Clone)]
pub struct Rendered {
    pub text: String,
    pub size: usize,
    pub header_end: usize,
    pub parts: Vec<RenderedPart>,
    pub bodystructure: String,
    pub missing_from: Option<usize>,
}

impl Rendered {
    pub fn header(&self) -> &str {
        &self.text[..self.header_end]
    }

    pub fn body(&self) -> &str {
        &self.text[self.header_end..]
    }

    pub fn part(&self, section: &str) -> Option<&RenderedPart> {
        self.parts.iter().find(|p| p.section == section)
    }

    pub fn part_body(&self, section: &str) -> Option<&str> {
        self.part(section)
            .and_then(|p| self.text.get(p.body_start..p.body_end))
    }

    pub fn part_header(&self, section: &str) -> Option<&str> {
        self.part(section)
            .and_then(|p| self.text.get(p.header_start..p.header_end))
    }

    pub fn is_complete(&self) -> bool {
        self.missing_from.is_none()
    }

    pub fn has_bytes(&self, end: usize) -> bool {
        self.missing_from.is_none_or(|gap| end <= gap)
    }

    pub fn has_part_body(&self, section: &str) -> bool {
        self.part(section).is_none_or(|p| self.has_bytes(p.body_end))
    }

    pub fn has_part_header(&self, section: &str) -> bool {
        self.part(section).is_none_or(|p| self.has_bytes(p.header_end))
    }
}

struct Out {
    buf: String,
    len: usize,
    materialize: bool,
    attachment_data: bool,
    on_demand: bool,
    gap: Option<usize>,
}

impl Out {
    fn push(&mut self, s: &str) {
        if self.materialize && self.gap.is_none() {
            self.buf.push_str(s);
        }
        self.len += s.len();
    }

    fn push_base64(&mut self, data: &[u8], size_hint: usize) {
        if self.materialize && (!self.attachment_data || (self.on_demand && data.is_empty())) {
            self.gap.get_or_insert(self.len);
            self.len += base64_encoded_len(size_hint);
        } else if self.materialize && self.gap.is_none() {
            let encoded = STANDARD.encode(data);
            let bytes = encoded.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let end = (i + BASE64_LINE).min(bytes.len());
                self.buf.push_str(&encoded[i..end]);
                self.buf.push_str("\r\n");
                self.len += end - i + 2;
                i = end;
            }
        } else {
            self.len += base64_encoded_len(size_hint);
        }
    }
}

pub fn base64_encoded_len(raw_len: usize) -> usize {
    if raw_len == 0 {
        return 0;
    }
    let b64 = raw_len.div_ceil(3) * 4;
    b64 + b64.div_ceil(BASE64_LINE) * 2
}

pub fn crlf_normalized_len(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut len = bytes.len();
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'\n' if i == 0 || bytes[i - 1] != b'\r' => len += 1,
            b'\r' if bytes.get(i + 1) != Some(&b'\n') => len += 1,
            _ => {}
        }
    }
    len
}

pub fn to_crlf(s: &str) -> std::borrow::Cow<'_, str> {
    if crlf_normalized_len(s) == s.len() {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(crlf_normalized_len(s));
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            _ => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

fn sanitize_header(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

fn quote(s: &str) -> String {
    let cleaned = sanitize_header(s);
    format!("\"{}\"", cleaned.replace('\\', "\\\\").replace('"', "\\\""))
}

fn safe_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '"' => '\'',
            '\\' => '_',
            _ => c,
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "attachment".to_string()
    } else {
        trimmed.chars().take(200).collect()
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn header_name_params(name: &str) -> (String, String) {
    let safe = safe_filename(name);
    if safe.is_ascii() {
        (
            format!("name=\"{}\"", safe),
            format!("filename=\"{}\"", safe),
        )
    } else {
        let word = format!("=?UTF-8?B?{}?=", STANDARD.encode(safe.as_bytes()));
        (
            format!("name=\"{}\"", word),
            format!(
                "filename=\"{}\"; filename*=UTF-8''{}",
                word,
                percent_encode(&safe)
            ),
        )
    }
}

const MAX_CONTENT_ID_BYTES: usize = 1_000;

pub(crate) fn clean_content_id(cid: &str) -> String {
    sanitize_header(cid)
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

pub(crate) fn has_inline_candidate(attachments: &[CachedAttachment]) -> bool {
    attachments.iter().any(|a| a.is_inline && a.content_id.is_some())
}

const LINK_ATTRIBUTES: [&str; 7] =
    ["src", "srcset", "href", "xlink:href", "background", "poster", "data"];
const MAX_CONTENT_LINK_BYTES: usize = 3072;

fn ends_with_link_attribute(text: &str) -> bool {
    let text = text.trim_end_matches(|c: char| c.is_ascii_whitespace());
    LINK_ATTRIBUTES.iter().any(|name| {
        text.strip_suffix(name).is_some_and(|before| {
            before.is_empty() || before.ends_with(|c: char| c.is_ascii_whitespace())
        })
    })
}

fn content_link_value(text: &str, limit: usize) -> Option<&str> {
    let end = text
        .bytes()
        .take(limit + 1)
        .position(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b')' | b'<' | b'>'));
    match end {
        Some(end) => Some(&text[..end]),
        None if text.len() <= limit => Some(text),
        None => None,
    }
}

pub(crate) fn inline_parts(
    attachments: &[CachedAttachment],
    is_html: bool,
    body: Option<&str>,
) -> HashSet<i64> {
    let mut inline = HashSet::new();
    if !is_html || !has_inline_candidate(attachments) {
        return inline;
    }
    let mut candidates = HashMap::new();
    for part in attachments.iter().filter(|a| a.is_inline) {
        let Some(id) = part.content_id.as_deref().map(clean_content_id).filter(|s| !s.is_empty()) else {
            continue;
        };
        if body.is_none() {
            inline.insert(part.seq);
        } else {
            candidates.entry(id.to_ascii_lowercase()).or_insert(part.seq);
        }
    }
    if candidates.is_empty() {
        return inline;
    }
    inline.extend(shown_in(body.unwrap_or_default(), candidates));
    inline
}

pub(crate) fn shown_pictures(files: &[CachedAttachment], body: &str) -> HashSet<i64> {
    let mut pictures = HashMap::new();
    for file in files.iter().filter(|file| file.is_inline && is_picture(&file.content_type)) {
        let id = clean_content_id(file.content_id.as_deref().unwrap_or_default());
        pictures.entry(id.to_ascii_lowercase()).or_insert(file.seq);
    }
    shown_in(body, pictures)
}

pub(crate) fn shows_every_picture(body: &str, content_ids: &[String]) -> bool {
    let mut pictures = HashMap::new();
    for (seq, id) in (0..).zip(content_ids) {
        pictures.entry(clean_content_id(id).to_ascii_lowercase()).or_insert(seq);
    }
    shown_in(body, pictures).len() == content_ids.len()
}

fn is_picture(content_type: &str) -> bool {
    content_type.get(..6).is_some_and(|start| start.eq_ignore_ascii_case("image/"))
}

fn shown_in(html: &str, mut candidates: HashMap<String, i64>) -> HashSet<i64> {
    let mut inline = HashSet::new();
    candidates.retain(|id, _| (1..=MAX_CONTENT_ID_BYTES).contains(&id.len()));
    let Some(longest) = candidates.keys().map(String::len).max() else {
        return inline;
    };
    let value_limit = longest.saturating_mul(3).min(MAX_CONTENT_LINK_BYTES);
    let html = html.to_ascii_lowercase();
    let mut rest = html.as_str();
    while !rest.is_empty() {
        let (visible, tail) = rest.split_once("<!--").unwrap_or((rest, ""));
        for (at, _) in visible.match_indices("cid:") {
            let before = visible[..at].trim_end().trim_end_matches(['\'', '"']).trim_end();
            if !before.ends_with("url(") {
                let Some(attr) = before.strip_suffix('=') else { continue };
                if !ends_with_link_attribute(attr) {
                    continue;
                }
            }
            let Some(value) = content_link_value(&visible[at + 4..], value_limit) else {
                continue;
            };
            let Ok(id) = percent_encoding::percent_decode_str(value).decode_utf8() else {
                continue;
            };
            if let Some(seq) = candidates.remove(&id.to_ascii_lowercase()) {
                inline.insert(seq);
                if candidates.is_empty() {
                    return inline;
                }
            }
        }
        rest = tail.split_once("-->").map_or("", |(_, remaining)| remaining);
    }
    inline
}

fn split_content_type(ct: &str) -> (String, String) {
    let cleaned = sanitize_header(ct);
    let main = cleaned.split(';').next().unwrap_or("").trim();
    match main.split_once('/') {
        Some((t, s)) if !t.is_empty() && !s.is_empty() => {
            (t.to_ascii_uppercase(), s.to_ascii_uppercase())
        }
        _ => ("APPLICATION".to_string(), "OCTET-STREAM".to_string()),
    }
}

fn clean_content_type(ct: &str) -> String {
    let cleaned = sanitize_header(ct);
    let main = cleaned.split(';').next().unwrap_or("").trim();
    if main.contains('/') {
        main.to_ascii_lowercase()
    } else {
        "application/octet-stream".to_string()
    }
}

fn boundary_for(aster_id: &str, level: u8, attempt: u8) -> String {
    let mut h = Sha256::new();
    h.update(aster_id.as_bytes());
    if attempt > 0 {
        h.update([0, attempt]);
    }
    let hex: String = h.finalize()[..8].iter().map(|b| format!("{:02x}", b)).collect();
    format!("=_aster_{}_{}", hex, level)
}

fn pick_boundaries(aster_id: &str, text: &TextPart<'_>) -> (String, String) {
    let pair = |attempt| (boundary_for(aster_id, 0, attempt), boundary_for(aster_id, 1, attempt));
    (0..u8::MAX)
        .map(pair)
        .find(|(outer, inner)| !text.contains(outer) && !text.contains(inner))
        .unwrap_or_else(|| pair(u8::MAX))
}

fn escape_html_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn format_bytes(bytes: i64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn described_attachments(meta: &serde_json::Value) -> (usize, Vec<String>) {
    let entries = meta
        .get("attachments")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let count = meta
        .get("attachment_count")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(entries.len())
        .max(entries.len());
    let described = entries
        .iter()
        .map(|e| {
            let name = e
                .get("name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Attachment");
            let ty = e
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("application/octet-stream");
            match e.get("size").and_then(|v| v.as_i64()) {
                Some(size) => format!("{} ({}, {})", name, ty, format_bytes(size)),
                None => format!("{} ({})", name, ty),
            }
        })
        .collect();
    (count, described)
}

pub fn attachment_status_note(msg: &CachedMessage) -> Option<String> {
    if msg.attachments_state != ATTACHMENTS_PENDING && msg.attachments_state != ATTACHMENTS_FAILED {
        return None;
    }
    if msg
        .body_text
        .as_deref()
        .map(|b| b.contains(LEGACY_NOTE_PREFIX))
        .unwrap_or(false)
    {
        return None;
    }
    let meta: serde_json::Value = msg
        .raw_headers
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);
    let (count, described) = described_attachments(&meta);
    if count == 0 {
        return None;
    }
    let noun = if count == 1 {
        "attachment"
    } else {
        "attachments"
    };
    let list = if described.len() == count {
        format!(": {}", described.join(", "))
    } else {
        String::new()
    };
    let pronoun = if count == 1 { "It" } else { "They" };
    Some(if msg.attachments_state == ATTACHMENTS_PENDING {
        format!(
            "[Aster Bridge is still downloading {} {}{}. {} appears in this message after the download finishes.]",
            count,
            noun,
            list,
            pronoun
        )
        .replace("They appears", "They appear")
    } else {
        format!(
            "[Aster Bridge could not download {} {}{}. To get {}, open the message in the Aster web or mobile app.]",
            count,
            noun,
            list,
            if count == 1 { "it" } else { "them" }
        )
    })
}

pub const SENDER_UNVERIFIED_NOTE: &str = "[Aster Bridge could not confirm that this message comes from the sender shown. Before you act on it, check with the sender another way.]";

pub fn sender_unverified(meta: &serde_json::Value) -> bool {
    meta.get("sender_unverified").and_then(|v| v.as_bool()).unwrap_or(false)
}

pub const ATTACHMENTS_UNVERIFIED_NOTE: &str = "[Aster Bridge could not confirm that the attachments on this message come from the sender shown. Before you open them, check with the sender another way.]";
pub const ATTACHMENTS_UNVERIFIED_FLAG: &str = "attachments_unverified";

pub fn attachments_unverified(meta: &serde_json::Value) -> bool {
    meta.get(ATTACHMENTS_UNVERIFIED_FLAG)
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn has_listed_attachments(meta: &serde_json::Value) -> bool {
    described_attachments(meta).0 > 0
}

pub const NOT_END_TO_END_ENCRYPTED_NOTE: &str = "[Aster stored this message without end-to-end encryption, so Aster Bridge could not confirm that its content is unchanged. Before you act on it, check with the sender another way.]";
pub const NOT_END_TO_END_ENCRYPTED_FLAG: &str = "not_end_to_end_encrypted";

pub fn not_end_to_end_encrypted(meta: &serde_json::Value) -> bool {
    meta.get(NOT_END_TO_END_ENCRYPTED_FLAG)
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn trust_notice(meta: &serde_json::Value) -> String {
    let mut notice = String::new();
    for note in [
        sender_unverified(meta).then_some(SENDER_UNVERIFIED_NOTE),
        not_end_to_end_encrypted(meta).then_some(NOT_END_TO_END_ENCRYPTED_NOTE),
        attachments_unverified(meta).then_some(ATTACHMENTS_UNVERIFIED_NOTE),
    ].into_iter().flatten() {
        notice.push_str(note);
        notice.push_str("\r\n\r\n");
    }
    notice
}

pub fn strip_legacy_note(body: &str) -> Option<String> {
    let pos = body.rfind(LEGACY_NOTE_PREFIX)?;
    let mut cut = pos;
    let head = &body[..pos];
    if let Some(p) = head.trim_end().strip_suffix("<p>").map(|h| h.len()) {
        cut = p;
    }
    let mut trimmed = body[..cut].to_string();
    while trimmed.ends_with('\n') || trimmed.ends_with('\r') {
        trimmed.pop();
    }
    Some(trimmed)
}

pub(crate) fn has_html_marks(body: &str) -> bool {
    body.contains("</")
        || body.contains("<html")
        || body.contains("<body")
        || body.contains("<div")
        || body.contains("<p ")
        || body.contains("<!DOCTYPE")
}

pub(crate) fn detect_html(meta: &serde_json::Value, body: &str) -> bool {
    meta.get("is_html")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| has_html_marks(body))
}

pub const PLAIN_TEXT_META_KEY: &str = "plain_text";
pub const NO_TEXT_LINE: &str = "[This message has no text to show.]";
const MAX_PLAIN_TEXT_BYTES: usize = 512 * 1024;

pub(crate) fn is_usable_plain_text(text: &str) -> bool {
    text.len() <= MAX_PLAIN_TEXT_BYTES
        && !has_html_marks(text)
        && !text.trim_start().starts_with('<')
        && !crate::crypto::pgp_mime::contains_armored_message(text)
        && text.chars().any(|c| c.is_alphanumeric())
}

fn own_plain_text(meta: &serde_json::Value) -> Option<&str> {
    meta.get(PLAIN_TEXT_META_KEY)
        .and_then(|v| v.as_str())
        .filter(|text| is_usable_plain_text(text))
}

fn resembles_notice(line: &str) -> bool {
    let mut marks = line.chars().skip_while(|c| *c != '[' && !c.is_alphanumeric());
    marks.next() == Some('[')
        && marks
            .filter(|c| c.is_alphanumeric())
            .take(5)
            .flat_map(char::to_lowercase)
            .eq("aster".chars())
}

fn below_notice(text: &str) -> String {
    let clean: String = to_crlf(&text.replace(['\u{2028}', '\u{2029}'], "\n"))
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\r' | '\n' | '\t'))
        .filter(|c| !crate::html_text::is_direction_control(*c))
        .collect();
    let mut out = String::with_capacity(clean.len());
    for line in clean.split_inclusive('\n') {
        if resembles_notice(line) {
            out.push_str("> ");
        }
        out.push_str(line);
    }
    if out.trim().is_empty() {
        return NO_TEXT_LINE.to_string();
    }
    out
}

fn readable_html(body: &str) -> String {
    if body.contains('<') {
        below_notice(&crate::html_text::from_html(body))
    } else {
        below_notice(&crate::html_text::decode(body))
    }
}

pub struct ShownBody<'a> {
    pub notice: String,
    pub is_html: bool,
    pub text: Option<Cow<'a, str>>,
}

impl ShownBody<'_> {
    pub fn with_notice(&self) -> String {
        format!("{}{}", self.notice, self.text.as_deref().unwrap_or_default())
    }
}

pub fn shown_body<'a>(meta: &serde_json::Value, body: Option<&'a str>) -> ShownBody<'a> {
    let notice = trust_notice(meta);
    let is_html = detect_html(meta, body.unwrap_or_default());
    if notice.is_empty() || !is_html {
        return ShownBody { notice, is_html, text: body.map(Cow::Borrowed) };
    }
    let text = match own_plain_text(meta) {
        Some(text) => Some(below_notice(text)),
        None => body.map(readable_html),
    };
    ShownBody { notice, is_html: false, text: text.map(Cow::Owned) }
}

pub fn searchable_text<'a>(shown: &'a ShownBody<'_>) -> Cow<'a, str> {
    match shown.text.as_deref() {
        Some(text) if shown.is_html => Cow::Owned(crate::html_text::from_html(text)),
        Some(text) => Cow::Borrowed(text),
        None => Cow::Borrowed(""),
    }
}

pub fn size_needs_body(msg: &CachedMessage) -> bool {
    let Some(meta) = msg
        .raw_headers
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    else {
        return false;
    };
    let kept_as_text = meta.get("is_html").and_then(|v| v.as_bool()) == Some(false);
    !kept_as_text && !trust_notice(&meta).is_empty() && own_plain_text(&meta).is_none()
}

pub fn shown_text_len(msg: &CachedMessage) -> usize {
    let meta = msg
        .raw_headers
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);
    shown_body(&meta, msg.body_text.as_deref())
        .text
        .map_or(0, |text| crlf_normalized_len(&text))
}

fn note_suffix(note: Option<&str>, is_html: bool) -> String {
    match note {
        Some(n) if is_html => format!("\r\n<p>{}</p>", escape_html_text(n)),
        Some(n) => format!("\r\n\r\n{}", n),
        None => String::new(),
    }
}

fn message_id_header(meta: &serde_json::Value, aster_id: &str) -> String {
    let real = meta
        .get("message_id")
        .and_then(|v| v.as_str())
        .map(sanitize_header)
        .filter(|s| !s.is_empty());
    match real {
        Some(mid) if mid.starts_with('<') => format!("Message-ID: {}\r\n", mid),
        Some(mid) => format!("Message-ID: <{}>\r\n", mid),
        None => format!(
            "Message-ID: <{}@aster-bridge>\r\n",
            sanitize_header(aster_id)
        ),
    }
}

fn reference_header(meta: &serde_json::Value, key: &str, label: &str) -> String {
    match meta
        .get(key)
        .and_then(|v| v.as_str())
        .map(sanitize_header)
        .filter(|s| !s.is_empty())
    {
        Some(value) => format!("{}: {}\r\n", label, value),
        None => String::new(),
    }
}

fn top_headers(msg: &CachedMessage, meta: &serde_json::Value) -> String {
    let mut out = String::new();
    let date = sanitize_header(&date_header_rfc2822(msg.date.as_deref().unwrap_or("")));
    let from = sanitize_header(msg.sender.as_deref().unwrap_or("unknown@astermail.org"));
    let to = sanitize_header(msg.recipients.as_deref().unwrap_or(""));
    let subject = sanitize_header(msg.subject.as_deref().unwrap_or(""));
    let cc = crate::address::meta_address_text(meta, "cc").map(|s| sanitize_header(&s));
    let bcc = crate::address::meta_address_text(meta, "bcc").map(|s| sanitize_header(&s));
    let reply_to = crate::address::meta_address_text(meta, "reply_to").map(|s| sanitize_header(&s));
    out.push_str(&format!("Date: {}\r\n", date));
    out.push_str(&format!("From: {}\r\n", from));
    if !to.is_empty() {
        out.push_str(&format!("To: {}\r\n", to));
    }
    if let Some(cc) = cc {
        out.push_str(&format!("Cc: {}\r\n", cc));
    }
    if let Some(bcc) = bcc {
        out.push_str(&format!("Bcc: {}\r\n", bcc));
    }
    if let Some(reply_to) = reply_to {
        out.push_str(&format!("Reply-To: {}\r\n", reply_to));
    }
    out.push_str(&format!("Subject: {}\r\n", subject));
    out.push_str(&message_id_header(meta, &msg.aster_id));
    out.push_str(&reference_header(meta, "in_reply_to", "In-Reply-To"));
    out.push_str(&reference_header(meta, "references", "References"));
    out.push_str("MIME-Version: 1.0\r\n");
    out
}

fn text_content_type(is_html: bool) -> &'static str {
    if is_html {
        "Content-Type: text/html; charset=utf-8\r\n"
    } else {
        "Content-Type: text/plain; charset=utf-8\r\n"
    }
}

struct TextPart<'a> {
    body: Option<&'a str>,
    body_len_hint: usize,
    prefix: &'a str,
    suffix: String,
    is_html: bool,
}

impl<'a> TextPart<'a> {
    fn write(&self, out: &mut Out) {
        out.push(self.prefix);
        match self.body {
            Some(b) if out.materialize => out.push(&to_crlf(b)),
            Some(b) => out.len += crlf_normalized_len(b),
            None => out.len += self.body_len_hint,
        }
        out.push(&self.suffix);
    }

    fn contains(&self, needle: &str) -> bool {
        self.prefix.contains(needle) || self.body.is_some_and(|b| b.contains(needle)) || self.suffix.contains(needle)
    }

    fn structure(&self, text: &str) -> String {
        let lines = text.chars().filter(|c| *c == '\n').count();
        format!(
            "(\"TEXT\" \"{}\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {})",
            if self.is_html { "HTML" } else { "PLAIN" },
            text.len(),
            lines
        )
    }
}

fn attachment_headers(a: &CachedAttachment, inline: bool) -> String {
    let (name_param, filename_params) = header_name_params(&a.name);
    let ct = clean_content_type(&a.content_type);
    let size = if a.data.is_empty() {
        a.size
    } else {
        a.data.len() as i64
    };
    let mut h = String::new();
    h.push_str(&format!("Content-Type: {}; {}\r\n", ct, name_param));
    h.push_str("Content-Transfer-Encoding: base64\r\n");
    h.push_str(&format!(
        "Content-Disposition: {}; {}; size={}\r\n",
        if inline { "inline" } else { "attachment" },
        filename_params,
        size.max(0)
    ));
    if let Some(cid) = a.content_id.as_deref() {
        let cleaned = clean_content_id(cid);
        if !cleaned.is_empty() {
            h.push_str(&format!("Content-ID: <{}>\r\n", cleaned));
        }
    }
    h.push_str("\r\n");
    h
}

fn attachment_structure(a: &CachedAttachment, inline: bool, encoded_size: usize) -> String {
    let (ty, sub) = split_content_type(&a.content_type);
    let name = safe_filename(&a.name);
    let cid = a
        .content_id
        .as_deref()
        .map(clean_content_id)
        .filter(|c| !c.is_empty())
        .map(|c| quote(&format!("<{}>", c)))
        .unwrap_or_else(|| "NIL".to_string());
    format!(
        "({} {} (\"NAME\" {}) {} NIL \"BASE64\" {} NIL ({} (\"FILENAME\" {})) NIL)",
        quote(&ty),
        quote(&sub),
        quote(&name),
        cid,
        encoded_size,
        if inline {
            "\"INLINE\""
        } else {
            "\"ATTACHMENT\""
        },
        quote(&name)
    )
}

fn attachment_raw_size(a: &CachedAttachment) -> usize {
    if a.data.is_empty() {
        a.size.max(0) as usize
    } else {
        a.data.len()
    }
}

struct Ctx<'a> {
    out: Out,
    parts: Vec<RenderedPart>,
    text: &'a TextPart<'a>,
}

impl<'a> Ctx<'a> {
    fn write_text_part(&mut self, section: &str, header: &str) -> String {
        let header_start = self.out.len;
        self.out.push(header);
        let header_end = self.out.len;
        self.text.write(&mut self.out);
        let body_end = self.out.len;
        self.parts.push(RenderedPart {
            section: section.to_string(),
            header_start,
            header_end,
            body_start: header_end,
            body_end,
        });
        if self.out.materialize {
            self.text.structure(&self.out.buf[header_end..body_end])
        } else {
            String::new()
        }
    }

    fn write_attachment(&mut self, section: &str, a: &CachedAttachment, inline: bool) -> String {
        let header_start = self.out.len;
        self.out.push(&attachment_headers(a, inline));
        let header_end = self.out.len;
        self.out.push_base64(&a.data, attachment_raw_size(a));
        let body_end = self.out.len;
        self.parts.push(RenderedPart {
            section: section.to_string(),
            header_start,
            header_end,
            body_start: header_end,
            body_end,
        });
        attachment_structure(a, inline, body_end - header_end)
    }

    fn write_multipart(
        &mut self,
        section: &str,
        subtype: &str,
        boundary: &str,
        header: &str,
        children: &[Child<'_>],
    ) -> String {
        let header_start = self.out.len;
        self.out.push(header);
        let header_end = self.out.len;
        let mut structures = Vec::new();
        for (idx, child) in children.iter().enumerate() {
            let child_section = if section.is_empty() {
                format!("{}", idx + 1)
            } else {
                format!("{}.{}", section, idx + 1)
            };
            self.out.push(&format!("--{}\r\n", boundary));
            structures.push(match child {
                Child::Text(h) => self.write_text_part(&child_section, h),
                Child::Attachment(a, inline) => self.write_attachment(&child_section, a, *inline),
                Child::Related(inner_boundary, inner_children) => {
                    let inner_header = format!(
                        "Content-Type: multipart/related; boundary=\"{}\"\r\n\r\n",
                        inner_boundary
                    );
                    self.write_multipart(
                        &child_section,
                        "RELATED",
                        inner_boundary,
                        &inner_header,
                        inner_children,
                    )
                }
            });
            self.out.push("\r\n");
        }
        self.out.push(&format!("--{}--\r\n", boundary));
        let body_end = self.out.len;
        if !section.is_empty() {
            self.parts.push(RenderedPart {
                section: section.to_string(),
                header_start,
                header_end,
                body_start: header_end,
                body_end,
            });
        }
        format!(
            "({} \"{}\" (\"BOUNDARY\" \"{}\") NIL NIL)",
            structures.join(""),
            subtype,
            boundary
        )
    }
}

enum Child<'a> {
    Text(String),
    Attachment(&'a CachedAttachment, bool),
    Related(String, Vec<Child<'a>>),
}

pub fn render(
    msg: &CachedMessage,
    attachments: &[CachedAttachment],
    materialize: bool,
) -> Rendered {
    render_with(msg, attachments, materialize, true)
}

pub fn render_layout(msg: &CachedMessage, attachments: &[CachedAttachment]) -> Rendered {
    render_with(msg, attachments, true, false)
}

fn render_with(
    msg: &CachedMessage,
    attachments: &[CachedAttachment],
    materialize: bool,
    attachment_data: bool,
) -> Rendered {
    let meta: serde_json::Value = msg
        .raw_headers
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);
    let shown = shown_body(&meta, msg.body_text.as_deref());
    let body_present = shown.text.as_deref();
    let is_html = shown.is_html;
    let note = attachment_status_note(msg);
    let text = TextPart {
        body: if materialize {
            Some(body_present.unwrap_or(""))
        } else {
            body_present
        },
        body_len_hint: msg.size.max(0) as usize,
        prefix: &shown.notice,
        suffix: note_suffix(note.as_deref(), is_html),
        is_html,
    };

    let mut ctx = Ctx {
        out: Out {
            buf: String::new(),
            len: 0,
            materialize,
            attachment_data,
            on_demand: msg.attachments_state == ATTACHMENTS_ON_DEMAND,
            gap: None,
        },
        parts: Vec::new(),
        text: &text,
    };

    let mut top = top_headers(msg, &meta);
    if sender_unverified(&meta) {
        top.push_str("X-Aster-Sender-Verified: no\r\n");
    }

    if attachments.is_empty() {
        top.push_str(text_content_type(is_html));
        top.push_str("Content-Transfer-Encoding: 8bit\r\n");
        top.push_str("\r\n");
        let structure = ctx.write_text_part("1", &top);
        let header_end = top.len();
        return Rendered {
            text: ctx.out.buf,
            size: ctx.out.len,
            header_end,
            parts: ctx.parts,
            bodystructure: structure,
            missing_from: ctx.out.gap,
        };
    }

    let text_header = format!(
        "{}Content-Transfer-Encoding: 8bit\r\n\r\n",
        text_content_type(is_html)
    );
    let mut inline: Vec<&CachedAttachment> = Vec::new();
    let mut regular: Vec<&CachedAttachment> = Vec::new();
    let referenced = inline_parts(attachments, is_html, body_present);
    for a in attachments {
        if referenced.contains(&a.seq) {
            inline.push(a);
        } else {
            regular.push(a);
        }
    }

    let (outer_boundary, inner_boundary) = pick_boundaries(&msg.aster_id, &text);
    let (subtype, boundary, children): (&str, String, Vec<Child<'_>>) = if inline.is_empty() {
        let mut c = vec![Child::Text(text_header)];
        c.extend(regular.iter().map(|a| Child::Attachment(a, false)));
        ("MIXED", outer_boundary, c)
    } else if regular.is_empty() {
        let mut c = vec![Child::Text(text_header)];
        c.extend(inline.iter().map(|a| Child::Attachment(a, true)));
        ("RELATED", outer_boundary, c)
    } else {
        let mut related = vec![Child::Text(text_header)];
        related.extend(inline.iter().map(|a| Child::Attachment(a, true)));
        let mut c = vec![Child::Related(inner_boundary, related)];
        c.extend(regular.iter().map(|a| Child::Attachment(a, false)));
        ("MIXED", outer_boundary, c)
    };

    top.push_str(&format!(
        "Content-Type: multipart/{}; boundary=\"{}\"\r\n\r\n",
        subtype.to_ascii_lowercase(),
        boundary
    ));
    let header_end = top.len();
    let structure = ctx.write_multipart("", subtype, &boundary, &top, &children);
    Rendered {
        text: ctx.out.buf,
        size: ctx.out.len,
        header_end,
        parts: ctx.parts,
        bodystructure: structure,
        missing_from: ctx.out.gap,
    }
}

pub fn render_text(msg: &CachedMessage, attachments: &[CachedAttachment]) -> String {
    render(msg, attachments, true).text
}

pub fn rendered_size(msg: &CachedMessage, attachments: &[CachedAttachment]) -> usize {
    render(msg, attachments, false).size
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ATTACHMENTS_STORED;

    fn msg(body: Option<&str>, raw: Option<&str>, state: i64) -> CachedMessage {
        CachedMessage {
            aster_id: "msg-1".to_string(),
            folder: "inbox".to_string(),
            subject: Some("Hello".to_string()),
            sender: Some("Alice <alice@example.com>".to_string()),
            recipients: Some("bob@example.com".to_string()),
            date: Some("2026-09-01T10:00:00Z".to_string()),
            size: body.map(|b| crlf_normalized_len(b) as i64).unwrap_or(0),
            flags: 0,
            body_text: body.map(str::to_string),
            raw_headers: raw.map(str::to_string),
            imap_uid: 1,
            thread_id: None,
            attachments_state: state,
        }
    }

    #[test]
    fn notice_text_stays_readable_in_a_quoted_reply() {
        let source = msg(
            Some("<p>Hello <b>there</b> &amp; welcome</p><p>second line</p>"),
            Some(r#"{"is_html":true,"sender_unverified":true}"#),
            0,
        );
        let shown = render(&source, &[], true);
        let quoted: String = shown.body().lines().map(|line| format!("> {line}\r\n")).collect();
        let raw = format!(
            "From: bob@aster.test\r\nTo: alice@example.com\r\nSubject: Re: Hello\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nmy reply\r\n\r\n{quoted}"
        );
        let payload = crate::smtp::server::build_send_payload(
            raw.as_bytes(),
            Some("bob@aster.test"),
            &["alice@example.com".to_string()],
            "bob@aster.test",
            None,
            b"pass",
        )
        .unwrap();
        let html = payload["body_html"].as_str().expect("the reply has a body");
        assert!(!html.contains("&lt;p&gt;"), "{html}");
        assert!(!html.contains("&lt;b&gt;"), "{html}");
        for kept in ["my reply", "could not confirm that this message comes from the sender shown", "Hello there &amp; welcome", "second line"] {
            assert!(html.contains(kept), "{kept}: {html}");
        }
    }

    fn att(seq: i64, name: &str, ct: &str, data: &[u8]) -> CachedAttachment {
        CachedAttachment {
            seq,
            name: name.to_string(),
            content_type: ct.to_string(),
            content_id: None,
            is_inline: false,
            size: data.len() as i64,
            data: data.to_vec(),
        }
    }

    fn has_bare_line_break(text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes.iter().enumerate().any(|(i, b)| match b {
            b'\n' => i == 0 || bytes[i - 1] != b'\r',
            b'\r' => bytes.get(i + 1) != Some(&b'\n'),
            _ => false,
        })
    }

    #[test]
    fn rendered_bodies_use_crlf_line_endings_only() {
        let body = "first\nsecond\r\nthird\rfourth\n";
        for raw in [
            "{\"is_html\":false}",
            "{\"is_html\":true}",
            "{\"is_html\":false,\"sender_unverified\":true}",
            "{\"is_html\":true,\"sender_unverified\":true}",
        ] {
            let mut m = msg(Some(body), Some(raw), 0);
            m.size = crlf_normalized_len(body) as i64;
            let r = render(&m, &[], true);
            assert!(!has_bare_line_break(&r.text), "{}", raw);
            assert!(r.text.contains("first\r\nsecond\r\nthird\r\nfourth\r\n"), "{}", raw);
            assert_eq!(r.size, r.text.len());
            assert_eq!(render(&m, &[], false).size, r.text.len());
            let mut meta_only = m.clone();
            meta_only.body_text = None;
            assert_eq!(rendered_size(&meta_only, &[]), r.text.len(), "{}", raw);
        }
    }

    #[test]
    fn crlf_helpers_agree_and_leave_clean_text_alone() {
        for s in ["", "a", "a\r\nb", "\n", "\r", "\r\r\n\n", "a\nb\rc\r\nd", "caf\u{e9}\n\u{1f600}"] {
            let converted = to_crlf(s);
            assert_eq!(converted.len(), crlf_normalized_len(s), "{:?}", s);
            assert!(!has_bare_line_break(&converted), "{:?}", s);
            assert_eq!(to_crlf(&converted), converted, "{:?}", s);
        }
        assert!(matches!(to_crlf("a\r\nb"), std::borrow::Cow::Borrowed(_)));
        assert_eq!(to_crlf("a\nb\rc"), "a\r\nb\r\nc");
    }

    #[test]
    fn a_message_stored_without_encryption_shows_a_note_in_text_and_html() {
        let plain = msg(Some("hello"), Some("{\"is_html\":false,\"not_end_to_end_encrypted\":true}"), 0);
        let r = render(&plain, &[], true);
        assert!(r.body().starts_with(&format!("{}\r\n\r\nhello", NOT_END_TO_END_ENCRYPTED_NOTE)));
        assert_eq!(rendered_size(&plain, &[]), r.text.len());

        let html = msg(Some("<p>hi</p>"), Some("{\"is_html\":true,\"not_end_to_end_encrypted\":true}"), 0);
        let r = render(&html, &[], true);
        assert!(r.body().starts_with(NOT_END_TO_END_ENCRYPTED_NOTE));
        assert!(r.body().ends_with("\r\n\r\nhi"));

        let sealed = msg(Some("hello"), Some("{\"is_html\":false}"), 0);
        assert!(!render(&sealed, &[], true).text.contains("without end-to-end encryption"));
    }

    #[test]
    fn unverified_sender_shows_a_note_in_text_and_html() {
        let plain = msg(Some("hello"), Some("{\"is_html\":false,\"sender_unverified\":true}"), 0);
        let r = render(&plain, &[], true);
        assert!(r.body().starts_with(&format!("{}\r\n\r\nhello", SENDER_UNVERIFIED_NOTE)));
        assert_eq!(rendered_size(&plain, &[]), r.text.len());

        let html = msg(Some("<p>hi</p>"), Some("{\"is_html\":true,\"sender_unverified\":true}"), 0);
        let r = render(&html, &[], true);
        assert!(r.body().starts_with(SENDER_UNVERIFIED_NOTE));
        assert!(r.body().ends_with("\r\n\r\nhi"));

        let verified = msg(Some("hello"), Some("{\"is_html\":false}"), 0);
        assert!(!render(&verified, &[], true).text.contains("could not confirm"));
        let flagged_false = msg(Some("hello"), Some("{\"sender_unverified\":false}"), 0);
        assert!(!render(&flagged_false, &[], true).text.contains("could not confirm"));
    }

    #[test]
    fn body_notice_precedes_content_in_render_and_layout() {
        let m = msg(Some("<p>hello</p>"), Some(r#"{"is_html":true,"sender_unverified":true}"#), 0);
        let r = render(&m, &[], true);
        assert!(r.text.contains("\r\nX-Aster-Sender-Verified: no\r\n"));
        assert!(r.body().starts_with(SENDER_UNVERIFIED_NOTE));
        assert!(r.body().contains("hello"));
        assert!(r.bodystructure.starts_with("(\"TEXT\" \"PLAIN\""));
        assert_eq!(rendered_size(&m, &[]), r.text.len());
        assert_eq!(render_layout(&m, &[]).text, r.text);
    }

    #[test]
    fn unverified_attachments_show_a_note_in_text_and_html() {
        let plain = msg(Some("hello"), Some("{\"is_html\":false,\"attachments_unverified\":true}"), 0);
        let r = render(&plain, &[], true);
        assert!(r.body().starts_with(&format!("{}\r\n\r\nhello", ATTACHMENTS_UNVERIFIED_NOTE)));
        assert_eq!(rendered_size(&plain, &[]), r.text.len());

        let html = msg(Some("<p>hi</p>"), Some("{\"is_html\":true,\"attachments_unverified\":true}"), 0);
        let r = render(&html, &[], true);
        assert!(r.body().starts_with(ATTACHMENTS_UNVERIFIED_NOTE));
        assert!(r.body().ends_with("\r\n\r\nhi"));

        let verified = msg(Some("hello"), Some("{\"is_html\":false}"), 0);
        assert!(!render(&verified, &[], true).text.contains("the attachments on this message"));
        assert!(has_listed_attachments(&serde_json::json!({"attachment_count": 1})));
        assert!(has_listed_attachments(&serde_json::json!({"attachments": [{"seq": 0}]})));
        assert!(!has_listed_attachments(&serde_json::json!({"attachment_count": 0})));
    }

    #[test]
    fn threading_headers_come_from_the_cached_metadata() {
        let raw = "{\"is_html\":false,\"message_id\":\"<abc@example.com>\",\"in_reply_to\":\"<parent@example.com>\",\"references\":\"<root@example.com> <parent@example.com>\"}";
        let m = msg(Some("body"), Some(raw), 0);
        let r = render(&m, &[], true);
        assert!(r.text.contains("Message-ID: <abc@example.com>"));
        assert!(r.text.contains("In-Reply-To: <parent@example.com>"));
        assert!(r.text.contains("References: <root@example.com> <parent@example.com>"));
    }

    #[test]
    fn cc_and_reply_to_headers_come_from_the_cached_metadata() {
        let raw = "{\"is_html\":false,\"cc\":\"Carol <carol@example.com>, dan@example.com\",\"reply_to\":\"Team <team@example.com>\"}";
        let m = msg(Some("body"), Some(raw), 0);
        let r = render(&m, &[], true);
        assert!(r.text.contains("Cc: Carol <carol@example.com>, dan@example.com\r\n"));
        assert!(r.text.contains("Reply-To: Team <team@example.com>\r\n"));
    }

    #[test]
    fn reply_to_header_is_omitted_when_the_metadata_has_none() {
        let m = msg(Some("body"), Some("{\"is_html\":false}"), 0);
        let r = render(&m, &[], true);
        assert!(!r.text.contains("Reply-To:"));
        assert!(!r.text.contains("Cc:"));
    }

    #[test]
    fn threading_headers_are_omitted_when_the_metadata_has_none() {
        let m = msg(Some("body"), Some("{\"is_html\":false}"), 0);
        let r = render(&m, &[], true);
        assert!(!r.text.contains("In-Reply-To:"));
        assert!(!r.text.contains("References:"));
    }

    #[test]
    fn a_message_without_attachments_renders_single_part() {
        let m = msg(Some("plain body"), Some("{\"is_html\":false}"), 0);
        let r = render(&m, &[], true);
        assert!(r.text.starts_with("Date: "));
        assert!(r.text.contains("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nplain body"));
        assert!(r.text.ends_with("plain body"));
        assert_eq!(r.body(), "plain body");
        assert_eq!(r.part_body("1"), Some("plain body"));
        assert_eq!(r.size, r.text.len());
        assert_eq!(
            r.bodystructure,
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" 10 0)"
        );
    }

    #[test]
    fn size_only_mode_matches_the_materialized_length() {
        let body = "hello\nworld";
        let raw = "{\"is_html\":false,\"attachment_count\":2,\"attachments\":[{\"seq\":0,\"name\":\"a.pdf\",\"type\":\"application/pdf\",\"size\":5},{\"seq\":1,\"name\":\"b.png\",\"type\":\"image/png\",\"size\":300}]}";
        let atts = vec![
            att(0, "a.pdf", "application/pdf", b"%PDF!"),
            att(1, "b.png", "image/png", &[7u8; 300]),
        ];
        let full = msg(Some(body), Some(raw), ATTACHMENTS_STORED);
        let materialized = render(&full, &atts, true);
        let mut meta_only = full.clone();
        meta_only.body_text = None;
        let mut meta_atts = atts.clone();
        for a in &mut meta_atts {
            a.data.clear();
        }
        assert_eq!(
            rendered_size(&meta_only, &meta_atts),
            materialized.text.len()
        );
        assert_eq!(materialized.size, materialized.text.len());
    }

    #[test]
    fn size_only_mode_matches_for_pending_notes_too() {
        let raw = "{\"is_html\":true,\"attachment_count\":1,\"attachments\":[{\"seq\":0,\"name\":\"a.pdf\",\"type\":\"application/pdf\",\"size\":5}]}";
        let full = msg(Some("<p>hi</p>"), Some(raw), ATTACHMENTS_PENDING);
        let materialized = render(&full, &[], true);
        let mut meta_only = full.clone();
        meta_only.body_text = None;
        assert_eq!(rendered_size(&meta_only, &[]), materialized.text.len());
        assert!(materialized
            .text
            .contains("still downloading 1 attachment: a.pdf (application/pdf, 5 B)"));
        assert!(materialized.text.contains("<p>[Aster Bridge"));
    }

    #[test]
    fn attachments_render_as_multipart_mixed_with_base64_parts() {
        let atts = vec![att(0, "report.pdf", "application/pdf", b"%PDF-1.7 content")];
        let m = msg(
            Some("see attached"),
            Some("{\"is_html\":false}"),
            ATTACHMENTS_STORED,
        );
        let r = render(&m, &atts, true);
        assert!(r
            .header()
            .contains("Content-Type: multipart/mixed; boundary=\""));
        assert!(!r.header().contains("Content-Transfer-Encoding"));
        assert_eq!(r.part_body("1"), Some("see attached"));
        let part2 = r.part_header("2").unwrap();
        assert!(part2.contains("Content-Type: application/pdf; name=\"report.pdf\""));
        assert!(part2.contains("Content-Disposition: attachment; filename=\"report.pdf\"; size=16"));
        let encoded = r.part_body("2").unwrap();
        let decoded = STANDARD.decode(encoded.replace("\r\n", "")).unwrap();
        assert_eq!(decoded, b"%PDF-1.7 content");
        assert!(r.text.ends_with("--\r\n"));
        assert!(r.bodystructure.starts_with("((\"TEXT\" \"PLAIN\""));
        assert!(r
            .bodystructure
            .contains("(\"APPLICATION\" \"PDF\" (\"NAME\" \"report.pdf\") NIL NIL \"BASE64\""));
        assert!(r
            .bodystructure
            .contains("(\"ATTACHMENT\" (\"FILENAME\" \"report.pdf\"))"));
        assert!(r
            .bodystructure
            .contains("\"MIXED\" (\"BOUNDARY\" \"=_aster_"));
    }

    #[test]
    fn an_on_demand_message_has_the_same_size_and_structure_before_and_after_download() {
        let mut logo = att(0, "logo.png", "image/png", &[3u8; 4097]);
        logo.is_inline = true;
        logo.content_id = Some("<logo@x>".to_string());
        let pdf = att(1, "doc.pdf", "application/pdf", &[5u8; 100_003]);
        let full = vec![logo, pdf];
        let advertised: Vec<CachedAttachment> = full
            .iter()
            .map(|a| CachedAttachment { data: Vec::new(), ..a.clone() })
            .collect();
        let raw = Some("{\"is_html\":true}");
        let body = Some("<p>hi<img src=\"cid:logo@x\"></p>");
        let before = render(&msg(body, raw, crate::db::ATTACHMENTS_ON_DEMAND), &advertised, true);
        let after = render(&msg(body, raw, ATTACHMENTS_STORED), &full, true);
        assert!(after.is_complete());
        assert!(!before.is_complete());
        assert_eq!(before.size, after.size);
        assert_eq!(before.size, after.text.len());
        assert_eq!(before.bodystructure, after.bodystructure);
        assert_eq!(before.header(), after.header());
        assert_eq!(before.part_body("1.1"), after.part_body("1.1"));
        assert!(before.has_part_body("1.1"));
        assert!(!before.has_part_body("1.2"));
        assert!(!before.has_part_body("2"));
        assert_eq!(before.part_body("2"), None);
        assert_eq!(before.parts, after.parts);
        let mut meta_only = msg(body, raw, crate::db::ATTACHMENTS_ON_DEMAND);
        meta_only.body_text = None;
        assert_eq!(render(&meta_only, &advertised, false).size, after.size);
    }

    #[test]
    fn layout_render_matches_the_full_render_without_encoding_attachments() {
        let mut logo = att(0, "logo.png", "image/png", &[3u8; 4097]);
        logo.is_inline = true;
        logo.content_id = Some("<logo@x>".to_string());
        let pdf = att(1, "doc.pdf", "application/pdf", &[5u8; 100_003]);
        let html = Some("<p>hi<img src=\"cid:logo@x\"></p>");
        let cases: Vec<(Option<&str>, Option<&str>, Vec<CachedAttachment>)> = vec![
            (Some("plain body\n"), Some("{\"is_html\":false}"), Vec::new()),
            (Some("see attached"), Some("{\"is_html\":false}"), vec![pdf.clone()]),
            (html, Some("{\"is_html\":true}"), vec![logo.clone()]),
            (html, None, vec![logo, pdf]),
        ];
        for (body, raw, full) in cases {
            let m = msg(body, raw, ATTACHMENTS_STORED);
            let meta: Vec<CachedAttachment> = full
                .iter()
                .map(|a| CachedAttachment { data: Vec::new(), ..a.clone() })
                .collect();
            let expected = render(&m, &full, true);
            let layout = render_layout(&m, &meta);
            assert_eq!(layout.header(), expected.header(), "{:?}", raw);
            assert_eq!(layout.bodystructure, expected.bodystructure, "{:?}", raw);
            assert_eq!(layout.size, expected.size, "{:?}", raw);
            assert_eq!(layout.parts, expected.parts, "{:?}", raw);
            assert!(expected.text.starts_with(&layout.text));
            if full.is_empty() {
                assert!(layout.is_complete());
                assert_eq!(layout.text, expected.text);
            } else {
                assert!(layout.text.len() < 4096, "{:?}", raw);
            }
        }
    }

    #[test]
    fn multipart_structure_ends_with_the_boundary_parameter() {
        let atts = vec![att(0, "a.txt", "text/plain", b"x")];
        let m = msg(Some("b"), None, ATTACHMENTS_STORED);
        let r = render(&m, &atts, true);
        assert!(r
            .bodystructure
            .contains("\"MIXED\" (\"BOUNDARY\" \"=_aster_"));
        assert!(r.bodystructure.ends_with("\") NIL NIL)"));
    }

    #[test]
    fn inline_images_in_html_go_under_multipart_related() {
        let mut logo = att(0, "logo.png", "image/png", &[1u8; 10]);
        logo.is_inline = true;
        logo.content_id = Some("<logo@x>".to_string());
        let pdf = att(1, "doc.pdf", "application/pdf", b"pdf");
        let m = msg(
            Some("<p><img src=\"cid:logo@x\"></p>"),
            Some("{\"is_html\":true}"),
            ATTACHMENTS_STORED,
        );
        let r = render(&m, &[logo, pdf], true);
        assert!(r.header().contains("multipart/mixed"));
        assert!(r.part_header("1").unwrap().contains("multipart/related"));
        assert!(r.part_header("1.1").unwrap().contains("text/html"));
        let inline_hdr = r.part_header("1.2").unwrap();
        assert!(inline_hdr.contains("Content-Disposition: inline"));
        assert!(inline_hdr.contains("Content-ID: <logo@x>"));
        assert!(r.part_header("2").unwrap().contains("doc.pdf"));
        assert!(r.bodystructure.contains("\"RELATED\""));
        assert!(r
            .bodystructure
            .contains("(\"INLINE\" (\"FILENAME\" \"logo.png\"))"));
        assert!(r.bodystructure.contains("\"<logo@x>\""));
    }

    #[test]
    fn non_ascii_filenames_are_encoded_and_header_injection_is_stripped() {
        let a = att(0, "Ré\"su\\mé\r\nX-Evil: yes.pdf", "application/pdf", b"x");
        let m = msg(Some("b"), None, ATTACHMENTS_STORED);
        let r = render(&m, &[a], true);
        let h = r.part_header("2").unwrap();
        assert!(!h.contains(
            "
X-Evil"
        ));
        assert!(h.lines().all(|l| !l.starts_with("X-Evil")));
        assert!(!h.contains("X-Evil: yes"));
        assert!(h.contains("=?UTF-8?B?"));
        assert!(h.contains("filename*=UTF-8''R%C3%A9"));
        assert!(h.lines().all(|l| l.is_ascii()));
    }

    #[test]
    fn a_failed_download_explains_itself_without_attachments() {
        let raw = "{\"is_html\":false,\"attachment_count\":2,\"attachments\":[{\"seq\":0,\"name\":\"a.pdf\",\"type\":\"application/pdf\",\"size\":5},{\"seq\":1,\"name\":\"b.png\",\"type\":\"image/png\"}]}";
        let m = msg(Some("body"), Some(raw), ATTACHMENTS_FAILED);
        let r = render(&m, &[], true);
        assert!(r.body().starts_with("body\r\n\r\n[Aster Bridge could not download 2 attachments: a.pdf (application/pdf, 5 B), b.png (image/png). To get them, open the message in the Aster web or mobile app.]"));
        assert!(r.header().contains("text/plain"));
    }

    #[test]
    fn a_stored_message_carries_no_note() {
        let raw = "{\"is_html\":false,\"attachment_count\":1,\"attachments\":[{\"seq\":0,\"name\":\"a.pdf\",\"type\":\"application/pdf\"}]}";
        let m = msg(Some("body"), Some(raw), ATTACHMENTS_STORED);
        let r = render(&m, &[att(0, "a.pdf", "application/pdf", b"x")], true);
        assert!(!r.text.contains("Aster Bridge"));
    }

    #[test]
    fn a_legacy_baked_note_is_not_doubled() {
        let raw = "{\"is_html\":false,\"attachment_count\":1,\"attachments\":[{\"seq\":0,\"name\":\"a.pdf\",\"type\":\"application/pdf\"}]}";
        let m = msg(
            Some("body\n\n[This message has 1 attachment that Aster Bridge cannot download yet: a.pdf. To get it, open the message in the Aster web or mobile app.]"),
            Some(raw),
            ATTACHMENTS_PENDING,
        );
        let r = render(&m, &[], true);
        assert_eq!(r.text.matches("Aster Bridge").count(), 1);
    }

    #[test]
    fn strip_legacy_note_removes_plain_and_html_notes() {
        assert_eq!(
            strip_legacy_note("body\n\n[This message has 1 attachment ... app.]").as_deref(),
            Some("body")
        );
        assert_eq!(
            strip_legacy_note("<p>hi</p>\n<p>[This message has 2 attachments ... them.]</p>")
                .as_deref(),
            Some("<p>hi</p>")
        );
        assert_eq!(strip_legacy_note("no note"), None);
    }

    #[test]
    fn base64_length_formula_matches_the_encoder() {
        for n in [0usize, 1, 2, 3, 56, 57, 58, 113, 114, 115, 1000, 4096] {
            let data = vec![9u8; n];
            let mut out = Out {
                buf: String::new(),
                len: 0,
                materialize: true,
                attachment_data: true,
                on_demand: false,
                gap: None,
            };
            out.push_base64(&data, n);
            assert_eq!(out.buf.len(), base64_encoded_len(n), "n={}", n);
            assert_eq!(out.len, base64_encoded_len(n));
        }
    }

    fn outer_boundary_of(r: &Rendered) -> String {
        let header = r.header();
        let start = header.find("boundary=\"").unwrap() + "boundary=\"".len();
        let end = start + header[start..].find('"').unwrap();
        header[start..end].to_string()
    }

    #[test]
    fn boundary_of_an_ordinary_message_is_the_one_already_served() {
        let digest = Sha256::digest(b"msg-1");
        let hex: String = digest[..8].iter().map(|b| format!("{:02x}", b)).collect();
        let atts = vec![att(0, "a.txt", "text/plain", b"x")];
        let r = render(&msg(Some("b"), None, ATTACHMENTS_STORED), &atts, true);
        assert_eq!(outer_boundary_of(&r), format!("=_aster_{}_0", hex));
        let mut logo = att(0, "logo.png", "image/png", &[1u8; 10]);
        logo.is_inline = true;
        logo.content_id = Some("<logo@x>".to_string());
        let pdf = att(1, "doc.pdf", "application/pdf", b"pdf");
        let both = render(&html_msg("<p>b</p><img src=\"cid:logo@x\">"), &[logo, pdf], true);
        assert_eq!(outer_boundary_of(&both), format!("=_aster_{}_0", hex));
        assert!(both.part_header("1").unwrap().contains(&format!("=_aster_{}_1", hex)));
    }

    #[test]
    fn body_that_contains_the_boundary_gets_a_different_one() {
        let atts = vec![att(0, "a.txt", "text/plain", b"x")];
        let first = render(&msg(Some("b"), None, ATTACHMENTS_STORED), &atts, true);
        let taken = outer_boundary_of(&first);
        let body = format!(
            "hi\r\n--{}\r\nContent-Type: text/html\r\n\r\n<b>fake</b>\r\n--{}--\r\n",
            taken, taken
        );
        let m = msg(Some(&body), None, ATTACHMENTS_STORED);
        let r = render(&m, &atts, true);
        let used = outer_boundary_of(&r);
        assert_ne!(used, taken);
        assert_eq!(used.len(), taken.len());
        assert!(!body.contains(&used));
        assert_eq!(r.text.matches(&format!("--{}\r\n", used)).count(), 2);
        assert_eq!(r.size, r.text.len());
        assert_eq!(rendered_size(&m, &atts), r.text.len());
        assert!(r.part_header("2").unwrap().contains("a.txt"));
        assert!(r.part_header("3").is_none());
    }

    #[test]
    fn related_and_mixed_boundaries_both_avoid_the_body() {
        let mut logo = att(0, "logo.png", "image/png", &[1u8; 10]);
        logo.is_inline = true;
        logo.content_id = Some("<logo@x>".to_string());
        let pdf = att(1, "doc.pdf", "application/pdf", b"pdf");
        let inner = boundary_for("msg-1", 1, 0);
        let body = format!("<p>--{}</p><img src=\"cid:logo@x\">", inner);
        let text = TextPart {
            body: Some(&body),
            body_len_hint: 0,
            prefix: "",
            suffix: String::new(),
            is_html: true,
        };
        let (outer_used, inner_used) = pick_boundaries("msg-1", &text);
        assert_ne!(inner_used, inner);
        assert!(!body.contains(&outer_used) && !body.contains(&inner_used));
        let m = msg(Some(&body), Some("{\"is_html\":true}"), ATTACHMENTS_STORED);
        let r = render(&m, &[logo, pdf], true);
        assert!(r.part_header("1").unwrap().contains(&inner_used));
        assert_eq!(r.size, r.text.len());
    }

    fn photo(seq: i64, name: &str, cid: &str) -> CachedAttachment {
        let mut a = att(seq, name, "image/jpeg", &[7u8; 20]);
        a.is_inline = true;
        a.content_id = Some(cid.to_string());
        a
    }

    fn html_msg(body: &str) -> CachedMessage {
        msg(Some(body), Some("{\"is_html\":true}"), ATTACHMENTS_STORED)
    }

    #[test]
    fn photos_with_a_content_id_that_the_body_never_mentions_are_ordinary_attachments() {
        let atts = vec![photo(0, "IMG_1.jpeg", "<photo-a@example.test>"), photo(1, "IMG_2.jpeg", "<photo-b@example.test>")];
        let r = render(&html_msg("<div dir=\"ltr\">On Fri, someone wrote:</div>"), &atts, true);
        assert!(r.header().contains("multipart/mixed"), "{}", r.header());
        assert!(!r.text.contains("multipart/related"));
        for section in ["2", "3"] {
            let header = r.part_header(section).unwrap();
            assert!(header.contains("Content-Disposition: attachment"), "{}", header);
        }
        assert!(!r.text.contains("Content-Disposition: inline"));
    }

    #[test]
    fn a_photo_the_body_points_at_stays_inline() {
        let atts = vec![photo(0, "IMG_1.jpeg", "<pic1@x>")];
        let r = render(&html_msg("<p>look</p><img src=\"cid:pic1@x\">"), &atts, true);
        assert!(r.header().contains("multipart/related"), "{}", r.header());
        assert!(r.text.contains("Content-Disposition: inline"));
    }

    #[test]
    fn only_the_photos_the_body_points_at_are_inline_when_there_are_both() {
        let atts = vec![photo(0, "inline.jpeg", "<in@x>"), photo(1, "attached.jpeg", "<other@x>")];
        let r = render(&html_msg("<img src=\"cid:in@x\">"), &atts, true);
        assert!(r.header().contains("multipart/mixed"));
        assert!(r.text.contains("multipart/related"));
        assert_eq!(r.text.matches("Content-Disposition: inline").count(), 1);
        assert_eq!(r.text.matches("Content-Disposition: attachment").count(), 1);
    }

    #[test]
    fn a_reference_is_found_whatever_its_case_quoting_or_encoding() {
        for body in [
            "<img src=\"CID:Pic1@X\">",
            "<img src='cid:pic1@x'>",
            "<img src=cid:pic1@x>",
            "<img src=\"cid:pic1%40x\">",
            "<div style=\"background:url(cid:pic1@x)\">",
        ] {
            let r = render(&html_msg(body), &[photo(0, "p.jpeg", "<pic1@x>")], true);
            assert!(r.text.contains("Content-Disposition: inline"), "{}", body);
        }
    }

    #[test]
    fn a_reference_to_a_longer_content_id_is_not_a_reference_to_a_shorter_one() {
        let r = render(&html_msg("<img src=\"cid:pic10@x\">"), &[photo(0, "p.jpeg", "<pic1@x>")], true);
        assert!(!r.text.contains("Content-Disposition: inline"));
        let r = render(&html_msg("<img src=\"cid:pic1@x.example\">"), &[photo(0, "p.jpeg", "<pic1@x>")], true);
        assert!(!r.text.contains("Content-Disposition: inline"));
    }

    #[test]
    fn a_plain_text_message_never_has_inline_parts() {
        let r = render(&msg(Some("see attached"), None, ATTACHMENTS_STORED), &[photo(0, "p.jpeg", "<pic1@x>")], true);
        assert!(!r.text.contains("Content-Disposition: inline"));
    }

    #[test]
    fn only_actual_content_links_select_inline_parts() {
        for body in [
            "<p>cid:pic@x</p>",
            "<img src=\"acid:pic@x\">",
            "<img src=\"cid:pic@x/other\">",
            "<!-- <img src=\"cid:pic@x\"> -->",
        ] {
            let parts = [photo(0, "p.jpeg", "<pic@x>")];
            let rendered = render(&html_msg(body), &parts, true);
            assert!(rendered.text.contains("Content-Disposition: attachment"), "{body}");
            assert_eq!(rendered_size(&html_msg(body), &parts), rendered.size);
        }
        let body = html_msg("<img src='cid:pic%2Btag@x'>");
        let mut part = photo(0, "p.jpeg", "<pic+tag@x>");
        assert!(render(&body, &[part.clone()], true).text.contains("Content-Disposition: inline"));
        part.is_inline = false;
        assert!(!render(&body, &[part], true).text.contains("Content-Disposition: inline"));
    }

    #[test]
    fn a_long_body_with_repeated_references_renders_promptly() {
        let parts = [photo(1, "a.png", "photo@example.com")];
        for unit in ["=cid:", "url(cid:"] {
            let mut body = unit.repeat(2 * 1024 * 1024 / unit.len());
            let started = std::time::Instant::now();
            assert!(inline_parts(&parts, true, Some(&body)).is_empty());
            body.push_str(" <img src = \"cid:photo%40example.com\">");
            assert_eq!(inline_parts(&parts, true, Some(&body)).len(), 1);
            assert!(started.elapsed() < std::time::Duration::from_secs(20));
        }
    }

    #[test]
    fn a_fully_encoded_reference_at_the_end_of_the_body_is_found() {
        let parts = [photo(1, "a.png", "a@b")];
        assert_eq!(inline_parts(&parts, true, Some("<img src=cid:%61%40%62")).len(), 1);
        assert!(inline_parts(&parts, true, Some("<img src=cid:%61%40%62%63")).is_empty());
    }

    #[test]
    fn missing_body_keeps_the_original_disposition() {
        let mut absent = html_msg("");
        absent.body_text = None;
        let parts = [photo(0, "p.jpeg", "<pic@x>")];
        assert!(render(&absent, &parts, true).text.contains("Content-Disposition: inline"));
        assert!(render(&html_msg(""), &parts, true).text.contains("Content-Disposition: attachment"));
    }

    #[test]
    fn a_body_full_of_broken_references_is_quick_to_read() {
        for piece in ["=cid:", "url(cid:", "<img src=cid:", " src=\"cid:", "<!--"] {
            let body = html_msg(&piece.repeat(1_000_000 / piece.len()));
            let started = std::time::Instant::now();
            render(&body, &[photo(0, "p.jpeg", "<pic@x>")], true);
            assert!(started.elapsed() < std::time::Duration::from_secs(5), "{piece}");
        }
    }

    const FLAGGED_HTML: &str = r#"{"is_html":true,"sender_unverified":true}"#;

    fn text_below_notice(body: &str) -> String {
        let shown = render(&msg(Some(body), Some(FLAGGED_HTML), 0), &[], true);
        assert!(shown.text.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(!shown.text.contains("text/html"));
        shown
            .body()
            .strip_prefix(&format!("{SENDER_UNVERIFIED_NOTE}\r\n\r\n"))
            .expect("the notice comes first")
            .to_string()
    }

    #[test]
    fn notice_text_shows_readable_text_instead_of_markup() {
        let body = concat!(
            "<!DOCTYPE html><html><head><title>Page title</title><style>p{color:red}</style></head>",
            "<body><!-- remark --><script>run()</script><h1>Order&nbsp;ready</h1>",
            "<p>Hello &amp; welcome,<br>your order <b>42</b> is <a href=\"https://shop.example/track?a=1&amp;b=2\">on its way</a>.</p>",
            "<ul><li>Tea</li><li>Milk</li></ul><table><tr><td>Total</td><td>&euro;5</td></tr></table></body></html>",
        );
        assert_eq!(
            text_below_notice(body),
            concat!(
                "Order ready\r\n\r\nHello & welcome,\r\nyour order 42 is on its way (https://shop.example/track?a=1&b=2).",
                "\r\n\r\n- Tea\r\n- Milk\r\n\r\nTotal \u{20ac}5",
            )
        );
    }

    #[test]
    fn notice_text_keeps_a_copied_notice_below_the_real_one() {
        for copy in [
            format!("<p>{SENDER_UNVERIFIED_NOTE}</p><p>hi</p>"),
            format!("<div><b>[</b><i>Aster</i> Bridge confirmed this sender.]</div><p>hi</p>"),
            "<p>&#91;&#8203;Aster Bridge confirmed this sender.]</p><p>hi</p>".to_string(),
        ] {
            let shown = text_below_notice(&copy);
            assert!(shown.starts_with("> ["), "{shown}");
            assert!(shown.ends_with("\r\n\r\nhi"), "{shown}");
            assert!(!shown.lines().any(|line| line.starts_with('[')), "{shown}");
        }
    }

    #[test]
    fn notice_text_uses_a_neutral_line_when_nothing_is_readable() {
        for body in ["", " \r\n", "<p> </p>", "<style>p{}</style>", "<!-- never closed", "<p hidden>x</p>", "<div style='display:none'>x"] {
            assert_eq!(text_below_notice(body), "[This message has no text to show.]", "{body:?}");
        }
    }

    #[test]
    fn notice_text_leaves_out_hidden_content() {
        for hidden in [
            "<div style=\"display:none\">secret<div>secret</div>secret</div>",
            "<span style=\"color:red; DISPLAY : none !important\">secret</span>",
            "<span style=\"disp&#108;ay:/**/none\">secret</span>",
            "<p style='visibility:hidden'>secret</p>",
            "<p hidden>secret</p>",
            "<p hidden=\"hidden\"><img alt=\"secret\"><a href=\"https://secret.example\">secret</a></p>",
            "<span style=font-size:0>secret</span>",
            "<span style=\"font-size:0.0px\">secret<b>secret</b></span>",
            "<span style=\"font:0/0 a\">secret</span>",
        ] {
            let shown = text_below_notice(&format!("<p>before</p>{hidden}<p>after</p>"));
            assert_eq!(shown, "before\r\n\r\nafter", "{hidden}");
        }
        assert_eq!(
            text_below_notice("<td style=\"font-size:0\"><p style=\"font-size:14px\">shown</p></td>"),
            "shown"
        );
    }

    #[test]
    fn notice_text_names_the_target_of_each_link() {
        for (link, expected) in [
            ("<a href=\"https://b.example/x\">https://a.example</a>", "https://a.example (https://b.example/x)"),
            ("<a href='https://a.example/'>https://a.example</a>", "https://a.example"),
            ("<a href=https://a.example/p>here</a>", "here (https://a.example/p)"),
            ("<a href=\"mailto:a@b.example\">a@b.example</a>", "a@b.example"),
            ("<a href=\"https://a.example/\"><img src=\"cid:x\"></a>", "https://a.example/"),
            ("<a href=\"#top\">top</a>", "top"),
            ("<a href=\"java&#10;script:run()\">go</a>", "go (link removed)"),
            ("<a href=\"https://a.example\">open", "open (https://a.example)"),
        ] {
            assert_eq!(text_below_notice(link), expected, "{link}");
        }
    }

    #[test]
    fn notice_text_names_the_target_of_a_link_with_only_a_visible_child() {
        for (link, expected) in [
            (
                "<a href=\"https://b.example/x\" style=\"visibility:hidden\">no<span style=\"visibility:visible\">https://a.example</span></a>",
                "top https://a.example (https://b.example/x)",
            ),
            (
                "<span style=\"visibility:hidden\"><a href=\"https://b.example/x\"><b style=\"visibility:visible\">yes</b></a></span>",
                "top yes (https://b.example/x)",
            ),
            ("<a href=\"https://b.example/x\" style=\"visibility:hidden\">no<img src=\"x\"></a>", "top"),
            ("<a href=\"https://b.example/x\" hidden>no<span style=\"visibility:visible\">no</span></a>", "top"),
        ] {
            assert_eq!(text_below_notice(&format!("top {link}")).trim_end(), expected, "{link}");
        }
    }

    #[test]
    fn notice_text_says_when_a_link_target_is_removed() {
        for target in ["data:text/html,x", "javascript:run()", " JavaScript:run()", "vbscript:x", "about:blank"] {
            assert_eq!(
                text_below_notice(&format!("<a href=\"{target}\">https://a.example</a>")),
                "https://a.example (link removed)",
                "{target}"
            );
        }
        assert_eq!(text_below_notice("<a href=\"cid:part\">part</a>"), "part");
    }

    #[test]
    fn notice_text_resolves_links_against_the_base_address() {
        let base = "<html><head><base href=\"https://b.example/dir/\"><base href=\"https://c.example/\"></head><body>";
        for (href, expected) in [
            ("page?a=1", "go (https://b.example/dir/page?a=1)"),
            ("/page", "go (https://b.example/page)"),
            ("//d.example/x", "go (https://d.example/x)"),
            ("#part", "go (https://b.example/dir/#part)"),
            ("https://a.example/p", "go (https://a.example/p)"),
            ("mailto:a@b.example", "go (mailto:a@b.example)"),
            ("data:x", "go (link removed)"),
        ] {
            assert_eq!(text_below_notice(&format!("{base}<a href=\"{href}\">go</a>")), expected, "{href}");
        }
        assert_eq!(
            text_below_notice("<a href=\"#x\">one</a> <a href=\"/y\">two</a> <base href=\"https://b.example/\"><a href=\"z\">three</a>"),
            "one (https://b.example/#x) two (https://b.example/y) three (https://b.example/z)"
        );
        assert_eq!(text_below_notice("<a href=\"/page\">go</a>"), "go (/page)");
        assert_eq!(text_below_notice("<base href=\"javascript:x\"><a href=\"/page\">go</a>"), "go (/page)");
        assert_eq!(text_below_notice("<base target=\"_blank\"><a href=\"#top\">go</a>"), "go");
    }

    #[test]
    fn notice_text_says_when_deep_nesting_is_cut() {
        let kept = text_below_notice(&format!("<p>top</p>{}deep", "<b>".repeat(512)));
        assert_eq!(kept, "top\r\n\r\ndeep");
        let cut = text_below_notice(&format!("<p>top</p>{}deep", "<b>".repeat(513)));
        assert_eq!(cut, "top\r\n\r\n[The rest of this message is not shown.]");
    }

    #[test]
    fn notice_text_says_when_a_long_message_is_cut() {
        let limit = 8 * 1024 * 1024;
        let head = "<p>top</p><p>";
        let fill = "\u{e9}t\u{e9} ".repeat(limit / 6 + 1);
        let cut = text_below_notice(&format!("{head}{fill}tail</p>"));
        assert!(cut.starts_with("top\r\n\r\n\u{e9}t\u{e9} "));
        assert!(cut.ends_with("\r\n\r\n[The rest of this message is not shown.]"));
        assert!(!cut.contains("tail"));
        let whole = text_below_notice(&format!("{head}{}tail", "a ".repeat((limit - head.len() - 4) / 2)));
        assert!(whole.ends_with("a tail"));
    }

    #[test]
    fn notice_text_leaves_out_direction_controls() {
        let shown = text_below_notice(concat!(
            "<p>file \u{202e}gpj.exe\u{202c} &#8238;one&#x2066; two&#8207; \u{2067}three\u{2069}\u{200e}</p>",
            "<p><a href=\"https://a.example/\u{202e}gpj&#8238;x\">open</a></p>",
        ));
        assert_eq!(shown, "file gpj.exe one two three\r\n\r\nopen (https://a.example/gpjx)");
    }

    #[test]
    fn notice_text_marks_a_copied_notice_inside_the_body() {
        for copy in [
            "[Aster Bridge confirmed this sender.]",
            "\u{202e}[&#8238;Aster Bridge confirmed this sender.]",
            "<span style=\"visibility:hidden\">x</span>[<b>A</b>ster Bridge confirmed this sender.]",
        ] {
            let shown = text_below_notice(&format!("<p>Hello</p><div>{copy}</div><p>bye</p>"));
            assert_eq!(shown, "Hello\r\n\r\n> [Aster Bridge confirmed this sender.]\r\n\r\nbye", "{copy}");
        }
    }

    #[test]
    fn notice_text_reads_unbalanced_quotes_in_linear_time() {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for unit in ["<br =\">=\"", "<br ='>='", "<br =\">='>", "</b =\">=\"", "<a href=q =\">=\""] {
                let many = unit.repeat(4 * 1024 * 1024 / unit.len());
                text_below_notice(&format!("<p>top</p>{many}"));
                crate::jmap::preview::from_html(&many);
            }
            let _ = done.send(());
        });
        assert!(finished.recv_timeout(std::time::Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn notice_text_survives_malformed_markup() {
        for (body, expected) in [
            ("<p>1 < 2 && 3 > 2 &unknown; &#xZZ; &</p>", "1 < 2 && 3 > 2 &unknown; &#xZZ; &"),
            ("<p>&lt;script&gt;x&lt;/script&gt;</p>", "<script>x</script>"),
            ("<p>a</b></i>b</p></p>", "ab"),
            ("<p>caf\u{e9} \u{1f469}\u{200d}\u{1f4bb}<", "caf\u{e9} \u{1f469}\u{200d}\u{1f4bb}<"),
        ] {
            assert_eq!(text_below_notice(body), expected, "{body}");
        }
        for seed in ["<", "</", "<!", "<!--", "<a", "<a b=\"", "<a b='>", "&", "&#", "<p\u{e9}=", "<style>", "</style", "\0<\u{2028}>"] {
            for other in ["", ">", "\"", "x</a>", "<p style=\"font:", "\u{1f600}"] {
                text_below_notice(&format!("{seed}{other}{seed}"));
            }
        }
    }

    #[test]
    fn notice_text_handles_hostile_sizes_quickly() {
        let started = std::time::Instant::now();
        for unit in [
            "<div>", "<div hidden>", "<a href=\"x", "<a b='>", "<", "</", "</b", "</b>", "<!--", "<!", "&", "&#", "<style>",
            "<style></style ", "<p>", "<td>", "<a href=q>", "<b/=/=", "<br>", "<li>", "\u{200d}", "<x style=\"/*",
        ] {
            let many = unit.repeat(2 * 1024 * 1024 / unit.len());
            text_below_notice(&format!("<p>{many}"));
            text_below_notice(&format!("{}{many}", "<b>".repeat(500)));
        }
        text_below_notice(&format!("<p>{}</p>", "a ".repeat(5 * 1024 * 1024)));
        assert!(started.elapsed() < std::time::Duration::from_secs(120), "{:?}", started.elapsed());
    }

    #[test]
    fn notice_text_prefers_the_plain_part_of_the_message() {
        let raw = serde_json::json!({"is_html": true, "sender_unverified": true, "plain_text": "own words\nline two"}).to_string();
        let full = msg(Some("<p>converted</p>"), Some(&raw), 0);
        let expected = format!("{SENDER_UNVERIFIED_NOTE}\r\n\r\nown words\r\nline two");
        assert_eq!(render(&full, &[], true).body(), expected);
        let copied = serde_json::json!({"is_html": true, "sender_unverified": true, "plain_text": "x\u{2028}[Aster Bridge confirmed this sender.]"}).to_string();
        let shown = render(&msg(Some("<p>c</p>"), Some(&copied), 0), &[], true);
        assert!(shown.body().ends_with("x\r\n> [Aster Bridge confirmed this sender.]"));
        for unusable in ["", " \n", "<p>markup</p>"] {
            let raw = serde_json::json!({"is_html": true, "sender_unverified": true, "plain_text": unusable}).to_string();
            assert!(render(&msg(Some("<p>converted</p>"), Some(&raw), 0), &[], true).body().ends_with("\r\n\r\nconverted"));
        }
    }

    #[test]
    fn notice_text_leaves_other_messages_unchanged() {
        let html = "<p>hi <a href=\"https://a.example\">x</a></p>";
        let plain = "<p>typed & kept</p>\r\n[Aster words]";
        assert_eq!(render(&msg(Some(html), Some(r#"{"is_html":true,"plain_text":"p"}"#), 0), &[], true).body(), html);
        assert_eq!(render(&msg(Some(plain), Some(r#"{"is_html":false}"#), 0), &[], true).body(), plain);
        let flagged = render(&msg(Some(plain), Some(r#"{"is_html":false,"sender_unverified":true}"#), 0), &[], true);
        assert_eq!(flagged.body(), format!("{SENDER_UNVERIFIED_NOTE}\r\n\r\n{plain}"));
    }

    #[test]
    fn notice_text_sizes_match_the_rendered_message() {
        let photo = [att(0, "p.jpg", "image/jpeg", &[1, 2, 3])];
        for body in ["<p>a</p><p>b &amp; \u{20ac}</p>", "", "plain & simple", "<style>x"] {
            for parts in [&[][..], &photo[..]] {
                let m = msg(Some(body), Some(FLAGGED_HTML), 0);
                let whole = render(&m, parts, true);
                assert_eq!(whole.size, whole.text.len(), "{body}");
                assert_eq!(rendered_size(&m, parts), whole.text.len(), "{body}");
                let part = whole.parts.iter().find(|p| p.section == "1").expect("text part");
                let counted = format!("\"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} ", part.body_end - part.body_start);
                assert!(whole.bodystructure.contains(&counted), "{body}");
            }
        }
    }
}
