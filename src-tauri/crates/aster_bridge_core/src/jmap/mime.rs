//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use crate::db::{CachedAttachment, CachedMessage};

fn looks_like_headers(s: &str) -> bool {
    let t = s.trim_start();
    !t.starts_with('{') && t.lines().take(1).any(|l| l.contains(':'))
}

fn parse_is_html(raw: &Option<String>) -> bool {
    raw.as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|v| v.get("is_html").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

fn parse_message_id(raw: &Option<String>) -> Option<String> {
    raw.as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|v| v.get("message_id").and_then(|m| m.as_str().map(String::from)))
}

fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

fn sanitize_header_block(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len());
    for line in normalized.split('\n') {
        if line.is_empty() {
            break;
        }
        let clean: String = line.chars().filter(|c| *c != '\0').collect();
        out.push_str(&clean);
        out.push_str("\r\n");
    }
    out
}

fn legacy_header_block(m: &CachedMessage) -> Option<String> {
    m.raw_headers
        .as_deref()
        .filter(|h| looks_like_headers(h))
        .map(sanitize_header_block)
}

fn meta_of(m: &CachedMessage) -> serde_json::Value {
    m.raw_headers
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn reply_header(meta: &serde_json::Value, key: &str, label: &str, out: &mut String) {
    if let Some(v) = meta.get(key).and_then(|v| v.as_str()).map(sanitize_header_value) {
        if !v.is_empty() {
            out.push_str(&format!("{}: {}\r\n", label, v));
        }
    }
}

/// The notice that goes in front of the body, and whether the body is then
/// still HTML. Both match what the IMAP rendering of the same message does.
fn text_notice(m: &CachedMessage) -> (String, bool) {
    let meta = meta_of(m);
    let notice = crate::message_render::trust_notice(&meta);
    let is_html = notice.is_empty() && parse_is_html(&m.raw_headers);
    (notice, is_html)
}

fn synthesized_header(m: &CachedMessage) -> String {
    let mut out = String::new();
    let (_, is_html) = text_notice(m);
    let meta = meta_of(m);
    let mid = parse_message_id(&m.raw_headers);

    if let Some(s) = &m.date {
        out.push_str(&format!(
            "Date: {}\r\n",
            sanitize_header_value(&crate::imap::server::date_header_rfc2822(s))
        ));
    }
    if let Some(s) = &m.sender {
        out.push_str(&format!("From: {}\r\n", sanitize_header_value(s)));
    }
    if let Some(s) = &m.recipients {
        out.push_str(&format!("To: {}\r\n", sanitize_header_value(s)));
    }
    for (key, label) in [("cc", "Cc"), ("bcc", "Bcc"), ("reply_to", "Reply-To")] {
        if let Some(v) = crate::address::meta_address_text(&meta, key).map(|v| sanitize_header_value(&v)) {
            out.push_str(&format!("{}: {}\r\n", label, v));
        }
    }
    if let Some(s) = &m.subject {
        out.push_str(&format!("Subject: {}\r\n", sanitize_header_value(s)));
    }
    if let Some(id) = mid {
        let id = sanitize_header_value(&id);
        let bare = id.trim().trim_matches(&['<', '>'][..]).trim();
        if !bare.is_empty() {
            out.push_str(&format!("Message-ID: <{}>\r\n", bare));
        }
    }
    reply_header(&meta, "in_reply_to", "In-Reply-To", &mut out);
    reply_header(&meta, "references", "References", &mut out);
    out.push_str("MIME-Version: 1.0\r\n");
    if crate::message_render::sender_unverified(&meta) {
        out.push_str("X-Aster-Sender-Verified: no\r\n");
    }
    if is_html {
        out.push_str("Content-Type: text/html; charset=utf-8\r\n");
    } else {
        out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    out.push_str("Content-Transfer-Encoding: 8bit\r\n");
    out.push_str("\r\n");
    out
}

/// The header block of the message, up to and including the blank line that
/// ends it, exactly as `build_rfc5322` puts it in the downloaded message.
pub fn header_block(m: &CachedMessage, attachments: &[CachedAttachment]) -> String {
    if let Some(block) = legacy_header_block(m) {
        return format!("{}\r\n", block);
    }
    if !attachments.is_empty() {
        return crate::message_render::render_layout(m, attachments).header().to_string();
    }
    synthesized_header(m)
}

/// What the single text body of a message that has no attachments is
/// downloaded as: the content and whether it is HTML.
pub fn text_part(m: &CachedMessage) -> (String, bool) {
    let (notice, is_html) = text_notice(m);
    (format!("{}{}", notice, m.body_text.as_deref().unwrap_or_default()), is_html)
}

/// The number of octets `build_rfc5322` produces, which is the `size` of the
/// message. With attachments it is the size the rendering reports, which
/// counts attachments the bridge has not downloaded yet by their listed size.
pub fn message_size(m: &CachedMessage, attachments: &[CachedAttachment]) -> usize {
    if attachments.is_empty() {
        build_rfc5322(m, &[]).len()
    } else {
        crate::message_render::rendered_size(m, attachments)
    }
}

pub fn build_rfc5322(m: &CachedMessage, attachments: &[CachedAttachment]) -> Vec<u8> {
    if let Some(block) = legacy_header_block(m) {
        let mut out = block;
        out.push_str("\r\n");
        if let Some(b) = &m.body_text {
            out.push_str(b);
        }
        return out.into_bytes();
    }

    if !attachments.is_empty() {
        return crate::message_render::render_text(m, attachments).into_bytes();
    }

    let mut out = synthesized_header(m);
    if m.body_text.is_some() {
        out.push_str(&text_part(m).0);
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_header_block_normalizes_and_strips_nul() {
        let raw = "From: a@b.com\nSubject: hi\0there\n";
        let out = sanitize_header_block(raw);
        assert_eq!(out, "From: a@b.com\r\nSubject: hithere\r\n");
        assert!(!out.contains('\0'));
    }

    #[test]
    fn sanitize_header_block_stops_at_blank_line_preventing_body_smuggling() {
        let raw = "From: a@b.com\r\n\r\nInjected: evil\r\nbody";
        let out = sanitize_header_block(raw);
        assert_eq!(out, "From: a@b.com\r\n");
        assert!(!out.contains("Injected"));
    }

    fn base_msg() -> CachedMessage {
        CachedMessage {
            aster_id: "id-1".to_string(),
            folder: "inbox".to_string(),
            subject: Some("Hello".to_string()),
            sender: Some("Alice <a@b.com>".to_string()),
            recipients: Some("Bob <b@c.com>".to_string()),
            date: Some("Wed, 21 May 2026 10:00:00 +0000".to_string()),
            size: 42,
            flags: 0,
            body_text: Some("body content".to_string()),
            raw_headers: Some("{}".to_string()),
            imap_uid: 1,
            thread_id: None,
            attachments_state: 0,
        }
    }

    #[test]
    fn looks_like_headers_detects_header_vs_json() {
        assert!(looks_like_headers("From: a@b.com\nSubject: x"));
        assert!(!looks_like_headers("{\"is_html\": true}"));
        assert!(!looks_like_headers("just text no colon"));
    }

    #[test]
    fn parse_is_html_reads_flag() {
        assert!(parse_is_html(&Some("{\"is_html\": true}".to_string())));
        assert!(!parse_is_html(&Some("{\"is_html\": false}".to_string())));
        assert!(!parse_is_html(&Some("{}".to_string())));
        assert!(!parse_is_html(&None));
    }

    #[test]
    fn parse_message_id_extracts() {
        assert_eq!(
            parse_message_id(&Some("{\"message_id\": \"abc@x\"}".to_string())),
            Some("abc@x".to_string())
        );
        assert_eq!(parse_message_id(&Some("{}".to_string())), None);
        assert_eq!(parse_message_id(&None), None);
    }

    #[test]
    fn a_message_id_that_already_has_its_brackets_is_not_wrapped_twice() {
        for stored in ["mid-9@host", "<mid-9@host>", " <mid-9@host> "] {
            let mut m = base_msg();
            m.raw_headers = Some(serde_json::json!({"message_id": stored}).to_string());
            let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
            assert!(out.contains("Message-ID: <mid-9@host>\r\n"), "{:?}: {}", stored, out);
        }
        let mut m = base_msg();
        m.raw_headers = Some(serde_json::json!({"message_id": "<>"}).to_string());
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(!out.contains("Message-ID"), "{}", out);
    }

    #[test]
    fn sanitize_header_value_strips_crlf_and_nul() {
        assert_eq!(sanitize_header_value("a\r\nb\0c"), "abc");
    }

    #[test]
    fn build_rfc5322_synthesizes_headers_from_fields() {
        let out = String::from_utf8(build_rfc5322(&base_msg(), &[])).unwrap();
        assert!(out.contains("From: Alice <a@b.com>\r\n"));
        assert!(out.contains("To: Bob <b@c.com>\r\n"));
        assert!(out.contains("Subject: Hello\r\n"));
        assert!(out.contains("MIME-Version: 1.0\r\n"));
        assert!(out.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(out.contains("\r\n\r\nbody content"));
    }

    #[test]
    fn build_rfc5322_keeps_the_copies_replies_and_references() {
        let mut m = base_msg();
        m.raw_headers = Some(
            "{\"message_id\": \"mid-9@host\", \"cc\": \"Dee <d@c.com>\", \"reply_to\": \"r@c.com\", \"in_reply_to\": \"<p@host>\", \"references\": \"<q@host> <p@host>\"}"
                .to_string(),
        );
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.contains("Cc: Dee <d@c.com>\r\n"));
        assert!(out.contains("Reply-To: r@c.com\r\n"));
        assert!(out.contains("In-Reply-To: <p@host>\r\n"));
        assert!(out.contains("References: <q@host> <p@host>\r\n"));
    }

    #[test]
    fn build_rfc5322_puts_the_trust_notice_in_front_of_the_body() {
        let mut m = base_msg();
        m.raw_headers = Some("{\"is_html\": true, \"sender_unverified\": true}".to_string());
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.contains("X-Aster-Sender-Verified: no\r\n"));
        assert!(out.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(out.contains(&format!("\r\n\r\n{}\r\n\r\nbody content", crate::message_render::SENDER_UNVERIFIED_NOTE)));
    }

    #[test]
    fn the_header_block_and_text_part_match_the_downloaded_message() {
        let mut m = base_msg();
        m.raw_headers = Some("{\"is_html\": true, \"message_id\": \"mid-9@host\"}".to_string());
        let whole = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        let header = header_block(&m, &[]);
        assert!(header.ends_with("\r\n\r\n"));
        assert_eq!(whole, format!("{}{}", header, text_part(&m).0));
        assert!(text_part(&m).1);
        assert_eq!(message_size(&m, &[]), whole.len());
        m.raw_headers = Some("From: raw@x.com\nSubject: Raw Subject\n".to_string());
        assert_eq!(header_block(&m, &[]), "From: raw@x.com\r\nSubject: Raw Subject\r\n\r\n");
    }

    #[test]
    fn build_rfc5322_writes_the_date_as_an_rfc_5322_date() {
        let mut m = base_msg();
        m.date = Some("2026-05-21T10:00:00Z".to_string());
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.starts_with("Date: Thu, 21 May 2026 10:00:00 +0000\r\n"), "{}", out);
    }

    #[test]
    fn build_rfc5322_html_content_type() {
        let mut m = base_msg();
        m.raw_headers = Some("{\"is_html\": true}".to_string());
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.contains("Content-Type: text/html; charset=utf-8\r\n"));
    }

    #[test]
    fn build_rfc5322_includes_message_id() {
        let mut m = base_msg();
        m.raw_headers = Some("{\"message_id\": \"mid-9@host\"}".to_string());
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.contains("Message-ID: <mid-9@host>\r\n"));
    }

    #[test]
    fn build_rfc5322_uses_raw_header_block_when_present() {
        let mut m = base_msg();
        m.raw_headers = Some("From: raw@x.com\nSubject: Raw Subject\n".to_string());
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.starts_with("From: raw@x.com\r\nSubject: Raw Subject\r\n\r\n"));
        assert!(out.contains("body content"));
        assert!(!out.contains("MIME-Version"));
    }

    #[test]
    fn build_rfc5322_strips_injection_in_synthesized_headers() {
        let mut m = base_msg();
        m.subject = Some("evil\r\nBcc: attacker@x.com".to_string());
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.contains("Subject: evilBcc: attacker@x.com\r\n"));
        assert!(!out.contains("\r\nBcc:"));
    }

    #[test]
    fn build_rfc5322_handles_missing_optional_fields() {
        let mut m = base_msg();
        m.subject = None;
        m.recipients = None;
        m.date = None;
        m.body_text = None;
        let out = String::from_utf8(build_rfc5322(&m, &[])).unwrap();
        assert!(out.contains("From: Alice <a@b.com>\r\n"));
        assert!(!out.contains("Subject:"));
        assert!(!out.contains("To:"));
        assert!(out.ends_with("\r\n\r\n"));
    }
}
