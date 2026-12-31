//
// Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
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
use mail_parser::{MessageParser, MimeHeaders};

use crate::crypto::attachment::{placeholder_filename, DEFAULT_ATTACHMENT_CONTENT_TYPE};
use crate::crypto::external_pgp_key::ExternalPgpKey;
use crate::db::CachedAttachment;

const PGP_MESSAGE_ARMOR: &str = "-----BEGIN PGP MESSAGE-----";
const MAX_PART_BYTES: usize = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_PARTS: usize = 100;
const SKIPPED_TYPES: [&str; 7] = [
    "application/pgp-signature",
    "application/pgp-keys",
    "application/pgp-encrypted",
    "application/pkcs7-signature",
    "application/x-pkcs7-signature",
    "text/rfc822-headers",
    "multipart/encrypted",
];

#[derive(Debug, Default)]
pub struct DecryptedMime {
    pub owner_signature_verified: bool,
    protected_sender: Option<String>,
    names_no_sender: bool,
    is_bare: bool,
    pub html: Option<String>,
    pub text: Option<String>,
    pub attachments: Vec<CachedAttachment>,
}

impl DecryptedMime {
    pub fn confirms_sender(&self, outer_sender: &str) -> bool {
        self.owner_signature_verified && self.protected_sender.as_deref().is_some_and(|sender| {
            !sender.is_empty() && sender.eq_ignore_ascii_case(outer_sender.trim())
        })
    }

    pub fn is_signed_by_owner_as(&self, is_own_address: impl Fn(&str) -> bool) -> bool {
        self.owner_signature_verified
            && match self.protected_sender.as_deref() {
                Some(sender) => is_own_address(sender),
                None => self.names_no_sender,
            }
    }

    pub fn is_bare(&self) -> bool {
        self.is_bare
    }

    pub fn body(&self) -> Option<(String, bool)> {
        self.html
            .clone()
            .map(|h| (h, true))
            .or_else(|| self.text.clone().map(|t| (t, false)))
    }
}

const VERSION_PART_MAX_BYTES: i64 = 64;

pub fn is_placeholder_part(filename: &str, content_type: &str, size: i64) -> bool {
    let content_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let filename = filename.trim().to_lowercase();
    if content_type == "application/pgp-encrypted" {
        return true;
    }
    if filename == "encrypted.asc" {
        return content_type == "application/octet-stream";
    }
    filename == "version.txt" && (1..=VERSION_PART_MAX_BYTES).contains(&size)
}

pub fn is_armored_message(body: &str) -> bool {
    body.trim_start().starts_with(PGP_MESSAGE_ARMOR)
}

pub fn contains_armored_message(body: &str) -> bool {
    body.contains(PGP_MESSAGE_ARMOR)
}

pub fn open_armored_body(
    armored: &str,
    identity_key: Option<&str>,
    previous_keys: &[String],
    passphrase: &[u8],
    external_key: Option<&ExternalPgpKey>,
) -> Option<DecryptedMime> {
    if !is_armored_message(armored) {
        return None;
    }
    let (plain, origin) = crate::crypto::envelope::open_own_pgp(
        armored.trim(),
        identity_key,
        previous_keys,
        passphrase,
        external_key,
    )
    .ok()?;
    let mut opened = parse_decrypted(&plain);
    opened.owner_signature_verified = origin.authenticated();
    Some(opened)
}

pub fn parse_decrypted(plain: &[u8]) -> DecryptedMime {
    use crate::parsed_mail::{has_html_body, has_plain_body, joined_html, joined_text, parse_mail};

    if !looks_like_mime(plain) {
        return DecryptedMime {
            text: Some(String::from_utf8_lossy(plain).into_owned()),
            names_no_sender: true,
            is_bare: true,
            ..DecryptedMime::default()
        };
    }
    let Some(parsed) = parse_mail(plain) else {
        return DecryptedMime {
            text: Some(String::from_utf8_lossy(plain).into_owned()),
            ..DecryptedMime::default()
        };
    };
    let html = joined_html(&parsed).filter(|html| has_html_body(&parsed) && !html.trim().is_empty());
    let text = joined_text(&parsed).filter(|text| has_plain_body(&parsed) && !text.trim().is_empty());
    let mut attachments = Vec::new();
    let mut total = 0usize;
    for id in parsed.attachments.iter().copied() {
        if attachments.len() >= MAX_PARTS {
            break;
        }
        let Some(part) = parsed.part(id) else { continue };
        let content_type = part_type(part);
        if SKIPPED_TYPES.contains(&content_type.as_str()) {
            continue;
        }
        let data = part.contents();
        if data.is_empty() || data.len() > MAX_PART_BYTES || total + data.len() > MAX_TOTAL_BYTES {
            continue;
        }
        total += data.len();
        let seq = attachments.len() as i64;
        let content_id = part
            .content_id()
            .map(|c| c.trim().trim_matches(&['<', '>'][..]).to_string())
            .filter(|c| !c.is_empty());
        let disposition_inline = part
            .content_disposition()
            .map(|d| d.ctype().eq_ignore_ascii_case("inline"))
            .unwrap_or(false);
        let name = part
            .attachment_name()
            .map(|n| n.chars().filter(|c| !c.is_control()).collect::<String>())
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| placeholder_filename(seq, &content_type));
        attachments.push(CachedAttachment {
            seq,
            name,
            is_inline: content_id.is_some() && (disposition_inline || part.attachment_name().is_none()),
            content_type,
            content_id,
            size: data.len() as i64,
            data: data.to_vec(),
        });
    }
    let protected_sender = corroborated_sender(&parsed);
    let names_no_sender = names_no_sender(&parsed);
    DecryptedMime {
        html,
        text,
        attachments,
        protected_sender,
        names_no_sender,
        ..DecryptedMime::default()
    }
}

fn names_no_sender(message: &mail_parser::Message<'_>) -> bool {
    !message.parts.iter().any(|part| {
        part_type(part) == "text/rfc822-headers"
            || part.headers.iter().any(|h| h.name == mail_parser::HeaderName::From)
    })
}

fn single_sender(message: &mail_parser::Message<'_>) -> Option<String> {
    if message.headers().iter().filter(|h| h.name == mail_parser::HeaderName::From).count() != 1 {
        return None;
    }
    let mut senders = message.from()?.iter();
    let sender = senders.next()?.address()?.trim();
    (!sender.is_empty() && senders.next().is_none()).then(|| sender.to_string())
}

fn corroborated_sender(message: &mail_parser::Message<'_>) -> Option<String> {
    let sender = single_sender(message)?;
    let root = message.root_part();
    for &id in root.sub_parts().unwrap_or_default() {
        let part = message.part(id)?;
        if part_type(part) != "text/rfc822-headers"
            || part.content_disposition().is_some_and(|d| d.is_attachment())
        {
            continue;
        }
        let version = part.content_type().and_then(|ct| ct.attribute("protected-headers"))
            .or_else(|| root.content_type().and_then(|ct| ct.attribute("protected-headers")));
        let Some(version) = version else { continue };
        if !version.eq_ignore_ascii_case("v1") || part.is_encoding_problem || part.contents().len() > MAX_PART_BYTES {
            return None;
        }
        let mut bytes = part.contents().to_vec();
        bytes.extend_from_slice(b"\r\n\r\n");
        let headers = MessageParser::default().parse_headers(bytes.as_slice())?;
        if headers.headers().iter().any(|h| h.name == mail_parser::HeaderName::From)
            && !sender.eq_ignore_ascii_case(&single_sender(&headers)?)
        {
            return None;
        }
    }
    Some(sender)
}

fn looks_like_mime(plain: &[u8]) -> bool {
    plain
        .split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .take_while(|line| !line.is_empty())
        .any(|line| line.get(..13).is_some_and(|name| name.eq_ignore_ascii_case(b"content-type:")))
}

fn part_type(part: &mail_parser::MessagePart<'_>) -> String {
    part.content_type()
        .map(|ct| match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub),
            None => ct.ctype().to_string(),
        })
        .map(|t| t.to_ascii_lowercase())
        .unwrap_or_else(|| DEFAULT_ATTACHMENT_CONTENT_TYPE.to_string())
}

#[cfg(test)]
pub(crate) mod fixtures {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    pub const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, b'I', b'H', b'D', b'R'];
    pub const PDF: &[u8] = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n";
    pub const NOTES_TEXT: &str = "caf\u{e9} = cr\u{e8}me br\u{fb}l\u{e9}e\r\nline two with = sign";
    pub const REPORT_NAME: &str = "\u{43e}\u{442}\u{447}\u{451}\u{442}.bin";
    pub const NOTES_NAME: &str = "r\u{e9}sum\u{e9} notes.txt";

    pub fn big_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + i / 7) % 251) as u8).collect()
    }

    fn wrapped_base64(data: &[u8]) -> String {
        let encoded = STANDARD.encode(data);
        encoded
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    pub fn forwarded_tree(big: &[u8]) -> Vec<u8> {
        let png = wrapped_base64(PNG);
        let pdf = wrapped_base64(PDF);
        let report = wrapped_base64(big);
        [
            "Content-Type: multipart/mixed; boundary=\"outer\"; protected-headers=\"v1\"",
            "Subject: Forwarded report",
            "",
            "--outer",
            "Content-Type: text/rfc822-headers; protected-headers=\"v1\"",
            "Content-Disposition: inline",
            "",
            "Subject: Forwarded report",
            "",
            "--outer",
            "Content-Type: multipart/alternative; boundary=\"alt\"",
            "",
            "--alt",
            "Content-Type: text/plain; charset=utf-8",
            "",
            "See the attached report.",
            "--alt",
            "Content-Type: multipart/related; boundary=\"rel\"",
            "",
            "--rel",
            "Content-Type: text/html; charset=utf-8",
            "",
            "<p>See the attached report.</p><img src=\"cid:chart@forward\">",
            "--rel",
            "Content-Type: image/png",
            "Content-Transfer-Encoding: base64",
            "Content-ID: <chart@forward>",
            "Content-Disposition: inline",
            "",
            &png,
            "--rel--",
            "--alt--",
            "--outer",
            "Content-Type: application/pdf; name=\"report.pdf\"",
            "Content-Disposition: attachment; filename=\"report.pdf\"",
            "Content-Transfer-Encoding: base64",
            "",
            &pdf,
            "--outer",
            "Content-Type: text/plain; charset=utf-8",
            "Content-Disposition: attachment; filename*=utf-8''r%C3%A9sum%C3%A9%20notes.txt",
            "Content-Transfer-Encoding: quoted-printable",
            "",
            "caf=C3=A9 =3D cr=C3=A8me br=C3=BBl=C3=A9e",
            "line two with =3D sign",
            "--outer",
            "Content-Type: application/octet-stream; name=\"=?utf-8?B?0L7RgtGH0ZHRgi5iaW4=?=\"",
            "Content-Disposition: attachment; filename=\"=?utf-8?B?0L7RgtGH0ZHRgi5iaW4=?=\"",
            "Content-Transfer-Encoding: base64",
            "",
            &report,
            "--outer",
            "Content-Type: application/pgp-signature; name=\"signature.asc\"",
            "",
            "-----BEGIN PGP SIGNATURE-----",
            "c2lnbmF0dXJl",
            "-----END PGP SIGNATURE-----",
            "--outer--",
            "",
        ]
        .join("\r\n")
        .into_bytes()
    }

    pub const SIGNED_PDF_NAME: &str = "invoice.pdf";
    pub const SIGNED_PNG_NAME: &str = "scan.png";

    pub fn signed_mixed_tree() -> Vec<u8> {
        let png = wrapped_base64(PNG);
        let pdf = wrapped_base64(PDF);
        [
            "Content-Type: multipart/signed; boundary=\"sig\"; micalg=pgp-sha256; protocol=\"application/pgp-signature\"",
            "",
            "--sig",
            "Content-Type: multipart/mixed; boundary=\"mixed\"",
            "",
            "--mixed",
            "Content-Type: multipart/alternative; boundary=\"alt\"",
            "",
            "--alt",
            "Content-Type: text/plain; charset=utf-8",
            "",
            "Invoice and scan attached.",
            "--alt",
            "Content-Type: text/html; charset=utf-8",
            "",
            "<p>Invoice and scan attached.</p>",
            "--alt--",
            "--mixed",
            "Content-Type: application/pdf; name=\"invoice.pdf\"",
            "Content-Disposition: attachment; filename=\"invoice.pdf\"",
            "Content-Transfer-Encoding: base64",
            "",
            &pdf,
            "--mixed",
            "Content-Type: image/png; name=\"scan.png\"",
            "Content-Disposition: attachment; filename=\"scan.png\"",
            "Content-Transfer-Encoding: base64",
            "",
            &png,
            "--mixed--",
            "--sig",
            "Content-Type: application/pgp-signature; name=\"signature.asc\"",
            "",
            "-----BEGIN PGP SIGNATURE-----",
            "c2lnbmF0dXJl",
            "-----END PGP SIGNATURE-----",
            "--sig--",
            "",
        ]
        .join("\r\n")
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::crypto::attachment::sha256_hex;

    fn by_name<'a>(parts: &'a [CachedAttachment], name: &str) -> &'a CachedAttachment {
        parts
            .iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("missing {name}: {:?}", parts.iter().map(|p| &p.name).collect::<Vec<_>>()))
    }

    #[test]
    fn emails_deep_inside_emails_are_put_away_safely() {
        let mail = format!("{}Subject: Last\r\n\r\nDeep", "Content-Type: message/rfc822\r\n\r\n".repeat(100_000));
        assert!(looks_like_mime(mail.as_bytes()));
        parse_decrypted(mail.as_bytes());
    }

    #[test]
    fn nested_tree_yields_every_attachment_with_names_types_and_bytes() {
        let big = big_payload(4096);
        let opened = parse_decrypted(&forwarded_tree(&big));
        assert_eq!(
            opened.body(),
            Some(("<p>See the attached report.</p><img src=\"cid:chart@forward\">".to_string(), true))
        );
        assert_eq!(opened.text.as_deref(), Some("See the attached report."));
        assert_eq!(opened.attachments.len(), 4);

        let chart = opened
            .attachments
            .iter()
            .find(|p| p.content_id.as_deref() == Some("chart@forward"))
            .unwrap();
        assert_eq!(chart.content_type, "image/png");
        assert!(chart.is_inline);
        assert_eq!(chart.data, PNG);

        let pdf = by_name(&opened.attachments, "report.pdf");
        assert_eq!(pdf.content_type, "application/pdf");
        assert!(!pdf.is_inline);
        assert_eq!(pdf.data, PDF);

        let notes = by_name(&opened.attachments, NOTES_NAME);
        assert_eq!(notes.content_type, "text/plain");
        assert_eq!(String::from_utf8(notes.data.clone()).unwrap(), NOTES_TEXT);

        let report = by_name(&opened.attachments, REPORT_NAME);
        assert_eq!(sha256_hex(&report.data), sha256_hex(&big));
        assert_eq!(report.size, big.len() as i64);
    }

    #[test]
    fn placeholder_parts_match_the_outer_pgp_mime_rows_only() {
        assert!(is_placeholder_part(
            "version.txt",
            "application/pgp-encrypted",
            10
        ));
        assert!(is_placeholder_part(
            "",
            "Application/PGP-Encrypted; charset=us-ascii",
            0
        ));
        assert!(is_placeholder_part(
            " Encrypted.ASC ",
            "application/octet-stream",
            4096
        ));
        assert!(is_placeholder_part(
            "encrypted.asc",
            "application/pgp-encrypted",
            4096
        ));
        assert!(is_placeholder_part("VERSION.TXT", "text/plain", 10));
        assert!(is_placeholder_part("version.txt", "text/plain", 64));
        assert!(!is_placeholder_part("version.txt", "text/plain", 0));
        assert!(!is_placeholder_part("version.txt", "text/plain", 65));
        assert!(!is_placeholder_part("encrypted.asc", "text/plain", 100));
        assert!(!is_placeholder_part("report.pdf", "application/pdf", 10));
        assert!(!is_placeholder_part(
            "notes.asc",
            "application/octet-stream",
            10
        ));
    }

    #[test]
    fn signature_and_protected_header_parts_are_not_attachments() {
        let opened = parse_decrypted(&forwarded_tree(b"x"));
        assert!(opened.attachments.iter().all(|p| p.content_type != "application/pgp-signature"));
        assert!(opened.attachments.iter().all(|p| p.content_type != "text/rfc822-headers"));
    }

    #[test]
    fn continued_and_q_encoded_names_are_decoded() {
        let raw = [
            "Content-Type: multipart/mixed; boundary=\"b\"",
            "",
            "--b",
            "Content-Type: text/plain",
            "",
            "body",
            "--b",
            "Content-Type: application/zip",
            "Content-Disposition: attachment; filename*0*=utf-8''%E6%97%A5%E6%9C%AC; filename*1*=%E8%AA%9E.zip",
            "Content-Transfer-Encoding: base64",
            "",
            "UEsDBA==",
            "--b",
            "Content-Type: text/csv; name=\"=?utf-8?Q?d=C3=A9j=C3=A0_vu.csv?=\"",
            "Content-Disposition: attachment",
            "",
            "a,b",
            "--b--",
            "",
        ]
        .join("\r\n");
        let opened = parse_decrypted(raw.as_bytes());
        let names: Vec<&str> = opened.attachments.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["\u{65e5}\u{672c}\u{8a9e}.zip", "d\u{e9}j\u{e0} vu.csv"]);
        assert_eq!(opened.attachments[0].data, b"PK\x03\x04");
    }

    #[test]
    fn detects_mime_after_long_headers_but_never_in_the_body() {
        let long = format!("{}Content-Type: text/plain\r\n\r\nhello", "X-Trace: abcdef\r\n".repeat(1100));
        assert!(looks_like_mime(long.as_bytes()));
        assert!(!looks_like_mime(b"Hello\r\n\r\nContent-Type: text/plain"));
    }

    #[test]
    fn plain_payload_without_headers_is_body_text_only() {
        let opened = parse_decrypted(b"Hello there,\r\n\r\nNo files here.");
        assert_eq!(opened.body(), Some(("Hello there,\r\n\r\nNo files here.".to_string(), false)));
        assert!(opened.attachments.is_empty());
    }

    #[test]
    fn mime_body_without_attachments_keeps_only_the_body() {
        let opened = parse_decrypted(b"Content-Type: text/plain; charset=utf-8\r\n\r\nJust words.");
        assert_eq!(opened.body(), Some(("Just words.".to_string(), false)));
        assert!(opened.attachments.is_empty());
    }

    #[test]
    fn armored_body_opens_with_own_key_signed_or_not() {
        let key = aster_crypto::generate_keypair("throwaway test key", "test-key@example.invalid").unwrap();
        let secret = key.to_armored().unwrap();
        let big = big_payload(3 * 1024 * 1024);
        let tree = forwarded_tree(&big);
        let unsigned = aster_crypto::encrypt_message(&tree, &[&key.public_key()]).unwrap();
        let signed = aster_crypto::encrypt_and_sign_with_passphrase(&tree, &[&key.public_key()], &key, "").unwrap();
        for (armored, verified) in [(unsigned, false), (signed, true)] {
            let armored = String::from_utf8(armored).unwrap();
            assert!(is_armored_message(&armored));
            let opened = open_armored_body(&armored, Some(&secret), &[], b"", None).unwrap();
            assert_eq!(opened.owner_signature_verified, verified);
            assert_eq!(opened.attachments.len(), 4);
            let report = by_name(&opened.attachments, REPORT_NAME);
            assert_eq!(sha256_hex(&report.data), sha256_hex(&big));
        }
    }

    fn message_with_reported_sender(root: &str, part_type: &str, headers: &str) -> DecryptedMime {
        let source = format!(
            "{root}Content-Type: multipart/mixed; boundary=base; protected-headers=v1\r\n\r\n\
             --base\r\nContent-Type: {part_type}\r\n\r\n{headers}\r\n\
             --base\r\nContent-Type: text/plain\r\n\r\nhello\r\n--base--\r\n"
        );
        parse_decrypted(source.as_bytes())
    }

    #[test]
    fn protected_sender_must_agree_with_the_signed_message() {
        let root = "From: Me <me@example.org>\r\n";
        let kind = "text/rfc822-headers; protected-headers=\"v1\"";
        for (headers, matches) in [
            ("From: ME@example.org", true),
            ("Subject: hello", true),
            ("From: other@example.org", false),
            ("From: me@example.org, other@example.org", false),
            ("From: me@example.org\r\nFrom: other@example.org", false),
        ] {
            let mut opened = message_with_reported_sender(root, kind, headers);
            assert!(!opened.confirms_sender("me@example.org"));
            opened.owner_signature_verified = true;
            assert_eq!(opened.confirms_sender("me@example.org"), matches, "{headers}");
            assert_eq!(opened.body().unwrap().0.trim(), "hello");
            assert!(opened.attachments.is_empty());
        }
    }

    #[test]
    fn a_header_part_cannot_supply_or_replace_the_message_sender() {
        let kind = "text/rfc822-headers; protected-headers=v1";
        for root in ["", "From: me@example.org\r\nFrom: other@example.org\r\n"] {
            let mut opened = message_with_reported_sender(root, kind, "From: me@example.org");
            opened.owner_signature_verified = true;
            assert!(!opened.confirms_sender("me@example.org"));
        }
        let mut forwarded = message_with_reported_sender(
            "From: me@example.org\r\n",
            "message/rfc822",
            "From: original@example.org\r\nContent-Type: multipart/mixed; boundary=nested\r\n\r\n\
             --nested\r\nContent-Type: text/rfc822-headers; protected-headers=v1\r\n\r\n\
             From: original@example.org\r\n--nested--",
        );
        forwarded.owner_signature_verified = true;
        assert!(forwarded.confirms_sender("me@example.org"));
        assert!(!forwarded.confirms_sender("original@example.org"));
    }

    #[test]
    fn protected_from_must_match_and_be_signed() {
        let mut opened = parse_decrypted(b"From: me@example.org\r\nContent-Type: text/plain\r\n\r\nhello");
        assert!(!opened.confirms_sender("me@example.org"));
        opened.owner_signature_verified = true;
        assert!(opened.confirms_sender("ME@example.org"));
        assert!(!opened.confirms_sender("other@example.org"));
    }

    #[test]
    fn armored_body_for_someone_else_stays_closed() {
        let ours = aster_crypto::generate_keypair("throwaway test key", "test-key@example.invalid").unwrap();
        let theirs = aster_crypto::generate_keypair("other test key", "other-key@example.invalid").unwrap();
        let armored =
            aster_crypto::encrypt_message(b"Content-Type: text/plain\r\n\r\nhi", &[&theirs.public_key()]).unwrap();
        let armored = String::from_utf8(armored).unwrap();
        let ours = ours.to_armored().unwrap();
        assert!(open_armored_body(&armored, Some(&ours), &[], b"", None).is_none());
    }

    fn forwarded_headers() -> Vec<String> {
        let mut lines = vec![
            "From: \"Store 'notices at sender.invalid'\" <shop+notices=sender.invalid@relay.invalid>".to_string(),
            "To: shop@relay.invalid".to_string(),
            "Subject: =?utf-8?Q?Store=C2=AE_status?=".to_string(),
            "Feedback-ID: 1.sender:status".to_string(),
            "Message-ID: <synthetic-1@sender.invalid>".to_string(),
        ];
        for hop in 0..6 {
            lines.push(format!(
                "Received: from relay{hop}.sender.invalid (relay{hop}.sender.invalid [192.0.2.{}])\r\n\tby mx{hop}.relay.invalid (Postfix) with ESMTPS id ABCDEF{hop}\r\n\tfor <shop@relay.invalid>; Mon, 7 Dec 2026 10:0{hop}:00 +0000 (UTC)",
                hop + 10
            ));
        }
        lines.extend(
            [
                "X-AnonAddy-Authentication-Results: dkim=pass; spf=pass; dmarc=pass",
                "X-AnonAddy-Original-Sender: notices@sender.invalid",
                "X-AnonAddy-Original-From-Header: Store <notices@sender.invalid>",
                "Date: Mon, 07 Dec 2026 10:10:00 +0000",
                "MIME-Version: 1.0",
            ]
            .map(str::to_string),
        );
        lines
    }

    fn assert_no_forwarded_headers(shown: &str) {
        for leaked in ["Received: from", "X-AnonAddy-Original-Sender", "Feedback-ID", "=?utf-8?Q?"] {
            assert!(!shown.contains(leaked), "{leaked} leaked into {shown}");
        }
    }

    #[test]
    fn protected_headers_forward_opens_to_its_html_body() {
        let mut lines = forwarded_headers();
        lines.extend(
            [
                "Content-Type: multipart/alternative;\r\n boundary=\"=_synthetic\";\r\n protected-headers=\"v1\"",
                "",
                "--=_synthetic",
                "Content-Type: text/plain; charset=utf-8",
                "Content-Transfer-Encoding: quoted-printable",
                "",
                "Your order is out for delivery.",
                "--=_synthetic",
                "Content-Type: text/html; charset=utf-8",
                "Content-Transfer-Encoding: quoted-printable",
                "",
                "<div style=3D\"font-size:12px\">This email was sent to your alias</div>",
                "<p>Your order is out for delivery.</p>",
                "--=_synthetic--",
                "",
            ]
            .map(str::to_string),
        );
        let raw = lines.join("\r\n");
        let key = aster_crypto::generate_keypair("throwaway test key", "test-key@example.invalid").unwrap();
        let armored = aster_crypto::encrypt_message(raw.as_bytes(), &[&key.public_key()]).unwrap();
        let armored = String::from_utf8(armored).unwrap();
        let secret = key.to_armored().unwrap();
        let opened = open_armored_body(&armored, Some(&secret), &[], b"", None).unwrap();
        let (body, is_html) = opened.body().unwrap();
        assert!(is_html);
        assert!(body.contains("<p>Your order is out for delivery.</p>"));
        assert!(body.contains("<div style=\"font-size:12px\">"));
        assert_no_forwarded_headers(&body);
        assert!(opened.attachments.is_empty());
    }

    #[test]
    fn protected_headers_text_only_forward_opens_to_its_text() {
        let mut lines = forwarded_headers();
        lines.extend(
            [
                "Content-Type: text/plain; charset=utf-8; protected-headers=\"v1\"",
                "Content-Transfer-Encoding: quoted-printable",
                "",
                "Your order is out for delivery.",
                "--",
                "",
            ]
            .map(str::to_string),
        );
        let opened = parse_decrypted(lines.join("\r\n").as_bytes());
        let (body, is_html) = opened.body().unwrap();
        assert!(!is_html);
        assert!(body.starts_with("Your order is out for delivery."));
        assert_no_forwarded_headers(&body);
    }

    #[test]
    fn decrypted_mail_keeps_every_text_part() {
        use crate::parsed_mail::fixtures::{multipart, FIRST_TEXT, HTML, IMAGE, LAST_TEXT, NOTES, PDF};

        let opened = parse_decrypted(&multipart("mixed", &[FIRST_TEXT, PDF, LAST_TEXT]));
        assert_eq!(opened.body(), Some(("Before the file.\r\nAfter the file.".to_string(), false)));
        assert_eq!(opened.attachments.len(), 1);
        let opened = parse_decrypted(&multipart("mixed", &[HTML, PDF, LAST_TEXT]));
        let (body, is_html) = opened.body().unwrap();
        assert!(is_html);
        assert!(body.contains("<p>Styled words.</p>") && body.contains("After the file."), "{body}");
        let opened = parse_decrypted(&multipart("mixed", &[IMAGE, HTML]));
        assert_eq!(opened.body(), Some(("<p>Styled words.</p>".to_string(), true)));
        assert_eq!(opened.text, None);
        let opened = parse_decrypted(&multipart("mixed", &[FIRST_TEXT, NOTES]));
        assert_eq!(opened.body(), Some(("Before the file.".to_string(), false)));
        assert_eq!(opened.attachments[0].name, "notes.txt");
    }
}
