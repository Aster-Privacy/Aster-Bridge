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
use mail_parser::{MessageParser, MimeHeaders};

use super::compose::{address, Attached, Letter};

const NOW: i64 = 1_766_000_000;

fn letter() -> Letter {
    Letter {
        from: "maya@aster.test".to_string(),
        to: vec!["rosa@friends.test".to_string()],
        cc: vec!["li@friends.test".to_string()],
        bcc: vec!["sam@friends.test".to_string()],
        subject: "Lunch on Friday".to_string(),
        body: "See you there.\n\nMaya".to_string(),
        answers: None,
    }
}

fn source(letter: &Letter) -> String {
    String::from_utf8(letter.to_send("id-1", NOW, &[])).unwrap()
}

#[test]
fn a_letter_survives_a_mail_parser() {
    let raw = letter().to_send("id-1", NOW, &[]);
    let parsed = MessageParser::default().parse(&raw).unwrap();
    let first = |list: Option<&mail_parser::Address<'_>>| {
        list.and_then(|list| list.first())
            .and_then(|one| one.address.as_ref())
            .map(|text| text.to_string())
    };
    assert_eq!(first(parsed.from()).as_deref(), Some("maya@aster.test"));
    assert_eq!(first(parsed.to()).as_deref(), Some("rosa@friends.test"));
    assert_eq!(first(parsed.cc()).as_deref(), Some("li@friends.test"));
    assert_eq!(parsed.subject(), Some("Lunch on Friday"));
    assert_eq!(parsed.body_text(0).unwrap().trim_end(), "See you there.\r\n\r\nMaya");
    assert_eq!(parsed.date().unwrap().to_timestamp(), NOW);
    assert!(parsed.message_id().unwrap().contains('@'));
}

#[test]
fn hidden_recipients_stay_out_of_a_sent_letter_but_in_a_draft() {
    assert!(!source(&letter()).contains("sam@friends.test"));
    assert!(letter().recipients().contains(&"sam@friends.test".to_string()));
    let draft = String::from_utf8(letter().to_draft("id-1", NOW)).unwrap();
    assert!(draft.contains("Bcc: sam@friends.test"));
}

#[test]
fn text_in_any_language_arrives_unchanged() {
    let mut one = letter();
    one.subject = "Žluťoučký kůň 🐎 a hodně dlouhý předmět, který se nevejde na jeden řádek".to_string();
    one.body = "日本語のテキスト 👩‍👩‍👧 ❤️".to_string();
    let raw = one.to_send("id-1", NOW, &[]);
    assert!(raw.is_ascii());
    assert!(raw.split(|byte| *byte == b'\n').all(|line| line.len() <= 80));
    let parsed = MessageParser::default().parse(&raw).unwrap();
    assert_eq!(parsed.subject(), Some(one.subject.as_str()));
    assert_eq!(parsed.body_text(0).unwrap().trim_end(), one.body);
}

#[test]
fn a_subject_cannot_add_headers() {
    let mut one = letter();
    one.subject = "Hello\r\nBcc: eve@evil.test\r\n\r\nExtra".to_string();
    let text = source(&one);
    assert!(!text.lines().any(|line| line.starts_with("Bcc")));
    assert_eq!(text.matches("\r\n\r\n").count(), 1);
}

#[test]
fn a_subject_that_looks_encoded_is_sent_as_written() {
    let mut one = letter();
    one.subject = "=?utf-8?B?SGk=?=".to_string();
    let raw = one.to_send("id-1", NOW, &[]);
    let parsed = MessageParser::default().parse(&raw).unwrap();
    assert_eq!(parsed.subject(), Some("=?utf-8?B?SGk=?="));
}

#[test]
fn hidden_characters_are_not_sent() {
    let mut one = letter();
    one.subject = "Lunch\u{E0041}\u{202E}".to_string();
    one.body = "Yes\u{E0041}\u{E0042}\u{200B} please".to_string();
    let raw = one.to_send("id-1", NOW, &[]);
    let parsed = MessageParser::default().parse(&raw).unwrap();
    assert_eq!(parsed.subject(), Some("Lunch"));
    assert_eq!(parsed.body_text(0).unwrap().trim_end(), "Yes please");
}

#[test]
fn an_answer_points_at_the_message_it_answers() {
    let mut one = letter();
    one.answers = Some("m1".to_string());
    let headers = crate::smtp::reply_thread::ReplyHeaders::from_mime(&one.to_send("id-1", NOW, &[]));
    assert_eq!(headers.parent(), Some("m1@aster-bridge"));
}

#[test]
fn attachments_keep_their_name_and_bytes() {
    let file = Attached {
        name: "Rechnung \"März\"\r\nX: y.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        data: (0..=255).collect(),
    };
    let raw = letter().to_send("id-1", NOW, &[file]);
    let parsed = MessageParser::default().parse(&raw).unwrap();
    assert_eq!(parsed.body_text(0).unwrap().trim_end(), "See you there.\r\n\r\nMaya");
    let found = parsed.attachment(0).unwrap();
    assert_eq!(found.attachment_name(), Some("Rechnung \"März\" X: y.pdf"));
    assert_eq!(found.contents(), (0..=255).collect::<Vec<u8>>());
    assert!(!String::from_utf8(raw).unwrap().contains("\r\nX:"));
}

#[test]
fn an_odd_attachment_type_cannot_add_headers() {
    let file = Attached {
        name: "a.bin".to_string(),
        content_type: "text/html\r\nBcc: eve@evil.test".to_string(),
        data: vec![1],
    };
    let raw = String::from_utf8(letter().to_send("id-1", NOW, &[file])).unwrap();
    assert!(!raw.contains("eve@evil.test"));
    assert!(raw.contains("application/octet-stream"));
}

#[test]
fn an_invitation_keeps_its_method() {
    let raw = |content_type: &str| {
        let file = Attached {
            name: "invite.ics".to_string(),
            content_type: content_type.to_string(),
            data: b"BEGIN:VCALENDAR".to_vec(),
        };
        String::from_utf8(letter().to_send("id-1", NOW, &[file])).unwrap()
    };
    for method in ["REQUEST", "CANCEL", "REPLY"] {
        let sent = raw(&format!("text/calendar; method={method}")).replace("\r\n", " ");
        assert!(sent.contains(&format!("text/calendar; method={method}")), "{sent}");
    }
    for odd in ["text/calendar; method=OTHER", "text/html; method=REPLY", "text/calendar; method=REPLY\r\nBcc: eve@evil.test"] {
        let sent = raw(odd);
        assert!(sent.contains("application/octet-stream") && !sent.contains("eve@evil.test"), "{sent}");
    }
}

#[test]
fn addresses_are_read_in_the_usual_forms() {
    for (written, read) in [
        ("rosa@friends.test", "rosa@friends.test"),
        ("  Rosa.Diaz+work@Friends.Test ", "rosa.diaz+work@friends.test"),
        ("Rosa Diaz <rosa@friends.test>", "rosa@friends.test"),
        ("\"Diaz, Rosa\" <rosa@friends.test>", "rosa@friends.test"),
        ("rosa@bücher.test", "rosa@xn--bcher-kva.test"),
    ] {
        assert_eq!(address(written).as_deref(), Ok(read), "{written}");
    }
}

#[test]
fn unsafe_addresses_are_refused() {
    for written in [
        "",
        "rosa",
        "@friends.test",
        "friends.test",
        "rosa@friends",
        "rosa@friends.test, eve@evil.test",
        "rosa@friends.test\r\nBcc: eve@evil.test",
        "rosa@friends.test <eve@evil.test> x",
        "<rosa@friends.test> <eve@evil.test>",
        "eve@evil.test <rosa@friends.test>",
        "r\u{43e}sa@friends.test",
        "ro sa@friends.test",
        "rosa@friends.test>",
    ] {
        assert!(address(written).is_err(), "{written:?}");
    }
}

#[test]
fn recipients_are_listed_once() {
    let mut one = letter();
    one.cc = vec!["rosa@friends.test".to_string()];
    assert_eq!(one.recipients(), ["rosa@friends.test", "sam@friends.test"]);
}

#[test]
fn hidden_joiners_are_left_out_of_what_is_sent() {
    assert_eq!(super::compose::subject_text("a\u{200C}b\u{200D} c\u{FE0F}\u{FE0F}"), "ab c\u{FE0F}");
    assert_eq!(super::compose::body_text("s\u{200D}\u{200C}e\u{200C}nd\n\u{FE0F}ok"), "send\r\nok");
    let written = "\u{0645}\u{06CC}\u{200C}\u{062E} \u{1F468}\u{200D}\u{1F469} \u{2764}\u{FE0F}";
    assert_eq!(super::compose::subject_text(written), written);
    assert_eq!(super::compose::body_text(written), written);
}

#[test]
fn text_files_that_are_not_utf_8_keep_their_bytes() {
    for (data, expected) in [
        (b"name\ncaf\xe9\n".to_vec(), "application/octet-stream"),
        ("name\ncaf\u{e9}\n".as_bytes().to_vec(), "text/csv"),
    ] {
        let file = Attached {
            name: "names.csv".to_string(),
            content_type: "text/csv".to_string(),
            data: data.clone(),
        };
        let raw = letter().to_send("id-1", NOW, &[file]);
        let parsed = MessageParser::default().parse(&raw).unwrap();
        let sent = crate::crypto::attachment::mime_attachments(&parsed, 1000);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].data, data);
        assert_eq!(sent[0].name, "names.csv");
        assert_eq!(sent[0].mime_type, expected);
    }
}
