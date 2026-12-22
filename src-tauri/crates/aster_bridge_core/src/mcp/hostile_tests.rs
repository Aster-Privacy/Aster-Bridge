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
use std::time::{Duration, Instant};

use super::{blocks, files, quotes, text};

const PIECES: &[&str] = &[
    "<", ">", "</", "/>", "<!--", "-->", "<div style=\"display:none\">", "</div>", "<style>", "</style>",
    "<script>", "<a href=\"javascript:x\">", "<a href='http://", "</a>", "<table><tr><td>", "<li>", "<br>",
    "<a =\">\"",
    "<blockquote>", "</blockquote>", "<![CDATA[", "&", "&#", "&#x110000;", "&#0;", "&amp;amp;", "&zwj;", ";",
    "\"", "'", "=", " ", "\t", "\r", "\n", "\r\n", "\u{0}", "\u{1b}[2J", "\u{7f}", "\u{ad}", "\u{200b}",
    "\u{200d}", "\u{202e}", "\u{2028}", "\u{fe0f}", "\u{e0041}", "\u{10ffff}", "\u{1f469}", "\u{0130}", "\u{df}",
    "e\u{301}", "\u{4e2d}\u{6587}", "\u{661}\u{662}\u{663}", ">", "> ", ">>", "> On Mon, Eve <eve@clinic.test> wrote:\n",
    "-----Original Message-----\n", "From: Eve <eve@clinic.test>\n", "Sent: ", "To: ", "Subject: ", "@", "<@>",
    "Content-Type: multipart/mixed; boundary=\"x\"\n\n", "--x\n", "--x--\n", "Content-Transfer-Encoding: base64\n",
    "code", "123456", "12 34 56", "1-2-3", "A1B2C3", "verification", "{\\rtf1 ", "\\u-1?", "{\\*", "}", "\\'",
    "PK\u{3}\u{4}", "%PDF-", "../", "..\\", "CON", ".", "C:\\", "BEGIN:VCALENDAR\n", "END:VCALENDAR\n",
];

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }

    fn mail(&mut self) -> String {
        let pieces = self.roll(60);
        (0..pieces).map(|_| PIECES[self.roll(PIECES.len())]).collect()
    }
}

fn read_every_way(input: &str) {
    let shown = text::from_html(input);
    text::clean(input);
    text::line(input, 7);
    text::page(&shown, 3, 5);
    text::without_hidden(input);
    quotes::without(input, |sender| sender.contains("clinic"));
    blocks::looks_like_code(input, &shown);
    blocks::sender_value(input);
    files::safe_name(input);
    files::can_run(input);
    for (name, content_type) in [
        ("a.txt", "text/plain"),
        ("a.html", "text/html; charset=utf-16"),
        ("a.eml", "message/rfc822"),
        ("a.ics", "text/calendar"),
        ("a.csv", "text/csv; charset=shift_jis"),
        ("a.docx", "application/octet-stream"),
    ] {
        files::readable(name, content_type, input.as_bytes());
    }
}

#[test]
fn strange_mail_never_breaks_a_reader() {
    let mut dice = Dice(0x5eed_a57e_0b41_d6e1);
    for _ in 0..4_000 {
        read_every_way(&dice.mail());
    }
}

#[test]
fn nothing_invisible_is_left_in_what_is_shown() {
    let mut dice = Dice(0x0ddb_a115_eed5_0001);
    for _ in 0..4_000 {
        let mail = dice.mail();
        for shown in [text::clean(&mail), text::from_html(&mail), text::line(&mail, 200)] {
            let escaped = shown.chars().find(|ch| {
                (ch.is_control() && *ch != '\n' && *ch != '\t')
                    || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200b}' | '\u{e0000}'..='\u{e007f}')
            });
            assert_eq!(escaped, None, "{mail:?}");
        }
    }
}

#[test]
fn a_saved_name_never_leaves_its_folder() {
    let mut dice = Dice(0xc0de_d00d_f11e_0007);
    for _ in 0..20_000 {
        let given = dice.mail();
        let name = files::safe_name(&given);
        assert!(!name.is_empty() && name != "." && name != "..", "{given:?} {name:?}");
        assert!(!name.contains(['/', '\\', ':', '\0', '\n']), "{given:?} {name:?}");
        assert!(name.len() <= 255, "{given:?} {name:?}");
    }
}

#[test]
fn a_huge_repeating_mail_is_read_quickly() {
    for piece in PIECES {
        let input = piece.repeat(400_000 / piece.len());
        let started = Instant::now();
        read_every_way(&input);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(20), "{piece:?} took {took:?}");
    }
}
