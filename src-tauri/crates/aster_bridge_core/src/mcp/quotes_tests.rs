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
use super::quotes::without;

const GONE: &str = "[Quoted text not shown]";

fn seen(text: &str) -> String {
    without(text, |line| line.contains("@clinic.test"))
}

#[test]
fn a_quote_from_a_blocked_sender_is_left_out() {
    for text in [
        "Thanks!\n\nOn Fri, Dec 18, 2026 at 12:00 Doctor <doctor@clinic.test> wrote:\n> Your results\n> are back.",
        "Thanks!\n\nOn Fri, Dec 18, 2026 at 12:00 Doctor <doctor@clinic.test>\nwrote:\n\n> Your results\n>\n> are back.",
        "Thanks!\n\nAm 18.12.2026 um 12:00 schrieb Doctor <doctor@clinic.test>:\nYour results\n\nare back.",
        "Thanks!\n\nFrom: Doctor <doctor@clinic.test>\nSent: Friday\nTo: Rosa\nSubject: Results\n\nYour results are back.",
        "Thanks!\n\n*Von:* Doctor <doctor@clinic.test>\n\nYour results are back.",
        "Thanks!\n\nLähettäjä: Doctor <doctor@clinic.test>\nAika: perjantai\nAihe: Results\n\nYour results are back.",
    ] {
        assert_eq!(seen(text), format!("Thanks!\n\n{GONE}"), "{text}");
    }
}

#[test]
fn a_header_split_over_lines_is_left_out() {
    for header in [
        "From:\nDoctor <doctor@clinic.test>\nSent: Friday\nTo: Rosa\nSubject: Results",
        "From: Doctor\n<doctor@clinic.test>\nSent: Friday\nTo: Rosa",
        "From:\n\nDoctor <doctor@clinic.test>\n\nSent:\n\nFriday",
        "From:\nDoctor <doctor@clinic.test>",
        "From: Doctor\ndoctor@clinic.test",
        "From: The Doctor of the\nLong Name Clinic <doctor@clinic.test>\nSent: Friday",
        "*From:*\nDoctor\n<doctor@clinic.test>\n*Sent:* Friday",
        "From:\nDoctor\nSent:\nFriday\nTo:\nRosa",
        "Sent: Friday\nFrom:\nDoctor <doctor@clinic.test>\nTo: Rosa",
    ] {
        let left = seen(&format!("Thanks!\n\n{header}\n\nYour results are back."));
        assert!(left.starts_with("Thanks!") && left.ends_with(GONE), "{header}: {left}");
        assert!(!left.contains("results are back") && !left.contains("clinic"), "{header}: {left}");
    }
    let quoted = "Yes.\n> From:\n> Doctor <doctor@clinic.test>\n> Sent: Friday\n>\n> Your results\nRosa";
    assert_eq!(seen(quoted), format!("Yes.\n{GONE}\nRosa"));
}

#[test]
fn a_split_header_in_a_web_page_is_left_out() {
    for html in [
        "<div>Thanks!</div><div>From:</div><div>Doctor &lt;doctor@clinic.test&gt;</div><div>Sent: Friday</div><div>Your results</div>",
        "<p>Thanks!</p><p>From:</p><p>Doctor &lt;doctor@clinic.test&gt;</p><p>Sent: Friday</p><p>Your results</p>",
        "<p>Thanks!</p><table><tr><td>From:</td><td>Doctor &lt;doctor@clinic.test&gt;</td></tr><tr><td>Sent:</td><td>Friday</td></tr></table><p>Your results</p>",
    ] {
        let text = seen(&super::text::from_html(html));
        assert!(text.contains("Thanks!") && text.ends_with(GONE), "{text}");
        assert!(!text.contains("results"), "{text}");
    }
}

#[test]
fn a_reply_below_the_quote_stays() {
    assert_eq!(
        seen("On Friday, doctor@clinic.test wrote:\n> Your results\n\nGood news!\n\nRosa"),
        format!("{GONE}\nGood news!\n\nRosa")
    );
}

#[test]
fn only_the_blocked_part_of_a_nested_quote_goes() {
    assert_eq!(
        seen("Yes.\n\nOn Friday, maya@aster.test wrote:\n> Is it bad?\n> On Thursday, doctor@clinic.test wrote:\n> > Your results\n> > are back.\n> Tell me.\n\nRosa"),
        format!("Yes.\n\nOn Friday, maya@aster.test wrote:\n> Is it bad?\n{GONE}\n> Tell me.\n\nRosa")
    );
}

#[test]
fn a_forwarded_message_inside_a_quote_ends_with_the_quote() {
    assert_eq!(
        seen("> See below\n> From: doctor@clinic.test\n> Your results\nWhat now?"),
        format!("> See below\n{GONE}\nWhat now?")
    );
}

#[test]
fn ordinary_mentions_stay() {
    for text in [
        "Write to doctor@clinic.test for an appointment.",
        "On Friday, maya@aster.test wrote:\n> Ask doctor@clinic.test.",
        "From: Rosa <rosa@friends.test>\nTo: doctor@clinic.test\nCc: maya@aster.test\nSubject: Hi\n\nHello",
        "Email: doctor@clinic.test\nPhone: 555 0100",
        "From: Rosa\n<rosa@friends.test>\nSent: Friday\nTo: doctor@clinic.test\n\nHello",
        "From:\nRosa <rosa@friends.test>\nTo:\ndoctor@clinic.test\nSubject: Hi\n\nHello",
        "From: Rosa\nAsk doctor@clinic.test about it.\nPS: bring tea",
        "From: 9:00\nTo: 10:00\nWrite to doctor@clinic.test.",
        "Contacts:\ndoctor@clinic.test\nrosa@friends.test",
        "Email:\ndoctor@clinic.test\nPhone:\n555 0100",
        "",
        "\n\n> \n",
    ] {
        assert_eq!(seen(text), text);
    }
}

#[test]
fn answers_between_the_quoted_lines_stay() {
    assert_eq!(
        seen("On Friday, doctor@clinic.test wrote:\n> Are you well?\nYes.\n> Your results are back.\nThanks.\n\nOn Monday, maya@aster.test wrote:\n> Dinner?"),
        format!("{GONE}\nYes.\n{GONE}\nThanks.\n\nOn Monday, maya@aster.test wrote:\n> Dinner?")
    );
}

#[test]
fn a_quote_in_a_web_page_is_left_out() {
    let html = "<div>Thanks!</div><div>On Fri, Dec 18, 2026, Doctor &lt;<a href=\"mailto:doctor@clinic.test\">doctor@clinic.test</a>&gt; wrote:<br></div><blockquote><p>Your results</p><p>are back.</p></blockquote>";
    let text = seen(&super::text::from_html(html));
    assert!(text.contains("Thanks!") && text.ends_with(GONE), "{text}");
    assert!(!text.contains("results") && !text.contains("back"), "{text}");
}

#[test]
fn a_quote_in_a_web_page_is_left_out_when_only_a_name_is_given() {
    let html = "<div>Thanks!</div><div>On Fri, Dec 18, 2026, Doctor wrote:</div><blockquote><p>Your results</p><p>are back.</p></blockquote><div>Rosa</div>";
    let text = without(&super::text::from_html(html), |_| true);
    assert!(text.contains("Thanks!") && text.contains(GONE) && text.ends_with("Rosa"), "{text}");
    assert!(!text.contains("results") && !text.contains("back"), "{text}");
}

#[test]
fn a_short_header_that_only_gives_a_name_is_left_out() {
    assert_eq!(
        seen("Thanks!\n\nFrom: Doctor\nSent: Friday\nSubject: Results\n\nYour results are back."),
        format!("Thanks!\n\n{GONE}")
    );
}
