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
use std::time::Duration;

use serde_json::{json, Value};

use super::activity::{self, Outcome};
use super::apps;
use super::blocks::{self, Target};
use super::calendar_tests::{diary, Diary};
use super::changes_tests::try_queued;
use super::gateway::Reply;
use super::people;
use super::policy::{Access, Action, MailContent, Mode, Recipients};
use super::reading_tests::{outside_frames, Letter, LETTER, NOW};
use crate::db::{CachedAttachment, ATTACHMENTS_FAILED};

const ROSA: &str = "rosa@friends.test";
const REVIEW: [&str; 12] = [
    "UID:review@friends.test",
    "SEQUENCE:2",
    "DTSTART:20251222T090000Z",
    "DTEND:20251222T100000Z",
    "SUMMARY:Review",
    "LOCATION:Harbor Hall",
    "DESCRIPTION:Bring the plan",
    "ORGANIZER;CN=Rosa:mailto:rosa@friends.test",
    "ATTENDEE;PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:rosa@friends.test",
    "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:maya@aster.test",
    "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:lee@else.test",
    "X-SECRET-TOKEN:abc",
];

fn file(method: &str, lines: &[&str]) -> String {
    let head = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Else//EN\r\nMETHOD:{method}\r\n");
    format!(
        "{head}BEGIN:VEVENT\r\nDTSTAMP:20251217T080000Z\r\n{}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        lines.join("\r\n")
    )
}

fn changed(from: &str, to: &str) -> String {
    file("REQUEST", &REVIEW).replace(from, to)
}

fn invited(diary: &Diary, sender: &str, file: &str) {
    invited_by(diary, Letter { sender, ..LETTER }, json!({"is_html": false}), file);
}

fn invited_by(diary: &Diary, letter: Letter<'_>, meta: Value, file: &str) {
    diary.put_with(Letter { subject: "Invitation: Review", ..letter }, meta);
    diary
        .db
        .replace_message_attachments("m1", &[CachedAttachment {
            seq: 0,
            name: "invite.ics".to_string(),
            content_type: "text/calendar".to_string(),
            content_id: None,
            is_inline: false,
            size: file.len() as i64,
            data: file.as_bytes().to_vec(),
        }])
        .unwrap();
}

async fn invited_diary() -> Diary {
    let diary = diary().await;
    invited(&diary, LETTER.sender, &file("REQUEST", &REVIEW));
    diary
}

async fn finish(call: tokio::task::JoinHandle<Reply>) -> Reply {
    tokio::time::timeout(Duration::from_secs(120), call)
        .await
        .expect("the invitation never finished")
        .unwrap()
}

fn answer(response: &str) -> Value {
    json!({"message_id": "m1", "response": response})
}

fn trust(diary: &Diary, people: &[&str]) {
    let people: Vec<String> = people.iter().map(|one| one.to_string()).collect();
    people::allow_always(&diary.db, &diary.app_id, &people, NOW).unwrap();
    diary.mode(Mode::Automatic);
}

fn files_in(diary: &Diary) -> Vec<(String, String, String)> {
    let open = |sent: &Value| {
        let entry = &sent["attachments"][0];
        let text = |name: &str| entry[name].as_str().unwrap().to_string();
        let row = crate::api_client::AttachmentResponse {
            id: "a".to_string(),
            mail_item_id: "s".to_string(),
            encrypted_data: text("encrypted_data"),
            data_nonce: text("data_nonce"),
            encrypted_meta: text("sender_encrypted_meta"),
            meta_nonce: text("sender_meta_nonce"),
            size_bytes: 0,
            seq_num: 0,
            created_at: None,
        };
        let opened =
            crate::crypto::attachment::decrypt_attachment(&row, None, b"vault-pass", None, &[]).unwrap();
        let body = String::from_utf8(opened.data).unwrap().replace("\r\n ", "");
        (sent["to"][0].as_str().unwrap().to_string(), opened.content_type, body)
    };
    diary.sent().iter().map(open).collect()
}

fn answer_of(event: &serde_json::Map<String, Value>, email: &str) -> String {
    let people = event["attendees"].as_array().unwrap();
    let person = people.iter().find(|one| one["email"] == email).unwrap();
    person["response"].as_str().unwrap().to_string()
}

fn party(people: &[(&str, &str)]) -> Value {
    let mut attendees = vec![json!({"email": "maya@aster.test", "response": "accepted", "is_organizer": true})];
    let guest = |(email, response): &(&str, &str)| json!({"email": email, "response": response, "is_organizer": false});
    attendees.extend(people.iter().map(guest));
    json!({"organizer_email": "maya@aster.test", "attendees": attendees})
}

#[tokio::test]
async fn an_answer_shows_the_link_that_goes_in_the_calendar() {
    let diary = diary().await;
    let link = "CONFERENCE;VALUE=URI:https://meet.friends.test/review";
    invited(&diary, ROSA, &changed("X-SECRET-TOKEN:abc", link));
    let call = diary.start("respond_to_invitation", answer("accepted"));
    let question = diary.reply_to_question(true, false).await.to_string();
    assert!(question.contains("https://meet.friends.test/review"), "{question}");
    assert!(!finish(call).await.failed);
    assert_eq!(diary.named("Review")["conference_url"], "https://meet.friends.test/review");
}

#[tokio::test]
async fn an_answer_asks_first_and_shows_what_is_sent() {
    let diary = invited_diary().await;
    let call = diary.start("respond_to_invitation", answer("accepted"));
    let question = diary.reply_to_question(true, false).await.to_string();
    for part in [
        "maya@aster.test", ROSA, "Review", "Mon 2025-12-22 09:00 to 10:00", "UTC", "Harbor Hall", "Going",
        "invite.ics",
    ] {
        assert!(question.contains(part), "{part}: {question}");
    }
    let reply = finish(call).await;
    assert!(!reply.failed && reply.text.contains(ROSA), "{}", reply.text);
    let files = files_in(&diary);
    assert_eq!(files.len(), 1);
    let (to, kind, body) = &files[0];
    assert_eq!((to.as_str(), kind.as_str()), (ROSA, "text/calendar; method=reply"));
    for line in [
        "METHOD:REPLY", "UID:review@friends.test", "SEQUENCE:2", "DTSTAMP:", "ORGANIZER:mailto:rosa@friends.test",
        "ATTENDEE;PARTSTAT=ACCEPTED:mailto:maya@aster.test",
    ] {
        assert!(body.contains(&format!("\r\n{line}")), "{line}: {body}");
    }
    for private in ["lee@else.test", "Bring the plan", "Harbor", "SECRET", "X-ASTER"] {
        assert!(!body.contains(private), "{private}: {body}");
    }
    let saved = diary.named("Review");
    assert_eq!(answer_of(&saved, "maya@aster.test"), "accepted");
    assert_eq!(saved["location"], "Harbor Hall");
    assert!(!json!(saved).to_string().contains("SECRET"), "{saved:?}");
    assert_eq!(diary.outcomes(), [("send_mail".to_string(), 1, Outcome::Approved)]);
}

#[tokio::test]
async fn declining_what_is_not_in_the_calendar_only_tells_the_organizer() {
    let diary = invited_diary().await;
    trust(&diary, &[ROSA]);
    diary.ok("respond_to_invitation", answer("declined")).await;
    assert!(diary.stored().is_empty());
    assert!(files_in(&diary)[0].2.contains("PARTSTAT=DECLINED"));
}

#[tokio::test]
async fn an_answer_keeps_the_details_the_user_added() {
    let diary = diary().await;
    diary.add(
        "My review",
        "2025-12-22",
        json!({"uid": "review@friends.test", "sequence": 2, "organizer_email": ROSA, "description": "My salary notes",
               "tags": ["work"], "reminder_minutes": 10,
               "attendees": [{"email": "maya@aster.test", "response": "needs_action"}]}),
    );
    invited(&diary, LETTER.sender, &file("REQUEST", &REVIEW));
    trust(&diary, &[ROSA]);
    diary.ok("respond_to_invitation", answer("tentative")).await;
    let saved = diary.named("My review");
    assert_eq!(answer_of(&saved, "maya@aster.test"), "tentative");
    assert_eq!((&saved["description"], &saved["reminder_minutes"]), (&json!("My salary notes"), &json!(10)));
    let sent = format!("{:?} {:?}", files_in(&diary), diary.sent());
    assert!(!sent.contains("salary") && !sent.contains("My review"), "{sent}");
}

#[tokio::test]
async fn a_newer_invitation_updates_the_event_and_keeps_private_settings() {
    let diary = diary().await;
    diary.add(
        "Old review",
        "2025-12-20",
        json!({"uid": "review@friends.test", "sequence": 1, "organizer_email": ROSA, "tags": ["work"],
               "reminder_minutes": 10, "attendees": [{"email": "maya@aster.test", "response": "accepted"}]}),
    );
    invited(&diary, LETTER.sender, &file("REQUEST", &REVIEW));
    trust(&diary, &[ROSA]);
    diary.ok("respond_to_invitation", answer("accepted")).await;
    let saved = diary.named("Review");
    assert_eq!(saved["starts_at"], "2025-12-22T09:00:00.000Z");
    assert_eq!((&saved["tags"], &saved["reminder_minutes"]), (&json!(["work"]), &json!(10)));
    assert_eq!(diary.stored().len(), 1);
}

#[tokio::test]
async fn a_newer_invitation_asks_before_it_replaces_notes() {
    for (notes, asks) in [("My salary notes", true), (" Bring the plan\n", false), ("", false)] {
        let diary = diary().await;
        diary.add(
            "Old review",
            "2025-12-20",
            json!({"uid": "review@friends.test", "sequence": 1, "organizer_email": ROSA, "description": notes,
                   "attendees": [{"email": "maya@aster.test", "response": "accepted"}]}),
        );
        invited(&diary, LETTER.sender, &file("REQUEST", &REVIEW));
        trust(&diary, &[ROSA]);
        if !asks {
            diary.ok("respond_to_invitation", answer("accepted")).await;
            assert_eq!(diary.named("Review")["description"], "Bring the plan");
            continue;
        }
        let call = diary.start("respond_to_invitation", answer("accepted"));
        let question = diary.reply_to_question(false, false).await.to_string();
        assert!(question.contains("replaces the notes in this event"), "{question}");
        assert!(finish(call).await.failed);
        assert_eq!(diary.named("Old review")["description"], notes);
        assert!(diary.sent().is_empty());
    }
}

#[tokio::test]
async fn an_organizer_who_is_not_the_sender_always_asks_and_is_named() {
    let diary = diary().await;
    invited(&diary, "Mallory <mallory@else.test>", &file("REQUEST", &REVIEW));
    trust(&diary, &[ROSA, "mallory@else.test"]);
    let call = diary.start("respond_to_invitation", answer("accepted"));
    let question = diary.reply_to_question(true, false).await.to_string();
    assert!(question.contains("came from mallory@else.test") && question.contains("goes to rosa@friends.test"), "{question}");
    let reply = finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert_eq!(files_in(&diary)[0].0, ROSA);
}

#[tokio::test]
async fn someone_else_cannot_change_an_event_through_an_invitation() {
    let diary = diary().await;
    diary.add(
        "Old review",
        "2025-12-20",
        json!({"uid": "review@friends.test", "sequence": 1, "organizer_email": ROSA,
               "attendees": [{"email": "maya@aster.test", "response": "accepted"}]}),
    );
    invited(&diary, "mallory@else.test", &file("REQUEST", &REVIEW));
    let call = diary.start("respond_to_invitation", answer("accepted"));
    diary.reply_to_question(true, false).await;
    assert!(!finish(call).await.failed);
    assert_eq!(diary.named("Old review")["starts_at"], "2025-12-20T09:00:00.000Z");

    invited(&diary, "mallory@else.test", &changed("rosa@friends.test", "mallory@else.test"));
    let text = diary.refused("respond_to_invitation", answer("tentative")).await;
    assert!(text.contains("organizer"), "{text}");
    assert_eq!(diary.sent().len(), 1);
}

#[tokio::test]
async fn an_invitation_that_makes_no_sense_is_refused() {
    let organizer = "ORGANIZER;CN=Rosa:mailto:rosa@friends.test";
    let whole = file("REQUEST", &REVIEW);
    let event = &whole[whole.find("BEGIN:VEVENT").unwrap()..whole.find("END:VCALENDAR").unwrap()];
    let bad = [
        changed(organizer, "X-NOTHING:1"),
        changed(organizer, &format!("{organizer}\r\nORGANIZER:mailto:mallory@else.test")),
        changed(organizer, "ORGANIZER:https://else.test"),
        changed(organizer, "ORGANIZER:mailto:rosa@friends.test?bcc=lee@else.test"),
        changed(organizer, "ORGANIZER:mailto:rosa@friends.test,lee@else.test"),
        changed(organizer, "ORGANIZER:mailto:maya@aster.test"),
        changed("METHOD:REQUEST", "METHOD:REQUEST\r\nMETHOD:CANCEL"),
        changed("METHOD:REQUEST\r\n", ""),
        changed("METHOD:REQUEST", "METHOD:PUBLISH"),
        changed("METHOD:REQUEST", "METHOD:CANCEL"),
        changed("mailto:maya@aster.test", "mailto:someone@else.test"),
        changed("DTSTART:20251222T090000Z", "DTSTART:soon"),
        changed("END:VCALENDAR", ""),
        changed("SEQUENCE:2", "SEQUENCE:2\r\nRECURRENCE-ID:20251222T090000Z"),
        changed("END:VCALENDAR", &format!("{}END:VCALENDAR", event.replace("review@", "other@"))),
        "hello".to_string(),
    ];
    for (place, file) in bad.iter().enumerate() {
        let diary = diary().await;
        invited(&diary, LETTER.sender, file);
        let text = diary.refused("respond_to_invitation", answer("accepted")).await;
        assert!(diary.sent().is_empty() && diary.stored().is_empty(), "{place}: {text}");
        assert!(!text.contains("isn't an argument") && !text.contains("no tool"), "{place}: {text}");
    }
}

#[tokio::test]
async fn an_answer_needs_a_known_word_and_an_invitation() {
    let diary = invited_diary().await;
    let text = diary.refused("respond_to_invitation", answer("yes")).await;
    assert!(text.contains("accepted") && text.contains("declined"), "{text}");
    diary.db.set_attachments_state("m1", ATTACHMENTS_FAILED).unwrap();
    let text = diary.refused("respond_to_invitation", answer("accepted")).await;
    assert!(text.contains("Aster Mail"), "{text}");
    diary.put_letter(Letter { id: "m2", ..LETTER });
    let text = diary
        .refused("respond_to_invitation", json!({"message_id": "m2", "response": "accepted"}))
        .await;
    assert!(text.contains("no invitation"), "{text}");
}

#[tokio::test]
async fn blocks_cover_invitations() {
    let diary = invited_diary().await;
    diary.block_sender("lee@else.test");
    let text = diary.refused("respond_to_invitation", answer("accepted")).await;
    assert!(!text.contains("lee@else.test") && !text.contains("Review"), "{text}");
    let folded = changed("mailto:lee@else.test", "mailto:lee@el\r\n se.test");
    invited(&diary, LETTER.sender, &folded);
    diary.refused("respond_to_invitation", answer("accepted")).await;
    assert!(diary.sent().is_empty() && diary.stored().is_empty());

    let diary = invited_diary().await;
    blocks::add(&diary.db, &Target::Folder("inbox".to_string()), None, NOW).unwrap();
    diary.refused("respond_to_invitation", answer("accepted")).await;

    let diary = self::diary().await;
    diary.add("Party", "2025-12-22", party(&[("lee@else.test", "accepted")]));
    let id = diary.id_of("Party").await;
    diary.block_sender("lee@else.test");
    for tool in ["send_invitation", "cancel_invitation"] {
        let text = diary.refused(tool, json!({"event_id": id})).await;
        assert!(text.contains("no event") && !text.contains("lee@"), "{text}");
    }
    assert!(diary.sent().is_empty());
}

#[tokio::test]
async fn read_only_apps_are_not_offered_invitations() {
    let diary = invited_diary().await;
    diary.mode(Mode::ReadOnly);
    let names = diary.tool_names().await;
    assert!(names.contains(&"find_events".to_string()), "{names:?}");
    for tool in ["respond_to_invitation", "send_invitation", "cancel_invitation"] {
        assert!(!names.contains(&tool.to_string()), "{names:?}");
        diary.refused(tool, answer("accepted")).await;
    }
    diary.without_ability(super::policy::Ability::People);
    let names = diary.tool_names().await;
    assert!(names.contains(&"send_mail".to_string()), "{names:?}");
    assert!(!names.iter().any(|name| name.ends_with("_invitation")), "{names:?}");
    diary.refused("respond_to_invitation", answer("accepted")).await;
    assert!(diary.sent().is_empty());
}

#[tokio::test]
async fn inviting_people_asks_and_sends_each_one_the_event() {
    let diary = diary().await;
    diary.add(
        "Party",
        "2025-12-22",
        json!({"location": "Garden", "description": "Bring cake", "tags": ["secret-tag"], "reminder_minutes": 15,
               "color": "#123456"}),
    );
    let id = diary.id_of("Party").await;
    let call = diary.start(
        "send_invitation",
        json!({"event_id": id, "people": [ROSA, "lee@else.test"]}),
    );
    let question = diary.reply_to_question(true, false).await.to_string();
    for part in [ROSA, "lee@else.test", "Invitation: Party", "Mon 2025-12-22 09:00 to 10:00", "Garden", "Bring cake"] {
        assert!(question.contains(part), "{part}: {question}");
    }
    let reply = finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    let files = files_in(&diary);
    assert_eq!(files.iter().map(|one| one.0.as_str()).collect::<Vec<_>>(), [ROSA, "lee@else.test"]);
    for (_, kind, body) in &files {
        assert_eq!(kind, "text/calendar; method=request");
        for line in ["METHOD:REQUEST", "SUMMARY:Party", "LOCATION:Garden", "ORGANIZER:mailto:maya@aster.test", "DTSTAMP:"] {
            assert!(body.contains(&format!("\r\n{line}")), "{line}: {body}");
        }
        assert!(body.contains("RSVP=TRUE:mailto:rosa@friends.test") && body.contains("mailto:lee@else.test"), "{body}");
        for private in ["secret-tag", "X-ASTER", "VALARM", "123456", "CREATED"] {
            assert!(!body.contains(private), "{private}: {body}");
        }
    }
    let saved = diary.named("Party");
    assert_eq!(saved["organizer_email"], "maya@aster.test");
    assert_eq!(answer_of(&saved, ROSA), "needs_action");
    assert_eq!((&saved["tags"], &saved["reminder_minutes"]), (&json!(["secret-tag"]), &json!(15)));
    assert_eq!(diary.outcomes().last().unwrap(), &("send_mail".to_string(), 2, Outcome::Approved));
}

#[tokio::test]
async fn known_people_are_invited_without_a_prompt_and_new_ones_ask() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", json!({}));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    diary.ok("send_invitation", json!({"event_id": id, "people": [ROSA]})).await;
    let call = diary.start("send_invitation", json!({"event_id": id, "people": ["lee@else.test"]}));
    diary.reply_to_question(false, false).await;
    assert!(finish(call).await.failed);
    assert_eq!(diary.sent().len(), 1);
    assert!(!json!(diary.named("Party")).to_string().contains("lee@else.test"));
    let text = diary.refused("send_invitation", json!({"event_id": id, "people": [ROSA]})).await;
    assert!(text.contains("already sent"), "{text}");
}

#[tokio::test]
async fn an_update_goes_to_every_guest_with_a_new_number() {
    let diary = diary().await;
    let mut event = party(&[(ROSA, "accepted"), ("lee@else.test", "declined")]);
    event["sequence"] = json!(3);
    diary.add("Party", "2025-12-22", event);
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA, "lee@else.test"]);
    diary.ok("send_invitation", json!({"event_id": id})).await;
    let files = files_in(&diary);
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|one| one.2.contains("\r\nSEQUENCE:4") && one.2.contains("METHOD:REQUEST")), "{files:?}");
    assert!(diary.sent()[0]["subject"].as_str().unwrap().starts_with("Updated invitation: Party"));
    let saved = diary.named("Party");
    assert_eq!((&saved["sequence"], answer_of(&saved, ROSA)), (&json!(4), "accepted".to_string()));
}

#[tokio::test]
async fn a_hidden_guest_list_stays_hidden() {
    let diary = diary().await;
    let mut event = party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]);
    event["guests_can_see_guests"] = json!(false);
    diary.add("Party", "2025-12-22", event);
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA, "lee@else.test"]);
    diary.ok("send_invitation", json!({"event_id": id})).await;
    let files = files_in(&diary);
    assert!(files[0].2.contains(ROSA) && !files[0].2.contains("lee@else.test"), "{files:?}");
    assert!(files[1].2.contains("lee@else.test") && !files[1].2.contains(ROSA), "{files:?}");
}

#[tokio::test]
async fn only_the_organizer_can_send_or_cancel() {
    let diary = diary().await;
    diary.add(
        "Party",
        "2025-12-22",
        json!({"organizer_email": ROSA, "attendees": [{"email": "maya@aster.test", "response": "accepted"}]}),
    );
    let id = diary.id_of("Party").await;
    for tool in ["send_invitation", "cancel_invitation"] {
        let text = diary
            .refused(tool, json!({"event_id": id, "people": ["lee@else.test"]}))
            .await;
        assert!(text.contains("organizer"), "{text}");
    }
    assert!(diary.sent().is_empty());
}

#[tokio::test]
async fn invitations_that_cannot_be_sent_as_one_event_are_refused() {
    let diary = diary().await;
    diary.add("Yoga", "2025-12-22", json!({"recurrence": {"frequency": "weekly", "interval": 1, "count": 4}}));
    diary.add("Yoga", "2025-12-30", json!({"recurrence_id": "2025-12-29T09:00:00.000Z"}));
    diary.add("Alone", "2025-12-22", json!({}));
    diary.add("Off", "2025-12-22", json!({"status": "cancelled"}));
    let id = diary.id_of("Yoga").await;
    let text = diary.refused("send_invitation", json!({"event_id": id, "people": [ROSA]})).await;
    assert!(text.contains("Aster Calendar"), "{text}");
    let id = diary.id_of("Alone").await;
    let text = diary.refused("send_invitation", json!({"event_id": id})).await;
    assert!(text.contains("people"), "{text}");
    let text = diary
        .refused("send_invitation", json!({"event_id": id, "people": ["shop@aster.test"]}))
        .await;
    assert!(text.contains("shop@aster.test"), "{text}");
    let text = diary.refused("cancel_invitation", json!({"event_id": id})).await;
    assert!(text.contains("trash_event"), "{text}");
    let id = diary.id_of("Off").await;
    diary.refused("send_invitation", json!({"event_id": id, "people": [ROSA]})).await;
    assert!(diary.sent().is_empty());
}

#[tokio::test]
async fn canceling_tells_every_guest_and_trashes_the_event() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]));
    let id = diary.id_of("Party").await;
    let call = diary.start("cancel_invitation", json!({"event_id": id}));
    let question = diary.reply_to_question(true, false).await.to_string();
    assert!(question.contains("Canceled: Party") && question.contains("trash") && question.contains(ROSA), "{question}");
    let reply = finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    let files = files_in(&diary);
    assert_eq!(files.len(), 2);
    for (_, kind, body) in &files {
        assert_eq!(kind, "text/calendar; method=cancel");
        assert!(body.contains("METHOD:CANCEL") && body.contains("STATUS:CANCELLED") && body.contains("SEQUENCE:1"), "{body}");
    }
    let text = diary.ok("find_events", json!({"query": "party"})).await;
    assert!(text.contains("No events"), "{text}");
}

#[tokio::test]
async fn an_event_with_a_broken_guest_address_is_not_sent_to_everyone() {
    for broken in ["lee@else.test,kim@else.test", "lee@else.test\r\nBcc: kim@else.test", "lee", "lee,root<kim@else.test>"] {
        let diary = diary().await;
        diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted"), (broken, "accepted")]));
        let id = diary.id_of("Party").await;
        trust(&diary, &[ROSA, broken]);
        for tool in ["send_invitation", "cancel_invitation"] {
            let refused = diary.refused(tool, json!({"event_id": id})).await;
            assert!(refused.contains("isn't an email address") && refused.contains("people"), "{refused}");
        }
        assert!(files_in(&diary).is_empty());
        diary.ok("send_invitation", json!({"event_id": id, "people": [ROSA]})).await;
        assert_eq!(files_in(&diary).len(), 1);
    }
}

#[tokio::test]
async fn one_guest_can_be_taken_off() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    diary.ok("cancel_invitation", json!({"event_id": id, "people": [ROSA]})).await;
    let files = files_in(&diary);
    assert_eq!((files.len(), files[0].0.as_str()), (1, ROSA));
    assert!(!files[0].2.contains("lee@else.test"), "{files:?}");
    let saved = json!(diary.named("Party")).to_string();
    assert!(!saved.contains(ROSA) && saved.contains("lee@else.test"), "{saved}");
    let text = diary
        .refused("cancel_invitation", json!({"event_id": id, "people": ["nobody@else.test"]}))
        .await;
    assert!(text.contains("nobody@else.test"), "{text}");
}

#[tokio::test]
async fn a_failed_answer_says_the_organizer_was_not_told_and_can_be_repeated() {
    let diary = invited_diary().await;
    trust(&diary, &[ROSA]);
    diary.fail_sends(400);
    let text = diary.refused("respond_to_invitation", answer("accepted")).await;
    assert!(text.contains("saved") && text.contains("rosa@friends.test"), "{text}");
    assert_eq!(answer_of(&diary.named("Review"), "maya@aster.test"), "accepted");
    diary.fail_sends(0);
    diary.ok("respond_to_invitation", answer("accepted")).await;
    assert_eq!(diary.stored().len(), 1);
}

#[tokio::test]
async fn an_answer_sent_without_asking_stops_once_the_app_has_to_ask() {
    let diary = invited_diary().await;
    diary.mode(Mode::Automatic);
    diary.wrote_to_rosa();
    diary.fail_sends(503);
    diary.ok("respond_to_invitation", answer("accepted")).await;
    diary.fail_sends(0);
    let id = diary.db.outbox_list_pending().unwrap()[0].id;
    diary.mode(Mode::AskFirst);
    let row = try_queued(&diary, id).await;
    assert_eq!(row.status, "failed");
    assert!(row.last_error.unwrap().contains("didn't approve"));
}

#[tokio::test]
async fn an_event_is_kept_when_no_guest_could_be_told() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted")]));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    diary.fail_sends(400);
    let text = diary.refused("cancel_invitation", json!({"event_id": id})).await;
    assert!(text.contains(ROSA), "{text}");
    assert_eq!(diary.stored().len(), 1);
}

#[tokio::test]
async fn a_change_while_the_user_decides_stops_the_invitation() {
    let diary = diary().await;
    let row = diary.add("Party", "2025-12-22", json!({}));
    let id = diary.id_of("Party").await;
    let call = diary.start("send_invitation", json!({"event_id": id, "people": [ROSA]}));
    diary.question().await;
    let mut blob = diary.named("Party");
    blob.insert("location".to_string(), json!("Elsewhere"));
    diary.put(row, &blob);
    diary.reply_to_question(true, false).await;
    assert!(finish(call).await.failed);
    assert!(diary.sent().is_empty());
}

#[tokio::test]
async fn a_declined_invitation_leaves_the_time_free() {
    let diary = diary().await;
    let guest = |response: &str| {
        json!({"organizer_email": ROSA, "attendees": [{"email": "maya@aster.test", "response": response}]})
    };
    diary.add("Declined", "2025-12-22", guest("declined"));
    let args = json!({"minutes": 480, "from": "2025-12-22", "to": "2025-12-22"});
    let text = diary.ok("find_free_time", args.clone()).await;
    assert!(text.contains("Mon 2025-12-22 09:00 to 17:00"), "{text}");
    let diary = self::diary().await;
    diary.add("Accepted", "2025-12-22", guest("accepted"));
    let text = diary.ok("find_free_time", args).await;
    assert!(text.contains("No free time"), "{text}");
}

#[tokio::test]
async fn a_guest_who_was_not_reached_is_named_and_can_be_invited_alone() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", json!({}));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA, "lee@else.test"]);
    let everyone = json!({"event_id": id, "people": [ROSA, "lee@else.test"]});
    diary.fail_sends_to("lee@else.test");
    let text = diary.ok("send_invitation", everyone.clone()).await;
    assert!(text.contains("Sent to rosa@friends.test.") && text.contains("This didn't reach lee@else.test."), "{text}");
    assert!(text.contains("only these addresses"), "{text}");
    diary.fail_sends_to("");
    let tried = diary.sent().len();
    let text = diary.refused("send_invitation", everyone).await;
    assert!(text.contains("already sent"), "{text}");
    assert_eq!(diary.sent().len(), tried);
    diary.ok("send_invitation", json!({"event_id": id, "people": ["lee@else.test"]})).await;
    let sent: Vec<String> = diary.sent()[tried..].iter().map(|one| one["to"].to_string()).collect();
    assert_eq!(sent, [r#"["lee@else.test"]"#]);
}

fn suspicious_invitations() -> [(&'static str, Value); 3] {
    let checked = |failed: bool| json!({"is_html": false, "unsubscribe": {"failed_checks": failed}});
    [
        ("inbox", checked(true)),
        ("spam", checked(false)),
        ("inbox", json!({"is_html": false, "sender_unverified": true})),
    ]
}

fn is_warned(question: &Value) -> bool {
    let shown = question.to_string();
    shown.contains("Check this") && shown.contains("may be spam or from someone pretending to be the sender")
}

#[tokio::test]
async fn a_suspicious_invitation_never_rewrites_a_stored_event() {
    for (folder, meta) in suspicious_invitations() {
        let diary = diary().await;
        diary.add(
            "Old review",
            "2025-12-20",
            json!({"uid": "review@friends.test", "sequence": 1, "organizer_email": ROSA,
                   "attendees": [{"email": "maya@aster.test", "response": "tentative"}]}),
        );
        let before = diary.stored();
        invited_by(&diary, Letter { folder, ..LETTER }, meta.clone(), &file("REQUEST", &REVIEW));
        trust(&diary, &[ROSA]);
        let call = diary.start("respond_to_invitation", answer("accepted"));
        let question = diary.question().await;
        assert!(is_warned(&question), "{folder} {meta}: {question}");
        assert_eq!((diary.stored(), diary.sent().len()), (before, 0));
        diary.reply_to_question(true, false).await;
        let reply = finish(call).await;
        assert!(!reply.failed && reply.text.contains("may be spam"), "{}", reply.text);
        let event = diary.named("Old review");
        assert_eq!(event["starts_at"], "2025-12-20T09:00:00.000Z");
        assert_eq!(event["sequence"], 1);
        assert_eq!(answer_of(&event, "maya@aster.test"), "accepted");
        assert_eq!((diary.stored().len(), diary.sent().len()), (1, 1));
    }
}

#[tokio::test]
async fn a_new_event_from_a_suspicious_invitation_waits_for_the_user() {
    let diary = diary().await;
    let [(folder, meta), ..] = suspicious_invitations();
    invited_by(&diary, Letter { folder, ..LETTER }, meta, &file("REQUEST", &REVIEW));
    trust(&diary, &[ROSA]);
    let call = diary.start("respond_to_invitation", answer("accepted"));
    let question = diary.reply_to_question(false, false).await;
    assert!(is_warned(&question), "{question}");
    assert!(finish(call).await.failed);
    assert_eq!((diary.stored().len(), diary.sent().len()), (0, 0));

    let call = diary.start("respond_to_invitation", answer("accepted"));
    diary.reply_to_question(true, false).await;
    assert!(!finish(call).await.failed);
    assert_eq!((diary.stored().len(), diary.sent().len()), (1, 1));
}

#[tokio::test]
async fn an_invitation_that_passed_its_checks_or_has_none_saved_does_not_ask() {
    for meta in [json!({"is_html": false}), json!({"is_html": false, "unsubscribe": {"failed_checks": false}})] {
        let diary = diary().await;
        invited_by(&diary, LETTER, meta, &file("REQUEST", &REVIEW));
        trust(&diary, &[ROSA]);
        diary.ok("respond_to_invitation", answer("accepted")).await;
        assert_eq!((diary.stored().len(), diary.sent().len()), (1, 1));
    }
}

#[tokio::test]
async fn an_answer_can_be_changed_back() {
    let diary = invited_diary().await;
    trust(&diary, &[ROSA]);
    for (count, response) in ["accepted", "declined", "accepted"].into_iter().enumerate() {
        diary.ok("respond_to_invitation", answer(response)).await;
        assert_eq!(files_in(&diary).len(), count + 1);
    }
    let text = diary.refused("respond_to_invitation", answer("accepted")).await;
    assert!(text.contains("already sent"), "{text}");
}

#[tokio::test]
async fn a_guest_taken_off_can_be_invited_again() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", json!({}));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    let guest = json!({"event_id": id, "people": [ROSA]});
    diary.ok("send_invitation", guest.clone()).await;
    let text = diary.refused("send_invitation", guest.clone()).await;
    assert!(text.contains("already sent"), "{text}");
    diary.ok("cancel_invitation", guest.clone()).await;
    diary.ok("send_invitation", guest).await;
    let files = files_in(&diary);
    assert_eq!(files.len(), 3);
    let (taken_off, invited) = (sequence_in(&files[1].2), sequence_in(&files[2].2));
    assert!(invited > taken_off, "{invited} after {taken_off}");
}

#[tokio::test]
async fn guests_hear_about_a_second_change() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted")]));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    diary.ok("send_invitation", json!({"event_id": id})).await;
    diary.ok("save_event", json!({"event_id": id, "place": "Garden"})).await;
    diary.ok("send_invitation", json!({"event_id": id})).await;
    let files = files_in(&diary);
    assert_eq!(files.len(), 2);
    assert!(files[1].2.contains("Garden"), "{files:?}");
}

#[tokio::test]
async fn titles_of_invitations_are_marked_as_information() {
    let diary = invited_diary().await;
    diary.add("Party", "2025-12-23", json!({}));
    diary.add("Picnic", "2025-12-23", party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]));
    trust(&diary, &[ROSA]);
    let text = diary.ok("respond_to_invitation", answer("accepted")).await;
    assert!(!outside_frames(&text).contains("Review") && text.contains("Review"), "{text}");
    assert!(outside_frames(&text).contains("Going"), "{text}");
    let id = diary.id_of("Party").await;
    for args in [json!({"event_id": id, "people": [ROSA]}), json!({"event_id": id})] {
        let text = match args.get("people") {
            Some(_) => diary.ok("send_invitation", args).await,
            None => diary.ok("cancel_invitation", args).await,
        };
        assert!(!outside_frames(&text).contains("Party") && text.contains("Party"), "{text}");
    }
    let id = diary.id_of("Picnic").await;
    let text = diary.ok("cancel_invitation", json!({"event_id": id, "people": [ROSA]})).await;
    assert!(!outside_frames(&text).contains("Picnic") && text.contains("Picnic"), "{text}");
}

fn moved_review(more: Value) -> Value {
    let mut event = json!({"uid": "review@friends.test", "sequence": 3, "organizer_email": ROSA,
        "starts_at": "2025-12-22T15:00:00.000Z", "ends_at": "2025-12-22T16:00:00.000Z",
        "attendees": [{"email": "maya@aster.test", "response": "needs_action"}]});
    for (name, value) in more.as_object().unwrap() {
        event[name] = value.clone();
    }
    event
}

#[tokio::test]
async fn an_invitation_that_was_changed_later_is_not_answered() {
    let diary = diary().await;
    diary.add("Review", "2025-12-22", moved_review(json!({})));
    invited(&diary, LETTER.sender, &file("REQUEST", &REVIEW));
    trust(&diary, &[ROSA]);
    for response in ["accepted", "declined"] {
        let text = diary.refused("respond_to_invitation", answer(response)).await;
        assert!(text.contains("changed later") && text.contains("newest"), "{text}");
    }
    assert!(diary.sent().is_empty());
    assert_eq!(answer_of(&diary.named("Review"), "maya@aster.test"), "needs_action");
    invited(&diary, LETTER.sender, &changed("SEQUENCE:2", "SEQUENCE:3").replace("T090000Z", "T150000Z").replace("T100000Z", "T160000Z"));
    diary.ok("respond_to_invitation", answer("accepted")).await;
    diary.ok("respond_to_invitation", answer("declined")).await;
    assert_eq!(answer_of(&diary.named("Review"), "maya@aster.test"), "declined");
    assert_eq!(files_in(&diary).len(), 2);
}

#[tokio::test]
async fn an_answer_says_when_the_event_may_already_be_in_a_calendar_that_did_not_open() {
    let diary = diary().await;
    invited(&diary, LETTER.sender, &file("REQUEST", &REVIEW));
    trust(&diary, &[ROSA]);
    diary.add_locked_calendar();
    let declined = diary.ok("respond_to_invitation", answer("declined")).await;
    assert!(!declined.contains("couldn't be opened"), "{declined}");
    let added = diary.ok("respond_to_invitation", answer("accepted")).await;
    assert!(added.contains("Some events couldn't be opened, so this one may now be in the calendar twice."), "{added}");
    let again = diary.ok("respond_to_invitation", answer("tentative")).await;
    assert!(!again.contains("twice"), "{again}");
}

#[tokio::test]
async fn a_change_to_one_date_does_not_make_the_invitation_outdated() {
    let diary = diary().await;
    let weekly = json!({"frequency": "weekly", "interval": 1, "count": 4});
    let usual = json!({"sequence": 2, "recurrence": weekly, "starts_at": "2025-12-22T09:00:00.000Z",
                       "ends_at": "2025-12-22T10:00:00.000Z"});
    diary.add("Review", "2025-12-22", moved_review(usual));
    let moved = json!({"sequence": 4, "recurrence_id": "2025-12-29T09:00:00.000Z",
                       "starts_at": "2025-12-29T15:00:00.000Z", "ends_at": "2025-12-29T16:00:00.000Z"});
    diary.add("Review", "2025-12-29", moved_review(moved));
    invited(&diary, LETTER.sender, &changed("SUMMARY:", "RRULE:FREQ=WEEKLY;COUNT=4\r\nSUMMARY:"));
    trust(&diary, &[ROSA]);
    diary.ok("respond_to_invitation", answer("accepted")).await;
    diary.ok("respond_to_invitation", answer("tentative")).await;
    let answers: Vec<String> = diary.stored().iter().map(|event| answer_of(event, "maya@aster.test")).collect();
    assert_eq!(answers, ["tentative", "tentative"]);
}

#[tokio::test]
async fn a_cancellation_that_is_cut_short_keeps_the_event_and_can_be_repeated() {
    for people in [json!([]), json!([ROSA, "lee@else.test"])] {
        let diary = diary().await;
        let guests = [(ROSA, "accepted"), ("lee@else.test", "accepted"), ("kim@else.test", "accepted")];
        diary.add("Party", "2025-12-22", party(&guests));
        let before = diary.named("Party");
        let mut args = json!({"event_id": diary.id_of("Party").await});
        if people != json!([]) {
            args["people"] = people;
        }
        trust(&diary, &[ROSA, "lee@else.test", "kim@else.test"]);
        diary.access_ends_after_one_change();
        let text = finish(diary.start("cancel_invitation", args.clone())).await.text;
        assert_eq!(diary.sent().len(), 1, "{text}");
        assert_eq!(diary.named("Party"), before, "{text}");
        assert!(text.contains("Sent to rosa@friends.test.") && text.contains("This didn't reach lee@else.test"), "{text}");
        assert!(text.contains("still in the calendar") && text.contains("access ended"), "{text}");
        assert!(!text.contains("Nothing was done") && !text.contains("trash"), "{text}");
        diary.access_returns();
        diary.ok("cancel_invitation", args).await;
        assert_ne!(diary.stored().first(), Some(&before));
    }
}

#[tokio::test]
async fn a_cancellation_that_reached_everyone_is_finished_after_access_ends() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted")]));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    diary.access_ends_after_one_change();
    let text = finish(diary.start("cancel_invitation", json!({"event_id": id}))).await.text;
    assert!(text.contains("Sent to rosa@friends.test.") && text.contains("in the trash"), "{text}");
    diary.access_returns();
    let left = diary.ok("find_events", json!({"query": "party"})).await;
    assert!(left.contains("No events"), "{left}");
}

fn told(diary: &Diary) -> Vec<String> {
    diary.sent().iter().map(|one| one["to"][0].as_str().unwrap().to_string()).collect()
}

async fn cut_short_party(people: Value) -> (Diary, Value) {
    let diary = diary().await;
    let guests = [(ROSA, "accepted"), ("lee@else.test", "accepted"), ("kim@else.test", "accepted")];
    diary.add("Party", "2025-12-22", party(&guests));
    let args = json!({"event_id": diary.id_of("Party").await, "people": people});
    trust(&diary, &[ROSA, "lee@else.test", "kim@else.test"]);
    diary.access_ends_after_one_change();
    assert!(finish(diary.start("cancel_invitation", args.clone())).await.failed);
    diary.access_returns();
    assert_eq!(told(&diary), [ROSA]);
    (diary, args)
}

#[tokio::test]
async fn repeating_a_cancellation_that_was_cut_short_emails_only_the_rest() {
    let (diary, args) = cut_short_party(json!([])).await;
    let text = diary.ok("cancel_invitation", args).await;
    assert_eq!(told(&diary), [ROSA, "lee@else.test", "kim@else.test"]);
    assert!(text.contains("Already told: rosa@friends.test.") && text.contains("in the trash"), "{text}");
    let left = diary.ok("find_events", json!({"query": "party"})).await;
    assert!(left.contains("No events"), "{left}");

    let (diary, args) = cut_short_party(json!([ROSA, "lee@else.test"])).await;
    diary.ok("cancel_invitation", args).await;
    assert_eq!(told(&diary), [ROSA, "lee@else.test"]);
    let party = diary.named("Party")["attendees"].to_string();
    assert!(party.contains("kim@else.test") && !party.contains(ROSA) && !party.contains("lee@else.test"), "{party}");
}

#[tokio::test]
async fn a_cancellation_with_nobody_left_to_tell_is_finished_without_an_email() {
    let (diary, mut args) = cut_short_party(json!([])).await;
    args["people"] = json!([ROSA]);
    let text = diary.ok("cancel_invitation", args).await;
    assert_eq!(told(&diary), [ROSA]);
    assert!(text.contains("no longer on the event"), "{text}");
    let party = diary.named("Party")["attendees"].to_string();
    assert!(party.contains("lee@else.test") && !party.contains(ROSA), "{party}");
}

#[tokio::test]
async fn people_are_told_again_when_the_event_changed_in_between() {
    let (diary, args) = cut_short_party(json!([])).await;
    let change = json!({"event_id": args["event_id"], "place": "Harbor Hall"});
    diary.ok("save_event", change).await;
    diary.ok("cancel_invitation", args).await;
    assert_eq!(told(&diary), [ROSA, ROSA, "lee@else.test", "kim@else.test"]);
}

#[tokio::test]
async fn the_question_about_a_repeated_cancellation_names_who_was_already_told() {
    let (diary, args) = cut_short_party(json!([])).await;
    diary.mode(Mode::AskFirst);
    people::forget(&diary.db, &diary.app_id, "lee@else.test").unwrap();
    let call = diary.start("cancel_invitation", args);
    let question = diary.reply_to_question(true, false).await.to_string();
    assert!(question.contains("Already told"), "{question}");
    assert!(!finish(call).await.failed);
    assert_eq!(told(&diary), [ROSA, "lee@else.test", "kim@else.test"]);
}

#[tokio::test]
async fn the_log_counts_the_emails_that_went_out() {
    let (diary, _) = cut_short_party(json!([])).await;
    assert_eq!(diary.outcomes().last().unwrap(), &("send_mail".to_string(), 1, Outcome::Failed));

    let diary = self::diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA, "lee@else.test"]);
    diary.fail_sends(400);
    diary.refused("cancel_invitation", json!({"event_id": id})).await;
    assert_eq!(diary.outcomes().last().unwrap(), &("send_mail".to_string(), 0, Outcome::Failed));
}

#[tokio::test]
async fn one_call_with_more_emails_than_usual_asks_once_before_it_sends() {
    let diary = diary().await;
    let guests: Vec<String> = (0..26).map(|at| format!("guest{at}@else.test")).collect();
    let listed: Vec<(&str, &str)> = guests.iter().map(|guest| (guest.as_str(), "accepted")).collect();
    diary.add("Party", "2025-12-22", party(&listed));
    let id = diary.id_of("Party").await;
    trust(&diary, &guests.iter().map(String::as_str).collect::<Vec<_>>());
    let call = diary.start("cancel_invitation", json!({"event_id": id}));
    diary.reply_to_question(false, false).await;
    assert!(finish(call).await.failed);
    assert!(diary.sent().is_empty());
}

#[tokio::test]
async fn a_yes_to_the_call_that_goes_over_starts_the_count_again() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]));
    diary.add("Dinner", "2025-12-23", party(&[(ROSA, "accepted")]));
    let (party, dinner) = (diary.id_of("Party").await, diary.id_of("Dinner").await);
    trust(&diary, &[ROSA, "lee@else.test"]);
    let app = apps::list(&diary.db).unwrap().remove(0);
    let send = Action::SendMail(Recipients::AllKnown, MailContent::Written);
    activity::record(&diary.db, &app, send, 24, Outcome::Done, NOW).unwrap();
    let call = diary.start("cancel_invitation", json!({"event_id": party}));
    diary.reply_to_question(true, false).await;
    assert!(!finish(call).await.failed);
    assert_eq!(diary.sent().len(), 2);
    diary.ok("cancel_invitation", json!({"event_id": dinner})).await;
}

fn sequence_in(file: &str) -> i64 {
    file.lines().find_map(|line| line.strip_prefix("SEQUENCE:")).unwrap().trim().parse().unwrap()
}

#[tokio::test]
async fn a_guest_invited_again_after_a_cut_short_cancellation_hears_about_the_next_one() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA, "lee@else.test"]);
    diary.ok("send_invitation", json!({"event_id": id})).await;
    diary.access_ends_after_one_change();
    assert!(finish(diary.start("cancel_invitation", json!({"event_id": id}))).await.failed);
    diary.access_returns();
    assert_eq!(told(&diary), [ROSA, "lee@else.test", ROSA]);
    let again = json!({"event_id": id, "people": [ROSA]});
    diary.ok("send_invitation", again.clone()).await;
    let text = diary.refused("send_invitation", again).await;
    assert!(text.contains("already sent"), "{text}");
    let text = diary.ok("cancel_invitation", json!({"event_id": id})).await;
    assert_eq!(told(&diary)[3..], [ROSA, ROSA, "lee@else.test"], "{text}");
    assert!(!text.contains("Already told"), "{text}");
}

#[tokio::test]
async fn an_invitation_after_a_cut_short_cancellation_is_newer_than_it() {
    let mut wrong = Vec::new();
    for people in [json!([]), json!([ROSA])] {
        let (diary, args) = cut_short_party(json!([])).await;
        diary.ok("send_invitation", json!({"event_id": args["event_id"], "people": people})).await;
        diary.ok("cancel_invitation", args).await;
        let to_rosa: Vec<i64> =
            files_in(&diary).iter().filter(|(to, ..)| to == ROSA).map(|(.., file)| sequence_in(file)).collect();
        if to_rosa.len() != 3 || !to_rosa.is_sorted_by(|one, next| one < next) {
            wrong.push(format!("{people}: {to_rosa:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[tokio::test]
async fn a_change_elsewhere_while_a_cancellation_goes_out_tells_nobody_twice() {
    let everyone = [ROSA, "lee@else.test"];
    let cases = [(json!([]), json!(everyone), "Harbor Hall"), (json!([ROSA]), json!([]), "No events")];
    for (people, rest, listing) in cases {
        let diary = diary().await;
        let row = diary.add("Party", "2025-12-22", party(&[(ROSA, "accepted"), ("lee@else.test", "accepted")]));
        let id = diary.id_of("Party").await;
        trust(&diary, &everyone);
        let mut edited = diary.named("Party");
        edited.insert("location".to_string(), json!("Harbor Hall"));
        diary.edited_during_the_next_change(row, edited);
        let text = diary.ok("cancel_invitation", json!({"event_id": id, "people": people})).await;
        assert!(text.contains("the calendar wasn't updated"), "{text}");
        let text = diary.ok("cancel_invitation", json!({"event_id": id, "people": rest})).await;
        assert_eq!(told(&diary), everyone, "{text}");
        let left = diary.ok("find_events", json!({"query": "party"})).await;
        assert!(left.contains(listing), "{left}");
    }
}

#[tokio::test]
async fn blocks_cover_names_that_are_folded_inside_a_letter() {
    let diary = invited_diary().await;
    diary.block_sender("lee@b\u{fc}cher.test");
    let text = changed("Bring the plan", "Ask lee@b\u{fc}cher.test");
    for at in [0, 1] {
        let mut data = text.clone().into_bytes();
        let letter = text.find('\u{fc}').unwrap() + at;
        data.splice(letter..letter, *b"\r\n ");
        let file = CachedAttachment {
            seq: 0,
            name: "invite.ics".to_string(),
            content_type: "text/calendar".to_string(),
            content_id: None,
            is_inline: false,
            size: data.len() as i64,
            data,
        };
        diary.db.replace_message_attachments("m1", &[file]).unwrap();
        diary.refused("respond_to_invitation", answer("accepted")).await;
        assert!(diary.sent().is_empty() && diary.stored().is_empty(), "{at}");
    }
}

#[tokio::test]
async fn a_guest_invited_again_by_name_gets_a_newer_version_after_a_change() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", json!({}));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    let guest = json!({"event_id": id, "people": [ROSA]});
    diary.ok("send_invitation", guest.clone()).await;
    diary.ok("save_event", json!({"event_id": id, "place": "Garden"})).await;
    diary.ok("send_invitation", guest).await;
    let files = files_in(&diary);
    assert_eq!(files.len(), 2);
    let versions: Vec<i64> = files
        .iter()
        .map(|(.., file)| if file.contains("\r\nSEQUENCE:") { sequence_in(file) } else { 0 })
        .collect();
    assert!(versions[1] > versions[0], "{versions:?}");
}

#[tokio::test]
async fn switching_to_ask_first_stops_only_a_mailing_nobody_approved() {
    for is_approved in [false, true] {
        let diary = diary().await;
        let guests = ["lee@else.test", "kim@else.test", "sam@else.test"];
        diary.add("Party", "2025-12-22", party(&guests.map(|guest| (guest, "accepted"))));
        let id = diary.id_of("Party").await;
        if !is_approved {
            diary.put_letter(Letter { id: "s1", folder: "sent", sender: "maya@aster.test", ..LETTER });
            diary
                .db
                .with_conn(|conn| {
                    conn.execute("UPDATE message_cache SET recipients = ?1 WHERE aster_id = 's1'", [guests.join(", ")])
                })
                .unwrap();
            diary.mode(Mode::Automatic);
        }
        let (db, app_id) = (diary.db.clone(), diary.app_id.clone());
        diary.after_one_change(move || {
            apps::set_access(&db, &app_id, &Access::new(Mode::AskFirst)).unwrap();
        });
        let call = diary.start("send_invitation", json!({"event_id": id}));
        if is_approved {
            diary.reply_to_question(true, false).await;
        }
        let text = finish(call).await.text;
        let expected = if is_approved { 3 } else { 1 };
        assert_eq!(diary.sent().len(), expected, "{text}");
    }
}

#[tokio::test]
async fn an_event_without_a_shared_name_can_invite_people() {
    let diary = diary().await;
    diary.add("Party", "2025-12-22", json!({"uid": null}));
    let id = diary.id_of("Party").await;
    trust(&diary, &[ROSA]);
    diary
        .ok("send_invitation", json!({"event_id": id, "people": [ROSA]}))
        .await;
    let first = files_in(&diary)[0].2.clone();
    let name = |file: &str| {
        file.lines()
            .find(|line| line.starts_with("UID:"))
            .map(str::to_string)
    };
    assert!(
        name(&first).is_some_and(|name| name.ends_with("@aster.calendar")),
        "{first}"
    );
    assert_eq!(answer_of(&diary.named("Party"), ROSA), "needs_action");
    diary
        .ok(
            "save_event",
            json!({"event_id": id, "start": "2025-12-23T09:00", "end": "2025-12-23T10:00"}),
        )
        .await;
    diary.ok("send_invitation", json!({"event_id": id})).await;
    assert_eq!(name(&files_in(&diary).last().unwrap().2), name(&first));
}
