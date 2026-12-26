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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{json, Value};

use super::activity::Outcome;
use super::apps;
use super::changes_tests::{office, Office};
use super::policy::{Ability, Access, Mode};
use super::reading_tests::{signed_in_now, LETTER, NOW};
use super::scheduled;

const DUE: i64 = 1_766_044_800;

fn later() -> Value {
    json!({
        "to": ["rosa@friends.test"],
        "subject": "Friday",
        "body": "See you at noon.",
        "send_at": "2025-12-18T09:00",
        "time_zone": "Europe/Berlin",
    })
}

fn with(mut args: Value, name: &str, value: Value) -> Value {
    args[name] = value;
    args
}

fn id_in(text: &str) -> String {
    let (_, rest) = text.split_once('[').expect("no ID");
    rest.split_once(']').unwrap().0.to_string()
}

async fn approved(office: &Office, args: Value) -> String {
    let call = office.start("schedule_mail", args);
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    id_in(&reply.text)
}

async fn tick(office: &Office, now: i64) {
    scheduled::send_due(&office.ctx, &|| now, &|| true).await;
}

fn keep_sending(office: &Office) -> tokio::task::JoinHandle<()> {
    let is_signed_in = signed_in_now(&office.signed_in);
    let shutdown = crate::shutdown::ConnectionShutdown::never();
    tokio::spawn(scheduled::keep_sending(office.ctx.clone(), office.stop.subscribe(), is_signed_in, shutdown))
}

async fn list(office: &Office) -> String {
    office.ok("list_scheduled", json!({})).await
}

fn notices(office: &Office) -> usize {
    office.asked_the_server("/emails").len()
}

#[tokio::test]
async fn an_approved_email_goes_out_once_when_it_is_due() {
    let office = office().await;
    let call = office.start("schedule_mail", later());
    let question = office.reply_to_question(true, false).await;
    let fields = question["fields"].to_string();
    assert_eq!(question["title"], "Schedule an email");
    assert_eq!(question["body"], "See you at noon.");
    assert!(fields.contains("rosa@friends.test"), "{fields}");
    assert!(fields.contains("Thursday, December 18, 2025 at 09:00 (Europe/Berlin)"), "{fields}");
    assert!(fields.contains("while Aster Bridge is running"), "{fields}");
    let reply = Office::finish(call).await;
    assert!(reply.text.contains("while Aster Bridge is running"), "{}", reply.text);
    assert!(office.sent().is_empty());
    tick(&office, DUE - 1).await;
    assert!(office.sent().is_empty());
    tick(&office, DUE).await;
    tick(&office, DUE + 15).await;
    let sent = office.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["to"], json!(["rosa@friends.test"]));
    assert_eq!(sent[0]["subject"], "Friday");
    assert!(list(&office).await.contains("Sent"));
    assert_eq!(notices(&office), 0);
    let log = office.outcomes();
    assert!(log.contains(&("schedule_mail".to_string(), 1, Outcome::Approved)), "{log:?}");
    assert!(log.contains(&("send_mail".to_string(), 1, Outcome::Done)), "{log:?}");
}

#[tokio::test]
async fn a_no_schedules_nothing() {
    let office = office().await;
    let call = office.start("schedule_mail", later());
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
}

#[tokio::test]
async fn automatic_mode_asks_only_about_new_people() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.ok("schedule_mail", later()).await;
    assert!(office.waiting().await.is_empty());
    approved(&office, with(later(), "to", json!(["new@else.test"]))).await;
    tick(&office, DUE).await;
    assert_eq!(office.sent().len(), 2);
}

#[tokio::test]
async fn times_that_cannot_work_are_refused() {
    let office = office().await;
    for (time, zone, expected) in [
        ("2025-12-17T10:00", "Europe/Berlin", "already passed"),
        ("2026-12-17T10:00", "Europe/Berlin", "90 days"),
        ("2025-12-18", "Europe/Berlin", "send_at"),
        ("tomorrow", "Europe/Berlin", "send_at"),
        ("2025-12-18T09:00", "Mars/Base", "time zone"),
        ("2026-03-08T02:30", "America/New_York", "doesn't exist"),
    ] {
        let args = with(with(later(), "send_at", json!(time)), "time_zone", json!(zone));
        let text = office.refused("schedule_mail", args).await;
        assert!(text.contains(expected), "{time}: {text}");
    }
    assert!(office.waiting().await.is_empty());
}

#[test]
fn a_time_that_happens_twice_needs_an_offset() {
    let zone = chrono_tz::Europe::Berlin;
    let now = 1_792_800_000;
    let twice = scheduled::due_at("2026-10-25T02:30", zone, now).unwrap_err();
    assert!(twice.contains("happens twice"), "{twice}");
    let first = scheduled::due_at("2026-10-25T02:30+02:00", zone, now).unwrap();
    let second = scheduled::due_at("2026-10-25T02:30+01:00", zone, now).unwrap();
    assert_eq!(second - first, 3600);
}

#[test]
fn a_local_time_keeps_its_hour_across_a_clock_change() {
    let zone = chrono_tz::Europe::Berlin;
    let before = scheduled::due_at("2026-03-28T09:00", zone, 1_774_600_000).unwrap();
    let after = scheduled::due_at("2026-03-29T09:00", zone, 1_774_600_000).unwrap();
    assert_eq!(after - before, 23 * 3600);
}

#[tokio::test]
async fn the_same_email_is_not_scheduled_twice() {
    let office = office().await;
    let id = approved(&office, later()).await;
    let text = office.refused("schedule_mail", later()).await;
    assert!(text.contains("already scheduled") && text.contains(&id), "{text}");
}

#[tokio::test]
async fn only_so_many_can_wait() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    waiting_rows(&office, 50, true);
    let text = office.refused("schedule_mail", later()).await;
    assert!(text.contains("50"), "{text}");
}

#[tokio::test]
async fn many_emails_scheduled_for_the_same_time_need_your_approval() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    waiting_rows(&office, 24, false);
    office.ok("schedule_mail", later()).await;
    let mut next = later();
    next["subject"] = json!("One more");
    let call = office.start("schedule_mail", next.clone());
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    next["subject"] = json!("Another");
    office.ok("schedule_mail", next).await;
}

#[tokio::test]
async fn a_yes_to_one_email_does_not_cover_the_others_at_that_time() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    waiting_rows(&office, 25, false);
    let call = office.start("schedule_mail", with(later(), "to", json!(["new@elsewhere.test"])));
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    let call = office.start("schedule_mail", later());
    let question = office.reply_to_question(false, false).await;
    assert!(question.to_string().contains("Many emails in a short time"), "{question}");
    assert!(Office::finish(call).await.failed);
}

fn change_rows(office: &Office, change: &str) {
    office.db.with_conn(|conn| conn.execute_batch(change)).unwrap();
}

#[tokio::test]
async fn emails_about_to_go_out_count_when_an_app_sends_more() {
    for (due_in, asks) in [(60, true), (3600, false)] {
        let office = office().await;
        office.mode(Mode::Automatic);
        office.wrote_to_rosa();
        waiting_rows(&office, 25, false);
        change_rows(&office, &format!("UPDATE mcp_scheduled SET due_at = {}", NOW + due_in));
        let mail = json!({"to": ["rosa@friends.test"], "subject": "Now", "body": "Hi"});
        if asks {
            let call = office.start("send_mail", mail.clone());
            let question = office.reply_to_question(true, false).await.to_string();
            assert!(question.contains("Many emails in a short time"), "{question}");
            assert!(!Office::finish(call).await.failed);
        }
        office.ok("send_mail", with(mail, "subject", json!("Next"))).await;
    }
}

#[tokio::test]
async fn emails_sent_right_away_count_when_an_app_schedules_more_for_soon() {
    for (minutes, asks) in [(5, true), (60, false)] {
        let office = office().await;
        office.mode(Mode::Automatic);
        office.wrote_to_rosa();
        waiting_rows(&office, 13, false);
        change_rows(&office, &format!("UPDATE mcp_scheduled SET due_at = {}", NOW + minutes * 60));
        for number in 0..12 {
            let mail = json!({"to": ["rosa@friends.test"], "subject": format!("Now {number}"), "body": "Hi"});
            office.ok("send_mail", mail).await;
        }
        let due = chrono::DateTime::from_timestamp(NOW + minutes * 60, 0).unwrap();
        let time = with(later(), "send_at", json!(due.format("%Y-%m-%dT%H:%M").to_string()));
        let soon = with(time, "time_zone", json!("UTC"));
        if asks {
            let call = office.start("schedule_mail", soon);
            let question = office.reply_to_question(false, false).await.to_string();
            assert!(question.contains("Many emails in a short time"), "{question}");
            assert!(Office::finish(call).await.failed);
        } else {
            office.ok("schedule_mail", soon).await;
        }
    }
}

#[tokio::test]
async fn an_email_that_left_in_the_same_second_as_a_yes_does_not_raise_the_limit() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    let mail = |number: i64| json!({"to": ["rosa@friends.test"], "subject": format!("Now {number}"), "body": "Hi"});
    office.ok("send_mail", mail(0)).await;
    change_rows(&office, "UPDATE mcp_activity SET covers_burst = 1");
    waiting_rows(&office, 11, false);
    change_rows(&office, &format!("UPDATE mcp_scheduled SET due_at = {}", NOW + 300));
    change_rows(
        &office,
        "UPDATE mcp_scheduled SET state = 'sent', due_at = due_at - 90000,
         finished_at = (SELECT MAX(at) FROM mcp_activity) WHERE id = 'row0'",
    );
    for number in 1..=15 {
        office.ok("send_mail", mail(number)).await;
    }
    let due = chrono::DateTime::from_timestamp(NOW + 300, 0).unwrap();
    let time = with(later(), "send_at", json!(due.format("%Y-%m-%dT%H:%M").to_string()));
    let call = office.start("schedule_mail", with(time, "time_zone", json!("UTC")));
    let question = office.reply_to_question(false, false).await.to_string();
    assert!(question.contains("Many emails in a short time"), "{question}");
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn a_yes_between_two_groups_covers_the_next_ones_once() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    waiting_rows(&office, 25, false);
    change_rows(&office, "UPDATE mcp_scheduled SET id = 'early' || id, due_at = due_at - 600");
    waiting_rows(&office, 25, false);
    change_rows(&office, "UPDATE mcp_scheduled SET due_at = due_at + 600 WHERE id NOT LIKE 'early%'");
    change_rows(&office, "UPDATE mcp_scheduled SET state = 'sent', finished_at = 1766000000");
    let call = office.start("schedule_mail", later());
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    let early = with(later(), "send_at", json!("2025-12-18T08:50"));
    for number in 0..25 {
        office.ok("schedule_mail", with(early.clone(), "subject", json!(format!("Early {number}")))).await;
    }
    change_rows(&office, "UPDATE mcp_activity SET at = at - 700");
    let call = office.start("schedule_mail", with(later(), "send_at", json!("2025-12-18T09:10")));
    let question = office.reply_to_question(false, false).await.to_string();
    assert!(question.contains("Many emails in a short time"), "{question}");
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn a_yes_to_many_emails_counts_when_an_older_one_moved() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    let first = with(with(later(), "send_at", json!("2025-12-18T12:00")), "subject", json!("First"));
    office.ok("schedule_mail", first).await;
    let id: String = office
        .db
        .with_conn(|conn| conn.query_row("SELECT id FROM mcp_scheduled", [], |row| row.get(0)))
        .unwrap();
    waiting_rows(&office, 25, false);
    let args = json!({"scheduled_id": id, "send_at": "2025-12-18T09:00", "time_zone": "Europe/Berlin"});
    let call = office.start("change_scheduled_time", args);
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    office.ok("schedule_mail", later()).await;
}

#[tokio::test]
async fn emails_moved_to_the_same_time_count_after_a_yes() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    waiting_rows(&office, 25, false);
    let call = office.start("schedule_mail", later());
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    for time in ["2025-12-18T12:00", "2025-12-18T09:00"] {
        for number in 0..25 {
            let args = json!({"scheduled_id": format!("row{number}"), "send_at": time, "time_zone": "Europe/Berlin"});
            office.ok("change_scheduled_time", args).await;
        }
        office
            .db
            .with_conn(|conn| conn.execute("UPDATE mcp_activity SET at = at - 700", []))
            .unwrap();
    }
    change_rows(&office, "UPDATE mcp_scheduled SET state = 'sent', finished_at = 1766000000");
    for number in 0..25 {
        office.ok("schedule_mail", with(later(), "subject", json!(format!("Next {number}")))).await;
    }
    change_rows(&office, "UPDATE mcp_activity SET at = at - 700");
    let call = office.start("schedule_mail", with(later(), "subject", json!("One more")));
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn emails_scheduled_for_other_times_do_not_add_up() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    waiting_rows(&office, 25, false);
    let mut args = later();
    args["send_at"] = json!("2025-12-18T10:00");
    office.ok("schedule_mail", args).await;
}

fn waiting_rows(office: &Office, count: usize, approved: bool) {
    for number in 0..count {
        let raw = format!(
            "Message-ID: <row{number}@aster.test>\r\nFrom: maya@aster.test\r\nTo: rosa@friends.test\r\n\
             Subject: {number}\r\n\r\nHi"
        );
        office
            .db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO mcp_scheduled
                        (id, app_id, letter, raw, zone, due_at, approved, named_hidden, state)
                     VALUES (?1, ?2, ?3, ?5, 'UTC', ?4, ?6, 0, 'waiting')",
                    rusqlite::params![
                        format!("row{number}"),
                        office.app_id,
                        json!({"from": "maya@aster.test", "to": ["rosa@friends.test"], "cc": [], "bcc": [],
                               "subject": number.to_string(), "body": "Hi", "answers": null})
                        .to_string(),
                        DUE,
                        raw.as_bytes(),
                        approved
                    ],
                )
            })
            .unwrap();
    }
}

#[tokio::test]
async fn canceling_never_asks_and_stops_the_email() {
    let office = office().await;
    let id = approved(&office, later()).await;
    let text = office.ok("cancel_scheduled", json!({"scheduled_id": id})).await;
    assert!(text.contains("Canceled"), "{text}");
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
    assert_eq!(notices(&office), 0);
    office.refused("cancel_scheduled", json!({"scheduled_id": id})).await;
    office.refused("cancel_scheduled", json!({"scheduled_id": "nope"})).await;
}

#[tokio::test]
async fn a_new_time_is_approved_again() {
    let office = office().await;
    let id = approved(&office, later()).await;
    let args = json!({"scheduled_id": id, "send_at": "2025-12-18T10:00", "time_zone": "Europe/Berlin"});
    let call = office.start("change_scheduled_time", args.clone());
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    let call = office.start("change_scheduled_time", args);
    let question = office.reply_to_question(true, false).await;
    assert_eq!(question["body"], "See you at noon.");
    assert!(question["fields"].to_string().contains("10:00 (Europe/Berlin)"), "{question}");
    assert!(!Office::finish(call).await.failed);
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
    tick(&office, DUE + 3600).await;
    assert_eq!(office.sent().len(), 1);
}

#[tokio::test]
async fn an_email_canceled_while_its_new_time_is_approved_stays_canceled() {
    let office = office().await;
    let id = approved(&office, later()).await;
    let args = json!({"scheduled_id": id, "send_at": "2025-12-18T10:00", "time_zone": "Europe/Berlin"});
    let call = office.start("change_scheduled_time", args);
    office.question().await;
    office.ok("cancel_scheduled", json!({"scheduled_id": id})).await;
    office.reply_to_question(true, false).await;
    assert!(Office::finish(call).await.failed);
    tick(&office, DUE + 3600).await;
    assert!(office.sent().is_empty());
}

#[tokio::test]
async fn a_few_minutes_late_is_sent_and_later_is_not() {
    let office = office().await;
    approved(&office, later()).await;
    tick(&office, DUE + 9 * 60).await;
    assert_eq!(office.sent().len(), 1);
    approved(&office, with(later(), "subject", json!("Second"))).await;
    tick(&office, DUE + 11 * 60).await;
    assert_eq!(office.sent().len(), 1);
    let text = list(&office).await;
    assert!(text.contains("Not sent") && text.contains("wasn't running"), "{text}");
    assert_eq!(notices(&office), 1);
}

#[tokio::test]
async fn an_email_is_not_sent_once_its_permission_is_gone() {
    type Change = fn(&Office);
    let changes: [(&str, Change); 6] = [
        ("read only", |office| office.mode(Mode::ReadOnly)),
        ("ability", |office| {
            let mut access = Access::new(Mode::AskFirst);
            access.abilities.remove(&Ability::WriteMail);
            apps::set_access(&office.db, &office.app_id, &access).unwrap();
        }),
        ("turned off", |office| apps::set_turned_on(&office.db, false).unwrap()),
        ("disconnected", |office| {
            apps::disconnect(&office.db, &office.app_id).unwrap();
        }),
        ("blocked", |office| office.block_sender("rosa@friends.test")),
        ("plan", |office| office.plan_ends()),
    ];
    for (name, change) in changes {
        let office = office().await;
        approved(&office, later()).await;
        change(&office);
        tick(&office, DUE).await;
        assert!(office.sent().is_empty(), "{name}");
        assert_eq!(notices(&office), 1, "{name}");
        office.mode(Mode::AskFirst);
        tick(&office, DUE + 15).await;
        assert!(office.sent().is_empty(), "{name} came back");
    }
}

#[tokio::test]
async fn going_back_to_asking_stops_mail_nobody_approved() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.ok("schedule_mail", later()).await;
    office.mode(Mode::AskFirst);
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
    assert!(list(&office).await.contains("approv"));
}

#[tokio::test]
async fn a_reply_to_mail_that_is_blocked_later_is_not_sent_or_listed() {
    let office = office().await;
    office.put(LETTER);
    let mut args = later();
    args.as_object_mut().unwrap().remove("to");
    args.as_object_mut().unwrap().remove("subject");
    approved(&office, with(args, "reply_to", json!("m1"))).await;
    office.block_sender("rosa@friends.test");
    let text = list(&office).await;
    assert!(!text.contains("rosa") && !text.contains("Lunch"), "{text}");
    assert!(text.contains("1 more"), "{text}");
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
}

#[tokio::test]
async fn an_unclear_answer_is_tried_again_as_the_same_email() {
    let office = office().await;
    approved(&office, later()).await;
    office.sends_answer(503);
    tick(&office, DUE).await;
    assert!(office.db.outbox_list_pending().unwrap().is_empty());
    office.sends_answer(0);
    tick(&office, DUE + 15).await;
    tick(&office, DUE + 30).await;
    let sent = office.sent();
    assert_eq!(sent.len(), 2);
    assert!(sent[0]["client_send_id"].is_string());
    assert_eq!(sent[0]["client_send_id"], sent[1]["client_send_id"]);
}

#[tokio::test]
async fn an_email_that_was_never_confirmed_says_so() {
    let office = office().await;
    let id = approved(&office, later()).await;
    office.sends_answer(503);
    tick(&office, DUE).await;
    let text = office.refused("cancel_scheduled", json!({"scheduled_id": id})).await;
    assert!(text.contains("being sent"), "{text}");
    tick(&office, DUE + 11 * 60).await;
    assert_eq!(office.sent().len(), 1);
    let text = list(&office).await;
    assert!(text.contains("couldn't confirm") && text.contains("Sent"), "{text}");
    assert!(!text.contains("Not sent"), "{text}");
}

#[tokio::test]
async fn a_restart_in_the_middle_of_sending_does_not_send_twice() {
    let office = office().await;
    let id = approved(&office, later()).await;
    office.sends_answer(503);
    tick(&office, DUE).await;
    office.sends_answer(0);
    let headers = json!({"message_id": format!("<{id}@aster.test>")});
    office.put_with(
        super::reading_tests::Letter { id: "copy", folder: "sent", subject: "Friday", ..LETTER },
        headers,
    );
    tick(&office, DUE + 15).await;
    assert_eq!(office.sent().len(), 1);
    assert!(list(&office).await.contains("] Sent"));
}

#[tokio::test]
async fn a_refused_email_is_reported_and_not_tried_again() {
    let office = office().await;
    approved(&office, later()).await;
    office.sends_answer(400);
    tick(&office, DUE).await;
    office.sends_answer(0);
    tick(&office, DUE + 15).await;
    assert_eq!(office.sent().len(), 1);
    assert!(list(&office).await.contains("Not sent"));
}

#[tokio::test]
async fn nothing_goes_out_while_bridge_is_stopping() {
    let office = office().await;
    approved(&office, later()).await;
    scheduled::send_due(&office.ctx, &|| DUE, &|| false).await;
    assert!(office.sent().is_empty());
    assert!(list(&office).await.contains("Waiting"));
}

#[tokio::test]
async fn the_text_is_removed_once_an_email_is_finished() {
    let office = office().await;
    approved(&office, later()).await;
    tick(&office, DUE).await;
    let kept: (String, Vec<u8>) = office
        .db
        .with_conn(|conn| {
            conn.query_row("SELECT letter, raw FROM mcp_scheduled", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
        })
        .unwrap();
    assert!(!kept.0.contains("noon"));
    assert!(!String::from_utf8(kept.1).unwrap().contains("Content-Transfer-Encoding: base64\r\n\r\n"));
    tick(&office, DUE + 8 * 86_400).await;
    assert!(list(&office).await.contains("no scheduled"));
}

#[tokio::test]
async fn the_loop_sends_what_is_due_and_stops_with_bridge() {
    let office = office().await;
    approved(&office, later()).await;
    let past = chrono::Utc::now().timestamp() - 5;
    office
        .db
        .with_conn(|conn| conn.execute("UPDATE mcp_scheduled SET due_at = ?1", [past]))
        .unwrap();
    let task = keep_sending(&office);
    for _ in 0..6000 {
        if !office.sent().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(office.sent().len(), 1, "{}", list(&office).await);
    office.stop.send(Some(crate::runtime::StopReason::UserRequested)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
    assert!(NOW < past);
}

#[tokio::test]
async fn a_long_pause_between_two_emails_stops_the_second() {
    let office = office().await;
    waiting_rows(&office, 2, true);
    let clock = || if office.sent().is_empty() { DUE } else { DUE + 3600 };
    scheduled::send_due(&office.ctx, &clock, &|| true).await;
    assert_eq!(office.sent().len(), 1);
    let text = list(&office).await;
    assert!(text.contains("Not sent") && text.contains("wasn't running"), "{text}");
}

#[tokio::test]
async fn an_accepted_mention_of_a_blocked_sender_lasts_until_the_blocks_change() {
    for (is_changed, expected) in [(false, 1), (true, 0)] {
        let office = office().await;
        office.block_sender("rosa@friends.test");
        approved(&office, later()).await;
        if is_changed {
            office.block_sender("eve@evil.test");
        }
        tick(&office, DUE).await;
        assert_eq!(office.sent().len(), expected);
    }
}

#[tokio::test]
async fn an_older_entry_is_checked_against_the_blocks() {
    let office = office().await;
    waiting_rows(&office, 1, true);
    office
        .db
        .with_conn(|conn| conn.execute("UPDATE mcp_scheduled SET named_hidden = 1", []))
        .unwrap();
    office.block_sender("rosa@friends.test");
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
}

#[tokio::test]
async fn nothing_scheduled_is_sent_while_signed_out() {
    let office = office().await;
    approved(&office, later()).await;
    let past = chrono::Utc::now().timestamp() - 5;
    office
        .db
        .with_conn(|conn| conn.execute("UPDATE mcp_scheduled SET due_at = ?1", [past]))
        .unwrap();
    office.signed_in.store(false, Ordering::SeqCst);
    let task = keep_sending(&office);
    tokio::time::sleep(Duration::from_secs(2)).await;
    office.stop.send(Some(crate::runtime::StopReason::UserRequested)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
    assert!(office.sent().is_empty());
    let state: String = office
        .db
        .with_conn(|conn| conn.query_row("SELECT state FROM mcp_scheduled", [], |row| row.get(0)))
        .unwrap();
    assert_eq!(state, "waiting");
}

#[tokio::test]
async fn a_scheduled_email_is_kept_when_the_sign_in_ends_during_the_check() {
    let office = office().await;
    approved(&office, later()).await;
    let asked = AtomicUsize::new(0);
    let runs_once = || asked.fetch_add(1, Ordering::SeqCst) == 0;
    scheduled::send_due(&office.ctx, &|| DUE + 3_600, &runs_once).await;
    let state: String = office
        .db
        .with_conn(|conn| conn.query_row("SELECT state FROM mcp_scheduled", [], |row| row.get(0)))
        .unwrap();
    assert_eq!(state, "waiting");
    assert!(office.sent().is_empty());
}

#[tokio::test]
async fn a_scheduled_email_that_was_not_sent_is_logged_as_no_emails() {
    let office = office().await;
    approved(&office, later()).await;
    office.mode(Mode::ReadOnly);
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
    assert_eq!(office.outcomes().last().unwrap(), &("send_mail".to_string(), 0, Outcome::Failed));
}

#[tokio::test]
async fn a_scheduled_email_the_server_wants_again_stays_unsent_once_access_ends() {
    let office = office().await;
    approved(&office, later()).await;
    office.server_wants_a_copy_for("copy-three@aster.test");
    office.access_ends_after_one_change();
    tick(&office, DUE).await;
    assert_eq!(office.sent().len(), 1);
    assert_eq!(notices(&office), 1);
    office.access_returns();
    let text = list(&office).await;
    assert!(text.contains("Not sent") && text.contains("turned off"), "{text}");
}

#[tokio::test]
async fn a_scheduled_email_waits_until_the_encryption_setting_is_known() {
    let office = office().await;
    approved(&office, later()).await;
    office.encryption_setting(json!({}));
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
    assert_eq!(notices(&office), 0);
    office.encryption_setting(json!({"require_encryption": false}));
    tick(&office, DUE + 60).await;
    assert_eq!(office.sent().len(), 1);
}

#[tokio::test]
async fn a_scheduled_email_waits_for_the_recipient_lookup_and_goes_out_once() {
    let office = office().await;
    approved(&office, later()).await;
    office.next_send_is_refused("ENCRYPTED_RECIPIENT_UNAVAILABLE", "Try rosa@friends.test again later.");
    tick(&office, DUE).await;
    assert_eq!(office.sent().len(), 1);
    assert_eq!(notices(&office), 0);
    assert!(!is_sending(&office.db));
    tick(&office, DUE + 60).await;
    assert_eq!(office.sent().len(), 2);
    let text = list(&office).await;
    assert!(!text.contains("Not sent") && !text.contains("Unsure"), "{text}");
    tick(&office, DUE + 120).await;
    assert_eq!(office.sent().len(), 2);
}

#[tokio::test]
async fn a_scheduled_email_refused_after_a_failed_lookup_is_not_called_unsure() {
    let office = office().await;
    approved(&office, later()).await;
    office.next_send_is_refused("ENCRYPTED_RECIPIENT_UNAVAILABLE", "Try rosa@friends.test again later.");
    tick(&office, DUE).await;
    office.next_send_is_refused("RECIPIENT_KEY_WITHDRAWN", "Ask rosa@friends.test for a current key.");
    tick(&office, DUE + 60).await;
    assert_eq!(office.sent().len(), 2);
    let text = list(&office).await;
    assert!(text.contains("Not sent") && text.contains("Ask rosa@friends.test for a current key."), "{text}");
    assert!(!text.contains("Unsure"), "{text}");
}

#[tokio::test]
async fn a_scheduled_email_says_that_required_encryption_stopped_it() {
    let office = office().await;
    approved(&office, later()).await;
    office.encryption_setting(json!({"require_encryption": true}));
    tick(&office, DUE).await;
    assert!(office.sent().is_empty());
    assert_eq!(notices(&office), 1);
    let text = list(&office).await;
    assert!(text.contains("Not sent") && text.contains("Require encryption is on"), "{text}");
}

#[tokio::test]
async fn an_email_that_never_left_before_bridge_closed_is_not_called_unsure() {
    let office = office().await;
    approved(&office, later()).await;
    let db = office.db.clone();
    let is_open = move || {
        db.with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM mcp_scheduled WHERE state = 'sending'", [], |row| row.get::<_, i64>(0))
        })
        .unwrap()
            == 0
    };
    scheduled::send_due(&office.ctx, &|| DUE, &is_open).await;
    assert!(office.sent().is_empty());
    tick(&office, DUE + 3600).await;
    assert!(office.sent().is_empty());
    let text = list(&office).await;
    assert!(text.contains("Not sent") && !text.contains("Unsure"), "{text}");
}

fn is_sending(db: &crate::db::Database) -> bool {
    db.with_conn(|conn| {
        conn.query_row("SELECT COUNT(*) FROM mcp_scheduled WHERE state = 'sending'", [], |row| row.get::<_, i64>(0))
    })
    .unwrap()
        > 0
}

#[tokio::test]
async fn an_email_held_back_by_a_setting_as_bridge_closed_is_not_called_unsure() {
    let office = office().await;
    approved(&office, later()).await;
    let db = office.db.clone();
    let is_open = move || {
        if !is_sending(&db) {
            return true;
        }
        apps::set_turned_on(&db, false).unwrap();
        false
    };
    scheduled::send_due(&office.ctx, &|| DUE, &is_open).await;
    assert!(office.sent().is_empty());
    tick(&office, DUE + 3600).await;
    apps::set_turned_on(&office.db, true).unwrap();
    let text = list(&office).await;
    assert!(text.contains("Not sent") && !text.contains("Unsure"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_passes_at_once_send_an_email_once() {
    let office = office().await;
    approved(&office, later()).await;
    let runtime = tokio::runtime::Handle::current();
    let second = std::sync::Mutex::new(None);
    let checks = || office.asked_the_server("GET /core/v1/billing/plan").len();
    let is_open = || {
        if !is_sending(&office.db) {
            return true;
        }
        let mut second = second.lock().unwrap();
        if second.is_none() {
            let (ctx, before) = (office.ctx.clone(), checks());
            *second = Some(runtime.spawn(async move { scheduled::send_due(&ctx, &|| DUE, &|| true).await }));
            for _ in 0..100 {
                if checks() > before {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        false
    };
    scheduled::send_due(&office.ctx, &|| DUE, &is_open).await;
    let second = second.lock().unwrap().take().expect("the first pass never got to sending");
    second.await.unwrap();
    tick(&office, DUE + 1).await;
    assert_eq!(office.sent().len(), 1);
    assert!(list(&office).await.contains("Sent"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_bridge_waits_for_an_email_that_is_going_out() {
    let _rejection = crate::auth::session::rejection_lock();
    let office = office().await;
    approved(&office, later()).await;
    let now = chrono::Utc::now().timestamp();
    office.db.with_conn(|conn| conn.execute("UPDATE mcp_scheduled SET due_at = ?1", [now])).unwrap();
    let (started, has_started) = tokio::sync::oneshot::channel();
    let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
    office.after_one_change(move || {
        let _ = started.send(());
        tokio::task::block_in_place(|| {
            let _ = may_go_on.recv_timeout(Duration::from_secs(20));
        });
    });
    let bridge = crate::runtime::tests::idle_bridge();
    let _gateway = bridge.ai_apps(office.ctx.session.clone(), office.db.clone(), office.ctx.client.clone());
    tokio::time::timeout(Duration::from_secs(20), has_started).await.unwrap().unwrap();
    bridge.stop(crate::runtime::StopReason::UserRequested);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!bridge.is_drained());
    go_on.send(()).unwrap();
    bridge.stop_and_wait(crate::runtime::StopReason::UserRequested).await;
    assert!(!is_sending(&office.db));
    assert!(bridge.is_drained());
}
