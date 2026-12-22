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
use serde_json::{json, Value};

use super::blocks::{self, Target};
use super::changes_tests::{office, Office};
use super::policy::Mode;
use super::reading_tests::NOW;

const ROUTE: &str = "POST /mail/v1/vacation_reply";
const SWITCH: &str = "PATCH /mail/v1/vacation_reply/toggle";

fn away() -> Value {
    json!({
        "subject": "Away",
        "body": "I'm back on Monday.\nMaya",
        "start_date": "2027-01-04",
        "end_date": "2027-01-08",
    })
}

fn saved(on: bool) -> Value {
    json!({
        "id": "v1",
        "subject": "On a trip",
        "body": "Write to lee@else.test instead.",
        "is_enabled": on,
        "start_date": null,
        "end_date": "2027-02-01",
        "external_only": true,
        "reply_count": 3,
    })
}

#[tokio::test]
async fn turning_on_a_vacation_reply_always_asks_and_shows_everything() {
    let office = office().await;
    office.mode(Mode::Automatic);
    let call = office.start("set_vacation_reply", away());
    let question = office.reply_to_question(true, false).await;
    assert_eq!(question["body"], "I'm back on Monday.\nMaya");
    let shown = question["fields"].to_string();
    for part in ["Away", "January 4, 2027", "January 8, 2027", "don't know", "readable"] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert_eq!(
        office.asked_the_server(ROUTE),
        [json!({
            "subject": "Away",
            "body": "I'm back on Monday.\nMaya",
            "is_enabled": true,
            "start_date": "2027-01-04",
            "end_date": "2027-01-08",
            "external_only": false,
        })]
    );
    assert_eq!(office.outcomes()[0].0, "set_vacation");
}

#[tokio::test]
async fn nothing_is_saved_after_a_no() {
    let office = office().await;
    let call = office.start("set_vacation_reply", away());
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(office.asked_the_server(ROUTE).is_empty());
}

#[tokio::test]
async fn the_saved_text_can_be_used_again() {
    let office = office().await;
    office.has_vacation_reply(saved(false));
    let call = office.start("set_vacation_reply", json!({"only_outside_aster": true}));
    let question = office.reply_to_question(true, false).await;
    assert_eq!(question["body"], "Write to lee@else.test instead.");
    let shown = question["fields"].to_string();
    assert!(shown.contains("On a trip") && shown.contains("until you turn it off"), "{shown}");
    assert!(!Office::finish(call).await.failed);
    let sent = office.asked_the_server(ROUTE);
    assert_eq!(sent[0]["end_date"], Value::Null);
    assert_eq!(sent[0]["external_only"], json!(true));
}

#[tokio::test]
async fn a_vacation_reply_that_changed_while_the_user_decided_is_not_turned_on() {
    let office = office().await;
    office.has_vacation_reply(saved(false));
    let call = office.start("set_vacation_reply", json!({}));
    office.question().await;
    let mut other = saved(false);
    other["body"] = json!("Something else");
    office.has_vacation_reply(other);
    office.reply_to_question(true, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(office.asked_the_server(ROUTE).is_empty());
}

#[tokio::test]
async fn turning_it_off_never_asks() {
    let office = office().await;
    office.has_vacation_reply(saved(true));
    let text = office.ok("turn_off_vacation_reply", json!({})).await;
    assert!(text.contains("off"), "{text}");
    assert_eq!(office.asked_the_server(SWITCH), [json!({"is_enabled": false})]);
    let text = office.ok("turn_off_vacation_reply", json!({})).await;
    assert!(text.contains("already off"), "{text}");
    assert_eq!(office.asked_the_server(SWITCH).len(), 1);
}

#[tokio::test]
async fn the_vacation_reply_can_be_read() {
    let office = office().await;
    let text = office.ok("find_vacation_reply", json!({})).await;
    assert!(text.contains("no vacation reply"), "{text}");
    office.has_vacation_reply(saved(true));
    let text = office.ok("find_vacation_reply", json!({})).await;
    for part in ["is on", "On a trip", "lee@else.test", "February 1, 2027", "outside Aster"] {
        assert!(text.contains(part), "{part}: {text}");
    }
}

#[tokio::test]
async fn a_vacation_reply_that_names_a_blocked_sender_stays_hidden() {
    let office = office().await;
    office.has_vacation_reply(saved(true));
    blocks::add(&office.db, &Target::Sender("else.test".to_string()), None, NOW).unwrap();
    let text = office.ok("find_vacation_reply", json!({})).await;
    assert!(text.contains("is on") && !text.contains("lee@") && !text.contains("On a trip"), "{text}");
    let text = office.refused("set_vacation_reply", json!({})).await;
    assert!(text.contains("\"subject\"") && !text.contains("lee@"), "{text}");
}

#[tokio::test]
async fn a_read_only_app_cannot_change_the_vacation_reply() {
    let office = office().await;
    office.has_vacation_reply(saved(true));
    office.mode(Mode::ReadOnly);
    office.ok("find_vacation_reply", json!({})).await;
    office.refused("set_vacation_reply", away()).await;
    office.refused("turn_off_vacation_reply", json!({})).await;
    assert!(office.asked_the_server(ROUTE).is_empty() && office.asked_the_server(SWITCH).is_empty());
}

#[tokio::test]
async fn unclear_vacation_replies_are_explained() {
    let office = office().await;
    let with = |name: &str, value: Value| {
        let mut args = away();
        args[name] = value;
        args
    };
    for (args, part) in [
        (json!({"subject": "Away"}), "\"body\""),
        (with("end_date", json!("2027-01-03")), "before"),
        (with("end_date", json!("2020-01-03")), "past"),
        (with("start_date", json!("Monday")), "YYYY-MM-DD"),
        (with("body", json!("x".repeat(10_001))), "10000"),
        (with("on", json!(true)), "\"on\""),
    ] {
        let text = office.refused("set_vacation_reply", args).await;
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(office.asked_the_server(ROUTE).is_empty());
}

#[tokio::test]
async fn a_plan_without_vacation_replies_is_explained() {
    let office = office().await;
    office.server_refuses(403, json!({"error": "limit", "code": "PLAN_LIMIT_EXCEEDED"}));
    let call = office.start("set_vacation_reply", away());
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed && reply.text.contains("plan"), "{}", reply.text);
}
