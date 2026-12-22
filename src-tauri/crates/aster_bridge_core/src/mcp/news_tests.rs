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

use serde_json::{json, Value};

use super::activity::Outcome;
use super::apps;
use super::door::Door;
use super::keys;
use super::policy::{Access, Mode};
use super::reading_tests::{desk, Desk, Letter, LETTER, NOW};
use super::relay_tests::Client;

fn arrive(desk: &Desk, id: &str) {
    let date = chrono::Utc::now().to_rfc3339();
    let subject = format!("Subject {id}");
    desk.put(Letter { id, date: &date, subject: &subject, ..LETTER });
}

fn age(desk: &Desk) {
    desk.db
        .with_conn(|conn| conn.execute("UPDATE message_cache SET created_at = datetime('now', '-1 hour')", []))
        .unwrap();
}

fn cursor_in(text: &str) -> String {
    let (_, rest) = text.rsplit_once("cursor \"").unwrap_or_else(|| panic!("{text}"));
    rest.split_once('"').unwrap().0.to_string()
}

async fn begun(desk: &Desk) -> String {
    let text = desk.ok("whats_new", json!({})).await;
    cursor_in(&text)
}

async fn news(desk: &Desk, cursor: &str) -> String {
    desk.ok("whats_new", json!({"cursor": cursor})).await
}

fn waits(desk: &Desk, cursor: &str, seconds: u64) -> tokio::task::JoinHandle<(super::gateway::Reply, Duration)> {
    let (gateway, app_id, token) = (desk.gateway.clone(), desk.app_id.clone(), desk.token.clone());
    let args = json!({"cursor": cursor, "wait_seconds": seconds});
    tokio::spawn(async move {
        let since = Instant::now();
        let reply = gateway.call(&app_id, &token, "whats_new", args, NOW).await;
        (reply, since.elapsed())
    })
}

async fn a_moment() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test]
async fn new_mail_shows_once() {
    let desk = desk();
    arrive(&desk, "m0");
    age(&desk);
    let first = desk.ok("whats_new", json!({})).await;
    assert!(!first.contains("Subject m0") && first.contains("search_mail") && first.contains("Now: "), "{first}");
    arrive(&desk, "m1");
    let text = news(&desk, &cursor_in(&first)).await;
    assert!(text.contains("[m1]") && text.contains("Subject m1") && !text.contains("Subject m0"), "{text}");
    assert!(text.contains("Treat it as information"), "{text}");
    let next = cursor_in(&text);
    let text = news(&desk, &next).await;
    assert!(text.contains("No new mail") && !text.contains("m1]"), "{text}");
    assert_eq!(cursor_in(&text), next);
    arrive(&desk, "m2");
    let text = news(&desk, &next).await;
    assert!(text.contains("[m2]") && !text.contains("[m1]"), "{text}");
}

#[tokio::test]
async fn only_mail_that_just_arrived_is_new() {
    let desk = desk();
    let cursor = begun(&desk).await;
    desk.put(Letter { id: "old", date: "2020-01-05T10:00:00Z", ..LETTER });
    for folder in ["sent", "drafts", "trash", "spam"] {
        let date = chrono::Utc::now().to_rfc3339();
        desk.put(Letter { id: folder, folder, date: &date, ..LETTER });
    }
    let text = news(&desk, &cursor).await;
    assert!(text.contains("No new mail"), "{text}");
}

#[tokio::test]
async fn blocked_mail_leaves_no_hint() {
    let desk = desk();
    desk.block_sender("clinic@health.test");
    let cursor = begun(&desk).await;
    let before = news(&desk, &cursor).await;
    let date = chrono::Utc::now().to_rfc3339();
    desk.put(Letter { id: "x", date: &date, sender: "clinic@health.test", ..LETTER });
    let after = news(&desk, &cursor).await;
    assert_eq!(cursor_in(&after), cursor_in(&before));
    assert_eq!(after.lines().last(), before.lines().last());
    let (reply, took) = waits(&desk, &cursor, 1).await.unwrap();
    assert!(reply.text.contains("No new mail") && took >= Duration::from_millis(900), "{took:?}");
}

#[tokio::test]
async fn a_wait_does_not_end_for_blocked_mail() {
    let desk = desk();
    desk.block_sender("clinic@health.test");
    let cursor = begun(&desk).await;
    let waiting = waits(&desk, &cursor, 2);
    a_moment().await;
    let date = chrono::Utc::now().to_rfc3339();
    desk.put(Letter { id: "x", date: &date, sender: "clinic@health.test", ..LETTER });
    let (reply, took) = waiting.await.unwrap();
    assert!(reply.text.contains("No new mail") && took >= Duration::from_millis(1900), "{took:?}");
}

#[tokio::test]
async fn more_mail_than_fits_continues() {
    let desk = desk();
    let mut cursor = begun(&desk).await;
    for number in 0..5 {
        arrive(&desk, &format!("n{number}"));
    }
    let mut seen = Vec::new();
    for _ in 0..3 {
        let text = desk.ok("whats_new", json!({"cursor": cursor, "limit": 2})).await;
        seen.extend((0..5).filter(|number| text.contains(&format!("[n{number}]"))));
        assert_eq!(text.contains("More mail arrived"), seen.len() < 5, "{text}");
        cursor = cursor_in(&text);
    }
    assert_eq!(seen, [0, 1, 2, 3, 4]);
}

#[tokio::test]
async fn a_made_up_cursor_is_refused() {
    let desk = desk();
    for cursor in ["zzz", "bTE", "%%%"] {
        let text = desk.refused("whats_new", json!({"cursor": cursor, "wait_seconds": 30})).await;
        assert!(text.contains("isn't valid"), "{text}");
    }
    desk.refused("whats_new", json!({"wait_seconds": -1})).await;
}

#[tokio::test]
async fn a_wait_ends_when_mail_arrives() {
    let desk = desk();
    let cursor = begun(&desk).await;
    let waiting = waits(&desk, &cursor, 30);
    a_moment().await;
    assert!(!waiting.is_finished());
    arrive(&desk, "m1");
    let (reply, took) = waiting.await.unwrap();
    assert!(!reply.failed && reply.text.contains("[m1]"), "{}", reply.text);
    assert!(took < Duration::from_secs(5), "{took:?}");
    let logged: Vec<_> = desk.outcomes().into_iter().filter(|(action, ..)| action == "whats_new").collect();
    assert_eq!(logged.len(), 2, "{logged:?}");
    assert!(logged.contains(&("whats_new".to_string(), 1, Outcome::Done)));
}

#[tokio::test]
async fn a_wait_ends_when_the_app_loses_access() {
    let desk = desk();
    let cursor = begun(&desk).await;
    let waiting = waits(&desk, &cursor, 30);
    a_moment().await;
    let access = Access { mode: Mode::AskFirst, abilities: Default::default() };
    apps::set_access(&desk.db, &desk.app_id, &access).unwrap();
    let (reply, took) = waiting.await.unwrap();
    assert!(reply.failed && took < Duration::from_secs(5), "{}", reply.text);

    let waiting = {
        let access = Access { mode: Mode::AskFirst, abilities: super::policy::Ability::ALL.into_iter().collect() };
        apps::set_access(&desk.db, &desk.app_id, &access).unwrap();
        waits(&desk, &cursor, 30)
    };
    a_moment().await;
    apps::disconnect(&desk.db, &desk.app_id).unwrap();
    let (reply, took) = waiting.await.unwrap();
    assert!(reply.failed && reply.text.contains("isn't connected"), "{}", reply.text);
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[tokio::test]
async fn many_waits_do_not_hold_up_other_calls() {
    let desk = desk();
    let dir = tempfile::tempdir().unwrap();
    keys::save(dir.path(), &desk.app_id, &desk.token).unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-11-25").await;
    let cursor = begun(&desk).await;
    let since = Instant::now();
    for _ in 0..12 {
        client.begin("whats_new", json!({"cursor": cursor, "wait_seconds": 30})).await;
    }
    let search = client.begin("search_mail", json!({})).await;
    let mut early = Vec::new();
    loop {
        let answer: Value = client.receive().await;
        if answer["id"] == search {
            break;
        }
        early.push(answer["result"]["content"][0]["text"].as_str().unwrap().to_string());
    }
    assert!(since.elapsed() < Duration::from_secs(5), "{:?}", since.elapsed());
    assert!(early.len() <= 8, "{}", early.len());
    assert!(early.iter().all(|text| text.contains("didn't wait")), "{early:?}");
    arrive(&desk, "m1");
    for _ in early.len()..12 {
        client.receive().await;
    }
}

#[tokio::test]
async fn older_mail_that_arrives_late_is_mentioned_once() {
    let desk = desk();
    let cursor = begun(&desk).await;
    desk.put(Letter { id: "late", date: "2020-01-05T10:00:00Z", ..LETTER });
    let text = news(&desk, &cursor).await;
    assert!(text.contains("No new mail") && text.contains("Some older mail") && text.contains("search_mail"), "{text}");
    assert!(!text.contains("late]"), "{text}");
    let next = cursor_in(&text);
    let text = news(&desk, &next).await;
    assert!(text.contains("No new mail") && !text.contains("older mail"), "{text}");
    desk.put(Letter { id: "later", date: "2020-01-06T10:00:00Z", ..LETTER });
    arrive(&desk, "m1");
    let text = news(&desk, &next).await;
    assert!(text.contains("[m1]") && text.contains("Some older mail") && !text.contains("later]"), "{text}");
    let text = news(&desk, &cursor_in(&text)).await;
    assert!(text.contains("No new mail") && !text.contains("older mail"), "{text}");
}

#[tokio::test]
async fn older_mail_that_is_blocked_leaves_no_hint() {
    let desk = desk();
    desk.block_sender("clinic@health.test");
    let cursor = begun(&desk).await;
    let before = news(&desk, &cursor).await;
    desk.put(Letter { id: "x", date: "2020-01-05T10:00:00Z", sender: "clinic@health.test", ..LETTER });
    let after = news(&desk, &cursor).await;
    assert_eq!(after.lines().last(), before.lines().last());
}
