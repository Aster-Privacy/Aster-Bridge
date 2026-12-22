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
use super::people::{self, Own};
use super::policy::Recipients;
use crate::db::Database;

const NOW: i64 = 1_766_000_000;

fn home() -> (Database, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open_with_key(dir.path(), &[5u8; 32]).unwrap();
    (db, dir)
}

fn own() -> Own {
    Own {
        default: "maya@aster.test".to_string(),
        addresses: vec!["maya@aster.test".to_string(), "shop@aster.test".to_string()],
    }
}

fn put(db: &Database, id: &str, folder: &str, sender: &str, recipients: &str, cc: &str) {
    let meta = serde_json::json!({"is_html": false, "cc": cc}).to_string();
    db.upsert_cached_message(
        id,
        folder,
        Some("Hello"),
        Some(sender),
        Some(recipients),
        Some("2026-12-18T12:00:00Z"),
        2,
        Some("Hi"),
        Some(&meta),
    )
    .unwrap();
}

fn standing(db: &Database, app: &str, addresses: &[&str]) -> Recipients {
    let addresses: Vec<String> = addresses.iter().map(|one| one.to_string()).collect();
    people::standing(db, app, &own(), &addresses).unwrap()
}

#[test]
fn someone_the_user_wrote_to_is_known() {
    let (db, _dir) = home();
    put(&db, "m1", "sent", "Maya <maya@aster.test>", "Rosa <Rosa@Friends.test>", "li@friends.test");
    assert_eq!(standing(&db, "a", &["rosa@friends.test"]), Recipients::AllKnown);
    assert_eq!(standing(&db, "a", &["li@friends.test"]), Recipients::AllKnown);
    assert_eq!(standing(&db, "a", &["rosa@friends.test", "eve@evil.test"]), Recipients::SomeNew);
}

#[test]
fn writing_to_the_user_does_not_make_someone_known() {
    let (db, _dir) = home();
    put(&db, "m1", "inbox", "eve@evil.test", "maya@aster.test, eve@evil.test", "");
    put(&db, "m2", "sent", "eve@evil.test", "eve@evil.test", "");
    assert_eq!(standing(&db, "a", &["eve@evil.test"]), Recipients::SomeNew);
}

#[test]
fn a_similar_address_is_not_known() {
    let (db, _dir) = home();
    put(&db, "m1", "sent", "maya@aster.test", "\"eve@evil.test\" <rosa@friends.test>", "");
    for address in ["osa@friends.test", "rosa@friends.tes", "eve@evil.test", "r_sa@friends.test", "%@friends.test"] {
        assert_eq!(standing(&db, "a", &[address]), Recipients::SomeNew, "{address}");
    }
}

#[test]
fn an_allowed_person_is_allowed_for_that_app_only() {
    let (db, _dir) = home();
    let rosa = ["rosa@friends.test".to_string()];
    people::allow_always(&db, "a", &rosa, NOW).unwrap();
    people::allow_always(&db, "a", &rosa, NOW).unwrap();
    assert_eq!(standing(&db, "a", &["rosa@friends.test"]), Recipients::AlwaysAllowed);
    assert_eq!(standing(&db, "b", &["rosa@friends.test"]), Recipients::SomeNew);
    assert_eq!(standing(&db, "a", &["rosa@friends.test", "eve@evil.test"]), Recipients::SomeNew);
    assert_eq!(people::always_allowed(&db, "a").unwrap(), rosa);

    assert!(people::forget(&db, "a", "Rosa@friends.test").unwrap());
    assert!(!people::forget(&db, "a", "rosa@friends.test").unwrap());
    assert_eq!(standing(&db, "a", &["rosa@friends.test"]), Recipients::SomeNew);
}

#[test]
fn mail_to_yourself_never_needs_a_question() {
    let (db, _dir) = home();
    assert_eq!(standing(&db, "a", &["shop@aster.test"]), Recipients::AlwaysAllowed);
    assert_eq!(standing(&db, "a", &["shop@aster.test", "eve@evil.test"]), Recipients::SomeNew);
}

#[test]
fn signing_out_forgets_allowed_people() {
    let (db, _dir) = home();
    let rosa = ["rosa@friends.test".to_string()];
    people::allow_always(&db, "a", &rosa, NOW).unwrap();
    db.clear_user_data().unwrap();
    assert!(people::always_allowed(&db, "a").unwrap().is_empty());
    people::allow_always(&db, "a", &rosa, NOW).unwrap();
    db.clear_all_user_data().unwrap();
    assert!(people::always_allowed(&db, "a").unwrap().is_empty());
}

#[test]
fn disconnecting_an_app_forgets_its_allowed_people() {
    let (db, _dir) = home();
    let app = super::apps::connect(&db, "Claude", super::policy::Mode::AskFirst, NOW).unwrap().app;
    people::allow_always(&db, &app.id, &["rosa@friends.test".to_string()], NOW).unwrap();
    super::apps::disconnect(&db, &app.id).unwrap();
    assert!(people::always_allowed(&db, &app.id).unwrap().is_empty());
}
