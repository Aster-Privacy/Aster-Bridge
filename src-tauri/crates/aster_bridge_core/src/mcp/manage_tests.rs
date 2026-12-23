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
use std::path::Path;

use serde_json::{json, Value};

use super::activity::{self, Outcome};
use super::apps::{self, Entry};
use super::keys;
use super::manage::handle;
use super::policy::{Access, Action, Mode};
use crate::db::{CustomFolder, CustomTag, Database};

const NOW: i64 = 1_766_000_000;

struct Home {
    db: Database,
    dir: tempfile::TempDir,
}

fn home() -> Home {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open_with_key(dir.path(), &[5u8; 32]).unwrap();
    Home { db, dir }
}

impl Home {
    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn ask(&self, request: Value) -> Value {
        handle(&self.db, self.path(), request, NOW).unwrap()
    }

    fn refused(&self, request: Value) -> (String, String) {
        let reply = self.ask(request);
        let problem = &reply["problem"];
        (
            problem["code"].as_str().unwrap_or_default().to_string(),
            problem["text"].as_str().unwrap_or_default().to_string(),
        )
    }

    fn overview(&self) -> Value {
        self.ask(json!({"do": "overview"}))
    }

    fn connect(&self, name: &str) -> String {
        self.ask(json!({"do": "connect", "name": name}))["app"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn entry(&self, id: &str) -> Entry {
        let key = keys::load(self.path(), id).unwrap().unwrap();
        apps::authenticate(&self.db, id, &key, NOW).unwrap()
    }

    fn folder(&self, token: &str, name: &str, parent: Option<&str>) {
        self.db
            .upsert_custom_folder(&CustomFolder {
                label_token: token.to_string(),
                server_id: format!("id-{token}"),
                name: name.to_string(),
                parent_token: parent.map(str::to_string),
                sort_order: 0,
                created_at: None,
            })
            .unwrap();
    }

    fn tag(&self, token: &str, name: &str) {
        self.db
            .upsert_custom_tag(&CustomTag {
                tag_token: token.to_string(),
                server_id: format!("id-{token}"),
                name: name.to_string(),
                keyword: None,
                position: 0,
            })
            .unwrap();
    }
}

#[test]
fn a_new_home_is_on_and_empty() {
    assert_eq!(
        home().overview(),
        json!({"on": true, "hides_codes": false, "introduced": false, "apps": [], "blocks": []})
    );
}

#[test]
fn connecting_saves_a_working_key_and_never_returns_it() {
    let home = home();
    let reply = home.ask(json!({"do": "connect", "name": "Claude"}));
    let id = reply["app"]["id"].as_str().unwrap();
    let key = keys::load(home.path(), id).unwrap().unwrap();
    assert!(matches!(home.entry(id), Entry::Ready(_)));
    assert!(!reply.to_string().contains(key.as_str()));
    assert_eq!(reply["app"]["mode"], Mode::AskFirst.code());
    assert_eq!(reply["app"]["abilities"].as_array().unwrap().len(), 6);
    assert_eq!(reply["again"], false);
}

#[test]
fn connecting_again_keeps_the_app_and_its_settings() {
    let home = home();
    let id = home.connect("Claude");
    home.ask(json!({"do": "set_access", "app": id, "mode": "read_only"}));
    let old = keys::load(home.path(), &id).unwrap().unwrap();
    let reply = home.ask(json!({"do": "connect", "name": "claude"}));
    assert_eq!(reply["again"], true);
    assert_eq!(reply["app"]["id"], id.as_str());
    assert_eq!(reply["app"]["name"], "Claude");
    assert_eq!(reply["app"]["mode"], Mode::ReadOnly.code());
    assert!(matches!(home.entry(&id), Entry::Ready(_)));
    assert!(matches!(
        apps::authenticate(&home.db, &id, &old, NOW).unwrap(),
        Entry::Unknown
    ));
    assert_eq!(home.overview()["apps"].as_array().unwrap().len(), 1);
}

#[test]
fn connecting_again_can_change_the_mode() {
    let home = home();
    home.connect("Claude");
    let reply = home.ask(json!({"do": "connect", "name": "Claude", "mode": "automatic"}));
    assert_eq!(reply["app"]["mode"], Mode::Automatic.code());
    assert_eq!(reply["mode_before"], Mode::AskFirst.code());
}

#[test]
fn a_connection_that_cannot_save_its_key_leaves_nothing_behind() {
    let home = home();
    std::fs::write(home.path().join("ai_apps"), b"in the way").unwrap();
    assert!(handle(
        &home.db,
        home.path(),
        json!({"do": "connect", "name": "Claude"}),
        NOW
    )
    .is_err());
    assert_eq!(home.overview()["apps"], json!([]));
}

#[test]
fn a_renewal_that_cannot_save_its_key_keeps_the_old_one() {
    let home = home();
    let id = home.connect("Claude");
    let old = keys::load(home.path(), &id).unwrap().unwrap();
    std::fs::remove_dir_all(home.path().join("ai_apps")).unwrap();
    std::fs::write(home.path().join("ai_apps"), b"in the way").unwrap();
    assert!(handle(
        &home.db,
        home.path(),
        json!({"do": "connect", "name": "Claude"}),
        NOW
    )
    .is_err());
    assert!(matches!(
        apps::authenticate(&home.db, &id, &old, NOW).unwrap(),
        Entry::Ready(_)
    ));
}

#[test]
fn disconnecting_by_name_removes_the_key() {
    let home = home();
    let id = home.connect("Claude Desktop");
    let reply = home.ask(json!({"do": "disconnect", "app": " claude desktop "}));
    assert_eq!(reply["app"]["id"], id.as_str());
    assert!(keys::load(home.path(), &id).unwrap().is_none());
    assert_eq!(home.overview()["apps"], json!([]));
}

#[test]
fn an_unknown_app_is_named_in_the_refusal() {
    let home = home();
    for request in [
        json!({"do": "disconnect", "app": "Nobody"}),
        json!({"do": "set_access", "app": "Nobody", "mode": "automatic"}),
        json!({"do": "block", "kind": "sender", "value": "a@b.test", "app": "Nobody"}),
    ] {
        let (code, text) = home.refused(request);
        assert_eq!(code, "not_found");
        assert_eq!(text, "No connected AI app is called \"Nobody\".");
    }
}

#[test]
fn access_changes_apply_only_to_what_was_given() {
    let home = home();
    let id = home.connect("Claude");
    let reply = home.ask(json!({"do": "set_access", "app": id, "abilities": ["read", "write"]}));
    assert_eq!(reply["app"]["mode"], Mode::AskFirst.code());
    assert_eq!(reply["app"]["abilities"], json!(["read", "write"]));
    let reply = home.ask(json!({"do": "set_access", "app": id, "mode": "automatic"}));
    assert_eq!(reply["app"]["abilities"], json!(["read", "write"]));
    assert_eq!(home.overview()["apps"][0]["mode"], "automatic");
}

#[test]
fn unknown_modes_abilities_and_kinds_change_nothing() {
    let home = home();
    let id = home.connect("Claude");
    let before = home.overview();
    for request in [
        json!({"do": "set_access", "app": id, "mode": "everything"}),
        json!({"do": "set_access", "app": id, "abilities": ["read", "fly"]}),
        json!({"do": "connect", "name": "Other", "mode": "everything"}),
        json!({"do": "connect", "name": "  "}),
        json!({"do": "block", "kind": "color", "value": "blue"}),
        json!({"do": "block", "kind": "sender", "value": "not an address"}),
    ] {
        assert_eq!(home.refused(request.clone()).0, "invalid", "{request}");
    }
    assert_eq!(home.overview(), before);
}

#[test]
fn a_malformed_request_is_refused() {
    let home = home();
    for request in [
        json!(null),
        json!({}),
        json!({"do": "explode"}),
        json!({"do": "connect"}),
        json!({"do": "connect", "name": "Claude", "surprise": 1}),
    ] {
        assert_eq!(home.refused(request.clone()).0, "unsupported", "{request}");
    }
}

#[test]
fn blocks_are_listed_with_names_people_recognize() {
    let home = home();
    let id = home.connect("Claude");
    home.folder("bank-token", "Bank", None);
    home.tag("tag-1", "Private");
    home.ask(json!({"do": "block", "kind": "folder", "value": "bank"}));
    home.ask(json!({"do": "block", "kind": "label", "value": "private"}));
    home.ask(json!({"do": "block", "kind": "sender", "value": "Rosa@Friends.test", "app": "claude"}));
    let blocks = home.overview()["blocks"].clone();
    let seen: Vec<(&str, &str, &str)> = blocks
        .as_array()
        .unwrap()
        .iter()
        .map(|block| {
            (
                block["kind"].as_str().unwrap(),
                block["name"].as_str().unwrap(),
                block["app"].as_str().unwrap_or("every app"),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("folder", "Bank", "every app"),
            ("label", "Private", "every app"),
            ("sender", "rosa@friends.test", "Claude"),
        ]
    );
    assert_eq!(blocks[2]["app_id"], id.as_str());
}

#[test]
fn a_block_is_found_by_every_name_that_makes_one() {
    let home = home();
    home.folder("work", "Work", None);
    home.folder("work-bills", "Bills", Some("work"));
    home.tag("tag-1", "Private");
    for (kind, value) in [
        ("folder", "bills"),
        ("folder", "Work/Bills"),
        ("label", "private"),
        ("sender", "@Shop.example"),
    ] {
        let made = home.ask(json!({"do": "block", "kind": kind, "value": value}));
        let found = home.ask(json!({"do": "look_up", "kind": kind, "value": value}));
        assert_eq!(found["value"], made["block"]["value"], "{value}");
    }
    let (code, _) = home.refused(json!({"do": "look_up", "kind": "folder", "value": "Gone"}));
    assert_eq!(code, "not_found");
}

#[test]
fn a_block_can_be_lifted_once() {
    let home = home();
    let block = home.ask(json!({"do": "block", "kind": "sender", "value": "a@b.test"}));
    let id = block["block"]["id"].as_i64().unwrap();
    home.ask(json!({"do": "unblock", "id": id}));
    assert_eq!(home.overview()["blocks"], json!([]));
    assert_eq!(
        home.refused(json!({"do": "unblock", "id": id})).0,
        "not_found"
    );
}

#[test]
fn folders_that_share_a_name_need_their_path() {
    let home = home();
    home.folder("work", "Work", None);
    home.folder("home", "Home", None);
    home.folder("work-bills", "Bills", Some("work"));
    home.folder("home-bills", "Bills", Some("home"));
    let (code, text) = home.refused(json!({"do": "block", "kind": "folder", "value": "Bills"}));
    assert_eq!(code, "invalid");
    assert_eq!(
        text,
        "More than one folder is called \"Bills\". Use its full path, such as \"Home/Bills\"."
    );
    home.ask(json!({"do": "block", "kind": "folder", "value": "work/bills"}));
    assert_eq!(home.overview()["blocks"][0]["name"], "Work/Bills");
}

#[test]
fn a_blocked_folder_that_was_deleted_can_still_be_listed() {
    let home = home();
    home.folder("bank-token", "Bank", None);
    home.ask(json!({"do": "block", "kind": "folder", "value": "Bank"}));
    home.db.replace_custom_folders(&[]).unwrap();
    assert_eq!(home.overview()["blocks"][0]["name"], "Deleted folder");
}

#[test]
fn a_missing_folder_or_label_is_refused() {
    let home = home();
    assert_eq!(
        home.refused(json!({"do": "block", "kind": "folder", "value": "Nowhere"})),
        (
            "not_found".to_string(),
            "There's no folder called \"Nowhere\".".to_string()
        )
    );
    assert_eq!(
        home.refused(json!({"do": "block", "kind": "label", "value": "Nothing"})),
        (
            "not_found".to_string(),
            "There's no label called \"Nothing\".".to_string()
        )
    );
}

#[test]
fn turning_off_and_on_reaches_every_app() {
    let home = home();
    let id = home.connect("Claude");
    home.ask(json!({"do": "turn_off"}));
    assert_eq!(home.overview()["on"], false);
    assert!(matches!(home.entry(&id), Entry::TurnedOff));
    home.ask(json!({"do": "turn_on"}));
    assert!(matches!(home.entry(&id), Entry::Ready(_)));
}

#[test]
fn hiding_codes_shows_in_the_overview() {
    let home = home();
    home.ask(json!({"do": "hide_codes", "on": true}));
    assert_eq!(home.overview()["hides_codes"], true);
}

#[test]
fn activity_continues_after_the_last_event_seen() {
    let home = home();
    let added = apps::connect(&home.db, "Claude", Mode::AskFirst, NOW).unwrap();
    for items in 1..=3 {
        activity::record(
            &home.db,
            &added.app,
            Action::SearchMail,
            items,
            Outcome::Done,
            NOW + items as i64,
        )
        .unwrap();
    }
    let all = home.ask(json!({"do": "activity"}));
    assert_eq!(all["events"].as_array().unwrap().len(), 3);
    let first = &all["events"][0];
    assert_eq!(first["app"], "Claude");
    assert_eq!(first["action"], Action::SearchMail.code());
    assert_eq!(first["outcome"], Outcome::Done.code());
    let rest = home.ask(json!({"do": "activity", "after": first["seq"]}));
    assert_eq!(rest["events"].as_array().unwrap().len(), 2);
    let late = home.ask(json!({"do": "activity", "since": NOW + 3}));
    assert_eq!(late["events"].as_array().unwrap().len(), 1);
    assert_eq!(late["events"][0]["items"], 3);
}

#[test]
fn a_full_access_app_reads_back_unchanged() {
    let home = home();
    home.connect("Claude");
    let stored = apps::list(&home.db).unwrap();
    assert_eq!(stored[0].access, Access::new(Mode::AskFirst));
}

#[test]
fn one_ability_changes_without_touching_the_others() {
    let home = home();
    let id = home.connect("Claude");
    home.ask(json!({"do": "set_access", "app": id, "abilities": ["read", "write"]}));
    home.ask(json!({"do": "set_access", "app": id, "off": ["write"]}));
    let reply = home.ask(json!({"do": "set_access", "app": id, "on": ["people"]}));
    assert_eq!(reply["app"]["abilities"], json!(["read", "people"]));
    let (code, _) = home.refused(json!({"do": "set_access", "app": id, "off": ["fly"]}));
    assert_eq!(code, "invalid");
}

#[test]
fn the_first_time_notice_counts_only_after_it_was_shown() {
    let home = home();
    home.connect("Claude");
    assert_eq!(home.overview()["introduced"], false);
    home.ask(json!({"do": "introduced"}));
    assert_eq!(home.overview()["introduced"], true);
}

#[test]
fn two_changes_at_once_both_stay() {
    let home = home();
    let id = home.connect("Claude");
    let together = std::sync::Barrier::new(2);
    for round in 0..200 {
        home.ask(json!({"do": "set_access", "app": id, "on": ["people", "rules"]}));
        std::thread::scope(|scope| {
            for ability in ["people", "rules"] {
                let (home, id, together) = (&home, &id, &together);
                scope.spawn(move || {
                    together.wait();
                    home.ask(json!({"do": "set_access", "app": id, "off": [ability]}));
                });
            }
        });
        let left = home.overview()["apps"][0]["abilities"].clone();
        let left: Vec<&str> = left.as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert!(!left.contains(&"people") && !left.contains(&"rules"), "round {round}: {left:?}");
    }
}

#[test]
fn an_app_is_disconnected_even_when_its_key_cannot_be_deleted() {
    let home = home();
    let id = home.connect("Claude");
    let key = home.path().join("ai_apps").join(format!("{id}.token"));
    std::fs::remove_file(&key).unwrap();
    std::fs::create_dir(&key).unwrap();
    let answer = home.ask(json!({"do": "disconnect", "app": id}));
    assert_eq!(answer["app"]["name"], "Claude", "{answer}");
    assert_eq!(home.overview()["apps"], json!([]));
}
