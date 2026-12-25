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
use serde_json::{json, Value};

use super::activity::Outcome;
use super::blocks::{self, Target};
use super::changes_tests::{office, Office};
use super::policy::Mode;
use super::reading_tests::{Letter, LETTER, NOW};
use crate::crypto::folder::decrypt_folder_name;
use crate::crypto::tag::decrypt_tag_name;
use crate::db::{CustomFolder, CustomTag};

const KEY: &str = "identity-key";

type Opener = fn(&str, &str, &str, &[String]) -> Option<String>;

fn folder(office: &Office, token: &str, name: &str, parent: Option<&str>) {
    office
        .db
        .upsert_custom_folder(&CustomFolder {
            label_token: token.to_string(),
            server_id: format!("srv{token}"),
            name: name.to_string(),
            parent_token: parent.map(str::to_string),
            sort_order: 0,
            created_at: None,
        })
        .unwrap();
}

fn label(office: &Office, token: &str, name: &str, path: &str) {
    office
        .db
        .upsert_custom_tag(&CustomTag {
            tag_token: token.to_string(),
            server_id: format!("srv{token}"),
            name: name.to_string(),
            keyword: crate::tags::keyword_for_name(path),
            position: 0,
        })
        .unwrap();
}

async fn office_with_places() -> Office {
    let office = office().await;
    folder(&office, "work", "Work", None);
    folder(&office, "taxes", "Taxes", Some("work"));
    label(&office, "trips", "Trips", "Trips");
    label(&office, "paris", "Paris", "Trips/Paris");
    office
}

fn block_folder(office: &Office, token: &str) {
    blocks::add(&office.db, &Target::Folder(crate::folders::folder_label(token)), None, NOW).unwrap();
}

fn block_label(office: &Office, token: &str) {
    blocks::add(&office.db, &Target::Label(token.to_string()), None, NOW).unwrap();
}

fn opened(body: &Value, sealed: &str, nonce: &str, open: Opener) -> String {
    open(body[sealed].as_str().unwrap(), body[nonce].as_str().unwrap(), KEY, &[]).unwrap()
}

fn calls_for_places(office: &Office) -> usize {
    [
        "POST /mail/v1/labels",
        "PUT /mail/v1/labels/srvwork",
        "PUT /mail/v1/labels/srvtaxes",
        "DELETE /mail/v1/labels/srvwork",
        "DELETE /mail/v1/labels/srvtaxes",
        "POST /mail/v1/tags",
        "PUT /mail/v1/tags/srvtrips",
        "PUT /mail/v1/tags/srvparis",
    ]
    .iter()
    .map(|route| office.asked_the_server(route).len())
    .sum()
}

#[tokio::test]
async fn a_folder_is_created_inside_another_with_its_name_and_color_encrypted() {
    let office = office_with_places().await;
    let made = json!({"name": "Receipts", "inside": "Work", "color": "green"});
    let text = office.ok("create_folder", made).await;
    assert!(text.contains("Work/Receipts"), "{text}");
    let sent = office.asked_the_server("POST /mail/v1/labels");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["parent_token"], "work");
    assert_eq!(opened(&sent[0], "encrypted_name", "name_nonce", decrypt_folder_name), "Receipts");
    assert_eq!(opened(&sent[0], "encrypted_color", "color_nonce", decrypt_folder_name), "#22c55e");
    assert!(!sent[0].to_string().contains("Receipts") && !sent[0].to_string().contains("22c55e"));
    let listed = office.ok("list_folders", json!({})).await;
    assert!(listed.contains("Work/Receipts"), "{listed}");
    assert!(office.outcomes().contains(&("change_folder".to_string(), 1, Outcome::Done)));
}

#[tokio::test]
async fn a_new_folder_can_be_used_right_away() {
    let office = office_with_places().await;
    office.put(LETTER);
    office.ok("create_folder", json!({"name": "Receipts"})).await;
    office.ok("move_mail", json!({"message_ids": ["m1"], "folder": "Receipts"})).await;
    assert!(office.folder_of("m1").starts_with("folder:"));
}

#[tokio::test]
async fn a_folder_is_renamed_and_recolored() {
    let office = office_with_places().await;
    let text = office.ok("change_folder", json!({"folder": "Work/Taxes", "name": "Tax 2026"})).await;
    assert!(text.contains("Work/Taxes") && text.contains("Tax 2026"), "{text}");
    office.ok("change_folder", json!({"folder": "Work", "color": "red"})).await;
    let renamed = &office.asked_the_server("PUT /mail/v1/labels/srvtaxes")[0];
    assert_eq!(opened(renamed, "encrypted_name", "name_nonce", decrypt_folder_name), "Tax 2026");
    assert!(renamed.get("encrypted_color").is_none());
    let recolored = &office.asked_the_server("PUT /mail/v1/labels/srvwork")[0];
    assert_eq!(opened(recolored, "encrypted_color", "color_nonce", decrypt_folder_name), "#ef4444");
    assert_eq!(recolored.as_object().unwrap().len(), 2, "{recolored}");
    let listed = office.ok("list_folders", json!({})).await;
    assert!(listed.contains("Work/Tax 2026") && !listed.contains("Taxes"), "{listed}");
}

#[tokio::test]
async fn a_label_is_created_renamed_and_recolored() {
    let office = office_with_places().await;
    office.ok("create_label", json!({"name": "Bills", "color": "blue"})).await;
    let sent = &office.asked_the_server("POST /mail/v1/tags")[0];
    assert_eq!(opened(sent, "encrypted_name", "name_nonce", decrypt_tag_name), "Bills");
    assert_eq!(opened(sent, "encrypted_color", "color_nonce", decrypt_tag_name), "#3b82f6");

    office.ok("change_label", json!({"label": "Paris", "name": "Lyon"})).await;
    let renamed = &office.asked_the_server("PUT /mail/v1/tags/srvparis")[0];
    assert_eq!(opened(renamed, "encrypted_name", "name_nonce", decrypt_tag_name), "Lyon");
    assert!(renamed.get("encrypted_color").is_none());
    let tags = office.db.list_custom_tags().unwrap();
    let lyon = tags.iter().find(|tag| tag.tag_token == "paris").unwrap();
    assert_eq!(lyon.name, "Lyon");
    assert_eq!(crate::tags::keyword_text(lyon.keyword.as_deref().unwrap()).unwrap(), "Trips/Lyon");

    office.ok("change_label", json!({"label": "Trips", "color": "pink"})).await;
    let recolored = &office.asked_the_server("PUT /mail/v1/tags/srvtrips")[0];
    assert_eq!(opened(recolored, "encrypted_color", "color_nonce", decrypt_tag_name), "#ec4899");
    assert_eq!(recolored.as_object().unwrap().len(), 2, "{recolored}");
}

#[tokio::test]
async fn labels_are_listed_with_the_folders_unless_blocked() {
    let office = office_with_places().await;
    let listed = office.ok("list_folders", json!({})).await;
    assert!(listed.contains("Labels: ") && listed.contains("Trips") && listed.contains("Paris"), "{listed}");
    block_label(&office, "paris");
    let listed = office.ok("list_folders", json!({})).await;
    assert!(listed.contains("Trips") && !listed.contains("Paris"), "{listed}");
    block_label(&office, "trips");
    let listed = office.ok("list_folders", json!({})).await;
    assert!(!listed.contains("Labels"), "{listed}");
}

#[tokio::test]
async fn a_name_that_is_taken_is_refused() {
    let office = office_with_places().await;
    for (tool, args) in [
        ("create_folder", json!({"name": "work"})),
        ("create_folder", json!({"name": "Inbox"})),
        ("create_folder", json!({"name": "TAXES", "inside": "Work"})),
        ("create_label", json!({"name": "trips"})),
        ("change_label", json!({"label": "Paris", "name": "paris"})),
    ] {
        let reply = office.call(tool, args.clone()).await;
        let own_case = tool == "change_label";
        assert_eq!(reply.failed, !own_case, "{args} {}", reply.text);
        assert!(own_case || reply.text.contains("already"), "{args} {}", reply.text);
    }
    office.ok("create_folder", json!({"name": "Taxes"})).await;
    office.ok("create_label", json!({"name": "Paris"})).await;
    let refusal = office.refused("change_folder", json!({"folder": "Work", "name": "Taxes"})).await;
    assert!(refusal.contains("already"), "{refusal}");
    let refusal = office.refused("change_label", json!({"label": "Trips", "name": "PARIS"})).await;
    assert!(refusal.contains("already"), "{refusal}");
}

#[tokio::test]
async fn a_blocked_name_cannot_be_made_again_or_taken_over() {
    let office = office_with_places().await;
    block_folder(&office, "work");
    block_label(&office, "trips");
    for (tool, args) in [
        ("create_folder", json!({"name": "Work"})),
        ("create_folder", json!({"name": " w-o-r-k "})),
        ("create_folder", json!({"name": "WORK", "inside": "Archive"})),
        ("create_label", json!({"name": "Trips!"})),
        ("change_label", json!({"label": "Paris", "name": "trips"})),
    ] {
        office.refused(tool, args.clone()).await;
        assert_eq!(calls_for_places(&office), 0, "{args}");
    }
    folder(&office, "home", "Home", None);
    office.refused("change_folder", json!({"folder": "Home", "name": "work"})).await;
    assert_eq!(calls_for_places(&office), 0);
}

#[tokio::test]
async fn a_blocked_place_looks_like_it_is_not_there() {
    let office = office_with_places().await;
    block_folder(&office, "work");
    block_label(&office, "trips");
    for (tool, name, args) in [
        ("create_folder", "Work", json!({"name": "New", "inside": "Work"})),
        ("change_folder", "Work", json!({"folder": "Work", "name": "Other"})),
        ("delete_folder", "Work", json!({"folder": "Work"})),
        ("change_label", "Trips", json!({"label": "Trips", "color": "red"})),
    ] {
        let hidden = office.refused(tool, args.clone()).await;
        let missing: Value = serde_json::from_str(&args.to_string().replace(name, "Zebra")).unwrap();
        let missing = office.refused(tool, missing).await;
        assert_eq!(hidden, missing.replace("Zebra", name));
    }
    assert_eq!(calls_for_places(&office), 0);
}

#[tokio::test]
async fn names_that_mislead_are_refused() {
    let office = office_with_places().await;
    let long = "a".repeat(101);
    for name in ["Bi\u{200b}lls", "Work/Bills", "Bi\nlls", long.as_str()] {
        office.refused("create_folder", json!({"name": name})).await;
        office.refused("create_label", json!({"name": name})).await;
        office.refused("change_folder", json!({"folder": "Work", "name": name})).await;
        office.refused("change_label", json!({"label": "Trips", "name": name})).await;
    }
    let refusal = office.refused("create_folder", json!({"name": "Work/Bills"})).await;
    assert!(refusal.contains("\"inside\""), "{refusal}");
    office.refused("create_folder", json!({"name": "Bills", "color": "#123456"})).await;
    office.refused("change_folder", json!({"folder": "Work"})).await;
    office.refused("change_label", json!({"label": "Trips"})).await;
    assert_eq!(calls_for_places(&office), 0);
}

#[tokio::test]
async fn asters_own_folders_stay_as_they_are() {
    let office = office_with_places().await;
    office.refused("change_folder", json!({"folder": "Inbox", "name": "Mail"})).await;
    office.refused("delete_folder", json!({"folder": "Archive"})).await;
    let refusal = office.refused("create_folder", json!({"name": "New", "inside": "Inbox"})).await;
    assert!(refusal.contains("Aster's own"), "{refusal}");
    assert_eq!(calls_for_places(&office), 0);
}

#[tokio::test]
async fn deleting_a_folder_asks_and_keeps_its_mail() {
    let office = office_with_places().await;
    office.mode(Mode::Automatic);
    office.put(Letter { folder: "folder:taxes", ..LETTER });
    let call = office.start("delete_folder", json!({"folder": "Work/Taxes"}));
    let question = office.question().await;
    assert!(question.to_string().contains("Work/Taxes") && question.to_string().contains("inbox"), "{question}");
    assert!(question.to_string().contains("including any you blocked"), "{question}");
    assert_eq!(calls_for_places(&office), 0);
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert_eq!(office.folder_of("m1"), "inbox");
    let sent = office.asked_the_server("DELETE /mail/v1/labels/srvtaxes");
    assert_eq!(sent, [json!({"purge_contents": false})]);
}

#[tokio::test]
async fn a_folder_that_holds_folders_is_not_deleted() {
    let office = office_with_places().await;
    let refusal = office.refused("delete_folder", json!({"folder": "Work"})).await;
    assert!(refusal.contains("inside"), "{refusal}");
    assert_eq!(calls_for_places(&office), 0);
}

#[tokio::test]
async fn a_blocked_folder_is_not_given_away_by_the_one_around_it() {
    let office = office_with_places().await;
    block_folder(&office, "taxes");
    let refusal = office.refused("delete_folder", json!({"folder": "Work"})).await;
    assert!(!refusal.contains("inside"), "{refusal}");
    assert_eq!(calls_for_places(&office), 0);
}

#[tokio::test]
async fn a_folder_aster_refuses_is_not_kept_here() {
    let office = office_with_places().await;
    office.server_refuses(403, json!({"error": "no"}));
    office.refused("create_folder", json!({"name": "Receipts"})).await;
    office.refused("change_folder", json!({"folder": "Work", "name": "Office"})).await;
    office.refused("change_label", json!({"label": "Trips", "name": "Travel"})).await;
    let listed = office.ok("list_folders", json!({})).await;
    assert!(!listed.contains("Receipts") && !listed.contains("Office"), "{listed}");
    assert!(office.db.list_custom_tags().unwrap().iter().any(|tag| tag.name == "Trips"));
}

#[tokio::test]
async fn an_app_that_only_reads_changes_no_places() {
    let office = office_with_places().await;
    office.mode(Mode::ReadOnly);
    office.refused("create_folder", json!({"name": "Bills"})).await;
    office.refused("change_folder", json!({"folder": "Work", "color": "red"})).await;
    office.refused("delete_folder", json!({"folder": "Work/Taxes"})).await;
    office.refused("create_label", json!({"name": "Bills"})).await;
    office.refused("change_label", json!({"label": "Trips", "color": "red"})).await;
    assert_eq!(calls_for_places(&office), 0);
}
