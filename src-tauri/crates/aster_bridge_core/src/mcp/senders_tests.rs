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
use super::blocks;
use super::changes_tests::{office, Office};
use super::policy::Mode;

const ADS: &str = "ads@shop.test";
const ADS_TOKEN: &str = "T8s6OJE1/CcdlYIfx4NmCa3ioA1qlwjIIdEDRvf8Xgg=";
const ADS_HASH: &str = "8f39453b469001f9a258b7471ca098fc4e7f9ae10bf79a4b878a4a396c10f769";
const SHOP_DOMAIN_TOKEN: &str = "HWPDvr3ivAFOGTejSo/1VIEVKpraReDnS48VueQBUP4=";
const LIST: &str = "/contacts/v1/blocked_senders";

fn ads() -> Value {
    json!({"addresses": [ADS]})
}

fn posted(office: &Office) -> Vec<Value> {
    office.asked_the_server(&format!("POST {LIST}"))
}

fn deleted(office: &Office) -> usize {
    office.asked_the_server(&format!("DELETE {LIST}")).len()
}

#[tokio::test]
async fn blocking_a_stranger_in_automatic_needs_no_prompt_and_keeps_the_address_sealed() {
    let office = office().await;
    office.mode(Mode::Automatic);
    let text = office.ok("block_mail_from", json!({"addresses": ["Ads@Shop.test", ADS]})).await;
    assert!(text.contains(ADS) && text.contains("Spam"), "{text}");

    let sent = posted(&office);
    assert_eq!(sent.len(), 1);
    let sent = &sent[0];
    assert_eq!(sent["sender_token"], ADS_TOKEN);
    assert_eq!(sent["sender_hash"], ADS_HASH);
    assert_eq!(sent["is_domain"], false);
    assert_eq!(sent["action"], "spam");
    assert!(sent["integrity_hash"].as_str().is_some_and(|hash| hash.len() == 44));
    assert!(sent.get("mode").is_none());
    assert!(!sent.to_string().contains("shop.test"), "{sent}");

    let opened = office.opened(&sent["encrypted_sender_data"], &sent["sender_data_nonce"]);
    let opened: Value = serde_json::from_str(&opened).unwrap();
    assert_eq!(opened["email"], ADS);
    assert_eq!(opened["is_domain"], false);
    assert!(opened["blocked_at"].as_str().is_some_and(|at| at.ends_with('Z')));
    assert_eq!(office.outcomes(), [("block_sender".to_string(), 1, Outcome::Done)]);
}

#[tokio::test]
async fn blocking_never_touches_the_list_that_hides_mail_from_ai_apps() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.block_sender("lee@else.test");
    let before = blocks::list(&office.db).unwrap();
    office.ok("block_mail_from", ads()).await;
    office.ok("unblock_mail_from", ads()).await;
    assert_eq!(blocks::list(&office.db).unwrap(), before);
}

#[tokio::test]
async fn blocking_a_stranger_asks_first() {
    let office = office().await;
    let call = office.start("block_mail_from", ads());
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(posted(&office).is_empty());
}

#[tokio::test]
async fn blocking_a_contact_asks_once_in_every_mode() {
    for mode in [Mode::AskFirst, Mode::Automatic] {
        let office = office().await;
        office.mode(mode);
        office.contact("c1", json!({"first_name": "Rosa", "emails": ["Rosa@Friends.test"]}));
        let both = json!({"addresses": [ADS, "rosa@friends.test"]});
        let call = office.start("block_mail_from", both.clone());
        let question = office.reply_to_question(false, false).await;
        let fields = question["fields"].to_string();
        assert!(fields.contains(ADS) && fields.contains("rosa@friends.test"), "{fields}");
        assert!(fields.contains("In your contacts"), "{fields}");
        assert!(Office::finish(call).await.failed);
        assert!(posted(&office).is_empty());

        let call = office.start("block_mail_from", both);
        office.reply_to_question(true, false).await;
        let reply = Office::finish(call).await;
        assert!(!reply.failed, "{}", reply.text);
        assert_eq!(posted(&office).len(), 2);
    }
}

#[tokio::test]
async fn a_contact_hidden_from_ai_apps_still_asks() {
    let office = office().await;
    office.contact(
        "c1",
        json!({"first_name": "Rosa", "emails": ["rosa@friends.test", "rosa@hidden.test"]}),
    );
    office.block_sender("rosa@hidden.test");
    let call = office.start("block_mail_from", json!({"addresses": ["rosa@friends.test"]}));
    office.reply_to_question(false, false).await;
    let reply = Office::finish(call).await;
    assert!(!reply.text.contains("contact"), "{}", reply.text);
    assert!(posted(&office).is_empty());
}

#[tokio::test]
async fn nobody_is_blocked_while_contacts_cannot_be_checked() {
    let office = office().await;
    office.contacts_fail();
    office.refused("block_mail_from", ads()).await;
    assert!(posted(&office).is_empty());
}

#[tokio::test]
async fn an_address_hidden_from_ai_apps_cannot_be_changed_or_confirmed() {
    let office = office().await;
    office.blocked_sender(ADS_TOKEN, Some(ADS_HASH), false);
    office.block_sender(ADS);
    let hidden = office.refused("unblock_mail_from", ads()).await;
    let unknown = office.refused("unblock_mail_from", json!({"addresses": ["who@else.test"]})).await;
    assert_eq!(hidden, unknown.replace("who@else.test", ADS));
    let text = office.refused("block_mail_from", ads()).await;
    assert!(!text.contains("already"), "{text}");
    assert!(posted(&office).is_empty());
    assert_eq!(deleted(&office), 0);
}

#[tokio::test]
async fn unblocking_removes_every_entry_for_the_address() {
    let office = office().await;
    office.blocked_sender(ADS_TOKEN, None, false);
    office.blocked_sender("made+with/an-older-key=", Some(ADS_HASH), false);
    office.blocked_sender("someone-else", Some("00"), false);
    let text = office.ok("unblock_mail_from", ads()).await;
    assert!(text.contains(ADS), "{text}");
    let left = office.blocked_senders();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["sender_token"], "someone-else");
    assert_eq!(office.outcomes(), [("unblock_sender".to_string(), 1, Outcome::Done)]);
}

#[tokio::test]
async fn what_is_blocked_already_is_left_as_it_is() {
    let office = office().await;
    office.blocked_sender(ADS_TOKEN, None, false);
    let text = office.refused("block_mail_from", ads()).await;
    assert!(text.contains("already blocked"), "{text}");
    assert!(posted(&office).is_empty());
}

#[tokio::test]
async fn a_blocked_domain_is_left_to_the_user() {
    let office = office().await;
    office.blocked_sender(SHOP_DOMAIN_TOKEN, None, true);
    for tool in ["block_mail_from", "unblock_mail_from"] {
        let text = office.refused(tool, ads()).await;
        assert!(text.contains("shop.test") && text.contains("Aster Mail"), "{tool}: {text}");
    }
    assert!(posted(&office).is_empty());
    assert_eq!(deleted(&office), 0);
}

#[tokio::test]
async fn only_whole_addresses_of_other_people_are_accepted() {
    let office = office().await;
    for address in ["shop.test", "@shop.test", "*@shop.test, b@shop.test", "shop@aster.test", "maya@aster.test"] {
        office.refused("block_mail_from", json!({"addresses": [ADS, address]})).await;
    }
    let many: Vec<String> = (0..21).map(|one| format!("a{one}@shop.test")).collect();
    office.refused("block_mail_from", json!({"addresses": many})).await;
    office.refused("block_mail_from", json!({"addresses": []})).await;
    assert!(posted(&office).is_empty());
}

#[tokio::test]
async fn a_refusal_from_the_server_is_passed_on() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.server_refuses(400, json!({"error": "Aster system senders can't be blocked"}));
    let text = office.refused("block_mail_from", ads()).await;
    assert!(text.contains("Nothing was changed") && text.contains(ADS), "{text}");
}

#[tokio::test]
async fn a_block_whose_reply_is_lost_is_not_reported_as_no_change() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.replies_get_lost();
    let text = office.refused("block_mail_from", ads()).await;
    assert_eq!(office.blocked_senders().len(), 1);
    assert!(text.contains("Aster couldn't confirm these changes. Check them before you try again."), "{text}");
    assert!(text.contains(ADS) && !text.contains("Nothing was changed"), "{text}");
    assert_eq!(office.outcomes().last().unwrap().2, Outcome::Failed);
}

#[tokio::test]
async fn an_unblock_refused_after_its_first_entry_is_not_reported_as_no_change() {
    let office = office().await;
    office.blocked_sender(ADS_TOKEN, None, false);
    office.blocked_sender("made+with/an-older-key=", Some(ADS_HASH), false);
    office.server_refuses_after_one_change();
    let text = office.refused("unblock_mail_from", ads()).await;
    assert_eq!(office.blocked_senders().len(), 1);
    assert!(text.contains("Aster couldn't confirm these changes. Check them before you try again."), "{text}");
    assert!(!text.contains("Nothing was changed"), "{text}");
}
