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
use serde_json::json;

use super::changes::{server_said, ServerSaid};
use super::changes_tests::{office, Office};
use super::policy::Mode;
use crate::error::BridgeError;

async fn office_with_aliases() -> Office {
    let office = office().await;
    office.alias("a1", "shop", true, Some("Online orders"));
    office.alias("a2", "news", false, None);
    office
}

#[tokio::test]
async fn aliases_are_listed_with_their_notes() {
    let office = office_with_aliases().await;
    let text = office.ok("find_aliases", json!({})).await;
    assert!(text.contains("shop@aster.test (on)") && text.contains("Note: Online orders"), "{text}");
    assert!(text.contains("news@aster.test (off)"), "{text}");
    let text = office.ok("find_aliases", json!({"query": "orders"})).await;
    assert!(text.contains("shop@") && !text.contains("news@"), "{text}");
    let text = office.ok("find_aliases", json!({"query": "zebra"})).await;
    assert!(text.contains("No aliases match"), "{text}");
}

#[tokio::test]
async fn two_aliases_shown_with_the_same_address_need_an_id() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.alias("a1", "shop", false, None);
    office.alias("a2", "shop", false, None);
    let text = office.refused("save_alias", json!({"alias": "shop@aster.test", "on": true})).await;
    assert!(text.contains("More than one alias") && text.contains("ID"), "{text}");
    let text = office.ok("save_alias", json!({"alias": "a2", "on": true})).await;
    assert!(text.contains("shop@aster.test"), "{text}");
    assert_eq!(office.asked_the_server("PATCH /addresses/v1/aliases/a2").len(), 1);
}

#[tokio::test]
async fn a_long_list_continues() {
    let office = office().await;
    for number in 0..5 {
        office.alias(&format!("a{number}"), &format!("box{number}"), true, None);
    }
    let first = office.ok("find_aliases", json!({"limit": 3})).await;
    assert!(first.contains("box2@") && !first.contains("box3@"), "{first}");
    assert!(first.contains("\"start\": 3"), "{first}");
    let rest = office.ok("find_aliases", json!({"start": 3})).await;
    assert!(rest.contains("box3@") && rest.contains("box4@") && !rest.contains("box2@"), "{rest}");
}

#[tokio::test]
async fn turning_an_alias_off_always_asks() {
    let office = office_with_aliases().await;
    office.mode(Mode::Automatic);
    let call = office.start("save_alias", json!({"alias": "Shop@aster.test", "on": false}));
    let shown = office.reply_to_question(true, false).await.to_string();
    assert!(shown.contains("shop@aster.test") && shown.contains("stops arriving"), "{shown}");
    let reply = Office::finish(call).await;
    assert!(reply.text.contains("Turned off shop@aster.test"), "{}", reply.text);
    let sent = office.asked_the_server("PATCH /addresses/v1/aliases/a1");
    assert_eq!(sent, [json!({"is_enabled": false})]);
}

#[tokio::test]
async fn a_note_is_encrypted_before_it_leaves() {
    let office = office_with_aliases().await;
    office
        .ok("save_alias", json!({"alias": "news@aster.test", "note": "Weekly reading"}))
        .await;
    let sent = office.asked_the_server("PATCH /addresses/v1/aliases/a2");
    assert!(!sent[0].to_string().contains("Weekly"), "{}", sent[0]);
    let saved = &office.aliases()[1];
    assert_eq!(office.opened(&saved["encrypted_note"], &saved["note_nonce"]), "Weekly reading");
    let call = office.start("save_alias", json!({"alias": "news@aster.test", "note": ""}));
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    let sent = office.asked_the_server("PATCH /addresses/v1/aliases/a2");
    assert_eq!(sent[1], json!({"encrypted_note": null, "note_nonce": null}));
}

#[tokio::test]
async fn unclear_alias_changes_are_explained() {
    let office = office_with_aliases().await;
    for (args, part) in [
        (json!({"on": true}), "\"alias\" is missing"),
        (json!({"alias": "shop@aster.test"}), "\"on\" or \"note\""),
        (json!({"alias": "new@aster.test", "on": true}), "create it in Aster Mail"),
        (json!({"alias": "shop@aster.test", "note": "x".repeat(501)}), "500"),
    ] {
        let text = office.refused("save_alias", args.clone()).await;
        assert!(text.contains(part), "{args}: {text}");
    }
}

#[tokio::test]
async fn deleting_an_alias_always_asks() {
    let office = office_with_aliases().await;
    office.mode(Mode::Automatic);
    let call = office.start("delete_alias", json!({"alias": "shop@aster.test"}));
    let shown = office.reply_to_question(true, false).await.to_string();
    assert!(shown.contains("Delete an alias") && shown.contains("shop@aster.test"), "{shown}");
    assert!(shown.contains("stops arriving"), "{shown}");
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert_eq!(office.aliases().len(), 1);
    assert_eq!(office.outcomes()[0].0, "delete_alias");
}

#[tokio::test]
async fn an_alias_created_while_bridge_runs_can_send() {
    let office = office().await;
    office.alias("a9", "fresh", true, None);
    office
        .ok("save_draft", json!({"to": ["rosa@example.com"], "from": "fresh@aster.test", "body": "Hello"}))
        .await;
    let text = office
        .refused("save_draft", json!({"to": ["rosa@example.com"], "from": "other@aster.test", "body": "Hello"}))
        .await;
    assert!(text.contains("other@aster.test") && text.contains("fresh@aster.test"), "{text}");
}

#[tokio::test]
async fn an_alias_that_was_deleted_or_turned_off_no_longer_sends() {
    for (tool, args) in [
        ("delete_alias", json!({"alias": "shop@aster.test"})),
        ("save_alias", json!({"alias": "shop@aster.test", "on": false})),
    ] {
        let office = office().await;
        office.alias("a1", "shop", true, None);
        let call = office.start(tool, args);
        office.reply_to_question(true, false).await;
        let reply = Office::finish(call).await;
        assert!(!reply.failed, "{tool}: {}", reply.text);
        let text = office
            .refused("save_draft", json!({"to": ["rosa@example.com"], "from": "shop@aster.test", "body": "Hello"}))
            .await;
        assert!(text.contains("can't send mail from this account"), "{tool}: {text}");
    }
}

#[tokio::test]
async fn an_alias_stops_sending_even_when_the_servers_reply_is_lost() {
    for (tool, args) in [
        ("delete_alias", json!({"alias": "shop@aster.test"})),
        ("save_alias", json!({"alias": "shop@aster.test", "on": false})),
    ] {
        let office = office().await;
        office.alias("a1", "shop", true, None);
        office.ok("save_draft", json!({"to": ["rosa@example.com"], "from": "shop@aster.test", "body": "Hi"})).await;
        office.replies_get_lost();
        let call = office.start(tool, args);
        office.reply_to_question(true, false).await;
        let reply = Office::finish(call).await;
        assert!(reply.failed && reply.text.contains("couldn't confirm"), "{tool}: {}", reply.text);
        let text = office
            .refused("save_draft", json!({"to": ["rosa@example.com"], "from": "shop@aster.test", "body": "Hello"}))
            .await;
        assert!(text.contains("can't send mail from this account"), "{tool}: {text}");
    }
}

#[tokio::test]
async fn an_alias_stays_unusable_until_an_unconfirmed_removal_settles() {
    for (tool, args) in [
        ("delete_alias", json!({"alias": "shop@aster.test"})),
        ("save_alias", json!({"alias": "shop@aster.test", "on": false})),
    ] {
        let office = office().await;
        office.alias("a1", "shop", true, None);
        let draft = json!({"to": ["rosa@example.com"], "from": "shop@aster.test", "body": "Hello"});
        office.ok("save_draft", draft.clone()).await;
        office.server_refuses(504, json!({"error": "timed out"}));
        let call = office.start(tool, args);
        office.reply_to_question(true, false).await;
        assert!(Office::finish(call).await.failed, "{tool}");
        let text = office.refused("save_draft", draft).await;
        assert!(text.contains("can't send mail from this account"), "{tool}: {text}");
    }
}

#[tokio::test]
async fn an_alias_that_is_gone_no_longer_sends_after_a_note_fails() {
    let office = office().await;
    office.alias("a1", "shop", true, None);
    let draft = json!({"to": ["rosa@example.com"], "from": "shop@aster.test", "body": "Hello"});
    office.ok("save_draft", draft.clone()).await;
    office.server_refuses(404, json!({"error": "not found"}));
    let text = office.refused("save_alias", json!({"alias": "shop@aster.test", "note": "Orders"})).await;
    assert!(text.contains("no longer there"), "{text}");
    let text = office.refused("save_draft", draft).await;
    assert!(text.contains("can't send mail from this account"), "{text}");
}

#[tokio::test]
async fn a_refusal_to_delete_is_passed_on() {
    let office = office_with_aliases().await;
    office.server_refuses(403, json!({"error": "Wait 30 days"}));
    let call = office.start("delete_alias", json!({"alias": "a1"}));
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed && reply.text.contains("30 days"), "{}", reply.text);
    assert!(!reply.text.contains(['{', '}']) && !reply.text.contains("error"), "{}", reply.text);
}

#[test]
fn a_refusal_shows_the_servers_sentence_and_never_its_raw_answer() {
    let shown = |said: &str| match server_said(&BridgeError::Api(said.into())) {
        ServerSaid::Refused(reason) => reason,
        _ => panic!("{said}"),
    };
    let sentence = r#"403 Forbidden: {"error":"You can delete this alias on Jan 23, 2027.","code":"FORBIDDEN"}"#;
    assert_eq!(shown(sentence), "You can delete this alias on Jan 23, 2027.");
    assert_eq!(shown(r#"400 Bad Request: {"message":"Too long"}"#), "Too long");
    assert_eq!(shown("400 Bad Request: name is taken"), "name is taken");
    let cut_short = r#"403 Forbidden: {"error":"Wait 30 days.","code":"FORBIDDEN","deta"#;
    assert_eq!(shown(cut_short), "Wait 30 days.");
    for odd in ["400 Bad Request: ", r#"400 Bad Request: {"code":7}"#, "400 Bad Request: <html>no</html>"] {
        assert_eq!(shown(odd), "no reason was given.", "{odd}");
    }
}

#[tokio::test]
async fn a_read_only_app_can_only_look_at_aliases() {
    let office = office_with_aliases().await;
    office.mode(Mode::ReadOnly);
    office.ok("find_aliases", json!({})).await;
    office.refused("save_alias", json!({"alias": "a1", "on": false})).await;
    office.refused("delete_alias", json!({"alias": "a1"})).await;
    assert_eq!(office.aliases()[0]["is_enabled"], json!(true));
}

#[tokio::test]
async fn turning_an_alias_on_or_changing_its_note_does_not_ask() {
    let office = office_with_aliases().await;
    let text = office.ok("save_alias", json!({"alias": "a2", "on": true, "note": "Letters"})).await;
    assert!(text.contains("Turned on news@aster.test"), "{text}");
    assert!(office.waiting().await.is_empty());
}

#[tokio::test]
async fn replacing_a_note_asks_and_shows_the_old_one() {
    let office = office_with_aliases().await;
    let change = json!({"alias": "a1", "note": "Letters"});
    let call = office.start("save_alias", change.clone());
    let shown = office.reply_to_question(false, false).await["fields"].to_string();
    assert!(shown.contains("Letters") && shown.contains("Online orders"), "{shown}");
    assert!(Office::finish(call).await.failed);
    office.mode(Mode::Automatic);
    office.ok("save_alias", change).await;
}

#[tokio::test]
async fn a_note_bridge_cannot_read_is_not_replaced_quietly() {
    let office = office_with_aliases().await;
    office.alias("a3", "bank", true, Some("Statements"));
    office.spoil_the_last_note();
    let list = office.ok("find_aliases", json!({"query": "bank"})).await;
    assert!(list.contains("can't be read"), "{list}");
    let call = office.start("save_alias", json!({"alias": "a3", "note": "Money"}));
    let shown = office.reply_to_question(false, false).await["fields"].to_string();
    assert!(shown.contains("Money") && shown.contains("can't be read"), "{shown}");
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn long_notes_do_not_make_the_list_too_long() {
    let office = office().await;
    for number in 0..100 {
        office.alias(&format!("a{number}"), &format!("box{number}"), true, Some(&"n".repeat(500)));
    }
    let text = office.ok("find_aliases", json!({"limit": 200})).await;
    assert!(text.len() < 40_000, "{}", text.len());
    assert!(text.contains(" of 100 aliases. For more, use \"start\": "));
}
