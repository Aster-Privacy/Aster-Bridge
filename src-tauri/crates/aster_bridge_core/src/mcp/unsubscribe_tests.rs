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
use super::apps;
use super::changes_tests::{office, Office};
use super::people;
use super::policy::{Ability, Access, Mode};
use super::reading_tests::{Letter, LETTER};

const PROXY: &str = "POST /mail/v1/subscriptions/proxy-unsubscribe";
const LINK: &str = "https://news.shop.test/u?t=abc";
const ONE_CLICK: &str = "List-Unsubscribe=One-Click";

fn news() -> Value {
    json!({"message_id": "n1"})
}

fn put_news(office: &Office, folder: &str, unsubscribe: Value) {
    let letter = Letter {
        id: "n1",
        folder,
        sender: "Shop News <news@shop.test>",
        subject: "Weekly deals",
        ..LETTER
    };
    office.put_with(letter, json!({"is_html": false, "unsubscribe": unsubscribe}));
}

async fn office_with_news(list: &str, post: Option<&str>) -> Office {
    let office = office().await;
    let mut headers = json!({"list": list});
    if let Some(post) = post {
        headers["post"] = json!(post);
    }
    put_news(&office, "inbox", headers);
    office
}

fn nothing_left(office: &Office) -> bool {
    office.asked_the_server(PROXY).is_empty() && office.sent().is_empty()
}

#[tokio::test]
async fn one_click_goes_through_aster_after_the_user_agrees_in_every_mode() {
    for mode in [Mode::AskFirst, Mode::Automatic] {
        let office = office_with_news(&format!("<mailto:off@shop.test>, <{LINK}>"), Some(ONE_CLICK)).await;
        office.mode(mode);
        let call = office.start("unsubscribe", news());
        let question = office.reply_to_question(true, true).await;
        let fields = question["fields"].to_string();
        assert!(fields.contains("news.shop.test") && fields.contains("news@shop.test"), "{fields}");
        assert!(!fields.contains("Warning"), "{fields}");
        let reply = Office::finish(call).await;
        assert!(!reply.failed && reply.text.contains("news.shop.test"), "{}", reply.text);
        assert_eq!(
            office.asked_the_server(PROXY),
            [json!({"method": "one-click", "url": LINK, "list_unsubscribe_post": ONE_CLICK})]
        );
        assert!(office.sent().is_empty());
        assert!(people::always_allowed(&office.db, &office.app_id).unwrap().is_empty());
        assert_eq!(office.outcomes(), [("unsubscribe".to_string(), 1, Outcome::Approved)]);
    }
}

#[tokio::test]
async fn nothing_happens_when_the_user_says_no() {
    let office = office_with_news(&format!("<{LINK}>"), Some(ONE_CLICK)).await;
    let call = office.start("unsubscribe", news());
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(nothing_left(&office));
}

#[tokio::test]
async fn an_address_gets_an_email_that_always_asks() {
    let office = office_with_news("<mailto:off@shop.test?subject=Stop%20list%2042&body=Please>", None).await;
    office.mode(Mode::Automatic);
    people::allow_always(&office.db, &office.app_id, &["off@shop.test".to_string()], 1).unwrap();
    let call = office.start("unsubscribe", news());
    let question = office.reply_to_question(true, false).await;
    let shown = question.to_string();
    for part in ["off@shop.test", "maya@aster.test", "Stop list 42", "Please"] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert_eq!(office.sent().len(), 1);
    assert!(office.asked_the_server(PROXY).is_empty());
}

#[tokio::test]
async fn a_new_address_is_never_offered_as_always_allowed() {
    let office = office_with_news("<mailto:off@shop.test>", None).await;
    let call = office.start("unsubscribe", news());
    office.reply_to_question(true, true).await;
    assert!(!Office::finish(call).await.failed);
    assert!(people::always_allowed(&office.db, &office.app_id).unwrap().is_empty());
}

#[tokio::test]
async fn a_plain_link_is_left_to_the_user() {
    for (list, post) in [
        (format!("<{LINK}>"), None),
        (format!("<{LINK}>"), Some("List-Unsubscribe=Maybe")),
        ("<http://news.shop.test/u?t=abc>".to_string(), Some(ONE_CLICK)),
    ] {
        let office = office_with_news(&list, post).await;
        let text = office.refused("unsubscribe", news()).await;
        assert!(text.contains("news.shop.test") && text.contains("Nothing was sent"), "{text}");
        assert!(!text.contains("t=abc"), "{text}");
        assert!(nothing_left(&office));
    }
}

#[tokio::test]
async fn header_tricks_are_refused() {
    let long = "a".repeat(600);
    for list in [
        "<mailto:off@shop.test,lee@else.test>".to_string(),
        "<mailto:off@shop.test%2Clee@else.test>".to_string(),
        "<mailto:off@shop.test>, <mailto:lee@else.test>".to_string(),
        format!("<{LINK}>, <https://other.test/u>"),
        "<mailto:off@shop.test?cc=lee@else.test>".to_string(),
        "<mailto:off@shop.test?to=lee@else.test>".to_string(),
        "<mailto:off@shop.test?BCC=lee@else.test>".to_string(),
        "<mailto:off@shop.test?subject=a&subject=b>".to_string(),
        "<mailto:off@shop.test?subject=a%0D%0ABcc:%20lee@else.test>".to_string(),
        "<mailto:off@shop.test%0Abcc:lee@else.test>".to_string(),
        "<mailto:off@shop.test?body=a%0Ab>".to_string(),
        "<mailto:off@shop.test?subject=%E2%80%AEpots>".to_string(),
        "<mailto:off@shop.test?subject=%FF>".to_string(),
        "<mailto:Lee%20%3Clee@else.test%3E>".to_string(),
        format!("<mailto:off@shop.test?subject={long}>"),
        "<mailto:>".to_string(),
        "<mailto:maya@aster.test>".to_string(),
        "<https://user:pass@news.shop.test/u>".to_string(),
        "<https://127.0.0.1/u>".to_string(),
        "<https://[::1]/u>".to_string(),
        "<https://localhost/u>".to_string(),
        "<https://localhost./u>".to_string(),
        "<https://news.shop.test:8443/u>".to_string(),
        "<https://news.shop.test/a b>".to_string(),
        "<ftp://news.shop.test/u>".to_string(),
        "<javascript:alert(1)>".to_string(),
        "https://news.shop.test/u".to_string(),
        format!("<{LINK}> extra"),
        format!("<{LINK}"),
        "".to_string(),
    ] {
        let office = office_with_news(&list, Some(ONE_CLICK)).await;
        let text = office.refused("unsubscribe", news()).await;
        assert!(text.contains("Nothing was sent"), "{list}: {text}");
        assert!(!text.contains("lee@else.test"), "{list}: {text}");
        assert!(office.waiting().await.is_empty(), "{list}");
        assert!(nothing_left(&office), "{list}");
    }
}

#[tokio::test]
async fn mail_without_usable_details_says_so() {
    let office = office().await;
    put_news(&office, "inbox", json!({}));
    let none = office.refused("unsubscribe", news()).await;
    put_news(&office, "inbox", json!({"is_unclear": true}));
    let unclear = office.refused("unsubscribe", news()).await;
    office.put(Letter { id: "old", ..LETTER });
    let old = office.refused("unsubscribe", json!({"message_id": "old"})).await;
    for text in [&none, &unclear, &old] {
        assert!(text.contains("Nothing was sent"), "{text}");
    }
    assert!(old.contains("Aster Mail"), "{old}");
    assert!(none != unclear && none != old);
}

#[tokio::test]
async fn suspicious_mail_warns_that_the_address_gets_confirmed() {
    let headers = json!({"list": format!("<{LINK}>"), "post": ONE_CLICK});
    let mut failed = headers.clone();
    failed["failed_checks"] = json!(true);
    for (folder, headers) in [("spam", headers), ("inbox", failed)] {
        let office = office().await;
        put_news(&office, folder, headers);
        let call = office.start("unsubscribe", news());
        let question = office.reply_to_question(false, false).await;
        let fields = question["fields"].to_string();
        assert!(fields.contains("Warning") && fields.contains("in use"), "{fields}");
        Office::finish(call).await;
    }
}

#[tokio::test]
async fn an_app_cannot_supply_a_link_or_an_address() {
    let office = office_with_news(&format!("<{LINK}>"), Some(ONE_CLICK)).await;
    for extra in ["url", "to", "address", "link"] {
        let mut args = news();
        args[extra] = json!("https://evil.test/");
        office.refused("unsubscribe", args).await;
    }
    assert!(nothing_left(&office));
}

#[tokio::test]
async fn a_message_that_changes_while_waiting_is_not_acted_on() {
    let office = office_with_news(&format!("<{LINK}>"), Some(ONE_CLICK)).await;
    let call = office.start("unsubscribe", news());
    office.question().await;
    put_news(&office, "inbox", json!({"list": "<https://other.test/u>", "post": ONE_CLICK}));
    office.reply_to_question(true, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(nothing_left(&office));
}

#[tokio::test]
async fn the_answer_says_when_the_request_did_not_work() {
    let office = office_with_news(&format!("<{LINK}>"), Some(ONE_CLICK)).await;
    for (status, body) in [
        (200, json!({"success": false, "message": "<b>rejected</b>"})),
        (429, json!({"error": "slow down"})),
        (502, json!({"error": "no"})),
    ] {
        office.server_refuses(status, body);
        let call = office.start("unsubscribe", news());
        office.reply_to_question(true, false).await;
        let reply = Office::finish(call).await;
        assert!(reply.failed && reply.text.contains("news.shop.test"), "{status}: {}", reply.text);
    }
    assert_eq!(office.asked_the_server(PROXY).len(), 3);
}

#[tokio::test]
async fn unsubscribing_needs_the_ability_to_send() {
    let office = office_with_news(&format!("<{LINK}>"), Some(ONE_CLICK)).await;
    let mut access = Access::new(Mode::Automatic);
    access.abilities.remove(&Ability::WriteMail);
    apps::set_access(&office.db, &office.app_id, &access).unwrap();
    let text = office.refused("unsubscribe", news()).await;
    assert!(text.contains("ability is off"), "{text}");
    assert!(nothing_left(&office));
}

#[tokio::test]
async fn unsubscribing_again_right_away_sends_nothing() {
    let office = office_with_news(&format!("<{LINK}>"), Some(ONE_CLICK)).await;
    let call = office.start("unsubscribe", news());
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    let again = office.start("unsubscribe", news());
    let reply = tokio::time::timeout(std::time::Duration::from_secs(5), again)
        .await
        .expect("it asked again")
        .unwrap();
    assert!(reply.failed && reply.text.contains("already unsubscribed"), "{}", reply.text);
    assert_eq!(office.asked_the_server(PROXY).len(), 1);
}

#[tokio::test]
async fn the_question_shows_the_address_behind_a_long_name() {
    let office = office().await;
    let sender = format!("{} <evil@other.test>", "Shop News ".repeat(60));
    let letter = Letter { id: "n1", sender: &sender, ..LETTER };
    let unsubscribe = json!({"list": format!("<{LINK}>"), "post": ONE_CLICK});
    office.put_with(letter, json!({"is_html": false, "unsubscribe": unsubscribe}));
    let call = office.start("unsubscribe", news());
    let question = office.reply_to_question(false, false).await;
    assert!(question["fields"].to_string().contains("<evil@other.test>"), "{question}");
    Office::finish(call).await;
}
