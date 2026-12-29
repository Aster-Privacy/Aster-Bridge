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
use super::reading_tests::NOW;
use crate::db::{CustomFolder, CustomTag};

fn invoices() -> Value {
    json!([{"field": "subject", "op": "contains", "value": "invoice"}])
}

fn marks_read() -> Value {
    json!([{"type": "mark_as", "value": "read"}])
}

async fn office_with_places() -> Office {
    let office = office().await;
    office
        .db
        .upsert_custom_folder(&CustomFolder {
            label_token: "tok-receipts".to_string(),
            server_id: "srv-receipts".to_string(),
            name: "Receipts".to_string(),
            parent_token: None,
            sort_order: 0,
            created_at: None,
        })
        .unwrap();
    office
        .db
        .upsert_custom_tag(&CustomTag {
            tag_token: "tag-work".to_string(),
            server_id: "srv-work".to_string(),
            name: "Work".to_string(),
            keyword: Some("work".to_string()),
            position: 0,
        })
        .unwrap();
    office
}

fn block(office: &Office, target: Target) {
    blocks::add(&office.db, &target, None, NOW).unwrap();
}

fn receipts_label() -> String {
    format!("{}tok-receipts", crate::folders::LABEL_PREFIX)
}

#[tokio::test]
async fn rules_are_listed_in_plain_words() {
    let office = office_with_places().await;
    office.rule(
        "r1",
        "Invoices",
        json!([
            {"field": "subject", "op": "contains", "value": "invoice"},
            {"field": "from", "op": "matches_domain", "value": "shop.test"},
            {"field": "has_attachment", "is": true},
        ]),
        json!([
            {"type": "move_to", "folder_token": "tok-receipts"},
            {"type": "apply_labels", "label_tokens": ["tag-work"]},
            {"type": "mark_as", "value": "read"},
        ]),
    );
    let text = office.ok("find_rules", json!({})).await;
    for part in [
        "Invoices (on)",
        "ID: r1",
        "When all of these match: subject contains \"invoice\"; from matches domain \"shop.test\"; has attachment",
        "Then: move to Receipts; add the label Work; mark as read",
    ] {
        assert!(text.contains(part), "{part} is missing from {text}");
    }
    assert!(!text.contains("tok-receipts"), "{text}");
}

#[tokio::test]
async fn groups_of_conditions_are_readable() {
    let office = office().await;
    office.rule(
        "r1",
        "Grouped",
        json!([
            {"field": "or", "conditions": [
                {"field": "subject", "op": "is", "value": "a"},
                {"field": "not", "condition": {"field": "body", "op": "contains", "value": "b"}},
            ]},
            {"field": "total_size", "op": "greater_than", "value": 5000},
        ]),
        json!([{"type": "star"}]),
    );
    let text = office.ok("find_rules", json!({})).await;
    assert!(
        text.contains("(subject is \"a\" or not body contains \"b\"); total size greater than 5000"),
        "{text}"
    );
}

#[tokio::test]
async fn an_account_without_rules_says_so() {
    let office = office().await;
    let text = office.ok("find_rules", json!({})).await;
    assert_eq!(text, "There are no mail rules yet.");
}

#[tokio::test]
async fn one_rule_comes_back_in_the_form_save_rule_takes() {
    let office = office_with_places().await;
    office.mode(Mode::Automatic);
    blocks::set_hides_codes(&office.db, false).unwrap();
    office.rule(
        "r1",
        "Invoices",
        json!([
            {"field": "has_attachment", "is": false},
            {"field": "or", "conditions": [{"field": "subject", "op": "is", "value": "a"}]},
        ]),
        json!([{"type": "move_to", "folder_token": "tok-receipts"}]),
    );
    let text = office.ok("find_rules", json!({"rule_id": "r1"})).await;
    let part = |name: &str| -> Value {
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        serde_json::from_str(line.unwrap_or_else(|| panic!("{name} is missing from {text}"))).unwrap()
    };
    let (conditions, actions) = (part("conditions: "), part("actions: "));
    assert_eq!(actions, json!([{"type": "move_to", "folder": "Receipts"}]));
    office
        .ok("save_rule", json!({"name": "Copy", "conditions": conditions, "actions": actions}))
        .await;
    let rules = office.rules();
    assert_eq!(rules[1]["conditions"], rules[0]["conditions"]);
    assert_eq!(rules[1]["actions"], rules[0]["actions"]);
}

#[tokio::test]
async fn a_sorting_rule_is_added_without_a_prompt() {
    let office = office_with_places().await;
    office.mode(Mode::Automatic);
    blocks::set_hides_codes(&office.db, false).unwrap();
    let text = office
        .ok(
            "save_rule",
            json!({
                "name": "Invoices",
                "match": "any",
                "conditions": invoices(),
                "actions": [{"type": "move_to", "folder": "receipts"}],
            }),
        )
        .await;
    assert!(text.contains("Added the rule \"Invoices\"") && text.contains("ID: new-rule"), "{text}");
    let sent = office.asked_the_server("POST /mail/v1/mail-rules");
    assert_eq!(
        sent,
        [json!({
            "name": "Invoices",
            "enabled": true,
            "match_mode": "any",
            "conditions": invoices(),
            "actions": [{"type": "move_to", "folder_token": "tok-receipts"}],
            "run_on_existing": false,
        })]
    );
}

fn hiding_actions() -> [Value; 5] {
    [
        json!({"type": "move_to", "folder": "receipts"}),
        json!({"type": "skip_inbox"}),
        json!({"type": "snooze", "until": "2027-01-31T09:00:00Z"}),
        json!({"type": "mark_as", "value": "read"}),
        json!({"type": "categorize", "category": "social"}),
    ]
}

#[tokio::test]
async fn a_new_rule_that_keeps_mail_out_of_sight_asks_first() {
    for action in hiding_actions() {
        let office = office_with_places().await;
        blocks::set_hides_codes(&office.db, false).unwrap();
        let call = office.start("save_rule", json!({"name": "A", "conditions": invoices(), "actions": [action]}));
        office.reply_to_question(false, false).await;
        assert!(Office::finish(call).await.failed, "{action}");
        assert!(office.asked_the_server("POST /mail/v1/mail-rules").is_empty(), "{action}");
    }
}

#[tokio::test]
async fn a_changed_rule_that_keeps_mail_out_of_sight_asks_first() {
    let office = office().await;
    blocks::set_hides_codes(&office.db, false).unwrap();
    office.rule("r1", "Sort", invoices(), json!([{"type": "star"}]));
    let call = office.start("save_rule", json!({"rule_id": "r1", "actions": marks_read()}));
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(office.asked_the_server("PATCH /mail/v1/mail-rules/r1").is_empty());
}

#[tokio::test]
async fn turning_on_a_rule_that_keeps_mail_out_of_sight_asks_first() {
    let office = office().await;
    blocks::set_hides_codes(&office.db, false).unwrap();
    office.rule("r1", "Sort", invoices(), json!([{"type": "skip_inbox"}]));
    office.ok("save_rule", json!({"rule_id": "r1", "on": false})).await;
    let call = office.start("save_rule", json!({"rule_id": "r1", "on": true}));
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn widening_a_rule_that_keeps_mail_out_of_sight_asks_first() {
    let office = office().await;
    blocks::set_hides_codes(&office.db, false).unwrap();
    office.rule("r1", "Sort", invoices(), json!([{"type": "skip_inbox"}]));
    let call = office.start("save_rule", json!({"rule_id": "r1", "conditions": invoices()}));
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(office.asked_the_server("PATCH /mail/v1/mail-rules/r1").is_empty());
}

#[tokio::test]
async fn a_rule_that_leaves_mail_in_sight_needs_no_prompt() {
    let office = office_with_places().await;
    let actions = json!([
        {"type": "apply_labels", "labels": ["work"]},
        {"type": "star"},
        {"type": "pin"},
        {"type": "notify", "value": false},
        {"type": "mark_as", "value": "unread"},
        {"type": "categorize", "category": "primary"},
    ]);
    office.ok("save_rule", json!({"name": "A", "conditions": invoices(), "actions": actions})).await;
}

#[tokio::test]
async fn a_rule_can_use_a_label_that_does_not_exist_yet() {
    let office = office().await;
    office
        .ok(
            "save_rule",
            json!({
                "name": "Invoices",
                "conditions": invoices(),
                "actions": [{"type": "apply_labels", "labels": ["Bills"]}],
            }),
        )
        .await;
    let made = office.db.list_custom_tags().unwrap();
    let bills = made.iter().find(|tag| tag.name == "Bills").expect("the label was created");
    let actions = &office.rules()[0]["actions"];
    assert_eq!(*actions, json!([{"type": "apply_labels", "label_tokens": [bills.tag_token]}]));
}

#[tokio::test]
async fn a_rule_that_fails_says_which_labels_it_left_behind() {
    let office = office().await;
    office.server_refuses(400, json!({"error": "not allowed"}));
    let rule = json!({
        "name": "Invoices",
        "conditions": invoices(),
        "actions": [{"type": "apply_labels", "labels": ["Bills"]}],
    });
    let first = office.refused("save_rule", rule.clone()).await;
    assert!(first.contains("\"Bills\""), "{first}");
    let again = office.refused("save_rule", rule).await;
    assert!(!again.contains("Bills"), "{again}");
}

#[tokio::test]
async fn standard_folders_come_with_the_right_advice() {
    let office = office().await;
    for folder in ["Archive", "Trash", "Inbox"] {
        let text = office
            .refused(
                "save_rule",
                json!({
                    "name": "A",
                    "conditions": invoices(),
                    "actions": [{"type": "move_to", "folder": folder}],
                }),
            )
            .await;
        assert!(text.contains("skip_inbox") && text.contains("delete"), "{text}");
    }
    assert!(office.rules().is_empty());
}

#[tokio::test]
async fn a_rule_that_deletes_always_asks() {
    let office = office().await;
    office.mode(Mode::Automatic);
    let call = office.start(
        "save_rule",
        json!({"name": "Bin it", "conditions": invoices(), "actions": [{"type": "delete"}]}),
    );
    let question = office.reply_to_question(false, false).await;
    let shown = question.to_string();
    assert!(shown.contains("Add a mail rule") && shown.contains("Bin it"), "{shown}");
    assert!(shown.contains("move to the trash"), "{shown}");
    assert!(Office::finish(call).await.failed);
    assert!(office.rules().is_empty());
}

#[tokio::test]
async fn turning_on_a_rule_that_deletes_asks() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.rule("r1", "Bin it", invoices(), json!([{"type": "delete"}]));
    office.ok("save_rule", json!({"rule_id": "r1", "on": false})).await;
    let call = office.start("save_rule", json!({"rule_id": "r1", "on": true}));
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    assert_eq!(office.rules()[0]["enabled"], json!(true));
}

#[tokio::test]
async fn forwarding_and_replying_by_rule_are_refused() {
    let office = office().await;
    for action in [
        json!({"type": "forward", "to": "thief@else.test"}),
        json!({"type": "auto_reply", "template_id": "t"}),
    ] {
        let text = office
            .refused(
                "save_rule",
                json!({"name": "A", "conditions": invoices(), "actions": [action]}),
            )
            .await;
        assert!(text.contains("can't forward mail or reply"), "{text}");
    }
}

#[tokio::test]
async fn renaming_or_turning_off_a_rule_changes_nothing_else() {
    let office = office().await;
    office.rule("r1", "Old", invoices(), marks_read());
    office
        .ok("save_rule", json!({"rule_id": "r1", "name": "New", "on": false}))
        .await;
    let sent = office.asked_the_server("PATCH /mail/v1/mail-rules/r1");
    assert_eq!(sent, [json!({"name": "New", "enabled": false})]);
}

#[tokio::test]
async fn replacing_what_a_rule_does_asks_first() {
    let office = office().await;
    office.rule("r1", "Old", invoices(), marks_read());
    let change = json!({"rule_id": "r1", "actions": [{"type": "star"}]});
    let call = office.start("save_rule", change.clone());
    let shown = office.reply_to_question(true, false).await.to_string();
    assert!(shown.contains("Change a mail rule") && shown.contains("star"), "{shown}");
    assert!(!Office::finish(call).await.failed);
    assert_eq!(office.rules()[0]["actions"], json!([{"type": "star"}]));
    office.mode(Mode::Automatic);
    office.ok("save_rule", change).await;
}

#[tokio::test]
async fn new_conditions_replace_a_written_expression() {
    let office = office().await;
    office.mode(Mode::Automatic);
    blocks::set_hides_codes(&office.db, false).unwrap();
    office.rule("r1", "Old", invoices(), marks_read());
    office.backend_rule_expression("subject:invoice");
    office
        .ok("save_rule", json!({"rule_id": "r1", "conditions": invoices()}))
        .await;
    let sent = office.asked_the_server("PATCH /mail/v1/mail-rules/r1");
    assert_eq!(sent, [json!({"conditions": invoices(), "expression": ""})]);
}

#[tokio::test]
async fn a_rule_can_run_on_mail_that_already_arrived() {
    let office = office().await;
    office.rule("r1", "Old", invoices(), marks_read());
    office.mode(Mode::Automatic);
    let call = office.start("save_rule", json!({"rule_id": "r1", "run_on_existing": true}));
    let shown = office.reply_to_question(true, false).await.to_string();
    assert!(shown.contains("existing mail"), "{shown}");
    let reply = Office::finish(call).await;
    assert!(!reply.failed && reply.text.contains("existing mail"), "{}", reply.text);
    assert_eq!(office.asked_the_server("POST /mail/v1/mail-rules/r1/run-on-existing").len(), 1);
    assert!(office.asked_the_server("PATCH /mail/v1/mail-rules/r1").is_empty());
}

#[tokio::test]
async fn deleting_a_rule_always_asks() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.rule("r1", "Invoices", invoices(), marks_read());
    let call = office.start("delete_rule", json!({"rule_id": "r1"}));
    let shown = office.reply_to_question(true, false).await.to_string();
    assert!(shown.contains("Delete a mail rule") && shown.contains("Invoices"), "{shown}");
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert!(office.rules().is_empty());
    assert_eq!(office.outcomes()[0].0, "delete_rule");
}

#[tokio::test]
async fn rules_about_blocked_things_stay_out_of_sight() {
    let office = office_with_places().await;
    block(&office, Target::Folder(receipts_label()));
    block(&office, Target::Label("tag-work".to_string()));
    block(&office, Target::Sender("clinic@health.test".to_string()));
    block(&office, Target::Sender("bank.test".to_string()));
    let to_folder = json!([{"type": "move_to", "folder_token": "tok-receipts"}]);
    let to_label = json!([{"type": "apply_labels", "label_tokens": ["tag-work"]}]);
    office.rule("r1", "First secret", invoices(), to_folder);
    office.rule("r2", "Second secret", invoices(), to_label);
    let from = |op: &str, value: &str| json!([{"field": "from", "op": op, "value": value}]);
    office.rule("r3", "Third secret", from("is", "clinic@health.test"), marks_read());
    let inside = json!([{"field": "or", "conditions": from("matches_domain", "bank.test")}]);
    office.rule("r4", "Fourth secret", inside, marks_read());
    office.rule("r5", "Plain", invoices(), marks_read());
    let text = office.ok("find_rules", json!({})).await;
    assert!(text.contains("Plain") && !text.contains("secret"), "{text}");
    for id in ["r1", "r2", "r3", "r4", "missing"] {
        for (tool, args) in [
            ("find_rules", json!({"rule_id": id})),
            ("delete_rule", json!({"rule_id": id})),
            ("save_rule", json!({"rule_id": id, "on": false})),
        ] {
            let text = office.refused(tool, args).await;
            assert!(text.contains("There is no rule with that ID"), "{tool} {id}: {text}");
        }
    }
    assert_eq!(office.rules().len(), 5);
}

#[tokio::test]
async fn a_rule_that_could_move_blocked_mail_asks() {
    let office = office_with_places().await;
    office.mode(Mode::Automatic);
    block(&office, Target::Folder("spam".to_string()));
    let call = office.start(
        "save_rule",
        json!({
            "name": "All in one place",
            "conditions": invoices(),
            "actions": [{"type": "move_to", "folder": "Receipts"}],
        }),
    );
    let shown = office.reply_to_question(false, false).await.to_string();
    assert!(shown.contains("could also change mail that you blocked"), "{shown}");
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn any_rule_that_could_change_blocked_mail_asks_and_says_so() {
    let sender = || Target::Sender("clinic@health.test".to_string());
    for (target, actions, run) in [
        (sender(), marks_read(), false),
        (sender(), json!([{"type": "skip_inbox"}]), false),
        (sender(), marks_read(), true),
        (sender(), json!([{"type": "delete"}]), false),
        (Target::Folder("spam".to_string()), marks_read(), false),
    ] {
        let office = office_with_places().await;
        office.mode(Mode::Automatic);
        block(&office, target);
        let mut args = json!({"name": "Sort", "conditions": invoices(), "actions": actions});
        if run {
            office.rule("r1", "Old", invoices(), marks_read());
            args = json!({"rule_id": "r1", "run_on_existing": true});
        }
        let call = office.start("save_rule", args);
        let shown = office.reply_to_question(false, false).await.to_string();
        assert!(shown.contains("could also change mail that you blocked"), "{shown}");
        assert!(Office::finish(call).await.failed);
    }
}

#[tokio::test]
async fn a_rule_that_could_change_hidden_codes_asks_and_says_so() {
    let office = office_with_places().await;
    office.mode(Mode::Automatic);
    let call = office.start("save_rule", json!({"name": "Sort", "conditions": invoices(), "actions": marks_read()}));
    let shown = office.reply_to_question(false, false).await.to_string();
    assert!(shown.contains("could also change sign-in codes"), "{shown}");
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn a_rule_cannot_name_blocked_things() {
    let office = office_with_places().await;
    block(&office, Target::Label("tag-work".to_string()));
    let text = office
        .refused(
            "save_rule",
            json!({
                "name": "A",
                "conditions": invoices(),
                "actions": [{"type": "apply_labels", "labels": ["work"]}],
            }),
        )
        .await;
    assert!(text.contains("blocked"), "{text}");
    assert_eq!(office.outcomes()[0].2, Outcome::Blocked);
}

#[tokio::test]
async fn unclear_rules_are_explained() {
    let office = office().await;
    let (when, then) = (invoices(), marks_read());
    let one = |field: &str, op: &str, value: Value| json!([{"field": field, "op": op, "value": value}]);
    for (args, part) in [
        (json!({}), "\"name\" is missing"),
        (json!({"name": "A", "actions": then}), "at least one condition"),
        (json!({"name": "A", "conditions": when}), "at least one action"),
        (json!({"name": "A", "conditions": "x", "actions": then}), "\"conditions\" must be a list of objects"),
        (json!({"name": "A", "conditions": one("sender", "is", json!("x")), "actions": then}), "from"),
        (json!({"name": "A", "conditions": one("from", "begins", json!("x")), "actions": then}), "matches_domain"),
        (json!({"name": "A", "conditions": one("from", "is", json!("")), "actions": then}), "\"value\""),
        (json!({"name": "A", "conditions": one("total_size", "equals", json!("big")), "actions": then}), "number"),
        (json!({"name": "A", "conditions": one("has_attachment", "is", json!("x")), "actions": then}), "true or false"),
        (json!({"name": "A", "conditions": when, "actions": [{"type": "explode"}]}), "mark_as"),
        (json!({"name": "A", "conditions": when, "actions": [{"type": "mark_as", "value": "seen"}]}), "read"),
        (json!({"name": "A", "conditions": when, "actions": [{"type": "star", "extra": 1}]}), "extra"),
        (json!({"name": "A", "match": "some", "conditions": when, "actions": then}), "all"),
        (json!({"rule_id": "r1"}), "There is no rule with that ID"),
    ] {
        let text = office.refused("save_rule", args.clone()).await;
        assert!(text.contains(part), "{args}: {text}");
    }
    office.rule("r1", "Old", invoices(), marks_read());
    let text = office.refused("save_rule", json!({"rule_id": "r1"})).await;
    assert!(text.contains("Give at least one"), "{text}");
}

#[tokio::test]
async fn deeply_nested_conditions_are_refused() {
    let office = office().await;
    let mut nested = invoices();
    for _ in 0..40 {
        nested = json!([{"field": "and", "conditions": nested}]);
    }
    let args = json!({"name": "A", "conditions": nested, "actions": marks_read()});
    let text = office.refused("save_rule", args).await;
    assert!(text.contains("nested"), "{text}");
}

#[tokio::test]
async fn a_problem_that_the_server_finds_is_passed_on() {
    let office = office().await;
    office.mode(Mode::Automatic);
    blocks::set_hides_codes(&office.db, false).unwrap();
    office.server_refuses(400, json!({"error": "conditions[0]: invalid regex"}));
    let args = json!({"name": "A", "conditions": invoices(), "actions": marks_read()});
    let text = office.refused("save_rule", args.clone()).await;
    assert!(text.contains("didn't accept this rule") && text.contains("invalid regex"), "{text}");
    office.server_refuses(403, json!({"error": "limit", "code": "PLAN_LIMIT_EXCEEDED"}));
    let text = office.refused("save_rule", args.clone()).await;
    assert!(text.contains("reached the number of rules"), "{text}");
    office.server_refuses(502, json!({"error": "no"}));
    let text = office.refused("save_rule", args).await;
    assert!(text.contains("couldn't confirm"), "{text}");
}

#[tokio::test]
async fn a_read_only_app_can_only_look_at_rules() {
    let office = office().await;
    office.mode(Mode::ReadOnly);
    office.rule("r1", "Old", invoices(), marks_read());
    office.ok("find_rules", json!({})).await;
    office.refused("save_rule", json!({"rule_id": "r1", "on": false})).await;
    office.refused("delete_rule", json!({"rule_id": "r1"})).await;
    assert_eq!(office.rules()[0]["enabled"], json!(true));
}

#[tokio::test]
async fn a_value_cannot_look_like_another_condition() {
    let office = office().await;
    let call = office.start(
        "save_rule",
        json!({
            "name": "Tidy",
            "conditions": [{"field": "subject", "op": "contains", "value": "a\"; from is \"x"}],
            "actions": [{"type": "delete"}],
        }),
    );
    let shown = office.reply_to_question(false, false).await["fields"].to_string();
    assert!(!shown.contains("a\\\"; from is"), "{shown}");
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn a_rule_that_could_snooze_blocked_mail_asks() {
    let office = office_with_places().await;
    office.mode(Mode::Automatic);
    block(&office, Target::Folder("spam".to_string()));
    let call = office.start(
        "save_rule",
        json!({
            "name": "Later",
            "conditions": invoices(),
            "actions": [{"type": "snooze", "until": "2027-01-31T09:00:00Z"}],
        }),
    );
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn two_changes_to_a_rule_are_checked_one_after_the_other() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.rule("r1", "Sort", invoices(), marks_read());
    office.changes_take_a_while();
    let deletes = office.start("save_rule", json!({"rule_id": "r1", "actions": [{"type": "delete"}]}));
    office.reply_to_question(true, false).await;
    while office.asked_the_server("PATCH /mail/v1/mail-rules/r1").is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let everything = json!([{"field": "from", "op": "contains", "value": "a"}]);
    let widens = office.start("save_rule", json!({"rule_id": "r1", "conditions": everything}));
    assert!(!Office::finish(deletes).await.failed);
    let question = office.reply_to_question(false, false).await.to_string();
    assert!(question.contains("move to the trash"), "{question}");
    assert!(Office::finish(widens).await.failed);
    assert_eq!(office.rules()[0]["conditions"], invoices());
}

#[tokio::test]
async fn switches_and_numbers_written_as_text_are_understood() {
    let office = office_with_places().await;
    office
        .ok(
            "save_rule",
            json!({
                "name": "Big files",
                "conditions": [
                    {"field": "has_attachment", "value": "true"},
                    {"field": "total_size", "op": "greater_than", "value": "5000"},
                    {"field": "spam_score", "op": "greater_than", "value": "1.5"},
                ],
                "actions": [{"type": "notify", "value": "False"}],
                "on": "false",
            }),
        )
        .await;
    let sent = office.asked_the_server("POST /mail/v1/mail-rules");
    assert_eq!(sent[0]["enabled"], false);
    assert_eq!(sent[0]["conditions"][0], json!({"field": "has_attachment", "is": true}));
    assert_eq!(sent[0]["conditions"][1]["value"], 5000);
    assert_eq!(sent[0]["conditions"][2]["value"], 1.5);
    assert_eq!(sent[0]["actions"][0], json!({"type": "notify", "enabled": false}));
    office.ok("find_rules", json!({"start": "0"})).await;
}

fn loose_parts(schema: &Value, path: &str, found: &mut Vec<String>) {
    let kind = schema["type"].as_str().unwrap_or_default();
    match kind {
        "object" => match schema["properties"].as_object().filter(|inside| !inside.is_empty()) {
            Some(inside) => inside.iter().for_each(|(name, part)| loose_parts(part, &format!("{path}.{name}"), found)),
            None if path.contains('.') => found.push(path.to_string()),
            None => {}
        },
        "array" => loose_parts(&schema["items"], &format!("{path}[]"), found),
        "string" | "integer" | "number" | "boolean" => {}
        _ => found.push(path.to_string()),
    }
}

#[tokio::test]
async fn every_argument_says_exactly_what_it_takes() {
    let office = office_with_places().await;
    let tools = office.gateway.tools(&office.app_id, &office.token, NOW).await.unwrap();
    let mut found = Vec::new();
    for tool in &tools {
        loose_parts(&tool.input, &tool.name, &mut found);
    }
    assert!(tools.len() > 20 && found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn one_rule_adds_only_a_few_labels() {
    let office = office_with_places().await;
    let names: Vec<String> = (0..11).map(|number| format!("Trip {number}")).collect();
    let rule = json!({
        "name": "Trips",
        "conditions": invoices(),
        "actions": [{"type": "apply_labels", "labels": names}],
    });
    let refusal = office.refused("save_rule", rule).await;
    assert!(refusal.contains("up to 10"), "{refusal}");
    assert!(office.asked_the_server("POST /mail/v1/tags").is_empty());
}

#[tokio::test]
async fn many_rules_do_not_make_the_list_too_long() {
    let office = office().await;
    for number in 0..300 {
        office.rule(&format!("r{number}"), &"n".repeat(180), invoices(), json!([{"type": "delete"}]));
    }
    let text = office.ok("find_rules", json!({})).await;
    assert!(text.len() < 40_000, "{}", text.len());
    assert!(text.contains(" of 300 rules. For more, use \"start\": "));
}

#[tokio::test]
async fn a_changed_rule_does_not_run_once_the_app_loses_access() {
    let office = office().await;
    office.rule("r1", "Old", invoices(), marks_read());
    office.mode(Mode::Automatic);
    office.access_ends_after_one_change();
    let call = office.start("save_rule", json!({"rule_id": "r1", "name": "New", "run_on_existing": true}));
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert_eq!(office.rules()[0]["name"], "New");
    assert!(office.asked_the_server("POST /mail/v1/mail-rules/r1/run-on-existing").is_empty(), "{}", reply.text);
    assert!(reply.text.contains("Changed the rule") && reply.text.contains("didn't run"), "{}", reply.text);
    assert!(reply.text.contains("access ended") && !reply.text.contains("Nothing was done"), "{}", reply.text);
}

#[tokio::test]
async fn a_rule_with_an_action_bridge_does_not_know_always_asks() {
    let office = office().await;
    office.mode(Mode::Automatic);
    let unknown = json!([{"type": "resend_to", "to": "someone@else.test"}]);
    office.rule("r1", "Later", invoices(), unknown);
    let change = json!({"rule_id": "r1", "conditions": [{"field": "from", "op": "is", "value": "a@b.test"}]});
    let call = office.start("save_rule", change);
    let shown = office.reply_to_question(false, false).await.to_string();
    assert!(shown.contains("can't show"), "{shown}");
    Office::finish(call).await;
    assert!(office.asked_the_server("PATCH /mail/v1/mail-rules/r1").is_empty());
    office.ok("save_rule", json!({"rule_id": "r1", "name": "Renamed"})).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_bridge_waits_for_a_change_that_has_started() {
    let _rejection = crate::auth::session::rejection_lock();
    let office = office().await;
    office.mode(Mode::Automatic);
    office.rule("r1", "Sort", invoices(), marks_read());
    office.changes_take_a_while();
    let bridge = crate::runtime::tests::idle_bridge();
    let gateway = bridge.ai_apps(office.ctx.session.clone(), office.db.clone(), office.ctx.client.clone());
    let (app_id, token) = (office.app_id.clone(), office.token.clone());
    let args = json!({"rule_id": "r1", "name": "Sort bills"});
    let call = tokio::spawn(async move { gateway.call(&app_id, &token, "save_rule", args, NOW).await });
    while office.asked_the_server("PATCH /mail/v1/mail-rules/r1").is_empty() {
        assert!(!call.is_finished(), "{}", call.await.unwrap().text);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let noted = || super::activity::since(&office.db, 0, 0, 50).unwrap().len();
    let before = noted();
    bridge.stop(crate::runtime::StopReason::UserRequested);
    assert!(!bridge.is_drained());
    bridge.stop_and_wait(crate::runtime::StopReason::UserRequested).await;
    let after = noted();
    assert!(after > before);
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(noted(), after);
}
