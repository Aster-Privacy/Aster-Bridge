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
#![cfg(feature = "test-support")]

mod support;

use serde_json::{json, Value};
use support::{Env, Serve, READY_TIMEOUT};

const MX_NOTE: &str = "This replaces any existing MX records. Remove your old mail provider's MX records, or new mail won't reach Aster.";
const SPF_NOTE: &str = "Your domain can have only one TXT record that starts with v=spf1. If you already have one, add include:spf.astermail.org to it instead of adding a second record.";

fn signed_in() -> Env {
    let env = Env::new();
    env.mock.set_domains(vec![
        json!({
            "id": "domain-1",
            "domain_name": "example.test",
            "status": "pending",
            "txt_verified": true,
            "mx_verified": false,
            "spf_verified": true,
            "dkim_verified": true,
            "dmarc_configured": false,
            "catch_all_enabled": true,
        }),
        json!({ "id": "domain-2", "domain_name": "other.test", "status": "active" }),
        json!({ "id": "domain-3", "domain_name": "mail.example.test", "status": "pending" }),
    ]);
    env.login();
    env
}

fn running(env: &Env) -> Serve {
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    serve
}

fn mx(body: &Value) -> &Value {
    body["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["type"] == "MX")
        .unwrap()
}

#[test]
fn list_shows_each_domain_and_its_checks() {
    let env = signed_in();
    let run = env.json(&["domains", "list"]);
    run.expect(0);
    let body = run.json();
    let domains = body["domains"].as_array().unwrap();
    assert_eq!(domains.len(), 3);
    assert_eq!(domains[0]["domain"], "example.test");
    assert_eq!(domains[0]["status"], "pending");
    assert_eq!(domains[0]["catch_all"], true);
    assert_eq!(
        domains[0]["found"],
        json!({ "ownership": true, "mx": false, "spf": true, "dkim": true, "dmarc": false })
    );
    assert_eq!(domains[1]["catch_all"], false);

    let shown = env.run(&["domains", "list"]);
    shown.expect(0);
    assert!(shown.stdout.contains("Reading your domains"));
    assert!(shown.stdout.contains("example.test"));
    assert!(shown.stdout.contains("MX, DMARC"));
}

#[test]
fn list_without_domains_says_where_to_add_one() {
    let env = Env::new();
    env.login();
    let shown = env.run(&["domains", "list"]);
    shown.expect(0);
    assert!(shown.stdout.contains("No custom domains"));
    assert_eq!(env.json(&["domains", "list"]).json()["domains"], json!([]));
}

#[test]
fn records_shows_what_to_put_in_dns() {
    let env = signed_in();
    let run = env.json(&["domains", "records", "Example.TEST."]);
    run.expect(0);
    let body = run.json();
    assert_eq!(body["domain"], "example.test");
    assert_eq!(body["ready"], false);
    assert_eq!(
        *mx(&body),
        json!({
            "type": "MX",
            "name": "example.test",
            "host": "@",
            "zone": "example.test",
            "value": "mx.astermail.org",
            "priority": 10,
            "purpose": "mx",
            "required": true,
            "found": false,
            "note": MX_NOTE,
        })
    );
    assert_eq!(env.mock.domain_checks(), 0);

    let shown = env.run(&["domains", "records", "example.test"]);
    shown.expect(0);
    assert!(shown.stdout.contains("Reading the DNS records"));
    assert!(shown.stdout.contains("aster-verify=placeholder"));
    assert!(shown.stdout.contains("Not found yet"));
    assert!(shown.stdout.contains("aster-bridge domains check example.test"));
}

#[test]
fn records_warns_about_the_ones_that_can_break_mail() {
    let env = signed_in();
    let shown = env.run(&["domains", "records", "example.test"]);
    shown.expect(0);
    assert!(shown.stdout.contains(MX_NOTE));
    assert!(shown.stdout.contains(SPF_NOTE));
    assert!(!shown.stdout.contains("a_caveat_from_the_future"));

    let checked = env.run(&["domains", "check", "example.test"]);
    checked.expect(0);
    assert!(!checked.stdout.contains(MX_NOTE));
}

#[test]
fn a_domain_below_its_zone_shows_the_host_to_enter() {
    let env = signed_in();
    let body = env.json(&["domains", "records", "mail.example.test"]).json();
    assert_eq!(mx(&body)["host"], "mail");
    assert_eq!(mx(&body)["zone"], "example.test");
    assert_eq!(mx(&body)["name"], "mail.example.test");

    let shown = env.run(&["domains", "records", "mail.example.test"]);
    shown.expect(0);
    assert!(shown.stdout.contains("_dmarc.mail\n"));
    assert!(shown.stdout.contains("_dmarc.mail.example.test\n"));
}

#[test]
fn check_says_what_aster_answered() {
    let env = signed_in();
    env.mock.answer_domain_checks("suspended", "This domain is paused");
    let shown = env.run(&["domains", "check", "example.test"]);
    shown.expect(0);
    assert!(shown.stdout.contains("suspended"));
    assert!(shown.stdout.contains("This domain is paused"));
}

#[test]
fn check_asks_for_a_new_check_and_shows_the_new_result() {
    let env = signed_in();
    let run = env.json(&["domains", "check", "example.test"]);
    run.expect(0);
    let body = run.json();
    assert_eq!(env.mock.domain_checks(), 1);
    assert_eq!(body["status"], "active");
    assert_eq!(body["ready"], true);
    assert_eq!(mx(&body)["found"], true);
}

#[test]
fn an_unknown_domain_changes_nothing() {
    let env = signed_in();
    for action in ["records", "check"] {
        let run = env.json(&["domains", action, "missing.test"]);
        run.expect(1);
        assert_eq!(run.error_code(), "not_found");
    }
    assert_eq!(env.mock.domain_checks(), 0);
}

#[test]
fn anything_but_a_domain_is_refused_before_signing_in() {
    let env = signed_in();
    let sign_ins = env.mock.login_calls();
    let long = format!("{}.test", "a".repeat(300));
    for input in [
        "",
        " ",
        ".",
        "example",
        "not a domain",
        "https://example.test",
        "example.test/dns",
        "example.test:53",
        "me@example.test",
        "exam\u{7}ple.test",
        long.as_str(),
    ] {
        for action in ["records", "check"] {
            let run = env.json(&["domains", action, input]);
            run.expect(2);
            assert_eq!(run.error_code(), "usage", "{input:?}");
        }
    }
    env.json(&["domains"]).expect(2);
    env.json(&["domains", "records"]).expect(2);
    env.json(&["domains", "check", "example.test", "other.test"]).expect(2);
    assert_eq!(env.mock.login_calls(), sign_ins);
    assert_eq!(env.mock.domain_checks(), 0);
}

#[test]
fn an_international_domain_is_found_however_it_is_written() {
    let env = Env::new();
    env.mock.set_domains(vec![
        json!({ "id": "domain-1", "domain_name": "xn--bcher-kva.test", "status": "active" }),
    ]);
    env.login();
    let _serve = running(&env);
    for input in ["bücher.test", "BÜCHER.test", "xn--bcher-kva.test", "XN--BCHER-KVA.TEST", "bu\u{308}cher.test."] {
        let run = env.json(&["domains", "records", input]);
        run.expect(0);
        assert_eq!(run.json()["domain"], "xn--bcher-kva.test", "{input:?}");
    }
}

#[test]
fn a_domain_shared_by_somebody_else_is_left_to_its_owner() {
    let env = Env::new();
    env.mock.set_domains(vec![
        json!({ "id": "domain-1", "domain_name": "shared.test", "status": "active", "is_shared": true }),
    ]);
    env.login();
    let _serve = running(&env);
    assert_eq!(env.json(&["domains", "list"]).json()["domains"][0]["shared"], true);
    let shown = env.run(&["domains", "list"]);
    shown.expect(0);
    assert!(shown.stdout.contains("Shared with you"));
    assert!(!shown.stdout.contains("MX"));
    for action in ["records", "check"] {
        let run = env.json(&["domains", action, "shared.test"]);
        run.expect(1);
        assert_eq!(run.error_code(), "domain_request_failed");
        assert!(run.json()["error"]["message"].as_str().unwrap().contains("shared with you"));
    }
    assert_eq!(env.mock.domain_checks(), 0);
}

#[test]
fn a_domain_bought_from_aster_needs_no_changes() {
    let env = Env::new();
    env.mock.set_domains(vec![
        json!({ "id": "domain-1", "domain_name": "bought.test", "status": "pending", "is_purchased": true }),
    ]);
    env.login();
    assert_eq!(env.json(&["domains", "records", "bought.test"]).json()["managed_by_aster"], true);
    let shown = env.run(&["domains", "records", "bought.test"]);
    shown.expect(0);
    assert!(shown.stdout.contains("Aster manages the DNS records of this domain"));
    assert!(!shown.stdout.contains("After you change your DNS records"));
    assert!(!shown.stdout.contains(MX_NOTE));
}

#[test]
fn empty_values_from_the_server_are_read_as_not_found() {
    let env = Env::new();
    env.mock.set_domains(vec![json!({
        "id": "domain-1",
        "domain_name": "example.test",
        "status": "dns_pending",
        "txt_verified": null,
        "mx_verified": null,
        "spf_verified": null,
        "dkim_verified": null,
        "dmarc_configured": null,
        "catch_all_enabled": null,
        "is_shared": null,
        "is_purchased": null,
    })]);
    env.mock.answer_domain_records(
        json!({ "records": [{
            "record_type": "MX",
            "host": "@",
            "zone": null,
            "zone_host": null,
            "fqdn": null,
            "value": "mx.astermail.org",
            "purpose": null,
            "is_verified": null,
            "priority": null,
            "required": null,
            "caveat_key": null,
        }] })
        .to_string(),
    );
    env.login();
    let _serve = running(&env);
    let list = env.json(&["domains", "list"]);
    list.expect(0);
    assert_eq!(list.json()["domains"][0]["found"]["mx"], false);
    let shown = env.run(&["domains", "list"]);
    assert!(shown.stdout.contains("dns pending"));
    assert!(shown.stdout.contains("Ownership, MX, SPF, DKIM, DMARC"));

    let run = env.json(&["domains", "records", "example.test"]);
    run.expect(0);
    assert_eq!(run.json()["ready"], false);
    assert_eq!(mx(&run.json())["host"], "@");
    assert_eq!(mx(&run.json())["required"], true);
    let shown = env.run(&["domains", "records", "example.test"]);
    shown.expect(0);
    assert!(!shown.stdout.contains("Full name"));
    assert!(!shown.stdout.contains("Priority"));
    assert!(!shown.stdout.contains("null"));
}

#[test]
fn a_domain_without_records_is_not_called_ready() {
    let env = signed_in();
    env.mock.answer_domain_records(json!({ "records": [] }).to_string());
    assert_eq!(env.json(&["domains", "records", "example.test"]).json()["ready"], false);
    let shown = env.run(&["domains", "records", "example.test"]);
    shown.expect(0);
    assert!(shown.stdout.contains("Aster Mail lists no DNS records for this domain"));
    assert!(!shown.stdout.contains("has every record it needs"));
}

#[test]
fn a_long_value_is_shown_whole_and_control_characters_are_not() {
    let env = signed_in();
    let key = format!("v=DKIM1; k=rsa; p={}", "A".repeat(700));
    env.mock.answer_domain_records(
        json!({ "records": [
            { "record_type": "TXT", "host": "aster._domainkey", "value": key, "is_verified": false },
            { "record_type": "TXT\r\n", "host": "a\u{1b}[2Jb", "value": "c\u{1b}]0;d\u{7}e", "is_verified": true },
        ] })
        .to_string(),
    );
    env.mock.answer_domain_checks("active\u{1b}[31m", "Checked\u{1b}[2J");
    let shown = env.run(&["domains", "check", "example.test"]);
    shown.expect(0);
    assert!(shown.stdout.contains(&key));
    assert!(!shown.stdout.contains('\u{1b}'));
    assert!(!shown.stdout.contains('\u{7}'));
    assert!(!shown.stdout.contains('\r'));
}

#[test]
fn a_refused_request_is_reported() {
    let env = signed_in();
    let refused = |args: &[&str], status: u16| {
        let run = env.json(args);
        run.expect(1);
        assert_eq!(run.error_code(), "domain_request_failed", "{args:?} {status}");
    };
    env.mock.refuse_domain_reads(503);
    refused(&["domains", "check", "example.test"], 503);
    assert_eq!(env.mock.domain_checks(), 1);

    let mut serve = running(&env);
    for status in [401, 403, 404, 429, 500, 503] {
        let checks = env.mock.domain_checks();
        env.mock.refuse_domain_list(200);
        env.mock.refuse_domain_checks(200);
        env.mock.refuse_domain_reads(status);
        refused(&["domains", "records", "example.test"], status);
        refused(&["domains", "check", "example.test"], status);
        assert_eq!(env.mock.domain_checks(), checks + 1);
        env.mock.refuse_domain_checks(status);
        refused(&["domains", "check", "example.test"], status);
        assert_eq!(env.mock.domain_checks(), checks + 1);
        env.mock.refuse_domain_list(status);
        refused(&["domains", "list"], status);
    }
    assert!(serve.is_running());
}

#[test]
fn a_plan_without_aster_bridge_is_named_as_the_cause() {
    let env = signed_in();
    env.mock.explain_domain_refusals(json!({ "error": "plan_upgrade_required", "message": "Star plan needed" }));
    env.mock.refuse_domain_list(403);
    for args in [vec!["domains", "list"], vec!["domains", "check", "example.test"]] {
        let run = env.json(&args);
        run.expect(4);
        assert_eq!(run.error_code(), "bridge_access_required");
    }
}

#[test]
fn a_blocked_account_is_named_as_the_cause() {
    let env = signed_in();
    let mut serve = running(&env);
    let request = "5b0c2c0e-6f0b-4a52-9a57-2f3f3f6f1a10";
    for (status, refusal, code, exit_code) in [
        (403, json!({ "code": "ACCOUNT_SUSPENDED", "error": "refused" }), "suspended", 4),
        (403, json!({ "code": "FAMILY_2FA_REQUIRED", "error": "refused" }), "family_policy", 4),
        (403, json!({ "code": "GUARD_REQUIRED", "error": "refused", "details": { "request_id": request } }), "sign_in_again", 4),
        (
            403,
            json!({ "code": "GUARD_DEVICE_PENDING", "error": "refused", "details": { "device_id": request, "activates_at": "2027-01-05T10:00:00Z" } }),
            "guard_pending",
            8,
        ),
        (426, json!({ "code": "CLIENT_UPGRADE_REQUIRED", "error": "refused" }), "update_required", 4),
    ] {
        env.mock.explain_domain_refusals(refusal);
        env.mock.refuse_domain_list(status);
        let list = env.json(&["domains", "list"]);
        list.expect(exit_code);
        assert_eq!(list.error_code(), code);
        env.mock.refuse_domain_list(200);
        env.mock.refuse_domain_checks(status);
        let check = env.json(&["domains", "check", "example.test"]);
        check.expect(exit_code);
        assert_eq!(check.error_code(), code);
    }
    assert_eq!(env.mock.domain_checks(), 0);
    assert!(serve.is_running());
}

#[test]
fn a_domain_due_to_be_deleted_is_not_taken_for_the_account() {
    let env = signed_in();
    let _serve = running(&env);
    env.mock.refuse_domain_checks(409);
    env.mock.explain_domain_refusals(json!({ "error": "This domain is scheduled for deletion" }));
    let run = env.json(&["domains", "check", "example.test"]);
    run.expect(1);
    assert_eq!(run.error_code(), "domain_request_failed");
    env.mock.explain_domain_refusals(json!({ "error": "this account is scheduled for deletion" }));
    let run = env.json(&["domains", "check", "example.test"]);
    run.expect(4);
    assert_eq!(run.error_code(), "deletion_scheduled");
}

#[test]
fn an_answer_that_cannot_be_read_is_not_blamed_on_the_connection() {
    let env = signed_in();
    let _serve = running(&env);
    for body in ["", "<html>", "[]", "{}", r#"{"records": null}"#, r#"{"records": [{"host": "@"}]}"#] {
        env.mock.answer_domain_records(body);
        let run = env.json(&["domains", "records", "example.test"]);
        run.expect(1);
        assert_eq!(run.error_code(), "domain_request_failed", "{body:?}");
        assert!(run.json()["error"]["hint"].as_str().unwrap().contains("Update Aster Bridge"));
    }
    env.mock.set_domains(vec![json!({ "id": 7 })]);
    assert_eq!(env.json(&["domains", "list"]).error_code(), "domain_request_failed");
}

#[test]
fn commands_need_a_signed_in_device() {
    let env = Env::new();
    env.json(&["domains", "list"]).expect(3);
    env.json(&["domains", "records", "example.test"]).expect(3);
    env.json(&["domains", "check", "example.test"]).expect(3);
}

#[test]
fn a_running_bridge_answers_without_a_second_sign_in() {
    let env = signed_in();
    let mut serve = running(&env);
    let sign_ins = env.mock.login_calls();

    assert_eq!(env.json(&["domains", "list"]).json()["domains"][0]["domain"], "example.test");
    assert_eq!(env.json(&["domains", "records", "example.test"]).json()["ready"], false);
    assert_eq!(env.json(&["domains", "check", "example.test"]).json()["ready"], true);

    let missing = env.json(&["domains", "records", "missing.test"]);
    missing.expect(1);
    assert_eq!(missing.error_code(), "not_found");
    assert!(missing.json()["error"]["hint"].as_str().unwrap().contains("domains list"));
    env.json(&["domains", "records", "example"]).expect(2);
    env.mock.refuse_domain_checks(429);
    let refused = env.json(&["domains", "check", "example.test"]);
    refused.expect(1);
    assert_eq!(refused.error_code(), "domain_request_failed");
    assert!(serve.is_running());

    assert_eq!(env.mock.login_calls(), sign_ins);
    assert_eq!(env.mock.domain_checks(), 1);
}

#[test]
fn a_device_that_was_removed_has_to_sign_in_again() {
    let env = signed_in();
    env.mock.set_login_status(401);
    let run = env.json(&["domains", "list"]);
    run.expect(5);
    assert_eq!(run.error_code(), "device_revoked");
    assert_eq!(env.mock.domain_checks(), 0);
}
