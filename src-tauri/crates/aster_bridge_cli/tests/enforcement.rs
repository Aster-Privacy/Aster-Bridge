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

use std::time::Duration;

use support::mock_backend::{CodeStatus, Plan, SyncMode, TEST_EMAIL};
use support::{port_open, wait_until, Env, MailClient, READY_TIMEOUT};

#[test]
fn login_links_the_device_and_records_the_plan() {
    let env = Env::new();
    let run = env.json(&["login"]);
    run.expect(0);
    let body = run.json();
    assert_eq!(body["status"], "signed_in");
    assert_eq!(body["account"]["email"], TEST_EMAIL);
    assert_eq!(body["plan"]["has_bridge_access"], true);

    let requests = env.mock.code_requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.client_header.as_deref(), Some("aster-bridge"));
    assert!(request
        .user_agent
        .as_deref()
        .is_some_and(|agent| agent.starts_with("AsterBridge/")));
    assert!(request.body["machine_name"]
        .as_str()
        .is_some_and(|name| name.ends_with("(CLI)")));
    for key in ["ed25519_pk", "mlkem_pk", "x25519_pk"] {
        assert!(request.body[key].as_str().is_some_and(|v| !v.is_empty()));
    }

    let status = env.json(&["status"]);
    status.expect(3);
    let status = status.json();
    assert_eq!(status["signed_in"], true);
    assert_eq!(status["running"], false);
    assert_eq!(status["account"]["email"], TEST_EMAIL);

    let again = env.json(&["login"]);
    again.expect(0);
    assert_eq!(again.json()["already_signed_in"], true);
    assert_eq!(env.mock.code_requests().len(), 1);
}

#[test]
fn expired_code_stores_nothing() {
    let env = Env::new();
    env.mock.set_code_status(CodeStatus::Expired);
    let run = env.json(&["login"]);
    run.expect(5);
    assert_eq!(run.error_code(), "code_expired");
    let status = env.json(&["status"]);
    status.expect(3);
    assert_eq!(status.json()["signed_in"], false);
}

#[test]
fn login_seals_with_the_newest_envelope_version() {
    let env = Env::new();
    env.json(&["login"]).expect(0);
    let requests = env.mock.code_requests();
    assert_eq!(requests[0].body["envelope_versions"], serde_json::json!([1, 2]));
}

#[test]
fn a_passphrase_that_does_not_open_the_vault_stores_nothing() {
    let env = Env::new();
    env.mock.set_code_status(CodeStatus::ConfirmForeignPassphrase);
    let run = env.json(&["login"]);
    assert_ne!(run.code, 0, "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert_eq!(run.error_code(), "sign_in_failed");
    let status = env.json(&["status"]);
    status.expect(3);
    assert_eq!(status.json()["signed_in"], false);

    env.mock.set_code_status(CodeStatus::Confirm);
    env.json(&["login"]).expect(0);
    assert_eq!(env.mock.code_requests().len(), 2);
}

#[test]
fn withdrawn_code_counts_as_expired() {
    let env = Env::new();
    env.mock.set_code_status(CodeStatus::Gone);
    let run = env.json(&["login"]);
    run.expect(5);
    assert_eq!(run.error_code(), "code_expired");
}

#[test]
fn login_no_wait_prints_the_code() {
    let env = Env::new();
    env.mock.set_code_status(CodeStatus::Pending);
    let run = env.json(&["login", "--no-wait"]);
    run.expect(0);
    let body = run.json();
    assert_eq!(body["status"], "pending");
    assert!(body["code"].as_str().is_some_and(|code| !code.is_empty()));
}

#[test]
fn plan_without_bridge_blocks_login_serve_and_app_passwords() {
    let env = Env::new();
    env.mock.set_plan(Plan::Deny);
    let run = env.json(&["login"]);
    run.expect(4);
    assert_eq!(run.error_code(), "bridge_access_required");

    let status = env.json(&["status"]);
    status.expect(4);
    assert_eq!(status.json()["plan"]["has_bridge_access"], false);

    env.json(&["app-password", "create"]).expect(4);

    let imap = env.config_port("imap_port");
    let mut serve = env.serve(&[]);
    serve.expect_exit(4, Some("bridge_access_required"));
    assert!(!port_open(imap));
}

#[test]
fn serve_does_not_start_when_the_plan_check_fails() {
    let env = Env::new();
    env.login();
    env.mock.set_plan(Plan::Fail);
    let imap = env.config_port("imap_port");
    let mut serve = env.serve(&[]);
    serve.expect_exit(1, Some("plan_check_failed"));
    assert!(env.mock.plan_calls() >= 3);
    assert!(!port_open(imap));
}

#[test]
fn serve_stops_when_the_plan_is_downgraded() {
    let env = Env::new();
    env.login();
    let mut serve = env.serve(&[]);
    let ready = serve.wait_event("ready", READY_TIMEOUT);
    assert_eq!(ready["account"], TEST_EMAIL);
    let imap = env.config_port("imap_port");
    assert!(port_open(imap));

    env.mock.set_plan(Plan::Deny);
    serve.expect_exit(4, Some("bridge_access_required"));
    assert!(serve.seen.iter().any(|v| v["event"] == "access_revoked"));
    assert!(wait_until(Duration::from_secs(5), || !port_open(imap)));

    let status = env.json(&["status"]);
    status.expect(4);
    assert_eq!(status.json()["plan"]["has_bridge_access"], false);
}

#[test]
fn serve_stops_when_sync_reports_an_upgrade_is_required() {
    let env = Env::new();
    env.login();
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    env.mock.set_sync(SyncMode::UpgradeRequired);
    serve.expect_exit(4, Some("bridge_access_required"));
}

#[test]
fn removed_device_is_signed_out() {
    let env = Env::new();
    env.login();
    env.mock.set_login_status(401);
    let mut serve = env.serve(&[]);
    serve.expect_exit(5, Some("device_revoked"));
    let status = env.json(&["status"]);
    status.expect(3);
    assert_eq!(status.json()["signed_in"], false);
}

#[test]
fn only_one_bridge_runs_per_data_folder_and_logout_stops_it() {
    let env = Env::new();
    env.login();
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);

    let status = env.json(&["status"]);
    status.expect(0);
    let status = status.json();
    assert_eq!(status["running"], true);
    assert!(status["services"].as_array().is_some_and(|s| !s.is_empty()));

    let second = env.json(&["serve"]);
    second.expect(7);
    assert_eq!(second.error_code(), "locked");

    env.json(&["outbox", "retry"]).expect(0);
    env.json(&["sync", "now"]).expect(0);

    let logout = env.json(&["logout"]);
    logout.expect(0);
    assert_eq!(logout.json()["was_signed_in"], true);
    serve.expect_exit(0, None);
    assert!(serve.seen.iter().any(|v| v["event"] == "stopped"));

    let status = env.json(&["status"]);
    status.expect(3);
    assert_eq!(status.json()["signed_in"], false);
}

#[test]
fn a_mail_client_signs_in_over_imap_and_opens_the_inbox() {
    let env = Env::new();
    env.login();
    let created = env.json(&["app-password", "create", "--label", "Mail app"]);
    created.expect(0);
    let password = created.json()["password"].as_str().unwrap().to_string();

    env.disable_tls();
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);

    let mut imap = MailClient::connect(env.config_port("imap_port"));
    let greeting = imap.read_line();
    assert!(greeting.starts_with("* OK"), "unexpected greeting: {}", greeting);
    assert!(imap
        .tagged("a1", &format!("LOGIN {} wrong-password", TEST_EMAIL))
        .starts_with("a1 NO"));
    assert!(imap
        .tagged("a2", &format!("LOGIN {} {}", TEST_EMAIL, password))
        .starts_with("a2 OK"));
    let folders = imap.command("a3", "LIST \"\" \"*\"");
    assert!(folders.iter().any(|line| line.contains("INBOX")), "no INBOX in {:?}", folders);
    let selected = imap.command("a4", "SELECT INBOX");
    assert!(selected.last().unwrap().starts_with("a4 OK"), "select failed: {:?}", selected);
    assert!(selected.iter().any(|line| line.contains("EXISTS")));
    assert!(imap.tagged("a5", "LOGOUT").starts_with("a5 OK"));

    let mut smtp = MailClient::connect(env.config_port("smtp_port"));
    assert!(smtp.read_line().starts_with("220"));
    smtp.send("EHLO test");
    let mut capabilities = Vec::new();
    loop {
        let line = smtp.read_line();
        let done = line.starts_with("250 ");
        capabilities.push(line);
        if done {
            break;
        }
    }
    assert!(capabilities.iter().any(|line| line.contains("AUTH")), "no AUTH in {:?}", capabilities);
    smtp.send("QUIT");

    env.json(&["logout", "--keep-cache"]).expect(0);
    serve.expect_exit(0, None);
}

const SERVICE_DENIED_EXIT: i32 = if cfg!(target_os = "macos") { 0 } else { 4 };

#[test]
fn service_mode_retries_transient_failures_but_not_denials() {
    let env = Env::new();
    env.login();
    env.mock.set_plan(Plan::Fail);
    let mut serve = env.serve(&["--service"]);
    assert!(wait_until(Duration::from_secs(30), || env.mock.plan_calls() >= 6));
    env.mock.set_plan(Plan::Allow);
    serve.wait_event("ready", READY_TIMEOUT);
    env.mock.set_plan(Plan::Deny);
    serve.expect_exit(SERVICE_DENIED_EXIT, None);
}

#[test]
fn service_mode_exits_when_the_plan_is_denied() {
    let env = Env::new();
    env.login();
    env.mock.set_plan(Plan::Deny);
    let mut serve = env.serve(&["--service"]);
    serve.expect_exit(SERVICE_DENIED_EXIT, Some("bridge_access_required"));
    assert!(env.mock.plan_calls() <= 3);
}

#[test]
fn service_mode_waits_for_sign_in_and_then_starts() {
    let env = Env::new();
    let mut serve = env.serve(&["--service"]);
    std::thread::sleep(Duration::from_secs(2));
    assert!(serve.is_running(), "service exited while signed out");
    let waiting = env.run(&["healthcheck"]);
    assert_eq!(waiting.code, 0, "{}", waiting.stdout);
    assert!(waiting.stdout.contains("waiting for you to sign in"), "{}", waiting.stdout);
    assert_eq!(env.run(&["status"]).code, 3);
    assert!(serve.seen.iter().all(|v| v["error"]["code"].is_null() || v["error"]["code"] == "not_signed_in"));
    env.login();
    serve.wait_event_after_errors("ready", READY_TIMEOUT);
    env.json(&["status"]).expect(0);
    env.run(&["healthcheck"]).expect(0);
    env.json(&["logout", "--keep-cache"]).expect(0);
    serve.expect_exit(0, None);
}

#[test]
fn healthcheck_exits_one_when_status_would_exit_three() {
    let env = Env::new();
    assert_eq!(env.run(&["status"]).code, 3);
    let health = env.run(&["healthcheck"]);
    assert_eq!(health.code, 1);
    assert!(health.stdout.contains("not signed in"), "{}", health.stdout);
}

#[test]
fn hints_inside_the_container_name_the_docker_command() {
    let env = Env::new();
    let plain = env.run(&["status"]);
    assert!(plain.stdout.contains("run: aster-bridge login"), "{}", plain.stdout);
    let output = env
        .command(&["status"])
        .env("ASTER_BRIDGE_IN_CONTAINER", "1")
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(
        printed.contains("run: docker compose exec aster-bridge aster-bridge login"),
        "{}",
        printed
    );
    let json = env
        .command(&["--json", "status"])
        .env("ASTER_BRIDGE_IN_CONTAINER", "1")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&json.stdout).contains("docker compose"));
}

#[test]
fn missing_secret_key_file_explains_how_to_create_it() {
    let env = Env::new();
    let missing = env.data.parent().unwrap().join("not-created-yet");
    let output = env
        .command(&["--json", "login", "--no-wait"])
        .env("ASTER_BRIDGE_SECRET_KEY_FILE", &missing)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let printed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let hint = printed["error"]["hint"].as_str().unwrap_or_default();
    assert!(hint.contains("aster-bridge secret-key create"), "{}", printed);
    assert!(!hint.contains("--secret-backend file"), "{}", printed);
}

#[cfg(unix)]
#[test]
fn unwritable_data_folder_names_the_user_to_give_access() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let env = Env::new();
    std::fs::set_permissions(&env.data, std::fs::Permissions::from_mode(0o500)).unwrap();
    let status = env.json(&["status"]);
    std::fs::set_permissions(&env.data, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_ne!(status.code, 0);
    assert_eq!(status.error_code(), "data_dir_failed");
    let hint = status.json()["error"]["hint"].as_str().unwrap_or_default().to_string();
    assert!(hint.contains("chown"), "{}", hint);
    std::fs::set_permissions(&env.data, std::fs::Permissions::from_mode(0o500)).unwrap();
    let health = env.run(&["healthcheck"]);
    std::fs::set_permissions(&env.data, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(health.code, 1);

    let keys = env.data.parent().unwrap().join("locked-keys");
    std::fs::create_dir(&keys).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o500)).unwrap();
    let output = env
        .command(&["--json", "secret-key", "create"])
        .env("ASTER_BRIDGE_SECRET_KEY_FILE", keys.join("key"))
        .output()
        .unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("chown"));
}

#[test]
fn config_rejects_unsafe_ports() {
    let env = Env::new();
    let before = env.config_port("imap_port");
    env.json(&["config", "set", "imap_port", "80"]).expect(2);
    env.json(&["config", "set", "smtp_port", "5432"]).expect(2);
    env.json(&["config", "set", "imap_port", "not-a-port"]).expect(2);
    let smtp = env.config_port("smtp_port").to_string();
    env.json(&["config", "set", "imap_port", &smtp]).expect(2);
    env.json(&["config", "set", "no_such_key", "1"]).expect(2);
    assert_eq!(env.config_port("imap_port"), before);

    let get = env.json(&["config", "get", "imap_port"]);
    get.expect(0);
    assert_eq!(get.json()["value"], before);

    env.json(&["config", "set", "poll_interval_secs", "60"]).expect(0);
    assert_eq!(env.config_port("poll_interval_secs"), 60);
}

#[test]
fn app_passwords_work_offline_and_through_a_running_bridge() {
    let env = Env::new();
    env.login();

    let created = env.json(&["app-password", "create", "--label", "Laptop"]);
    created.expect(0);
    let created = created.json();
    let first_id = created["id"].as_str().unwrap().to_string();
    let first_password = created["password"].as_str().unwrap().to_string();
    assert_eq!(created["label"], "Laptop");
    assert!(first_password.len() >= 16);

    let listed = env.json(&["app-password", "list"]);
    listed.expect(0);
    assert!(!listed.stdout.contains(&first_password));
    assert!(listed.json()["app_passwords"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == first_id.as_str()));

    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);

    let second = env.json(&["app-password", "create", "--label", "Phone"]);
    second.expect(0);
    let second = second.json();
    let second_password = second["password"].as_str().unwrap().to_string();

    env.json(&["app-password", "revoke", &first_id]).expect(0);
    env.json(&["app-password", "revoke", &first_id]).expect(1);
    let listed = env.json(&["app-password", "list"]).json();
    let entries = listed["app_passwords"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["label"], "Phone");

    env.json(&["logout", "--keep-cache"]).expect(0);
    serve.expect_exit(0, None);

    let logs = env.log_text();
    assert!(!logs.is_empty());
    assert!(!logs.contains(&first_password));
    assert!(!logs.contains(&second_password));
    assert!(!logs.contains("mock-access-token"));
    assert!(!logs.contains("mock-refresh-token"));
}

#[test]
fn tls_fingerprint_is_stable() {
    let env = Env::new();
    let first = env.json(&["tls", "fingerprint"]);
    first.expect(0);
    let first = first.json();
    let second = env.json(&["tls", "fingerprint"]).json();
    assert_eq!(first["sha256"], second["sha256"]);
    let expected = aster_bridge_core::tls::cert_fingerprint_sha256(&env.data).unwrap();
    assert_eq!(first["sha256"], expected.as_str());
}

#[test]
fn secret_key_create_writes_a_new_key_and_never_replaces_one() {
    let env = Env::new();
    let existing = std::fs::read(&env.key_file).unwrap();
    let refused = env.json(&["secret-key", "create"]);
    assert_ne!(refused.code, 0);
    assert_eq!(refused.error_code(), "secret_key_file_invalid");
    assert!(refused.json()["error"]["hint"].as_str().unwrap_or_default().contains("keep it"));
    assert_eq!(std::fs::read(&env.key_file).unwrap(), existing);

    let fresh = env.data.parent().unwrap().join("fresh-secret-key");
    let output = env
        .command(&["--json", "secret-key", "create"])
        .env("ASTER_BRIDGE_SECRET_KEY_FILE", &fresh)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let key = std::fs::read_to_string(&fresh).unwrap();
    let key = key.trim();
    assert_eq!(key.len(), 64);
    let printed = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(!printed.contains(key));
    aster_bridge_core::secrets::load_key_file(&fresh).unwrap();

    let unset = env
        .command(&["--json", "secret-key", "create"])
        .env_remove("ASTER_BRIDGE_SECRET_KEY_FILE")
        .output()
        .unwrap();
    assert!(!unset.status.success());
    assert!(String::from_utf8_lossy(&unset.stdout).contains("secret_key_file_missing"));
}

#[test]
fn commands_explain_what_they_need() {
    let env = Env::new();
    env.json(&["outbox", "list"]).expect(3);
    env.json(&["sync", "now"]).expect(3);
    env.json(&["serve"]).expect(3);
    env.json(&["app-password", "list"]).expect(3);

    env.login();
    let retry = env.json(&["outbox", "retry"]);
    retry.expect(3);
    assert_eq!(retry.error_code(), "not_running");
    let outbox = env.json(&["outbox", "list"]);
    outbox.expect(0);
    env.json(&["sync", "now"]).expect(3);
    env.run(&["no-such-command"]).expect(2);
}

#[test]
fn logout_preserves_saved_account_floors() {
    for args in [&["logout"][..], &["logout", "--keep-cache"][..]] {
        let env = Env::new();
        env.login();
        let floors = env.data.join("vault_floor");
        std::fs::create_dir_all(&floors).unwrap();
        let record = floors.join("test-account");
        std::fs::write(&record, b"saved").unwrap();
        env.json(args).expect(0);
        assert_eq!(std::fs::read(record).unwrap(), b"saved");
    }
}

#[test]
fn logout_removes_the_account_and_keys() {
    let env = Env::new();
    env.login();
    let logout = env.json(&["logout"]);
    logout.expect(0);
    let body = logout.json();
    assert_eq!(body["signed_in"], false);
    assert_eq!(body["was_signed_in"], true);
    assert!(!env.data.join("secrets").exists());
    assert!(!env.data.join("secret_backend").exists());

    let status = env.json(&["status"]);
    status.expect(3);
    assert_eq!(status.json()["signed_in"], false);

    env.login();
    assert_eq!(env.mock.code_requests().len(), 2);
}

fn plant_cache_files(dir: &std::path::Path) {
    for name in [
        "bridge.db",
        "bridge.db-wal",
        "bridge.db-shm",
        "bridge.db.enc",
        "bridge.db.unreadable.1700000000000",
        "bridge.db.incompatible.1700000000000-wal",
    ] {
        std::fs::write(dir.join(name), b"cached mail").unwrap();
    }
    std::fs::write(dir.join("bridge.dbx"), b"not the cache").unwrap();
}

fn cache_files_left(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("bridge.db"))
        .collect();
    names.sort();
    names
}

#[test]
fn logout_deletes_the_mail_cache_and_every_old_copy() {
    let env = Env::new();
    env.login();
    plant_cache_files(&env.data);
    env.json(&["logout"]).expect(0);
    assert_eq!(cache_files_left(&env.data), vec!["bridge.dbx".to_string()]);
}

#[test]
fn logout_keeping_the_cache_still_deletes_old_copies() {
    let env = Env::new();
    env.login();
    plant_cache_files(&env.data);
    env.json(&["logout", "--keep-cache"]).expect(0);
    assert_eq!(
        cache_files_left(&env.data),
        vec![
            "bridge.db".to_string(),
            "bridge.db-shm".to_string(),
            "bridge.db-wal".to_string(),
            "bridge.dbx".to_string(),
        ]
    );
}

const HELD_UNTIL: &str = "2030-01-01T10:00:00Z";
const HELD_UNTIL_RFC3339: &str = "2030-01-01T10:00:00+00:00";

fn hold_new_sign_in(env: &Env) {
    env.mock.hold_device_until(Some(HELD_UNTIL));
    env.mock.set_code_status(CodeStatus::ActivationPending);
}

fn confirm_held_sign_in(env: &Env) {
    env.mock.set_code_status(CodeStatus::Confirm);
    env.mock.hold_device_until(None);
}

#[test]
fn login_reports_the_activation_wait_and_finishes_after_it() {
    let env = Env::new();
    hold_new_sign_in(&env);
    let run = env.json(&["login"]);
    run.expect(8);
    let body = run.json();
    assert_eq!(body["status"], "activation_pending");
    assert_eq!(body["activates_at"], HELD_UNTIL_RFC3339);
    assert!(body["next"].as_str().unwrap().contains("aster-bridge login again"));
    assert!(!run.stdout.contains("mock-access-token"));
    assert!(!run.stdout.contains("mock-refresh-token"));

    let status = env.json(&["status"]);
    status.expect(8);
    assert_eq!(status.json()["account_state"], "guard_pending");
    assert_eq!(status.json()["activates_at"], HELD_UNTIL_RFC3339);
    assert_eq!(status.json()["signed_in"], false);

    let health = env.json(&["healthcheck"]);
    health.expect(0);
    assert_eq!(health.json()["healthy"], true);
    assert_eq!(health.json()["ready"], false);

    let codes = env.mock.code_requests().len();
    let polls = env.mock.status_calls();
    env.json(&["login"]).expect(8);
    assert_eq!(env.mock.code_requests().len(), codes);
    assert_eq!(env.mock.status_calls(), polls + 1);
    assert_eq!(env.mock.login_calls(), 0);

    confirm_held_sign_in(&env);
    let done = env.json(&["login"]);
    done.expect(0);
    assert_eq!(done.json()["status"], "signed_in");
    assert_eq!(env.mock.code_requests().len(), codes);
    let status = env.json(&["status"]);
    assert_eq!(status.json()["signed_in"], true);
    assert_eq!(status.json()["account_state"], "active");
    assert!(status.json()["activates_at"].is_null());
}

#[test]
fn login_names_the_activation_time_in_plain_text() {
    let env = Env::new();
    hold_new_sign_in(&env);
    let run = env.run(&["login"]);
    run.expect(8);
    assert!(run.stdout.contains("Waiting for activation"), "{}", run.stdout);
    assert!(run.stdout.contains("2030-01-01 10:00 UTC"), "{}", run.stdout);
    assert!(run.stdout.contains("aster-bridge serve"), "{}", run.stdout);
    assert!(run.stdout.contains("aster-bridge login again"), "{}", run.stdout);
    let status = env.run(&["status"]);
    status.expect(8);
    assert!(status.stdout.contains("Waiting for activation"), "{}", status.stdout);
}

#[test]
fn held_sign_in_explains_that_aster_guard_sets_the_wait() {
    let env = Env::new();
    hold_new_sign_in(&env);
    let reason = "Aster Guard is on for your account, so new sign-ins wait one hour.";
    let run = env.run(&["login"]);
    run.expect(8);
    assert!(run.stdout.contains(reason), "{}", run.stdout);
    let status = env.run(&["status"]);
    status.expect(8);
    assert!(status.stdout.contains(reason), "{}", status.stdout);
    let json = env.json(&["status"]);
    assert!(!json.stdout.contains("Aster Guard is on"), "{}", json.stdout);
}

#[test]
fn serve_waits_for_activation_and_then_starts() {
    let env = Env::new();
    hold_new_sign_in(&env);
    env.json(&["login"]).expect(8);
    let imap = env.config_port("imap_port");
    let mut serve = env.serve(&[]);
    let first = serve.wait_event("guard_pending", READY_TIMEOUT);
    assert_eq!(first["activates_at"], HELD_UNTIL_RFC3339);
    let polls = env.mock.status_calls();
    serve.wait_event("guard_pending", READY_TIMEOUT);
    assert!(env.mock.status_calls() > polls);
    assert_eq!(env.mock.login_calls(), 0);
    assert!(serve.is_running());
    assert!(!port_open(imap));

    confirm_held_sign_in(&env);
    let ready = serve.wait_event("ready", READY_TIMEOUT);
    assert_eq!(ready["account"], TEST_EMAIL);
    assert!(port_open(env.config_port("imap_port")));
    let status = env.json(&["status"]);
    status.expect(0);
    assert_eq!(status.json()["account_state"], "active");
}

#[test]
fn logout_forgets_a_held_sign_in() {
    let env = Env::new();
    hold_new_sign_in(&env);
    env.json(&["login"]).expect(8);
    env.json(&["logout"]).expect(0);
    assert!(!env.data.join("guard_pending.json").exists());
}

#[test]
fn a_sign_in_without_guard_works_as_before() {
    let env = Env::new();
    let run = env.json(&["login"]);
    run.expect(0);
    assert_eq!(run.json()["status"], "signed_in");
    assert!(!env.data.join("guard_pending.json").exists());
    let status = env.json(&["status"]);
    status.expect(EXIT_NOT_RUNNING);
    assert_eq!(status.json()["signed_in"], true);
    assert_eq!(status.json()["account_state"], "active");
    assert!(status.json()["activates_at"].is_null());
}

const EXIT_NOT_RUNNING: i32 = 3;

#[test]
fn declined_sign_in_stops_waiting_and_stores_nothing() {
    let env = Env::new();
    env.mock.set_code_status(CodeStatus::Denied);
    let run = env.json(&["login"]);
    run.expect(5);
    assert_eq!(run.error_code(), "sign_in_declined");
    assert!(!env.data.join("guard_pending.json").exists());
    let status = env.json(&["status"]);
    status.expect(3);
    assert_eq!(status.json()["signed_in"], false);
    assert_eq!(env.mock.login_calls(), 0);
}

#[test]
fn declined_sign_in_reads_as_plain_text() {
    let env = Env::new();
    env.mock.set_code_status(CodeStatus::Denied);
    let run = env.run(&["login"]);
    run.expect(5);
    let text = format!("{}{}", run.stdout, run.stderr);
    assert!(text.contains("Someone declined this sign-in"), "{}", text);
}

#[test]
fn serve_follows_an_earlier_activation_time_from_the_server() {
    let env = Env::new();
    hold_new_sign_in(&env);
    env.json(&["login"]).expect(8);
    let mut serve = env.serve(&[]);
    let first = serve.wait_event("guard_pending", READY_TIMEOUT);
    assert_eq!(first["activates_at"], HELD_UNTIL_RFC3339);
    env.mock.hold_device_until(Some("2029-06-01T08:00:00Z"));
    let mut seen = false;
    for _ in 0..5 {
        let event = serve.wait_event("guard_pending", READY_TIMEOUT);
        if event["activates_at"] == "2029-06-01T08:00:00+00:00" {
            seen = true;
            break;
        }
    }
    assert!(seen);
    confirm_held_sign_in(&env);
    serve.wait_event("ready", READY_TIMEOUT);
}

#[test]
fn a_held_sign_in_that_is_declined_forgets_the_device() {
    let env = Env::new();
    hold_new_sign_in(&env);
    env.json(&["login"]).expect(8);
    assert!(env.data.join("guard_pending.json").exists());
    env.mock.set_code_status(CodeStatus::Denied);
    let run = env.json(&["login"]);
    run.expect(5);
    assert_eq!(run.error_code(), "sign_in_declined");
    assert!(!env.data.join("guard_pending.json").exists());
    assert_eq!(env.mock.login_calls(), 0);
    let status = env.json(&["status"]);
    status.expect(3);
    assert_eq!(status.json()["signed_in"], false);
    assert_eq!(status.json()["account_state"], "active");

    let codes = env.mock.code_requests().len();
    confirm_held_sign_in(&env);
    env.json(&["login"]).expect(0);
    assert_eq!(env.mock.code_requests().len(), codes + 1);
}

#[test]
fn a_held_sign_in_whose_code_ran_out_reports_it_expired() {
    for ending in [CodeStatus::Expired, CodeStatus::Gone] {
        let env = Env::new();
        hold_new_sign_in(&env);
        env.json(&["login"]).expect(8);
        env.mock.set_code_status(ending);
        let run = env.json(&["login"]);
        run.expect(5);
        assert_eq!(run.error_code(), "code_expired");
        assert!(!env.data.join("guard_pending.json").exists());
        assert_eq!(env.json(&["status"]).json()["signed_in"], false);
    }
}

#[test]
fn serve_stops_waiting_when_a_held_sign_in_is_declined() {
    let env = Env::new();
    hold_new_sign_in(&env);
    env.json(&["login"]).expect(8);
    let mut serve = env.serve(&[]);
    serve.wait_event("guard_pending", READY_TIMEOUT);
    env.mock.set_code_status(CodeStatus::Denied);
    serve.expect_exit(5, Some("sign_in_declined"));
    assert!(!env.data.join("guard_pending.json").exists());
    assert_eq!(env.mock.login_calls(), 0);
}
