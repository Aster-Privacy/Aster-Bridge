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

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};
use support::mock_backend::Plan;
use support::{Env, READY_TIMEOUT};

const CLAUDE: &str = "Claude";

struct AiApp {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    next_id: u64,
}

impl AiApp {
    fn start(env: &Env, entry: &Value) -> Self {
        let args: Vec<&str> = entry["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap())
            .collect();
        let mut command = Command::new(entry["command"].as_str().unwrap());
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("ASTER_BRIDGE_") {
                command.env_remove(name);
            }
        }
        let mut child = command
            .args(args)
            .current_dir(env.home())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut app = AiApp {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            next_id: 0,
        };
        let greeting = app.ask(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            }),
        );
        assert_eq!(greeting["result"]["serverInfo"]["name"], "aster-mail");
        app.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        app
    }

    fn send(&mut self, message: Value) {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{message}").unwrap();
        input.flush().unwrap();
    }

    fn ask(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut line = String::new();
            assert!(self.output.read_line(&mut line).unwrap() > 0, "mcp serve closed");
            let message: Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("mcp serve printed something else ({e}): {line}"));
            assert_eq!(message["jsonrpc"], "2.0");
            if message["id"] == id {
                return message;
            }
        }
    }

    fn call(&mut self, tool: &str, arguments: Value) -> (bool, String) {
        let answer = self.ask("tools/call", json!({"name": tool, "arguments": arguments}));
        let result = &answer["result"];
        (
            result["isError"] == true,
            result["content"][0]["text"].as_str().unwrap().to_string(),
        )
    }

    fn close(mut self) -> i32 {
        self.input = None;
        self.child.wait().unwrap().code().unwrap_or(-1)
    }
}

impl Drop for AiApp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn claude_file(env: &Env) -> PathBuf {
    env.home().join("config").join("Claude").join("claude_desktop_config.json")
}

fn claude_entry(env: &Env) -> Option<Value> {
    let text = std::fs::read_to_string(claude_file(env)).ok()?;
    let settings: Value = serde_json::from_str(&text).unwrap();
    settings["mcpServers"].get("aster-mail").cloned()
}

fn connect(env: &Env, args: &[&str]) -> Value {
    let mut full = vec!["mcp", "connect"];
    full.extend_from_slice(args);
    let run = env.json(&full);
    run.expect(0);
    assert!(!run.stdout.contains("aster_mcp_") && !run.stderr.contains("aster_mcp_"));
    run.json()
}

fn overview(env: &Env) -> Value {
    let run = env.json(&["mcp"]);
    run.expect(0);
    run.json()
}

#[test]
fn a_connected_app_reads_mail_through_the_running_bridge() {
    let env = Env::new();
    env.login();
    let connected = connect(&env, &["claude"]);
    assert_eq!(connected["app"]["name"], CLAUDE);
    assert_eq!(connected["app"]["mode"], "ask");
    assert_eq!(connected["added"], true);

    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let mut app = AiApp::start(&env, &claude_entry(&env).unwrap());
    let tools = app.ask("tools/list", json!({}));
    assert!(tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["name"] == "search_mail"));
    let (failed, text) = app.call("list_folders", json!({}));
    assert!(!failed, "{text}");
    assert!(text.contains("Inbox"), "{text}");
    assert_eq!(app.close(), 0);

    let log = env.json(&["mcp", "log"]);
    log.expect(0);
    let events = log.json()["events"].clone();
    assert_eq!(events[0]["app"], CLAUDE);
    assert_eq!(events[0]["action"], "list_folders");
    assert_eq!(events[0]["outcome"], "done");
}

#[test]
fn connecting_and_disconnecting_take_effect_while_the_bridge_runs() {
    let env = Env::new();
    env.login();
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    connect(&env, &["claude"]);
    let mut app = AiApp::start(&env, &claude_entry(&env).unwrap());
    assert!(!app.call("list_folders", json!({})).0);

    let gone = env.json(&["mcp", "disconnect", "claude"]);
    gone.expect(0);
    assert_eq!(gone.json()["removed"], true);
    let (failed, text) = app.call("list_folders", json!({}));
    assert!(failed);
    assert!(!text.contains("Inbox"), "{text}");
    assert!(claude_entry(&env).is_none());
    assert_eq!(overview(&env)["apps"], json!([]));
}

#[test]
fn an_app_gets_nothing_when_the_bridge_is_not_running() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let mut app = AiApp::start(&env, &claude_entry(&env).unwrap());
    let (failed, text) = app.call("list_folders", json!({}));
    assert!(failed);
    assert!(text.contains("running"), "{text}");
    assert_eq!(overview(&env)["running"], false);
}

#[test]
fn an_account_without_bridge_cannot_connect_an_app() {
    let env = Env::new();
    env.mock.set_plan(Plan::Deny);
    env.json(&["login"]).expect(4);
    let run = env.json(&["mcp", "connect", "claude"]);
    run.expect(4);
    assert_eq!(run.error_code(), "bridge_access_required");
    assert!(!claude_file(&env).exists());
}

#[test]
fn an_app_is_cut_off_when_the_plan_ends() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let mut app = AiApp::start(&env, &claude_entry(&env).unwrap());
    assert!(!app.call("list_folders", json!({})).0);

    env.mock.set_plan(Plan::Deny);
    serve.expect_exit(4, Some("bridge_access_required"));
    let (failed, text) = app.call("list_folders", json!({}));
    assert!(failed);
    assert!(!text.contains("Inbox"), "{text}");
}

#[test]
fn an_app_says_when_the_plan_is_why_bridge_stopped() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let mut app = AiApp::start(&env, &claude_entry(&env).unwrap());

    env.mock.set_plan(Plan::Deny);
    serve.expect_exit(4, Some("bridge_access_required"));
    let (failed, text) = app.call("list_folders", json!({}));
    assert!(failed);
    assert!(text.contains("plan"), "{text}");
    assert!(text.contains("https://app.astermail.org/settings/billing"), "{text}");

    env.mock.set_plan(Plan::Allow);
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let (failed, text) = app.call("list_folders", json!({}));
    assert!(!failed, "{text}");
}

#[test]
fn stopping_cuts_off_every_app_and_only_a_person_starts_them_again() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let mut app = AiApp::start(&env, &claude_entry(&env).unwrap());

    env.json(&["mcp", "stop"]).expect(0);
    assert!(app.call("list_folders", json!({})).0);
    let refused = env.json(&["mcp", "start"]);
    refused.expect(2);
    assert_eq!(refused.error_code(), "terminal_required");
    assert!(app.call("list_folders", json!({})).0);

    env.at_terminal(&["mcp", "start"], "y").expect(0);
    assert!(!app.call("list_folders", json!({})).0);
}

#[test]
fn only_a_person_gives_an_app_more_access() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let refused = env.json(&["mcp", "access", "claude", "--mode", "automatic"]);
    assert_eq!(refused.error_code(), "terminal_required");
    env.json(&["mcp", "connect", "claude", "--mode", "automatic"]).expect(2);
    env.json(&["mcp", "connect", "cursor", "--mode", "automatic"]).expect(2);
    let apps = overview(&env)["apps"].clone();
    assert_eq!(apps.as_array().unwrap().len(), 1);
    assert_eq!(apps[0]["mode"], "ask");

    let tighter = env.json(&["mcp", "access", "claude", "--mode", "read-only", "--off", "attachments"]);
    tighter.expect(0);
    assert_eq!(tighter.json()["app"]["mode"], "read_only");
    let abilities = tighter.json()["app"]["abilities"].clone();
    assert!(!abilities.as_array().unwrap().contains(&json!("attachments")));
    env.json(&["mcp", "access", "claude", "--on", "attachments"]).expect(2);

    let looser = ["mcp", "access", "claude", "--mode", "automatic", "--on", "attachments"];
    let declined = env.at_terminal(&looser, "n");
    declined.expect(0);
    assert_eq!(declined.json()["changed"], false);
    assert_eq!(overview(&env)["apps"][0]["mode"], "read_only");

    env.at_terminal(&looser, "y").expect(0);
    let app = overview(&env)["apps"][0].clone();
    assert_eq!(app["mode"], "automatic");
    assert!(app["abilities"].as_array().unwrap().contains(&json!("attachments")));
}

#[test]
fn only_a_person_gives_an_app_with_an_odd_name_more_access() {
    let env = Env::new();
    env.login();
    for name in ["Helper ".repeat(12), "Hel\u{200b}per".to_string()] {
        connect(&env, &[&name, "--mode", "read-only"]);
        let refused = env.json(&["mcp", "connect", &name, "--mode", "ask"]);
        refused.expect(2);
        assert_eq!(refused.error_code(), "terminal_required");
        env.json(&["mcp", "show", &name]).expect(0);
    }
    let apps = overview(&env)["apps"].clone();
    assert_eq!(apps.as_array().unwrap().len(), 2);
    assert!(apps.as_array().unwrap().iter().all(|app| app["mode"] == "read_only"), "{apps}");
}

#[test]
fn an_address_on_its_own_is_blocked_as_a_sender() {
    let env = Env::new();
    env.login();
    let blocked = env.json(&["mcp", "block", "News@Shop.example"]);
    blocked.expect(0);
    assert_eq!(blocked.json()["block"]["kind"], "sender");
    assert_eq!(blocked.json()["block"]["name"], "news@shop.example");
    env.json(&["mcp", "block", "news@shop.example", "Archive"]).expect(2);
    env.at_terminal(&["mcp", "unblock", "news@shop.example"], "y").expect(0);
    assert_eq!(overview(&env)["blocks"], json!([]));
}

#[test]
fn a_block_is_lifted_by_the_words_that_made_it() {
    let env = Env::new();
    env.login();
    env.json(&["mcp", "block", "@Shop.example"]).expect(0);
    env.at_terminal(&["mcp", "unblock", "@Shop.example"], "y").expect(0);
    assert_eq!(overview(&env)["blocks"], json!([]));
}

#[test]
fn only_a_person_removes_a_block() {
    let env = Env::new();
    env.login();
    let blocked = env.json(&["mcp", "block", "sender", "Bank@Example.com"]);
    blocked.expect(0);
    assert_eq!(blocked.json()["block"]["name"], "bank@example.com");
    env.json(&["mcp", "block", "folder", "Archive"]).expect(0);
    env.json(&["mcp", "block", "codes"]).expect(0);
    assert_eq!(overview(&env)["hides_codes"], true);

    for what in [["sender", "bank@example.com"].as_slice(), &["folder", "archive"], &["codes"]] {
        let mut args = vec!["mcp", "unblock"];
        args.extend_from_slice(what);
        env.json(&args).expect(2);
        env.at_terminal(&args, "y").expect(0);
    }
    let after = overview(&env);
    assert_eq!(after["blocks"], json!([]));
    assert_eq!(after["hides_codes"], false);
    let missing = env.at_terminal(&["mcp", "unblock", "sender", "other@example.com"], "y");
    missing.expect(1);
}

#[test]
fn an_app_without_automatic_setup_gets_text_to_paste() {
    let env = Env::new();
    env.login();
    let connected = connect(&env, &["My Helper"]);
    assert_eq!(connected["app"]["name"], "My Helper");
    assert_eq!(connected["added"], false);
    let paste: Value = serde_json::from_str(connected["paste"].as_str().unwrap()).unwrap();
    let mut app = AiApp::start(&env, &paste["mcpServers"]["aster-mail"]);
    assert!(app.call("list_folders", json!({})).0);
    assert!(!claude_file(&env).exists());
}

#[test]
fn settings_that_cannot_be_read_stay_untouched_and_nothing_is_connected() {
    let env = Env::new();
    env.login();
    let file = claude_file(&env);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "{ not settings").unwrap();
    let run = env.json(&["mcp", "connect", "claude"]);
    run.expect(1);
    assert_eq!(run.error_code(), "ai_app_setup_failed");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{ not settings");
    assert_eq!(overview(&env)["apps"], json!([]));
}

#[test]
fn a_failed_reconnect_keeps_the_old_access() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    std::fs::write(claude_file(&env), "{ not settings").unwrap();
    let run = env.json(&["mcp", "connect", "claude", "--mode", "read-only"]);
    run.expect(1);
    assert_eq!(run.error_code(), "ai_app_setup_failed");
    assert_eq!(overview(&env)["apps"][0]["mode"], "ask");
}

#[test]
fn a_closed_bridge_offers_to_run_in_the_background_first() {
    let env = Env::new();
    env.login();
    let connected = env.run(&["mcp", "connect", "claude"]);
    let home = env.run(&["mcp"]);
    let checked = env.run(&["mcp", "check"]);
    for run in [connected, home, checked] {
        let background = run.stdout.find("aster-bridge service install");
        let window = run.stdout.find("aster-bridge serve\n");
        assert!(background.is_some() && background < window, "{}", run.stdout);
    }
}

#[test]
fn connecting_again_keeps_one_app_and_its_access() {
    let env = Env::new();
    env.login();
    let first = connect(&env, &["claude"]);
    env.json(&["mcp", "access", "claude", "--mode", "read-only"]).expect(0);
    let second = connect(&env, &["claude"]);
    assert_eq!(second["again"], true);
    assert_eq!(second["app"]["id"], first["app"]["id"]);
    assert_eq!(second["app"]["mode"], "read_only");
    assert_eq!(overview(&env)["apps"].as_array().unwrap().len(), 1);
}

#[test]
fn a_signed_out_bridge_says_so() {
    let env = Env::new();
    for args in [["mcp"].as_slice(), &["mcp", "connect", "claude"], &["mcp", "log"]] {
        let run = env.json(args);
        run.expect(3);
        assert_eq!(run.error_code(), "not_signed_in");
    }
}

#[test]
fn a_check_says_that_a_connected_app_is_ready() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let run = env.json(&["mcp", "check"]);
    run.expect(0);
    let found = run.json();
    assert_eq!(found["ready"], true);
    assert_eq!(found["running"], true);
    assert_eq!(found["on"], true);
    assert_eq!(found["apps"][0]["name"], CLAUDE);
    assert_eq!(found["apps"][0]["set_up"], true);
    assert!(found["apps"][0]["tools"].as_u64().unwrap() > 10);
    let log = env.json(&["mcp", "log"]);
    assert_eq!(log.json()["events"], json!([]));

    let shown = env.run(&["mcp", "check"]);
    shown.expect(0);
    assert!(shown.stdout.contains("Ready"), "{}", shown.stdout);
}

#[test]
fn a_check_finds_what_stops_an_app_and_says_how_to_fix_it() {
    let env = Env::new();
    env.login();
    let none = env.run(&["mcp", "check"]);
    none.expect(3);
    assert!(none.stdout.contains("aster-bridge mcp connect"), "{}", none.stdout);

    connect(&env, &["claude"]);
    let closed = env.run(&["mcp", "check"]);
    closed.expect(3);
    assert!(closed.stdout.contains("aster-bridge serve"), "{}", closed.stdout);

    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    std::fs::write(claude_file(&env), "{}").unwrap();
    let missing = env.json(&["mcp", "check"]);
    missing.expect(3);
    assert_eq!(missing.json()["ready"], false);
    assert_eq!(missing.json()["apps"][0]["set_up"], false);
    assert_eq!(std::fs::read_to_string(claude_file(&env)).unwrap(), "{}");
    let shown = env.run(&["mcp", "check"]);
    shown.expect(3);
    assert!(shown.stdout.contains("aster-bridge mcp connect claude"), "{}", shown.stdout);

    connect(&env, &["claude"]);
    env.json(&["mcp", "stop"]).expect(0);
    let stopped = env.run(&["mcp", "check"]);
    stopped.expect(3);
    assert!(stopped.stdout.contains("aster-bridge mcp start"), "{}", stopped.stdout);
}

#[test]
fn a_check_covers_an_app_that_was_set_up_by_hand() {
    let env = Env::new();
    env.login();
    connect(&env, &["My Robot"]);
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let run = env.json(&["mcp", "check"]);
    run.expect(0);
    assert_eq!(run.json()["apps"][0]["set_up"], Value::Null);
    assert_eq!(run.json()["ready"], true);
}

#[test]
fn plain_screens_are_readable_without_color() {
    let env = Env::new();
    env.login();
    let empty = env.run(&["mcp"]);
    empty.expect(0);
    assert!(empty.stdout.contains("aster-bridge mcp connect"), "{}", empty.stdout);
    let connected = env.run(&["mcp", "connect", "claude"]);
    connected.expect(0);
    assert!(connected.stdout.contains("Claude"), "{}", connected.stdout);
    let shown = env.run(&["mcp", "show", "claude"]);
    shown.expect(0);
    assert!(shown.stdout.contains("Ask first"), "{}", shown.stdout);
    for run in [&empty, &connected, &shown] {
        assert!(!run.stdout.contains('\u{1b}'));
    }
}

struct Asking {
    env: Env,
    _serve: support::Serve,
    app: std::thread::JoinHandle<(bool, String)>,
}

fn asking_to_write_to_rosa(args: &[&str]) -> Asking {
    asking_to_send(args, hello())
}

fn asking_to_send(args: &[&str], message: Value) -> Asking {
    let env = Env::new();
    env.login();
    connect(&env, args);
    let mut serve = env.serve(&[]);
    serve.wait_event("ready", READY_TIMEOUT);
    let mut app = AiApp::start(&env, &claude_entry(&env).unwrap());
    let app = std::thread::spawn(move || app.call("send_mail", message));
    let waits = support::wait_until(READY_TIMEOUT, || overview(&env)["waiting"] == 1);
    assert!(waits, "the request never showed up");
    Asking { env, _serve: serve, app }
}

fn hello() -> Value {
    json!({"to": ["rosa@friends.test"], "subject": "Lunch", "body": "See you at noon."})
}

#[test]
fn a_person_approves_an_email_in_the_terminal() {
    let asking = asking_to_write_to_rosa(&["claude"]);
    let env = asking.env;

    for refused in [env.json(&["mcp", "approve"]), env.run(&["mcp", "approve"])] {
        refused.expect(2);
    }
    assert_eq!(env.json(&["mcp", "approve"]).error_code(), "terminal_required");
    let screen = env.run(&["mcp"]);
    screen.expect(0);
    assert!(screen.stdout.contains("mcp approve"), "{}", screen.stdout);
    assert!(env.mock.sent().is_empty());

    let unseen = env.at_terminal(&["mcp", "approve"], "y");
    unseen.expect(2);
    assert_eq!(unseen.error_code(), "terminal_required");
    assert!(env.mock.sent().is_empty());

    let approved = env.on_screen(&["mcp", "approve"], "y");
    approved.expect(0);
    for shown in ["rosa@friends.test", "Lunch", "See you at noon."] {
        assert!(approved.stdout.contains(shown), "{}", approved.stdout);
    }
    let (failed, text) = asking.app.join().unwrap();
    assert!(!failed, "{text}");
    assert_eq!(env.mock.sent().len(), 1);
    assert_eq!(env.mock.sent()[0]["to"], json!(["rosa@friends.test"]));
    assert_eq!(overview(&env)["waiting"], 0);

    let nothing = env.on_screen(&["mcp", "approve"], "y");
    nothing.expect(0);
    assert!(nothing.stdout.contains("Nothing is waiting"), "{}", nothing.stdout);
}

#[test]
fn a_message_is_shown_as_written_inside_a_container() {
    let body = "To check it, run: aster-bridge status";
    let message = json!({"to": ["rosa@friends.test"], "subject": "aster-bridge logs", "body": body});
    let asking = asking_to_send(&["claude"], message);
    let args = ["mcp", "approve"];
    let mut command = asking.env.command(&args);
    command.env("ASTER_BRIDGE_TEST_ANSWER", "n").env("ASTER_BRIDGE_IN_CONTAINER", "1");
    let screen = asking.env.finish(command, &args);
    screen.expect(0);
    for shown in [body, "aster-bridge logs", " left to answer"] {
        assert!(screen.stdout.contains(shown), "{}", screen.stdout);
    }
    assert!(asking.app.join().unwrap().0);
}

#[test]
fn the_notice_about_the_companies_behind_ai_apps_is_shown_once() {
    let notice = "goes to the company that makes it";
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    assert_eq!(overview(&env)["introduced"], false);
    for (app, expected) in [("claude", true), ("cursor", false)] {
        let run = env.run(&["mcp", "connect", app]);
        run.expect(0);
        assert_eq!(run.stdout.contains(notice), expected, "{}", run.stdout);
        assert_eq!(overview(&env)["introduced"], true);
    }
}

#[test]
fn declining_in_the_terminal_sends_nothing() {
    let asking = asking_to_write_to_rosa(&["claude"]);
    asking.env.on_screen(&["mcp", "approve"], "n").expect(0);
    let (failed, text) = asking.app.join().unwrap();
    assert!(failed && text.contains("said no"), "{text}");
    assert!(asking.env.mock.sent().is_empty());
}

#[test]
fn saying_no_shows_what_stays_the_same() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    env.json(&["mcp", "block", "news@shop.example"]).expect(0);
    env.json(&["mcp", "block", "folder", "Archive"]).expect(0);
    env.json(&["mcp", "block", "codes"]).expect(0);
    env.json(&["mcp", "stop"]).expect(0);
    let automatic = ["--mode", "automatic"];
    for (args, extra, shown) in [
        (["mcp", "access", "claude"].as_slice(), automatic.as_slice(), "Claude keeps the access it has now."),
        (&["mcp", "connect", "claude"], &automatic, "Claude keeps the access it has now."),
        (&["mcp", "connect", "cursor"], &automatic, "Cursor isn't connected."),
        (&["mcp", "unblock", "news@shop.example"], &[], "Mail from news@shop.example stays hidden."),
        (&["mcp", "unblock", "folder", "archive"], &[], "Mail in Archive stays hidden."),
        (&["mcp", "unblock", "codes"], &[], "Sign-in codes stay hidden."),
        (&["mcp", "start"], &[], "Your AI apps stay off."),
    ] {
        let run = env.on_screen(&[args, extra].concat(), "n");
        run.expect(0);
        assert!(run.stdout.contains(shown), "{args:?}: {}", run.stdout);
    }
}

#[test]
fn an_answer_says_what_the_app_does_next() {
    for (key, shown) in [("y", "Claude can go ahead"), ("a", "Claude can go ahead"), ("n", "Claude won't do this")] {
        let asking = asking_to_write_to_rosa(&["claude"]);
        let run = asking.env.on_screen(&["mcp", "approve"], key);
        run.expect(0);
        assert!(run.stdout.contains(shown), "{key}: {}", run.stdout);
        assert!(!run.stdout.contains("Nothing is waiting"), "{key}: {}", run.stdout);
        assert_eq!(asking.app.join().unwrap().0, key == "n");
    }
}

#[test]
fn a_key_that_means_nothing_leaves_the_request_waiting() {
    let asking = asking_to_write_to_rosa(&["claude"]);
    asking.env.on_screen(&["mcp", "approve"], "x").expect(0);
    assert_eq!(overview(&asking.env)["waiting"], 1);
    assert!(asking.env.mock.sent().is_empty());
    asking.env.json(&["mcp", "stop"]).expect(0);
    assert!(asking.app.join().unwrap().0);
}

#[test]
fn a_person_who_is_always_allowed_can_be_forgotten() {
    let asking = asking_to_write_to_rosa(&["claude"]);
    let env = asking.env;
    env.on_screen(&["mcp", "approve"], "a").expect(0);
    assert!(!asking.app.join().unwrap().0);
    assert_eq!(overview(&env)["apps"][0]["always_allowed"], json!(["rosa@friends.test"]));
    let screen = env.run(&["mcp", "show", "claude"]);
    screen.expect(0);
    assert!(screen.stdout.contains("rosa@friends.test"), "{}", screen.stdout);

    env.json(&["mcp", "forget", "claude", "rosa@friends.test"]).expect(0);
    assert_eq!(overview(&env)["apps"][0]["always_allowed"], json!([]));
    env.json(&["mcp", "forget", "claude", "rosa@friends.test"]).expect(1);
}

#[test]
fn an_app_goes_by_the_same_name_in_every_command() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude-code"]);
    env.json(&["mcp", "show", "claude-code"]).expect(0);
    let forgotten = env.json(&["mcp", "forget", "claude-code", "rosa@friends.test"]);
    forgotten.expect(1);
    assert!(forgotten.stdout.contains("rosa@friends.test"), "{}", forgotten.stdout);
}

#[test]
fn waiting_requests_end_when_the_plan_ends() {
    let asking = asking_to_write_to_rosa(&["claude"]);
    let mut serve = asking._serve;
    asking.env.mock.set_plan(Plan::Deny);
    serve.expect_exit(4, Some("bridge_access_required"));
    assert!(asking.app.join().unwrap().0);
    assert!(asking.env.mock.sent().is_empty());
}

#[test]
fn approving_without_a_running_bridge_explains_what_to_do() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let run = env.at_terminal(&["mcp", "approve"], "y");
    run.expect(3);
    assert_eq!(run.error_code(), "not_running");
}

#[test]
fn watching_lets_a_person_answer_right_there() {
    let asking = asking_to_write_to_rosa(&["claude"]);
    let mut watch = asking.env.command(&["mcp", "watch"]);
    watch.env("ASTER_BRIDGE_TEST_ANSWER", "y").stdout(Stdio::null()).stderr(Stdio::null());
    let mut watch = watch.spawn().unwrap();
    let sent = support::wait_until(READY_TIMEOUT, || !asking.env.mock.sent().is_empty());
    let _ = watch.kill();
    let _ = watch.wait();
    assert!(sent, "the answer never reached Bridge");
    assert!(!asking.app.join().unwrap().0);
}

#[test]
fn watching_without_a_keyboard_reports_the_request_once() {
    let asking = asking_to_write_to_rosa(&["claude"]);
    let mut watch = asking.env.command(&["--json", "mcp", "watch"]);
    let mut watch = watch.stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(4));
    let _ = watch.kill();
    let seen = String::from_utf8(watch.wait_with_output().unwrap().stdout).unwrap();
    let requests: Vec<Value> = seen
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|event: &Value| event["event"] == "request")
        .collect();
    assert_eq!(requests.len(), 1, "{seen}");
    assert_eq!(requests[0]["app"], CLAUDE);
    assert!(asking.env.mock.sent().is_empty());
    asking.env.json(&["mcp", "stop"]).expect(0);
    assert!(asking.app.join().unwrap().0);
}

#[cfg(unix)]
struct Window {
    screen: std::fs::File,
    keys: std::fs::File,
}

#[cfg(unix)]
impl Window {
    fn open() -> Self {
        use std::os::fd::FromRawFd;
        let (mut screen, mut keys) = (0, 0);
        let mut size = libc::winsize { ws_row: 50, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0 };
        let opened = unsafe {
            libc::openpty(&mut screen, &mut keys, std::ptr::null_mut(), std::ptr::null_mut(), &mut size)
        };
        assert_eq!(opened, 0);
        unsafe {
            Self { screen: std::fs::File::from_raw_fd(screen), keys: std::fs::File::from_raw_fd(keys) }
        }
    }

    fn run(&self, env: &Env, args: &[&str]) -> Child {
        self.run_in(env, args, "xterm-256color")
    }

    fn run_in(&self, env: &Env, args: &[&str], terminal: &str) -> Child {
        use std::os::unix::process::CommandExt;
        let side = || Stdio::from(self.keys.try_clone().unwrap());
        let mut command = env.command(args);
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                Ok(())
            });
        }
        let child = command
            .env_remove("NO_COLOR")
            .env_remove("CI")
            .env("TERM", terminal)
            .stdin(side())
            .stdout(side())
            .stderr(side())
            .spawn()
            .unwrap();
        let mut screen = self.screen.try_clone().unwrap();
        std::thread::spawn(move || std::io::copy(&mut screen, &mut std::io::sink()));
        child
    }

    fn press(&self, keys: &str) {
        (&self.screen).write_all(keys.as_bytes()).unwrap();
    }

    fn shows_what_is_typed(&self) -> bool {
        use std::os::fd::AsRawFd;
        let mut state = std::mem::MaybeUninit::<libc::termios>::uninit();
        let state = unsafe {
            assert_eq!(libc::tcgetattr(self.keys.as_raw_fd(), state.as_mut_ptr()), 0);
            state.assume_init()
        };
        state.c_lflag & (libc::ECHO | libc::ICANON) == libc::ECHO | libc::ICANON
    }
}

#[cfg(unix)]
#[test]
fn keys_pressed_before_a_question_do_not_answer_it() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    env.json(&["mcp", "stop"]).expect(0);
    let window = Window::open();
    window.press("y\n");
    let mut child = window.run(&env, &["mcp", "start"]);
    let answered = support::wait_until(std::time::Duration::from_secs(4), || child.try_wait().unwrap().is_some());
    assert!(!answered, "the question was answered by keys from before it");
    assert_eq!(overview(&env)["on"], false);
    window.press("y\n");
    assert!(child.wait().unwrap().success());
    assert_eq!(overview(&env)["on"], true);
}

#[cfg(unix)]
fn choose_an_app_after_early_keys(terminal: &str, keys: &str) {
    let env = Env::new();
    env.login();
    let window = Window::open();
    window.press(keys);
    let mut child = window.run_in(&env, &["mcp", "connect"], terminal);
    let answered = support::wait_until(std::time::Duration::from_secs(4), || child.try_wait().unwrap().is_some());
    assert!(!answered, "an app was chosen by keys from before the list");
    assert_eq!(overview(&env)["apps"], json!([]));
    window.press(keys);
    assert!(child.wait().unwrap().success());
    assert_eq!(overview(&env)["apps"].as_array().unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn keys_pressed_before_a_list_do_not_choose_an_app() {
    choose_an_app_after_early_keys("xterm-256color", "\n");
}

#[cfg(unix)]
#[test]
fn keys_pressed_before_a_numbered_list_do_not_choose_an_app() {
    choose_an_app_after_early_keys("dumb", "1\n");
}

fn saved_keys(env: &Env) -> usize {
    std::fs::read_dir(env.data.join("ai_apps")).map_or(0, |files| files.count())
}

fn say_the_cache_is_from_another_account(env: &Env) {
    let path = env.data.join("state.json");
    let mut state: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    state["cache_user_id"] = json!("8d4f2b1e-3c6a-4e5f-9a7b-1c2d3e4f5a6b");
    std::fs::write(&path, state.to_string()).unwrap();
}

#[test]
fn signing_out_deletes_the_keys_of_ai_apps_with_the_mail_cache() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    assert_eq!(saved_keys(&env), 1);
    env.json(&["logout", "--keep-cache"]).expect(0);
    assert_eq!(saved_keys(&env), 1);
    env.login();
    env.json(&["logout"]).expect(0);
    assert_eq!(saved_keys(&env), 0);
}

#[test]
fn signing_in_to_another_account_deletes_the_keys_of_ai_apps() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    env.json(&["logout", "--keep-cache"]).expect(0);
    say_the_cache_is_from_another_account(&env);
    env.login();
    assert_eq!(overview(&env)["apps"], json!([]));
    assert_eq!(saved_keys(&env), 0);
}

#[test]
fn a_bridge_does_not_start_with_the_data_of_another_account() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    say_the_cache_is_from_another_account(&env);
    let mut bridge = env.serve(&[]);
    bridge.wait_event("ready", READY_TIMEOUT);
    assert_eq!(overview(&env)["apps"], json!([]));
    assert_eq!(saved_keys(&env), 0);
}

#[cfg(unix)]
#[test]
fn a_command_that_is_ended_leaves_the_terminal_usable() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let mut bridge = env.serve(&[]);
    bridge.wait_event("ready", READY_TIMEOUT);
    for args in [&["mcp", "watch"][..], &["mcp", "access", "Claude"]] {
        for ending in [libc::SIGTERM, libc::SIGHUP] {
            let window = Window::open();
            let mut child = window.run(&env, args);
            assert!(support::wait_until(READY_TIMEOUT, || !window.shows_what_is_typed()), "{args:?}");
            unsafe { libc::kill(child.id() as libc::pid_t, ending) };
            let ended = support::wait_until(READY_TIMEOUT, || child.try_wait().unwrap().is_some());
            if !ended {
                let _ = child.kill();
                let _ = child.wait();
            }
            assert!(ended, "{args:?} kept running after signal {ending}");
            assert!(window.shows_what_is_typed(), "{args:?} after signal {ending}");
        }
    }
}

fn seed_other_bridge(env: &Env) -> Value {
    let entry = json!({
        "command": std::env::current_exe().unwrap(),
        "args": ["mcp", "serve", "--app", "7f3b1a52-98a4-4b0e-8f0d-93c1a0a8f0aa"],
    });
    std::fs::create_dir_all(claude_file(env).parent().unwrap()).unwrap();
    std::fs::write(claude_file(env), json!({ "mcpServers": { "aster-mail": entry } }).to_string()).unwrap();
    entry
}

#[test]
fn an_app_connected_to_another_bridge_moves_only_when_a_person_agrees() {
    let env = Env::new();
    env.login();
    let other = seed_other_bridge(&env);

    let refused = env.json(&["mcp", "connect", "claude"]);
    refused.expect(2);
    assert_eq!(refused.error_code(), "terminal_required");
    let kept = env.on_screen(&["mcp", "connect", "claude"], "n");
    kept.expect(0);
    assert!(kept.stdout.contains("Claude stays connected to the other Aster Bridge."), "{}", kept.stdout);
    assert_eq!(claude_entry(&env), Some(other));
    assert_eq!(overview(&env)["apps"], json!([]));

    env.at_terminal(&["mcp", "connect", "claude"], "y").expect(0);
    assert_eq!(overview(&env)["apps"][0]["set_up"], json!(true));
    connect(&env, &["claude"]);
}

#[test]
fn the_list_says_when_an_app_leads_to_another_bridge() {
    let env = Env::new();
    env.login();
    connect(&env, &["claude"]);
    let fine = env.run(&["mcp"]);
    assert!(!fine.stdout.contains("connected again"), "{}", fine.stdout);
    seed_other_bridge(&env);
    for text in [None, Some("{ damaged")] {
        if let Some(text) = text {
            std::fs::write(claude_file(&env), text).unwrap();
        }
        assert_eq!(overview(&env)["apps"][0]["set_up"], json!(false));
        let shown = env.run(&["mcp"]);
        shown.expect(0);
        assert!(shown.stdout.contains("Claude needs to be connected again."), "{}", shown.stdout);
        assert!(shown.stdout.contains("aster-bridge mcp connect claude"), "{}", shown.stdout);
    }
}
