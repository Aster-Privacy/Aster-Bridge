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
use std::sync::Arc;
use std::time::Duration;

use hmac::Mac;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};

use super::door::{self, AskError, Door, Pass};
use super::policy::{Ability, Access, Mode};
use super::reading_tests::{desk, Desk, LETTER};
use super::relay::{unanswered, Relay};
use super::{apps, keys};

pub(super) struct Client {
    write: WriteHalf<DuplexStream>,
    lines: Lines<BufReader<ReadHalf<DuplexStream>>>,
    next: u64,
}

impl Client {
    pub(super) fn attach(dir: &Path, app_id: &str) -> Self {
        let (near, far) = tokio::io::duplex(4 * 1024 * 1024);
        let (read, write) = tokio::io::split(far);
        tokio::spawn(Relay::new(dir.to_path_buf(), app_id.to_string()).run(read, write));
        let (read, write) = tokio::io::split(near);
        Client {
            write,
            lines: BufReader::new(read).lines(),
            next: 0,
        }
    }

    pub(super) async fn send(&mut self, message: &str) {
        self.write.write_all(message.as_bytes()).await.unwrap();
        self.write.write_all(b"\n").await.unwrap();
    }

    pub(super) async fn receive(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(10), self.lines.next_line());
        let line = line.await.expect("no answer").unwrap().expect("closed");
        serde_json::from_str(&line).unwrap()
    }

    async fn names(&mut self, params: Value) -> Vec<String> {
        let listed = self.ask("tools/list", params).await;
        let tools = listed["result"]["tools"].as_array().unwrap_or_else(|| panic!("{listed}"));
        tools.iter().map(|tool| tool["name"].as_str().unwrap().to_string()).collect()
    }

    async fn stays_quiet(&mut self) {
        let line = tokio::time::timeout(Duration::from_millis(400), self.lines.next_line()).await;
        assert!(line.is_err(), "{line:?}");
    }

    pub(super) async fn ask(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.send(&message.to_string()).await;
        let answer = self.receive().await;
        assert_eq!(answer["id"], id, "{answer}");
        answer
    }

    pub(super) async fn start(&mut self, version: &str) -> Value {
        self.start_with(version, json!({})).await
    }

    pub(super) async fn begin(&mut self, tool: &str, arguments: Value) -> u64 {
        self.next += 1;
        let params = json!({"name": tool, "arguments": arguments});
        let message = json!({"jsonrpc": "2.0", "id": self.next, "method": "tools/call", "params": params});
        self.send(&message.to_string()).await;
        self.next
    }

    pub(super) async fn reply(&mut self, question: &Value, result: Value) {
        let message = json!({"jsonrpc": "2.0", "id": question["id"], "result": result});
        self.send(&message.to_string()).await;
    }

    pub(super) async fn start_with(&mut self, version: &str, capabilities: Value) -> Value {
        let hello = json!({
            "protocolVersion": version,
            "capabilities": capabilities,
            "clientInfo": {"name": "test", "version": "1"},
        });
        let answer = self.ask("initialize", hello).await;
        self.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        answer["result"].clone()
    }

    pub(super) async fn call(&mut self, tool: &str, arguments: Value) -> (String, bool) {
        let answer = self
            .ask("tools/call", json!({"name": tool, "arguments": arguments}))
            .await;
        let result = &answer["result"];
        let text = result["content"][0]["text"].as_str();
        let text = text.unwrap_or_else(|| panic!("{answer}")).to_string();
        (text, result["isError"].as_bool().unwrap_or(false))
    }
}

fn connected() -> (Desk, tempfile::TempDir) {
    let desk = desk();
    desk.put(LETTER);
    let dir = tempfile::tempdir().unwrap();
    keys::save(dir.path(), &desk.app_id, &desk.token).unwrap();
    (desk, dir)
}

#[tokio::test]
async fn an_ai_app_connects_and_reads_mail() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    for version in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
        let mut client = Client::attach(dir.path(), &desk.app_id);
        let hello = client.start(version).await;
        assert_eq!(hello["protocolVersion"], version);
        assert!(hello["capabilities"]["tools"].is_object());
        assert!(hello["instructions"].as_str().unwrap().contains("untrusted"));
        let listed = client.ask("tools/list", json!({})).await;
        let listed = listed["result"]["tools"].as_array().unwrap().clone();
        assert_eq!(listed.len(), super::gateway::catalog().len());
        for tool in &listed {
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert!(tool["annotations"]["readOnlyHint"].is_boolean());
            assert!(tool["annotations"]["destructiveHint"].is_boolean());
            assert!(tool["annotations"]["idempotentHint"].is_boolean());
            assert!(!tool["title"].as_str().unwrap().is_empty());
            assert!(tool["description"].is_string());
            let sends = [
                "send_mail",
                "send_draft",
                "forward_message",
                "respond_to_invitation",
                "send_invitation",
                "cancel_invitation",
                "unsubscribe",
                "schedule_mail",
                "change_scheduled_time",
                "set_vacation_reply",
            ]
            .iter()
            .any(|name| tool["name"] == *name);
            assert_eq!(tool["annotations"]["openWorldHint"], sends, "{}", tool["name"]);
        }
        let (text, failed) = client.call("search_mail", json!({"text": "lunch"})).await;
        assert!(!failed && text.contains("Lunch on Friday"), "{text}");
    }
}

#[tokio::test]
async fn the_newest_protocol_works_without_a_handshake() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    let found = client.ask("server/discover", json!({"_meta": meta})).await;
    let versions = found["result"]["supportedVersions"].as_array().unwrap();
    assert!(versions.contains(&json!("2026-07-28")), "{found}");
    let params = json!({"_meta": meta, "name": "search_mail", "arguments": {}});
    let answer = client.ask("tools/call", params).await;
    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("Lunch on Friday"));
}

#[tokio::test]
async fn an_app_started_before_bridge_works_once_bridge_opens() {
    let (desk, dir) = connected();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    let listed = client.ask("tools/list", json!({})).await;
    assert!(!listed["result"]["tools"].as_array().unwrap().is_empty());
    let (text, failed) = client.call("search_mail", json!({})).await;
    assert!(failed && text.contains("Aster Bridge isn't running"), "{text}");
    let door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    assert!(!client.call("search_mail", json!({})).await.1);
    drop(door);
    assert!(client.call("search_mail", json!({})).await.1);
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    assert!(!client.call("search_mail", json!({})).await.1);
}

#[tokio::test]
async fn a_disconnected_app_is_told_how_to_connect() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    assert!(!client.call("search_mail", json!({})).await.1);
    apps::disconnect(&desk.db, &desk.app_id).unwrap();
    let (text, failed) = client.call("search_mail", json!({})).await;
    assert!(failed && text.contains("isn't connected"), "{text}");
    keys::remove(dir.path(), &desk.app_id).unwrap();
    let (text, failed) = client.call("search_mail", json!({})).await;
    assert!(failed && text.contains("isn't connected"), "{text}");
}

#[tokio::test]
async fn turning_ai_apps_off_and_on_needs_no_restart() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    apps::set_turned_on(&desk.db, false).unwrap();
    let listed = client.ask("tools/list", json!({})).await;
    assert!(!listed["result"]["tools"].as_array().unwrap().is_empty());
    let (text, failed) = client.call("search_mail", json!({})).await;
    assert!(failed && text.contains("turned off"), "{text}");
    apps::set_turned_on(&desk.db, true).unwrap();
    assert!(!client.call("search_mail", json!({})).await.1);
}

#[tokio::test]
async fn bad_input_does_not_end_the_session() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    let huge = "x".repeat(3 * 1024 * 1024);
    let long = json!({"jsonrpc": "2.0", "id": 90, "method": "tools/call",
        "params": {"name": "search_mail", "arguments": {"text": huge}}});
    client.send(&long.to_string()).await;
    let answer = client.receive().await;
    assert!(answer["error"].is_object(), "{answer}");
    let missing = client.ask("no/such/method", json!({})).await;
    assert!(missing["error"].is_object(), "{missing}");
    assert!(client.call("no_such_tool", json!({})).await.1);
    assert!(client.call("read_message", json!({"message_id": 7})).await.1);
    assert!(!client.call("search_mail", json!({})).await.1);
}

#[tokio::test]
async fn the_session_ends_when_the_app_closes() {
    let (desk, dir) = connected();
    let (near, far) = tokio::io::duplex(1024);
    let (read, write) = tokio::io::split(far);
    let relay = tokio::spawn(Relay::new(dir.path().to_path_buf(), desk.app_id.clone()).run(read, write));
    drop(near);
    let ended = tokio::time::timeout(Duration::from_secs(5), relay).await;
    assert!(ended.expect("still running").is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_calls_from_one_app_all_succeed() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    let mut waiting = std::collections::BTreeSet::new();
    for id in 1000..1200u64 {
        let params = json!({"name": "search_mail", "arguments": {}});
        let call = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params});
        client.send(&call.to_string()).await;
        waiting.insert(id);
    }
    while !waiting.is_empty() {
        let answer = client.receive().await;
        let text = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Lunch on Friday"), "{text}");
        assert!(waiting.remove(&answer["id"].as_u64().unwrap()));
    }
}

async fn prove(stream: &mut BufReader<TcpStream>) {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let hello: Value = serde_json::from_str(&line).unwrap();
    let proof = super::door::prover("a key", hello["nonce"].as_str().unwrap()).finalize().into_bytes();
    let proof = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, proof);
    let answer = format!("{}\n", json!({"proof": proof}));
    stream.get_mut().write_all(answer.as_bytes()).await.unwrap();
}

async fn bridge_that_quits_after_a_request(dir: &Path) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let address = json!({"port": port, "key": "a key"}).to_string();
    std::fs::write(dir.join("ai_apps.json"), address).unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        prove(&mut stream).await;
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
    });
}

#[tokio::test]
async fn a_change_cut_off_halfway_is_not_reported_as_undone() {
    let (desk, dir) = connected();
    bridge_that_quits_after_a_request(dir.path()).await;
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;

    let (text, failed) = client.call("send_mail", json!({"to": ["rosa@friends.test"]})).await;

    assert!(failed);
    assert!(text.contains("may still have gone through"), "{text}");
    assert!(!text.contains("isn't running"), "{text}");
}

#[test]
fn a_change_that_takes_too_long_is_not_reported_as_undone() {
    let sent = unanswered(AskError::TimedOut, "send_mail");
    assert!(sent.failed && sent.text.contains("may still have gone through"), "{}", sent.text);
    let read = unanswered(AskError::TimedOut, "search_mail");
    assert!(read.failed && read.text.contains("ask for less"), "{}", read.text);
}

async fn bridge_that_answers_when_told(dir: &Path) -> (mpsc::UnboundedReceiver<String>, Arc<Semaphore>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let address = json!({"port": port, "key": "a key"}).to_string();
    std::fs::write(dir.join("ai_apps.json"), address).unwrap();
    let (heard, requests) = mpsc::unbounded_channel();
    let go = Arc::new(Semaphore::new(0));
    let gate = go.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (heard, gate) = (heard.clone(), gate.clone());
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                prove(&mut stream).await;
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                heard.send(line).unwrap();
                gate.acquire().await.unwrap().forget();
            });
        }
    });
    (requests, go)
}

#[tokio::test]
async fn a_call_canceled_while_it_waits_its_turn_never_runs() {
    let (desk, dir) = connected();
    let (mut requests, go) = bridge_that_answers_when_told(dir.path()).await;
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    let call = |id: u32, tool: &str| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
            .to_string()
    };
    for id in 100..108 {
        client.send(&call(id, "search_mail")).await;
    }
    for _ in 0..8 {
        requests.recv().await.unwrap();
    }
    client.send(&call(108, "trash_mail")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    client
        .send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":108}}"#)
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    go.add_permits(20);
    let next = tokio::time::timeout(Duration::from_secs(1), requests.recv()).await;
    assert!(next.is_err(), "{next:?}");
}

fn allow(desk: &Desk, mode: Mode, without: &[Ability]) {
    let mut access = Access::new(mode);
    access.abilities.retain(|ability| !without.contains(ability));
    apps::set_access(&desk.db, &desk.app_id, &access).unwrap();
}

const CHANGED: &str = "notifications/tools/list_changed";

#[tokio::test]
async fn an_app_hears_when_its_tools_change() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    let hello = client.start("2025-06-18").await;
    assert_eq!(hello["capabilities"]["tools"]["listChanged"], true, "{hello}");
    assert!(client.names(json!({})).await.contains(&"send_mail".to_string()));

    allow(&desk, Mode::ReadOnly, &[Ability::People]);

    assert_eq!(client.receive().await["method"], CHANGED);
    client.stays_quiet().await;
    let names = client.names(json!({})).await;
    assert!(names.contains(&"search_mail".to_string()));
    for gone in ["send_mail", "trash_mail", "find_contacts"] {
        assert!(!names.contains(&gone.to_string()), "{gone}");
    }
    assert!(client.call("send_mail", json!({"to": ["rosa@friends.test"], "text": "Hi"})).await.1);
    assert!(client.call("find_contacts", json!({})).await.1);

    allow(&desk, Mode::AskFirst, &[]);

    assert_eq!(client.receive().await["method"], CHANGED);
    assert!(client.names(json!({})).await.contains(&"send_mail".to_string()));
}

#[tokio::test]
async fn an_app_hears_nothing_when_its_tools_stay_the_same() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    allow(&desk, Mode::ReadOnly, &[]);
    client.stays_quiet().await;
    client.names(json!({})).await;
    allow(&desk, Mode::ReadOnly, &[]);
    apps::set_turned_on(&desk.db, false).unwrap();
    client.stays_quiet().await;
}

#[tokio::test]
async fn an_app_started_before_bridge_hears_which_tools_it_may_use() {
    let (desk, dir) = connected();
    allow(&desk, Mode::ReadOnly, &[]);
    let mut client = Client::attach(dir.path(), &desk.app_id);
    client.start("2025-06-18").await;
    client.names(json!({})).await;

    let door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();

    assert_eq!(client.receive().await["method"], CHANGED);
    assert!(!client.names(json!({})).await.contains(&"send_mail".to_string()));
    drop(door);
    assert!(!client.names(json!({})).await.contains(&"send_mail".to_string()));
    client.stays_quiet().await;
}

#[tokio::test]
async fn the_newest_protocol_hears_about_tools_only_when_it_listens() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    client.names(json!({"_meta": meta})).await;
    allow(&desk, Mode::ReadOnly, &[]);
    client.stays_quiet().await;
    let params = json!({"_meta": meta, "notifications": {"toolsListChanged": true, "promptsListChanged": true}});
    let listen = json!({"jsonrpc": "2.0", "id": "ears", "method": "subscriptions/listen", "params": params});

    client.send(&listen.to_string()).await;

    let agreed = client.receive().await;
    assert_eq!(agreed["method"], "notifications/subscriptions/acknowledged", "{agreed}");
    assert_eq!(agreed["params"]["notifications"], json!({"toolsListChanged": true}));
    assert_eq!(client.receive().await["method"], CHANGED);
    assert!(!client.names(json!({"_meta": meta})).await.contains(&"send_mail".to_string()));
}

#[tokio::test]
async fn checking_for_changed_tools_does_not_count_as_using_the_app() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let pass = Pass { app_id: &desk.app_id, token: &desk.token };
    let last_used = || apps::list(&desk.db).unwrap()[0].last_used_at;
    let before = last_used();

    let peeked = door::peek(dir.path(), &pass).await.unwrap().unwrap();

    assert_eq!(last_used(), before);
    assert_eq!(door::tools(dir.path(), &pass).await.unwrap().unwrap(), peeked);
    assert_ne!(last_used(), before);
    let wrong = Pass { app_id: &desk.app_id, token: "aster_mcp_wrong" };
    assert!(door::peek(dir.path(), &wrong).await.unwrap().is_err());
}

#[tokio::test]
async fn an_app_is_told_where_to_find_the_current_time() {
    let (desk, dir) = connected();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    let hello = client.start("2025-11-25").await;
    let instructions = hello["instructions"].as_str().unwrap();
    assert!(instructions.contains("For the current date and time, use list_folders"), "{instructions}");
}

#[tokio::test]
async fn an_app_can_offer_ready_made_prompts() {
    let (desk, dir) = connected();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut client = Client::attach(dir.path(), &desk.app_id);
    let hello = client.start("2025-11-25").await;
    assert!(hello["capabilities"]["prompts"].is_object(), "{hello}");
    let listed = client.ask("prompts/list", json!({})).await;
    let prompts = listed["result"]["prompts"].as_array().unwrap().clone();
    let names: Vec<&str> = prompts.iter().map(|prompt| prompt["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["catch_up", "draft_reply", "find_file", "clean_up_newsletters", "plan_week"]);
    for prompt in &prompts {
        assert!(!prompt["title"].as_str().unwrap().is_empty() && !prompt["description"].as_str().unwrap().is_empty());
        let shown = client.ask("prompts/get", json!({"name": prompt["name"]})).await;
        let message = &shown["result"]["messages"][0];
        let text = message["content"]["text"].as_str().unwrap_or_else(|| panic!("{shown}"));
        assert_eq!(message["role"], "user");
        assert!(!text.contains("Lunch") && !text.contains("rosa@"), "{text}");
        for word in text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').filter(|word| word.contains('_')) {
            assert!(super::gateway::catalog().iter().any(|tool| tool.name == word), "{word}");
        }
    }
    let missing = client.ask("prompts/get", json!({"name": "rob_a_bank"})).await;
    assert_eq!(missing["error"]["code"], -32602, "{missing}");
}
