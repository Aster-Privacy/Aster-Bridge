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
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::asking::Said;
use super::door::{self, tools, AskError, Door, Pass};
use super::gateway::Reply;
use super::reading_tests::{desk, Desk, LETTER};

const FILE: &str = "ai_apps.json";

fn pass(desk: &Desk) -> Pass<'_> {
    Pass {
        app_id: &desk.app_id,
        token: &desk.token,
    }
}

async fn call(dir: &std::path::Path, pass: &Pass<'_>, tool: &str, args: Value) -> Result<Reply, AskError> {
    match door::call(dir, pass, tool, args, false).await? {
        Said::Done(reply) => Ok(reply),
        other => panic!("{other:?}"),
    }
}

fn file(dir: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join(FILE)).unwrap()).unwrap()
}

async fn dial(dir: &std::path::Path) -> TcpStream {
    let port = file(dir)["port"].as_u64().unwrap() as u16;
    TcpStream::connect(("127.0.0.1", port)).await.unwrap()
}

#[tokio::test]
async fn a_connected_app_lists_tools_and_reads_mail() {
    let desk = desk();
    desk.put(LETTER);
    let dir = tempfile::tempdir().unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let listed = tools(dir.path(), &pass(&desk)).await.unwrap().unwrap();
    assert_eq!(listed, super::gateway::catalog());
    let reply = call(dir.path(), &pass(&desk), "search_mail", json!({"text": "lunch"}))
        .await
        .unwrap();
    assert!(!reply.failed);
    assert!(reply.text.contains("Lunch on Friday"));
}

#[tokio::test]
async fn a_wrong_token_reads_nothing() {
    let desk = desk();
    desk.put(LETTER);
    let dir = tempfile::tempdir().unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let wrong = Pass {
        app_id: &desk.app_id,
        token: "aster_mcp_wrong",
    };
    let reply = call(dir.path(), &wrong, "search_mail", json!({})).await.unwrap();
    assert!(reply.failed && !reply.text.contains("Lunch"));
    assert!(tools(dir.path(), &wrong).await.unwrap().is_err());
}

#[tokio::test]
async fn closing_the_door_leaves_nothing_behind() {
    let desk = desk();
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(tools(dir.path(), &pass(&desk)).await, Err(AskError::NotRunning));
    let door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    drop(door);
    assert!(!dir.path().join(FILE).exists());
    assert_eq!(tools(dir.path(), &pass(&desk)).await, Err(AskError::NotRunning));
}

#[tokio::test]
async fn an_older_door_does_not_remove_a_newer_one() {
    let desk = desk();
    let dir = tempfile::tempdir().unwrap();
    let older = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let _newer = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    drop(older);
    assert!(tools(dir.path(), &pass(&desk)).await.unwrap().is_ok());
}

#[tokio::test]
async fn a_program_posing_as_bridge_never_receives_the_token() {
    let desk = desk();
    let dir = tempfile::tempdir().unwrap();
    let door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut left_behind = file(dir.path());
    drop(door);
    let impostor = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    left_behind["port"] = json!(impostor.local_addr().unwrap().port());
    std::fs::write(dir.path().join(FILE), left_behind.to_string()).unwrap();
    let heard = tokio::spawn(async move {
        let (stream, _) = impostor.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut first = String::new();
        stream.read_line(&mut first).await.unwrap();
        let guess = json!({"proof": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"});
        stream
            .get_mut()
            .write_all(format!("{guess}\n").as_bytes())
            .await
            .unwrap();
        let mut rest = String::new();
        let _ = stream.read_to_string(&mut rest).await;
        first + &rest
    });
    let result = call(dir.path(), &pass(&desk), "search_mail", json!({})).await;
    assert_eq!(result, Err(AskError::NotRunning));
    let heard = heard.await.unwrap();
    assert!(!heard.contains(&desk.token) && !heard.contains(&desk.app_id));
}

#[tokio::test]
async fn garbage_gets_no_mail_and_does_no_harm() {
    let desk = desk();
    desk.put(LETTER);
    let dir = tempfile::tempdir().unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let huge = vec![b'x'; 3 * 1024 * 1024];
    let garbage: [&[u8]; 6] = [
        b"\n",
        b"{}\n",
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"\xff\xfe\x00\n",
        b"{\"nonce\":\"!!\"}\n",
        &huge,
    ];
    for bytes in garbage {
        let mut stream = dial(dir.path()).await;
        let _ = stream.write_all(bytes).await;
        let mut answer = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer));
        assert!(read.await.is_ok(), "the connection stayed open");
        assert!(answer.is_empty(), "{}", String::from_utf8_lossy(&answer));
    }
    assert!(tools(dir.path(), &pass(&desk)).await.unwrap().is_ok());
}

#[tokio::test]
async fn an_unknown_request_gets_a_clear_answer() {
    let desk = desk();
    let dir = tempfile::tempdir().unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut stream = BufReader::new(dial(dir.path()).await);
    let nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let hello = json!({"nonce": nonce}).to_string() + "\n";
    stream.get_mut().write_all(hello.as_bytes()).await.unwrap();
    let mut proof = String::new();
    stream.read_line(&mut proof).await.unwrap();
    let ask = json!({"app_id": desk.app_id, "token": desk.token, "op": "future"}).to_string() + "\n";
    stream.get_mut().write_all(ask.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_line(&mut answer).await.unwrap();
    assert!(answer.contains("Restart this AI app"), "{answer}");
}

#[tokio::test]
async fn idle_connections_do_not_block_an_app() {
    let desk = desk();
    let dir = tempfile::tempdir().unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mut idle = Vec::new();
    for _ in 0..20 {
        idle.push(dial(dir.path()).await);
    }
    assert!(tools(dir.path(), &pass(&desk)).await.unwrap().is_ok());
}

#[tokio::test]
async fn programs_that_connect_and_say_nothing_do_not_hold_up_an_app() {
    let hello = json!({"nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}).to_string() + "\n";
    for opening in ["", hello.as_str()] {
        let desk = desk();
        let dir = tempfile::tempdir().unwrap();
        let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
        let mut silent = Vec::new();
        for _ in 0..80 {
            let mut stream = dial(dir.path()).await;
            let _ = stream.write_all(opening.as_bytes()).await;
            silent.push(stream);
        }
        let listed = timeout(Duration::from_secs(3), tools(dir.path(), &pass(&desk))).await;
        assert!(matches!(listed, Ok(Ok(Ok(_)))), "{opening:?}: {}", listed.is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn an_app_that_never_reads_its_answer_gives_up_its_place() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _silent = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let answer = "x".repeat(32 << 20);

    let mut stream = BufReader::new(stream);

    let until_it_gives_up = async { while door::send(&mut stream, &answer).await.is_some() {} };

    assert_eq!(timeout(Duration::from_secs(90), until_it_gives_up).await, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_calls_at_once_all_get_answers() {
    let desk = desk();
    desk.put(LETTER);
    let dir = tempfile::tempdir().unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let calls = (0..48).map(|_| async {
        call(dir.path(), &pass(&desk), "search_mail", json!({}))
            .await
            .unwrap()
    });
    let replies = futures_util::future::join_all(calls).await;
    assert!(replies.iter().all(|reply| reply.text.contains("Lunch on Friday")));
}

#[cfg(unix)]
#[tokio::test]
async fn only_the_owner_can_find_the_door() {
    use std::os::unix::fs::PermissionsExt;
    let desk = desk();
    let dir = tempfile::tempdir().unwrap();
    let _door = Door::open(dir.path(), desk.gateway.clone()).await.unwrap();
    let mode = dir.path().join(FILE).metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
