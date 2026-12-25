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
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::asking::{Answered, Asked, Said, Taken};
use super::gateway::{Gateway, Reply, Tool};
use crate::auth::device_identity::write_private_file;
use crate::runtime::LOOPBACK_HOST;

const FILE: &str = "ai_apps.json";
const PROOF_LABEL: &[u8] = b"aster bridge ai apps v1:";
const MAX_CONNECTIONS: usize = 64;
const MAX_WAITING: usize = 64;
const MAX_GREETING: u64 = 1024;
const MAX_REQUEST: u64 = 2 * 1024 * 1024;
const MAX_ANSWER: u64 = 32 * 1024 * 1024;
const GREETING_TIME: Duration = Duration::from_secs(5);
const REQUEST_TIME: Duration = Duration::from_secs(10);
const ANSWER_TIME: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskError {
    NotRunning,
    CutOff,
    TimedOut,
}

pub struct Pass<'a> {
    pub app_id: &'a str,
    pub token: &'a str,
}

#[derive(Serialize, Deserialize)]
struct Address {
    port: u16,
    key: Zeroizing<String>,
}

#[derive(Serialize, Deserialize)]
struct Hello {
    nonce: String,
}

#[derive(Serialize, Deserialize)]
struct Proof {
    proof: String,
}

#[derive(Serialize, Deserialize)]
struct Request {
    app_id: String,
    token: Zeroizing<String>,
    #[serde(flatten)]
    ask: Ask,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Ask {
    Tools,
    Peek,
    Call {
        tool: String,
        arguments: Value,
        #[serde(default)]
        in_app: bool,
    },
    Follow { id: String, seconds: u64 },
    Respond(Answered),
    HandBack { id: String, code: String },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Tools(Vec<Tool>),
    Reply(Reply),
    Waiting(Reply),
    Asks(Asked),
    Taken(Taken),
}

impl From<Said> for Answer {
    fn from(said: Said) -> Self {
        match said {
            Said::Done(reply) => Answer::Reply(reply),
            Said::Waiting(reply) => Answer::Waiting(reply),
            Said::Asks(asked) => Answer::Asks(asked),
        }
    }
}

pub struct Door {
    path: PathBuf,
    key: Arc<Zeroizing<String>>,
    accepting: JoinHandle<()>,
}

impl Door {
    pub async fn open(data_dir: &Path, gateway: Arc<Gateway>) -> std::io::Result<Door> {
        let listener = TcpListener::bind((LOOPBACK_HOST, 0)).await?;
        let address = Address {
            port: listener.local_addr()?.port(),
            key: Zeroizing::new(random_text()),
        };
        let path = data_dir.join(FILE);
        let contents = Zeroizing::new(serde_json::to_vec(&address)?);
        write_private_file(&path, &contents).map_err(std::io::Error::other)?;
        let key = Arc::new(address.key);
        Ok(Door {
            path,
            key: key.clone(),
            accepting: tokio::spawn(accept(listener, key, gateway)),
        })
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        self.accepting.abort();
        if read_address(&self.path).is_some_and(|address| address.key == *self.key) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub async fn tools(
    data_dir: &Path,
    pass: &Pass<'_>,
) -> Result<Result<Vec<Tool>, Reply>, AskError> {
    listed(ask(data_dir, pass, Ask::Tools).await?)
}

pub async fn peek(data_dir: &Path, pass: &Pass<'_>) -> Result<Result<Vec<Tool>, Reply>, AskError> {
    listed(ask(data_dir, pass, Ask::Peek).await?)
}

pub async fn call(
    data_dir: &Path,
    pass: &Pass<'_>,
    tool: &str,
    arguments: Value,
    in_app: bool,
) -> Result<Said, AskError> {
    let tool = tool.to_string();
    let call = Ask::Call {
        tool,
        arguments,
        in_app,
    };
    said(ask(data_dir, pass, call).await?)
}

pub async fn follow(data_dir: &Path, pass: &Pass<'_>, id: &str, wait: Duration) -> Result<Said, AskError> {
    let id = id.to_string();
    let seconds = wait.as_secs();
    said(ask(data_dir, pass, Ask::Follow { id, seconds }).await?)
}

pub async fn respond_to(
    data_dir: &Path,
    pass: &Pass<'_>,
    answer: Answered,
) -> Result<Result<Taken, Reply>, AskError> {
    taken(ask(data_dir, pass, Ask::Respond(answer)).await?)
}

pub async fn hand_back(
    data_dir: &Path,
    pass: &Pass<'_>,
    asked: &Asked,
) -> Result<Result<Taken, Reply>, AskError> {
    let (id, code) = (asked.id.clone(), asked.code.clone());
    taken(ask(data_dir, pass, Ask::HandBack { id, code }).await?)
}

fn listed(answer: Answer) -> Result<Result<Vec<Tool>, Reply>, AskError> {
    match answer {
        Answer::Tools(tools) => Ok(Ok(tools)),
        Answer::Reply(reply) => Ok(Err(reply)),
        _ => Err(AskError::CutOff),
    }
}

fn said(answer: Answer) -> Result<Said, AskError> {
    match answer {
        Answer::Reply(reply) => Ok(Said::Done(reply)),
        Answer::Waiting(reply) => Ok(Said::Waiting(reply)),
        Answer::Asks(asked) => Ok(Said::Asks(asked)),
        Answer::Tools(_) | Answer::Taken(_) => Err(AskError::CutOff),
    }
}

fn taken(answer: Answer) -> Result<Result<Taken, Reply>, AskError> {
    match answer {
        Answer::Taken(taken) => Ok(Ok(taken)),
        Answer::Reply(reply) => Ok(Err(reply)),
        _ => Err(AskError::CutOff),
    }
}

async fn ask(data_dir: &Path, pass: &Pass<'_>, ask: Ask) -> Result<Answer, AskError> {
    let address = read_address(&data_dir.join(FILE)).ok_or(AskError::NotRunning)?;
    let mut stream = timeout(GREETING_TIME, greet(&address))
        .await
        .ok()
        .flatten()
        .ok_or(AskError::NotRunning)?;
    let request = Request {
        app_id: pass.app_id.to_string(),
        token: Zeroizing::new(pass.token.to_string()),
        ask,
    };
    let exchange = async {
        send(&mut stream, &request).await?;
        receive(&mut stream, MAX_ANSWER).await
    };
    timeout(ANSWER_TIME, exchange)
        .await
        .map_err(|_| AskError::TimedOut)?
        .ok_or(AskError::CutOff)
}

async fn greet(address: &Address) -> Option<BufReader<TcpStream>> {
    let stream = TcpStream::connect((LOOPBACK_HOST, address.port)).await;
    let mut stream = BufReader::new(stream.ok()?);
    let nonce = random_text();
    let expected = prover(&address.key, &nonce);
    send(&mut stream, &Hello { nonce }).await?;
    let Proof { proof } = receive(&mut stream, MAX_GREETING).await?;
    let proof = URL_SAFE_NO_PAD.decode(proof).ok()?;
    expected.verify_slice(&proof).ok()?;
    Some(stream)
}

async fn accept(listener: TcpListener, key: Arc<Zeroizing<String>>, gateway: Arc<Gateway>) {
    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut waiting = VecDeque::<oneshot::Sender<()>>::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        waiting.retain(|connection| !connection.is_closed());
        if waiting.len() >= MAX_WAITING {
            waiting.pop_front();
        }
        let (stays, dropped) = oneshot::channel();
        waiting.push_back(stays);
        let (key, gateway, places) = (key.clone(), gateway.clone(), places.clone());
        tokio::spawn(async move {
            let mut stream = BufReader::new(stream);
            let ready = async {
                let request = hear(&mut stream, &key).await?;
                Some((request, places.acquire_owned().await.ok()?))
            };
            let (request, _place) = tokio::select! {
                ready = ready => ready?,
                _ = dropped => return None,
            };
            serve(stream, request, &gateway).await
        });
    }
}

async fn hear(stream: &mut BufReader<TcpStream>, key: &str) -> Option<Value> {
    let Hello { nonce } = timeout(GREETING_TIME, receive(stream, MAX_GREETING))
        .await
        .ok()??;
    if URL_SAFE_NO_PAD.decode(&nonce).ok()?.len() != 32 {
        return None;
    }
    let proof = prover(key, &nonce).finalize().into_bytes();
    let proof = URL_SAFE_NO_PAD.encode(proof);
    send(stream, &Proof { proof }).await?;
    timeout(REQUEST_TIME, receive(stream, MAX_REQUEST)).await.ok()?
}

async fn serve(mut stream: BufReader<TcpStream>, request: Value, gateway: &Arc<Gateway>) -> Option<()> {
    let answer = match serde_json::from_value(request) {
        Ok(request) => respond(gateway, request).await,
        Err(_) => Answer::Reply(Reply::failure(
            "Aster Bridge was updated. Restart this AI app, and then try again.",
        )),
    };
    send(&mut stream, &answer).await?;
    stream.get_mut().shutdown().await.ok()
}

async fn respond(gateway: &Arc<Gateway>, request: Request) -> Answer {
    let Request { app_id, token, ask } = request;
    let now = chrono::Utc::now().timestamp();
    match ask {
        Ask::Tools => match gateway.tools(&app_id, &token, now).await {
            Ok(tools) => Answer::Tools(tools),
            Err(reply) => Answer::Reply(reply),
        },
        Ask::Peek => match gateway.peek(&app_id, &token).await {
            Ok(tools) => Answer::Tools(tools),
            Err(reply) => Answer::Reply(reply),
        },
        Ask::Call {
            tool,
            arguments,
            in_app,
        } => gateway.talk(&app_id, &token, &tool, arguments, in_app, now).await.into(),
        Ask::Follow { id, seconds } => {
            let wait = Duration::from_secs(seconds);
            gateway.follow(&app_id, &token, &id, wait, now).await.into()
        }
        Ask::Respond(answer) => match gateway.answer_in_app(&app_id, &token, answer, now).await {
            Ok(taken) => Answer::Taken(taken),
            Err(reply) => Answer::Reply(reply),
        },
        Ask::HandBack { id, code } => match gateway.hand_back(&app_id, &token, &id, &code, now).await {
            Ok(taken) => Answer::Taken(taken),
            Err(reply) => Answer::Reply(reply),
        },
    }
}

pub(super) async fn send(stream: &mut BufReader<TcpStream>, message: &impl Serialize) -> Option<()> {
    let mut line = Zeroizing::new(serde_json::to_vec(message).ok()?);
    line.push(b'\n');
    timeout(ANSWER_TIME, stream.get_mut().write_all(&line)).await.ok()?.ok()
}

async fn receive<T: DeserializeOwned>(stream: &mut BufReader<TcpStream>, limit: u64) -> Option<T> {
    let mut line = Zeroizing::new(Vec::new());
    stream
        .take(limit)
        .read_until(b'\n', &mut line)
        .await
        .ok()?;
    if line.last() != Some(&b'\n') {
        return None;
    }
    serde_json::from_slice(&line).ok()
}

fn read_address(path: &Path) -> Option<Address> {
    let contents = Zeroizing::new(std::fs::read(path).ok()?);
    serde_json::from_slice(&contents).ok()
}

pub(super) fn prover(key: &str, nonce: &str) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("any key length is accepted");
    mac.update(PROOF_LABEL);
    mac.update(nonce.as_bytes());
    mac
}

fn random_text() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    URL_SAFE_NO_PAD.encode(bytes.as_slice())
}
