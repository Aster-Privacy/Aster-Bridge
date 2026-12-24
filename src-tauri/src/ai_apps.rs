//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the AGPLv3 as published by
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

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aster_bridge_core::db::Database;
use aster_bridge_core::mcp::door::Door;
use aster_bridge_core::mcp::entries::{is_from_another_bridge, mark_set_up, Launch};
use aster_bridge_core::mcp::gateway::{not_waiting, Gateway};
use aster_bridge_core::mcp::manage;
use aster_bridge_core::mcp::relay::{plan_is_missing, Relay, PLAN_ENDED};
use aster_bridge_core::mcp::requests::Waiting;
use aster_bridge_core::mcp::setup::{as_text, find_known, KnownApp};
use serde_json::{json, Value};
use tokio::sync::{oneshot, watch};

#[cfg(test)]
#[path = "ai_apps_tests.rs"]
mod tests;

#[derive(Debug, PartialEq, Eq)]
pub struct Connection {
    pub app: String,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Relayed {
    No,
    Yes(Connection),
    Broken,
}

pub fn relay_from(mut args: impl Iterator<Item = String>) -> Relayed {
    if args.next().as_deref() != Some("mcp") {
        return Relayed::No;
    }
    if args.next().as_deref() != Some("serve") {
        return Relayed::Broken;
    }
    let (mut app, mut data_dir) = (None, None);
    while let Some(flag) = args.next() {
        let value = args.next().filter(|value| !value.is_empty());
        match (flag.as_str(), value) {
            ("--app", Some(value)) => app = Some(value),
            ("--data-dir", Some(value)) => data_dir = Some(PathBuf::from(value)),
            _ => return Relayed::Broken,
        }
    }
    app.map_or(Relayed::Broken, |app| Relayed::Yes(Connection { app, data_dir }))
}

pub fn notice(text: &str, reads_markup: bool) -> String {
    match reads_markup {
        true => text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"),
        false => text.to_string(),
    }
}

fn plan_ended(data_dir: &Path) -> Option<String> {
    plan_is_missing(data_dir).then(|| PLAN_ENDED.to_string())
}

pub fn relay(connection: Connection) -> Result<(), String> {
    let data_dir = match connection.data_dir {
        Some(data_dir) => data_dir,
        None => aster_bridge_core::config::data_dir()?,
    };
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let result = runtime.block_on(
        Relay::new(data_dir, connection.app)
            .explain_closed(plan_ended)
            .run(tokio::io::stdin(), tokio::io::stdout()),
    );
    runtime.shutdown_background();
    result
}

pub fn program(
    wrapper: Option<String>,
    app_image: Option<&OsStr>,
    exe: &Path,
) -> Result<String, String> {
    if let Some(wrapper) = wrapper {
        return Ok(wrapper);
    }
    if let Some(app_image) = app_image.filter(|path| !path.is_empty()) {
        return as_text(Path::new(app_image));
    }
    let exe = as_text(exe)?;
    let exe = match exe.strip_prefix(r"\\?\") {
        Some(plain) if !plain.starts_with(r"UNC\") => plain.to_string(),
        _ => exe,
    };
    if exe.contains("/AppTranslocation/") || exe.starts_with("/Volumes/") {
        return Err("Move Aster Bridge to your Applications folder, open it from there, and connect the app again.".to_string());
    }
    Ok(exe)
}

pub fn this_program() -> Result<String, String> {
    program(
        crate::package_managed::launch_command(),
        std::env::var_os("APPIMAGE").as_deref(),
        &std::env::current_exe().map_err(|e| e.to_string())?,
    )
}

pub struct Session {
    pub gateway: Arc<Gateway>,
    door: Option<Door>,
    _closed: oneshot::Sender<()>,
}

impl Session {
    pub async fn open(
        data_dir: &Path,
        gateway: Arc<Gateway>,
        on_change: impl Fn(Vec<Waiting>) + Send + 'static,
    ) -> Self {
        let door = Door::open(data_dir, gateway.clone())
            .await
            .inspect_err(|e| tracing::warn!("AI apps can't connect: {}", e))
            .ok();
        let (closed, closing) = oneshot::channel();
        let watched = gateway.clone();
        let changes = gateway.request_changes();
        tokio::spawn(follow(changes, closing, move || watched.waiting(), on_change));
        Self { gateway, door, _closed: closed }
    }

    pub fn is_reachable(&self) -> bool {
        self.door.is_some()
    }
}

async fn follow(
    mut changes: watch::Receiver<()>,
    mut closing: oneshot::Receiver<()>,
    waiting: impl Fn() -> Vec<Waiting>,
    on_change: impl Fn(Vec<Waiting>),
) {
    loop {
        tokio::select! {
            biased;
            _ = &mut closing => break,
            changed = changes.changed() => match changed {
                Ok(()) => on_change(waiting()),
                Err(_) => break,
            }
        }
    }
    on_change(Vec::new());
}

pub struct Owner {
    pub gateway: Option<Arc<Gateway>>,
    pub reachable: bool,
    pub db: Arc<Database>,
    pub data_dir: PathBuf,
}

fn with_state(mut answer: Value, bridge_on: bool, reachable: bool) -> Value {
    answer["running"] = json!(bridge_on && reachable);
    answer["door_failed"] = json!(bridge_on && !reachable);
    answer
}

fn launch(program: String) -> Result<Launch, String> {
    let data_dir = aster_bridge_core::secrets::data_dir_override();
    let data_dir = data_dir.as_deref().map(as_text).transpose()?;
    Ok(Launch { command: program, data_dir })
}

impl Owner {
    pub async fn send(&self, request: Value, now: i64) -> Result<Value, String> {
        if let Some(gateway) = &self.gateway {
            let answer = gateway.owner(&self.data_dir, request, now).await?;
            return Ok(with_state(answer, true, self.reachable));
        }
        let answer = match request["do"].as_str() {
            Some("waiting") => json!({ "waiting": [] }),
            Some("answer") => not_waiting(),
            _ => {
                let (db, data_dir) = (self.db.clone(), self.data_dir.clone());
                tokio::task::spawn_blocking(move || manage::handle(&db, &data_dir, request, now))
                    .await
                    .map_err(|e| e.to_string())??
            }
        };
        Ok(with_state(answer, false, self.reachable))
    }

    pub async fn request(
        &self,
        known: Vec<KnownApp>,
        program: Result<String, String>,
        request: Value,
        now: i64,
    ) -> Result<Value, String> {
        let is_overview = request["do"] == json!("overview");
        let mut answer = self.send(request, now).await?;
        let launch = match program.and_then(launch) {
            Ok(launch) if is_overview => launch,
            _ => return Ok(answer),
        };
        tokio::task::spawn_blocking(move || {
            mark_set_up(&mut answer, &known, &launch);
            answer
        })
        .await
        .map_err(|e| e.to_string())
    }

    pub async fn connect(
        &self,
        known: Vec<KnownApp>,
        name: &str,
        mode: Option<String>,
        program: String,
        replace: bool,
        now: i64,
    ) -> Result<Value, String> {
        let launch = launch(program)?;
        let known = find_known(known, name);
        let name = known.as_ref().map_or(name, |app| app.name);
        if let Some(app) = known.as_ref().filter(|_| !replace) {
            let overview = self.send(json!({ "do": "overview" }), now).await?;
            if is_from_another_bridge(app, &launch, &overview) {
                let text = format!("{name} is connected to another Aster Bridge on this computer.");
                return Ok(json!({ "problem": { "code": "other_bridge", "text": text } }));
            }
        }
        let mut answer = self.send(json!({ "do": "connect", "name": name, "mode": mode }), now).await?;
        let Some(id) = answer["app"]["id"].as_str().map(str::to_string) else {
            return Ok(answer);
        };
        let entry = launch.entry(&id);
        if let Some((app, problem)) = known.as_ref().and_then(|app| Some((app, app.add(&entry).err()?))) {
            if answer["again"] == json!(true) {
                self.send(json!({ "do": "set_access", "app": id, "mode": answer["mode_before"] }), now).await?;
            } else {
                let _ = app.remove(&id);
                self.send(json!({ "do": "disconnect", "app": id }), now).await?;
            }
            return Ok(json!({ "problem": { "code": "setup", "text": problem } }));
        }
        answer["added"] = json!(known.is_some());
        answer["paste"] = json!(known.is_none().then(|| entry.to_paste()));
        Ok(answer)
    }

    pub async fn disconnect(&self, known: Vec<KnownApp>, id: &str, now: i64) -> Result<Value, String> {
        let mut answer = self.send(json!({ "do": "disconnect", "app": id }), now).await?;
        if !answer["problem"].is_null() {
            return Ok(answer);
        }
        let mut removed = false;
        let mut left = Vec::new();
        for app in known {
            match app.remove(id) {
                Ok(found) => removed |= found,
                Err(problem) => {
                    tracing::warn!("an AI app entry could not be removed: {}", problem);
                    left.push(app.name);
                }
            }
        }
        answer["removed"] = json!(removed);
        answer["left"] = json!(left);
        Ok(answer)
    }
}
