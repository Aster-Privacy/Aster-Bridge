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
use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::activity::{self, Event};
use super::apps::{self, App};
use super::blocks::{self, Block, Target};
use super::keys;
use super::mail::{folder_tree, Folder};
use super::people;
use super::policy::{Ability, Access, Mode};
use super::text;
use crate::auth::app_passwords::clean_label;
use crate::db::{CustomTag, Database};

const MAX_EVENTS: usize = 500;
const NAME_CHARS: usize = 100;
const INTRODUCED: &str = "introduced";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Overview {},
    Connect {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    Forget {
        app: String,
        address: String,
    },
    Disconnect {
        app: String,
    },
    SetAccess {
        app: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        abilities: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        on: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        off: Vec<String>,
    },
    Block {
        kind: String,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<String>,
    },
    LookUp {
        kind: String,
        value: String,
    },
    Unblock {
        id: i64,
    },
    HideCodes {
        on: bool,
    },
    Activity {
        #[serde(default)]
        since: i64,
        #[serde(default)]
        after: i64,
        #[serde(default = "every_event")]
        limit: usize,
    },
    Introduced {},
    TurnOn {},
    TurnOff {},
}

enum Trouble {
    NotFound(String),
    Invalid(String),
    Broken(String),
}

impl From<String> for Trouble {
    fn from(text: String) -> Self {
        Trouble::Broken(text)
    }
}

fn every_event() -> usize {
    MAX_EVENTS
}

pub fn handle(db: &Database, data_dir: &Path, request: Value, now: i64) -> Result<Value, String> {
    let problem = |code: &str, text: String| Ok(json!({"problem": {"code": code, "text": text}}));
    let Ok(request) = serde_json::from_value(request) else {
        return problem(
            "unsupported",
            "This version of Aster Bridge can't do that.".to_string(),
        );
    };
    match run(db, data_dir, request, now) {
        Ok(reply) => Ok(reply),
        Err(Trouble::NotFound(text)) => problem("not_found", text),
        Err(Trouble::Invalid(text)) => problem("invalid", text),
        Err(Trouble::Broken(text)) => Err(text),
    }
}

fn run(db: &Database, data_dir: &Path, request: Request, now: i64) -> Result<Value, Trouble> {
    match request {
        Request::Overview {} => overview(db),
        Request::Connect { name, mode } => connect(db, data_dir, &name, mode.as_deref(), now),
        Request::Forget { app, address } => {
            let app = find_app(db, &app)?;
            if !people::forget(db, &app.id, &address)? {
                return Err(Trouble::NotFound(format!(
                    "{} isn't on the list of people that {} can always send to.",
                    text::line(&address, 100),
                    app.name
                )));
            }
            Ok(json!({"app": app_json(db, &app)?}))
        }
        Request::Disconnect { app } => {
            let app = find_app(db, &app)?;
            apps::disconnect(db, &app.id)?;
            if let Err(error) = keys::remove(data_dir, &app.id) {
                tracing::warn!("a disconnected AI app's old key could not be deleted: {error}");
            }
            Ok(json!({"app": app_json(db, &app)?}))
        }
        Request::SetAccess {
            app,
            mode,
            abilities,
            on,
            off,
        } => {
            let app = find_app(db, &app)?;
            let mode = mode.as_deref().map(mode_named).transpose()?;
            let abilities = abilities.as_deref().map(abilities_named).transpose()?;
            let (on, off) = (abilities_named(&on)?, abilities_named(&off)?);
            let app = change_access(db, &app.id, |access| {
                access.mode = mode.unwrap_or(access.mode);
                if let Some(abilities) = abilities {
                    access.abilities = abilities;
                }
                access.abilities.extend(on);
                access.abilities.retain(|ability| !off.contains(ability));
            })?;
            Ok(json!({"app": app_json(db, &app)?}))
        }
        Request::Block { kind, value, app } => {
            let target = target_named(db, &kind, &value)?;
            let app = app.map(|app| find_app(db, &app)).transpose()?;
            let block = blocks::add(db, &target, app.as_ref().map(|app| app.id.as_str()), now)?;
            Ok(json!({"block": Names::load(db)?.block_json(&block)}))
        }
        Request::LookUp { kind, value } => {
            let (Target::Sender(value) | Target::Folder(value) | Target::Label(value)) =
                target_named(db, &kind, &value)?;
            Ok(json!({"value": value}))
        }
        Request::Unblock { id } => match blocks::remove(db, id)? {
            true => Ok(json!({"id": id})),
            false => Err(Trouble::NotFound("That block is already gone.".to_string())),
        },
        Request::HideCodes { on } => {
            blocks::set_hides_codes(db, on)?;
            Ok(json!({"hides_codes": on}))
        }
        Request::Activity {
            since,
            after,
            limit,
        } => {
            let events = activity::since(db, since, after, limit.min(MAX_EVENTS))?;
            Ok(json!({"events": events.iter().map(event_json).collect::<Vec<_>>()}))
        }
        Request::Introduced {} => {
            db.with_conn(|conn| super::save_setting(conn, INTRODUCED, "1"))?;
            Ok(json!({"introduced": true}))
        }
        Request::TurnOn {} => turn(db, true),
        Request::TurnOff {} => turn(db, false),
    }
}

fn turn(db: &Database, on: bool) -> Result<Value, Trouble> {
    apps::set_turned_on(db, on)?;
    Ok(json!({"on": on, "apps": apps::list(db)?.len()}))
}

fn overview(db: &Database) -> Result<Value, Trouble> {
    let names = Names::load(db)?;
    let blocks = blocks::list(db)?;
    Ok(json!({
        "on": apps::turned_on(db)?,
        "hides_codes": blocks::hides_codes(db)?,
        "introduced": db.with_conn(|conn| super::setting(conn, INTRODUCED))?.is_some(),
        "apps": names.apps.iter().map(|app| app_json(db, app)).collect::<Result<Vec<_>, _>>()?,
        "blocks": blocks.iter().map(|block| names.block_json(block)).collect::<Vec<_>>(),
    }))
}

fn connect(
    db: &Database,
    data_dir: &Path,
    name: &str,
    mode: Option<&str>,
    now: i64,
) -> Result<Value, Trouble> {
    let mode = mode.map(mode_named).transpose()?;
    if clean_label(name, "").is_empty() {
        return Err(Trouble::Invalid("Give the AI app a name.".to_string()));
    }
    let known = apps::list(db)?.into_iter().find(|app| is_called(app, name));
    let mode_before = known.as_ref().map(|app| app.access.mode.code());
    let app = match known {
        Some(app) => {
            apps::renew(db, &app.id, |token| keys::save(data_dir, &app.id, token))?;
            match mode {
                Some(mode) => change_access(db, &app.id, |access| access.mode = mode)?,
                None => app,
            }
        }
        None => {
            let added = apps::connect(db, name, mode.unwrap_or(Mode::AskFirst), now)?;
            if let Err(error) = keys::save(data_dir, &added.app.id, &added.token) {
                apps::disconnect(db, &added.app.id)?;
                return Err(Trouble::Broken(error));
            }
            added.app
        }
    };
    let mut answer = json!({"app": app_json(db, &app)?, "again": mode_before.is_some()});
    if let Some(mode) = mode_before {
        answer["mode_before"] = json!(mode);
    }
    Ok(answer)
}

fn change_access(db: &Database, id: &str, change: impl FnOnce(&mut Access)) -> Result<App, Trouble> {
    match apps::change_access(db, id, change)? {
        Some(app) => Ok(app),
        None => find_app(db, id),
    }
}

fn is_called(app: &App, name: &str) -> bool {
    app.name.to_lowercase() == clean_label(name, "").to_lowercase()
}

fn find_app(db: &Database, wanted: &str) -> Result<App, Trouble> {
    apps::list(db)?
        .into_iter()
        .find(|app| app.id == wanted.trim() || is_called(app, wanted))
        .ok_or_else(|| {
            let name = text::line(wanted, NAME_CHARS);
            Trouble::NotFound(format!("No connected AI app is called \"{name}\"."))
        })
}

fn mode_named(code: &str) -> Result<Mode, Trouble> {
    Mode::from_code(code).ok_or_else(|| {
        Trouble::Invalid("Choose one of these modes: read_only, ask, or automatic.".to_string())
    })
}

fn abilities_named(codes: &[String]) -> Result<BTreeSet<Ability>, Trouble> {
    codes
        .iter()
        .map(|code| Ability::from_code(code))
        .collect::<Option<_>>()
        .ok_or_else(|| {
            let known: Vec<&str> = Ability::ALL.iter().map(|ability| ability.code()).collect();
            Trouble::Invalid(format!("Choose from these abilities: {}.", known.join(", ")))
        })
}

fn target_named(db: &Database, kind: &str, value: &str) -> Result<Target, Trouble> {
    let shown = text::line(value, NAME_CHARS);
    match kind {
        "sender" => blocks::sender_value(value).map(Target::Sender).ok_or_else(|| {
            Trouble::Invalid(format!(
                "\"{shown}\" isn't an email address or a domain, such as example.com."
            ))
        }),
        "folder" => folder_named(folder_tree(db)?, value.trim(), &shown),
        "label" => crate::tag_ops::find_label_by_name(db, value)
            .ok()
            .flatten()
            .map(|tag| Target::Label(tag.tag_token))
            .ok_or_else(|| Trouble::NotFound(format!("There's no label called \"{shown}\"."))),
        _ => Err(Trouble::Invalid(
            "Block a sender, a folder, or a label.".to_string(),
        )),
    }
}

fn folder_named(folders: Vec<Folder>, wanted: &str, shown: &str) -> Result<Target, Trouble> {
    let wanted = wanted.to_lowercase();
    if let Some(folder) = folders.iter().find(|folder| folder.path.to_lowercase() == wanted) {
        return Ok(Target::Folder(folder.row.folder_label.clone()));
    }
    let mut named: Vec<&Folder> = folders
        .iter()
        .filter(|folder| folder.row.name.to_lowercase() == wanted)
        .collect();
    named.sort_by(|a, b| a.path.cmp(&b.path));
    match named[..] {
        [] => Err(Trouble::NotFound(format!(
            "There's no folder called \"{shown}\"."
        ))),
        [folder] => Ok(Target::Folder(folder.row.folder_label.clone())),
        [first, ..] => Err(Trouble::Invalid(format!(
            "More than one folder is called \"{shown}\". Use its full path, such as \"{}\".",
            first.path
        ))),
    }
}

struct Names {
    apps: Vec<App>,
    folders: Vec<Folder>,
    labels: Vec<CustomTag>,
}

impl Names {
    fn load(db: &Database) -> Result<Self, String> {
        Ok(Names {
            apps: apps::list(db)?,
            folders: folder_tree(db)?,
            labels: db.list_custom_tags()?,
        })
    }

    fn block_json(&self, block: &Block) -> Value {
        let (kind, value, name) = match &block.target {
            Target::Sender(value) => ("sender", value, Some(value.clone())),
            Target::Folder(value) => (
                "folder",
                value,
                self.folders
                    .iter()
                    .find(|folder| folder.row.folder_label == *value)
                    .map(|folder| folder.path.clone()),
            ),
            Target::Label(value) => (
                "label",
                value,
                self.labels
                    .iter()
                    .find(|tag| tag.tag_token == *value)
                    .map(|tag| text::line(&tag.name, NAME_CHARS)),
            ),
        };
        let app = block
            .app_id
            .as_ref()
            .and_then(|id| self.apps.iter().find(|app| app.id == *id));
        json!({
            "id": block.id,
            "kind": kind,
            "value": value,
            "name": name.unwrap_or_else(|| format!("Deleted {kind}")),
            "app_id": block.app_id,
            "app": app.map(|app| app.name.as_str()),
        })
    }
}

fn app_json(db: &Database, app: &App) -> Result<Value, String> {
    let Access { mode, abilities } = &app.access;
    Ok(json!({
        "id": app.id,
        "name": app.name,
        "mode": mode.code(),
        "abilities": abilities.iter().map(|ability| ability.code()).collect::<Vec<_>>(),
        "created_at": app.created_at,
        "last_used_at": app.last_used_at,
        "always_allowed": people::always_allowed(db, &app.id)?,
    }))
}

fn event_json(event: &Event) -> Value {
    json!({
        "seq": event.seq,
        "at": event.at,
        "app_id": event.app_id,
        "app": event.app_name,
        "action": event.action,
        "items": event.items,
        "outcome": event.outcome.code(),
        "answered_in": event.answered_in,
    })
}
