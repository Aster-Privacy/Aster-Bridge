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

use jsonc_parser::cst::{CstObject, CstRootNode};
use serde_json::{json, Value};
use toml_edit::{Document, Item, TableLike};

use super::setup::{known_as, Entry, Format, KnownApp, JSON, SERVER};

const REMOTE: [&str; 3] = ["url", "serverUrl", "httpUrl"];
const LOCAL: &str = "stdio";

pub struct Launch {
    pub command: String,
    pub data_dir: Option<String>,
}

impl Launch {
    pub fn entry(&self, app_id: &str) -> Entry {
        Entry::starting(self.command.clone(), app_id, self.data_dir.as_deref())
    }
}

pub(super) struct Found {
    command: Option<String>,
    args: Option<Vec<String>>,
    kind: Option<String>,
    pub(super) is_remote: bool,
}

impl Found {
    pub(super) fn in_json(server: &CstObject) -> Self {
        let string = |key: &str| server.get(key)?.value()?.as_string_lit()?.decoded_value().ok();
        let args = server.array_value("args").and_then(|args| {
            args.elements().iter().map(|arg| arg.as_string_lit()?.decoded_value().ok()).collect()
        });
        Found::new(string("command"), args, string("type"), |key| server.get(key).is_some())
    }

    pub(super) fn in_toml(server: &dyn TableLike) -> Self {
        let string = |key: &str| server.get(key)?.as_str().map(str::to_string);
        let args = server
            .get("args")
            .and_then(Item::as_array)
            .and_then(|args| args.iter().map(|arg| arg.as_str().map(str::to_string)).collect());
        Found::new(string("command"), args, string("type"), |key| server.contains_key(key))
    }

    fn new(
        command: Option<String>,
        args: Option<Vec<String>>,
        kind: Option<String>,
        has: impl Fn(&str) -> bool,
    ) -> Self {
        let other_kind = has("type") && kind.as_deref() != Some(LOCAL);
        let is_remote = other_kind || REMOTE.iter().any(|key| has(key));
        Found { command, args, kind, is_remote }
    }

    pub(super) fn holds(&self, key: &str, entry: &Entry) -> bool {
        match key {
            "type" => self.kind.as_deref() == Some(LOCAL),
            "command" => self.command.as_ref() == Some(&entry.command),
            "args" => self.args.as_ref() == Some(&entry.args),
            _ => false,
        }
    }

    pub(super) fn starts(&self, entry: &Entry, format: Format) -> bool {
        !self.is_remote
            && self.holds("command", entry)
            && self.holds("args", entry)
            && (!format.names_type() || self.holds("type", entry))
    }

    fn is_from_another_bridge(&self, launch: &Launch, ids: &[&str]) -> bool {
        let (Some(command), Some(args), false) = (&self.command, &self.args, self.is_remote) else {
            return false;
        };
        let after = |flag: &str| args.iter().skip_while(|arg| *arg != flag).nth(1);
        let Some(id) = after("--app").filter(|_| args.starts_with(&["mcp".to_string(), "serve".to_string()])) else {
            return false;
        };
        let data_dir = after("--data-dir");
        let is_here = match (data_dir, &launch.data_dir) {
            (Some(theirs), Some(ours)) => theirs == ours,
            (None, None) => *command == launch.command,
            _ => false,
        };
        let command = Path::new(command);
        let still_works = (!command.is_absolute() || command.exists())
            && data_dir.is_none_or(|folder| Path::new(folder).is_dir());
        !ids.contains(&id.as_str()) && !is_here && still_works
    }
}

pub(super) fn found_in(format: Format, text: &str) -> Option<Option<Found>> {
    match format {
        Format::Json(section) | Format::TypedJson(section) | Format::Copilot(section) => {
            let root = CstRootNode::parse(text, &JSON).ok()?;
            let server = root
                .object_value()
                .and_then(|config| config.object_value(section))
                .and_then(|servers| servers.object_value(SERVER));
            Some(server.map(|server| Found::in_json(&server)))
        }
        Format::Toml(section) => {
            let config: Document = text.parse().ok()?;
            let server = config
                .get(section)
                .and_then(|servers| servers.as_table_like()?.get(SERVER)?.as_table_like());
            Some(server.map(Found::in_toml))
        }
    }
}

pub fn mark_set_up(overview: &mut Value, known: &[KnownApp], launch: &Launch) {
    let Some(apps) = overview.get_mut("apps").and_then(Value::as_array_mut) else {
        return;
    };
    for app in apps {
        let id = app["id"].as_str().unwrap_or_default();
        let known = app["name"].as_str().and_then(|name| known_as(known, name));
        let set_up = known.map(|known| known.has(&launch.entry(id)).unwrap_or(false));
        app["set_up"] = json!(set_up);
    }
}

pub fn is_from_another_bridge(app: &KnownApp, launch: &Launch, overview: &Value) -> bool {
    let apps = overview["apps"].as_array().map(Vec::as_slice).unwrap_or_default();
    let ids: Vec<&str> = apps.iter().filter_map(|app| app["id"].as_str()).collect();
    app.files
        .iter()
        .filter_map(|file| app.found_entry(file).ok().flatten())
        .any(|found| found.is_from_another_bridge(launch, &ids))
}
