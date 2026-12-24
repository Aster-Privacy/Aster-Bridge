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
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use jsonc_parser::cst::{CstInputValue, CstRootNode};
use jsonc_parser::ParseOptions;
use toml_edit::{value, Array, Document, Item, Table};

use super::entries::{found_in, Found};
use crate::atomic_file;

pub(super) const SERVER: &str = "aster-mail";
const BACKUP: &str = ".aster-backup";
const MOST_LINKS: usize = 16;
const EDIT_TRIES: usize = 5;
const BYTE_ORDER_MARK: char = '\u{feff}';
const CLAUDE_FILE: &str = "claude_desktop_config.json";
const COPILOT_FILE: &str = "mcp-config.json";
const CLAUDE_STORE: &str = "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude";
pub(super) const JSON: ParseOptions = ParseOptions {
    allow_comments: true,
    allow_loose_object_property_names: false,
    allow_trailing_commas: true,
    allow_missing_commas: false,
    allow_single_quoted_strings: false,
    allow_hexadecimal_numbers: false,
    allow_unary_plus_numbers: false,
    allow_bare_decimal_point_numbers: false,
    allow_non_finite_numbers: false,
    allow_extended_string_escapes: false,
};

#[derive(Clone, Copy)]
pub(super) enum Format {
    Json(&'static str),
    TypedJson(&'static str),
    Copilot(&'static str),
    Toml(&'static str),
}

impl Format {
    pub(super) fn names_type(self) -> bool {
        matches!(self, Format::TypedJson(_) | Format::Copilot(_))
    }
}

pub struct Places {
    pub home: PathBuf,
    pub config: PathBuf,
    pub local: Option<PathBuf>,
    pub claude_code: Option<PathBuf>,
    pub codex: Option<PathBuf>,
    pub copilot: Option<PathBuf>,
}

pub struct Entry {
    pub command: String,
    pub args: Vec<String>,
}

pub struct KnownApp {
    pub id: &'static str,
    pub name: &'static str,
    pub files: Vec<PathBuf>,
    pub found: bool,
    format: Format,
}

impl Places {
    pub fn here() -> Option<Self> {
        let folder = |name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        Some(Places {
            home: dirs::home_dir()?,
            config: dirs::config_dir()?,
            local: cfg!(windows).then(dirs::data_local_dir).flatten(),
            claude_code: folder("CLAUDE_CONFIG_DIR"),
            codex: folder("CODEX_HOME"),
            copilot: folder("COPILOT_HOME"),
        })
    }

    fn claude_files(&self) -> Vec<PathBuf> {
        let usual = self.config.join("Claude");
        let mut folders = vec![usual.clone()];
        folders.extend(self.local.as_ref().map(|local| local.join(CLAUDE_STORE)));
        folders.retain(|folder| folder.is_dir());
        if folders.is_empty() {
            folders.push(usual);
        }
        folders.iter().map(|folder| folder.join(CLAUDE_FILE)).collect()
    }

    fn vs_code_files(&self) -> Vec<PathBuf> {
        let editor = self.config.join("Code/User/mcp.json");
        let copilot = self.copilot.clone().unwrap_or_else(|| self.home.join(".copilot"));
        let mut files = vec![editor.clone(), copilot.join(COPILOT_FILE)];
        files.retain(|file| in_a_folder(file));
        if files.is_empty() {
            files.push(editor);
        }
        files
    }
}

fn in_a_folder(file: &Path) -> bool {
    file.parent().is_some_and(Path::is_dir)
}

pub fn known_apps(places: &Places) -> Vec<KnownApp> {
    let home = &places.home;
    let app = |id, name, format, file: PathBuf| KnownApp {
        id,
        name,
        found: in_a_folder(&file),
        files: vec![file],
        format,
    };
    let claude_files = places.claude_files();
    let vs_code_files = places.vs_code_files();
    let claude_code = places.claude_code.as_ref().unwrap_or(home).join(".claude.json");
    let codex = places.codex.clone().unwrap_or_else(|| home.join(".codex"));
    vec![
        KnownApp {
            id: "claude",
            name: "Claude",
            found: in_a_folder(&claude_files[0]),
            files: claude_files,
            format: Format::Json("mcpServers"),
        },
        KnownApp {
            id: "claude-code",
            name: "Claude Code",
            found: claude_code.is_file(),
            files: vec![claude_code],
            format: Format::Json("mcpServers"),
        },
        app(
            "chatgpt",
            "ChatGPT and Codex",
            Format::Toml("mcp_servers"),
            codex.join("config.toml"),
        ),
        app(
            "cursor",
            "Cursor",
            Format::TypedJson("mcpServers"),
            home.join(".cursor/mcp.json"),
        ),
        KnownApp {
            id: "vscode",
            name: "Visual Studio Code",
            found: in_a_folder(&vs_code_files[0]),
            files: vs_code_files,
            format: Format::TypedJson("servers"),
        },
        app(
            "grok",
            "Grok Build",
            Format::Toml("mcp_servers"),
            home.join(".grok/config.toml"),
        ),
        app(
            "gemini",
            "Gemini CLI",
            Format::Json("mcpServers"),
            home.join(".gemini/settings.json"),
        ),
    ]
}

impl KnownApp {
    pub fn also(&self) -> &'static [&'static str] {
        match self.id {
            "claude" => &["Claude Desktop"],
            "chatgpt" => &["ChatGPT Desktop", "Codex", "Codex CLI"],
            "vscode" => &["Code"],
            _ => &[],
        }
    }
}

pub fn plain_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn goes_by(app: &KnownApp, name: &str) -> bool {
    let wanted = plain_name(name);
    [app.id, app.name].iter().chain(app.also()).any(|one| plain_name(one) == wanted)
}

pub fn known_as<'a>(known: &'a [KnownApp], name: &str) -> Option<&'a KnownApp> {
    known.iter().find(|app| goes_by(app, name))
}

pub fn find_known(known: Vec<KnownApp>, name: &str) -> Option<KnownApp> {
    known.into_iter().find(|app| goes_by(app, name))
}

pub(super) struct Edit {
    target: PathBuf,
    before: Option<String>,
    text: Option<String>,
}

impl Edit {
    pub(super) fn undo(&self) {
        match (&self.before, &self.text) {
            (Some(before), Some(text)) => {
                let _ = replace(&self.target, Some(text), before);
            }
            (None, Some(text)) if fs::read(&self.target).is_ok_and(|now| now == text.as_bytes()) => {
                let _ = fs::remove_file(&self.target);
            }
            _ => {}
        }
    }
}

pub fn as_text(path: &Path) -> Result<String, String> {
    path.to_str().map(str::to_string).ok_or_else(|| {
        format!("The path {} has characters that AI apps can't read. Move it to a folder with a plain name.", path.display())
    })
}

impl Entry {
    pub fn starting(command: String, app_id: &str, data_dir: Option<&str>) -> Self {
        let mut args = ["mcp", "serve", "--app", app_id].map(str::to_string).to_vec();
        if let Some(data_dir) = data_dir {
            args.extend(["--data-dir".to_string(), data_dir.to_string()]);
        }
        Entry { command, args }
    }

    pub fn to_paste(&self) -> String {
        with_entry(Format::Json("mcpServers"), "", self).unwrap_or_default()
    }

    fn json(&self, format: Format) -> Vec<(String, CstInputValue)> {
        let args = self.args.iter().cloned().map(CstInputValue::String);
        let mut fields = vec![
            ("command".to_string(), CstInputValue::String(self.command.clone())),
            ("args".to_string(), CstInputValue::Array(args.collect())),
        ];
        if format.names_type() {
            fields.insert(0, ("type".to_string(), CstInputValue::String("stdio".to_string())));
        }
        if matches!(format, Format::Copilot(_)) {
            let every_tool = CstInputValue::String("*".to_string());
            fields.push(("tools".to_string(), CstInputValue::Array(vec![every_tool])));
        }
        fields
    }

    fn toml(&self) -> [(&'static str, Item); 2] {
        let args = self.args.iter().map(String::as_str).collect::<Array>();
        [("command", value(self.command.as_str())), ("args", value(args))]
    }
}

fn may_mention(file: &Path, app_id: &str) -> bool {
    match fs::read(file) {
        Ok(mut raw) => {
            raw.retain(|byte| *byte != 0);
            raw.windows(app_id.len().max(1)).any(|part| part == app_id.as_bytes())
        }
        Err(error) => error.kind() != ErrorKind::NotFound,
    }
}

impl KnownApp {
    pub fn add(&self, entry: &Entry) -> Result<(), String> {
        let add_to = |file: &Path, text: &str| with_entry(self.format_of(file), text, entry).map(Some);
        for file in &self.files {
            self.prepare(file, |text| add_to(file, text))?;
        }
        let mut saved = Vec::new();
        for file in &self.files {
            match self.apply(file, |text| add_to(file, text)) {
                Ok(edit) => saved.extend(edit),
                Err(problem) => {
                    saved.iter().rev().for_each(Edit::undo);
                    return Err(problem);
                }
            }
        }
        Ok(())
    }

    pub fn has(&self, entry: &Entry) -> Result<bool, String> {
        for file in &self.files {
            let found = self.found_entry(file)?;
            if !found.is_some_and(|found| found.starts(entry, self.format_of(file))) {
                return Ok(false);
            }
        }
        Ok(!self.files.is_empty())
    }

    pub(super) fn found_entry(&self, file: &Path) -> Result<Option<Found>, String> {
        let mut found = None;
        self.prepare(file, |text| {
            found = found_in(self.format_of(file), text)?;
            Some(None)
        })?;
        Ok(found)
    }

    pub fn remove(&self, app_id: &str) -> Result<bool, String> {
        let mut removed = false;
        for file in self.files.iter().filter(|file| may_mention(file, app_id)) {
            removed |= self.edit(file, |text| without_entry(self.format_of(file), text, app_id))?;
        }
        Ok(removed)
    }

    fn format_of(&self, file: &Path) -> Format {
        match file.file_name() {
            Some(name) if name == COPILOT_FILE => Format::Copilot("mcpServers"),
            _ => self.format,
        }
    }

    pub(super) fn edit(
        &self,
        file: &Path,
        change: impl Fn(&str) -> Option<Option<String>>,
    ) -> Result<bool, String> {
        self.apply(file, change).map(|edit| edit.is_some())
    }

    pub(super) fn apply(
        &self,
        file: &Path,
        change: impl Fn(&str) -> Option<Option<String>>,
    ) -> Result<Option<Edit>, String> {
        for _ in 0..EDIT_TRIES {
            let Some(edit) = self.prepare(file, &change)? else {
                return Ok(None);
            };
            if self.save(&edit)? {
                return Ok(Some(edit));
            }
        }
        Err(format!(
            "{} keeps changing its settings in {}. Close it, then try again.",
            self.name,
            file.display()
        ))
    }

    fn prepare(
        &self,
        file: &Path,
        change: impl FnOnce(&str) -> Option<Option<String>>,
    ) -> Result<Option<Edit>, String> {
        let unreadable = || {
            format!(
                "Aster Bridge couldn't read the settings of {} in {}. Nothing was changed.",
                self.name,
                file.display()
            )
        };
        let target = real_path(file);
        let before = match fs::read(&target) {
            Ok(bytes) => Some(String::from_utf8(bytes).map_err(|_| unreadable())?),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(_) => return Err(unreadable()),
        };
        let text = before.as_deref().unwrap_or_default();
        let (mark, body) = match text.strip_prefix(BYTE_ORDER_MARK) {
            Some(body) => (&text[..BYTE_ORDER_MARK.len_utf8()], body),
            None => ("", text),
        };
        let after = change(body).ok_or_else(unreadable)?;
        let Some(after) = after else {
            return Ok(None);
        };
        let text = (after != body).then(|| format!("{mark}{after}"));
        Ok(Some(Edit { target, before, text }))
    }

    fn save(&self, edit: &Edit) -> Result<bool, String> {
        let Some(text) = &edit.text else {
            return Ok(true);
        };
        replace(&edit.target, edit.before.as_deref(), text).map_err(|error| {
            format!(
                "Aster Bridge couldn't save the settings of {} in {}: {error}",
                self.name,
                edit.target.display()
            )
        })
    }
}

fn real_path(file: &Path) -> PathBuf {
    if let Ok(found) = fs::canonicalize(file) {
        return found;
    }
    let mut path = file.to_path_buf();
    for _ in 0..MOST_LINKS {
        match fs::read_link(&path) {
            Ok(next) => path = path.parent().unwrap_or(Path::new("")).join(next),
            Err(_) => break,
        }
    }
    path
}

fn make_writable(path: &Path) -> std::io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(permissions.mode() | 0o200);
    }
    #[cfg(not(unix))]
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
}

fn copy_writable(from: &Path, to: &Path) -> std::io::Result<()> {
    if to.exists() {
        make_writable(to)?;
    }
    fs::copy(from, to)?;
    make_writable(to)
}

fn put_in_place(fresh: &Path, target: &Path) -> Result<(), String> {
    let read_only = fs::metadata(target)
        .map(|found| found.permissions())
        .ok()
        .filter(|permissions| permissions.readonly());
    let Some(read_only) = read_only else {
        return atomic_file::replace(fresh, target);
    };
    make_writable(target).map_err(|error| error.to_string())?;
    let replaced = atomic_file::replace(fresh, target);
    let _ = fs::set_permissions(target, read_only);
    replaced
}

#[cfg(unix)]
pub(super) fn belongs_to_someone_else(path: &Path, running_as: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let owner = path.ancestors().find_map(|part| fs::metadata(part).ok()).map(|found| found.uid());
    running_as == 0 && owner.is_some_and(|owner| owner != 0)
}

fn replace(target: &Path, before: Option<&str>, text: &str) -> Result<bool, String> {
    #[cfg(unix)]
    if belongs_to_someone_else(target, unsafe { libc::geteuid() }) {
        return Err("These settings belong to another user. Run the command again without sudo.".to_string());
    }
    let explain = |error: std::io::Error| error.to_string();
    if let Some(folder) = target.parent() {
        fs::create_dir_all(folder).map_err(explain)?;
    }
    let fresh = atomic_file::temp_path_beside(target);
    let written = (|| {
        if let Some(before) = before {
            let mut backup = target.as_os_str().to_os_string();
            backup.push(BACKUP);
            if !before.contains(SERVER) || !Path::new(&backup).exists() {
                copy_writable(target, Path::new(&backup)).map_err(explain)?;
            }
            copy_writable(target, &fresh).map_err(explain)?;
        }
        let mut file = fs::File::create(&fresh).map_err(explain)?;
        file.write_all(text.as_bytes()).map_err(explain)?;
        file.sync_all().map_err(explain)?;
        drop(file);
        let now = match fs::read(target) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(explain(error)),
        };
        if now.as_deref() != before.map(str::as_bytes) {
            return Ok(false);
        }
        put_in_place(&fresh, target).map(|()| true)
    })();
    if !matches!(written, Ok(true)) {
        let _ = fs::remove_file(&fresh);
    }
    written
}

fn with_entry(format: Format, text: &str, entry: &Entry) -> Option<String> {
    match format {
        Format::Json(section) | Format::TypedJson(section) | Format::Copilot(section) => {
            let root = CstRootNode::parse(text, &JSON).ok()?;
            let servers = root
                .object_value_or_create()?
                .object_value_or_create(section)?;
            let whole = || CstInputValue::Object(entry.json(format));
            let Some(server) = servers.get(SERVER) else {
                servers.append(SERVER, whole());
                return Some(root.to_string());
            };
            match server.object_value().map(|fields| (Found::in_json(&fields), fields)) {
                Some((found, fields)) if !found.is_remote => {
                    for (key, value) in entry.json(format) {
                        match fields.get(&key) {
                            Some(_) if key == "tools" || found.holds(&key, entry) => {}
                            Some(field) => field.set_value(value),
                            None => {
                                fields.append(&key, value);
                            }
                        }
                    }
                }
                _ => server.set_value(whole()),
            }
            Some(root.to_string())
        }
        Format::Toml(section) => {
            let mut config: Document = text.parse().ok()?;
            let mut empty = Table::new();
            empty.set_implicit(true);
            let servers = config.entry(section).or_insert(Item::Table(empty)).as_table_like_mut()?;
            let found = servers.get(SERVER).and_then(Item::as_table_like).map(Found::in_toml);
            if found.as_ref().is_none_or(|found| found.is_remote) {
                servers.insert(SERVER, Item::Table(Table::new()));
            }
            let server = servers.get_mut(SERVER)?.as_table_like_mut()?;
            for (key, value) in entry.toml() {
                if !found.as_ref().is_some_and(|found| !found.is_remote && found.holds(key, entry)) {
                    server.insert(key, value);
                }
            }
            Some(config.to_string())
        }
    }
}

fn without_entry(format: Format, text: &str, app_id: &str) -> Option<Option<String>> {
    match format {
        Format::Json(section) | Format::TypedJson(section) | Format::Copilot(section) => {
            let root = CstRootNode::parse(text, &JSON).ok()?;
            let server = root
                .object_value()
                .and_then(|config| config.object_value(section))
                .and_then(|servers| servers.get(SERVER));
            let ours = server.filter(|server| {
                server
                    .object_value()
                    .and_then(|server| server.array_value("args"))
                    .is_some_and(|args| {
                        args.elements()
                            .iter()
                            .filter_map(|arg| arg.as_string_lit()?.decoded_value().ok())
                            .any(|arg| arg == app_id)
                    })
            });
            Some(ours.map(|server| {
                server.remove();
                root.to_string()
            }))
        }
        Format::Toml(section) => {
            let mut config: Document = text.parse().ok()?;
            let Some(servers) = config.get_mut(section).and_then(Item::as_table_like_mut) else {
                return Some(None);
            };
            let ours = servers
                .get(SERVER)
                .and_then(|server| server.get("args")?.as_array())
                .is_some_and(|args| args.iter().any(|arg| arg.as_str() == Some(app_id)));
            if !ours {
                return Some(None);
            }
            servers.remove(SERVER);
            Some(Some(config.to_string()))
        }
    }
}
