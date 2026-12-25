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
use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

#[cfg(unix)]
use super::setup::belongs_to_someone_else;
use super::entries::{is_from_another_bridge, mark_set_up, Launch};
use super::setup::{find_known, known_apps, Entry, KnownApp, Places};

const ID: &str = "0b5c4a7e-6f0d-4a53-9d5b-2f9a3f6f1c11";
const OTHER_ID: &str = "7f3b1a52-98a4-4b0e-8f0d-93c1a0a8f0aa";

struct Computer {
    dir: tempfile::TempDir,
    places: Places,
}

fn computer() -> Computer {
    let dir = tempfile::tempdir().unwrap();
    let places = Places {
        home: dir.path().join("home"),
        config: dir.path().join("config"),
        local: Some(dir.path().join("local")),
        claude_code: None,
        codex: None,
        copilot: None,
    };
    fs::create_dir_all(&places.home).unwrap();
    fs::create_dir_all(&places.config).unwrap();
    Computer { dir, places }
}

fn entry(id: &str) -> Entry {
    Entry {
        command: r#"C:\Program Files\Aster "Bridge"\aster-bridge.exe"#.to_string(),
        args: ["mcp", "serve", "--app", id].map(str::to_string).to_vec(),
    }
}

impl Computer {
    fn app(&self, id: &str) -> KnownApp {
        known_apps(&self.places)
            .into_iter()
            .find(|app| app.id == id)
            .unwrap()
    }

    fn seed(&self, id: &str, text: &str) -> PathBuf {
        let path = self.app(id).files[0].clone();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&read(path)).unwrap()
}

#[test]
fn every_known_app_gets_an_entry_it_can_start() {
    let computer = computer();
    for app in known_apps(&computer.places) {
        app.add(&entry(ID)).unwrap();
        let text = read(&app.files[0]);
        let (command, args) = if app.files[0].extension().unwrap() == "toml" {
            let config: toml::Value = toml::from_str(&text).unwrap();
            let server = &config["mcp_servers"]["aster-mail"];
            (
                server["command"].as_str().unwrap().to_string(),
                json!(server["args"]),
            )
        } else {
            let config: Value = serde_json::from_str(&text).unwrap();
            let section = if app.id == "vscode" { "servers" } else { "mcpServers" };
            let server = &config[section]["aster-mail"];
            (
                server["command"].as_str().unwrap().to_string(),
                server["args"].clone(),
            )
        };
        assert_eq!(command, entry(ID).command, "{}", app.id);
        assert_eq!(args, json!(["mcp", "serve", "--app", ID]), "{}", app.id);
    }
}

#[test]
fn each_app_uses_its_own_file() {
    let computer = computer();
    let base = computer.dir.path();
    let files: Vec<(&str, String)> = known_apps(&computer.places)
        .iter()
        .map(|app| {
            let file = app.files[0].strip_prefix(base).unwrap();
            (app.id, file.to_string_lossy().replace('\\', "/"))
        })
        .collect();
    assert_eq!(
        files,
        [
            ("claude", "config/Claude/claude_desktop_config.json"),
            ("claude-code", "home/.claude.json"),
            ("chatgpt", "home/.codex/config.toml"),
            ("cursor", "home/.cursor/mcp.json"),
            ("vscode", "config/Code/User/mcp.json"),
            ("grok", "home/.grok/config.toml"),
            ("gemini", "home/.gemini/settings.json"),
        ]
        .map(|(id, file)| (id, file.to_string()))
    );
}

#[test]
fn vs_code_is_set_up_in_the_file_that_copilot_reads_too() {
    let computer = computer();
    let copilot = computer.places.home.join(".copilot");
    fs::create_dir_all(&copilot).unwrap();
    let app = computer.app("vscode");
    assert!(app.found);
    assert_eq!(app.files, [copilot.join("mcp-config.json")]);

    let editor = computer.places.config.join("Code/User");
    fs::create_dir_all(&editor).unwrap();
    let app = computer.app("vscode");
    assert_eq!(app.files, [editor.join("mcp.json"), copilot.join("mcp-config.json")]);
    app.add(&entry(ID)).unwrap();
    let server = |file: &Path, section: &str| {
        serde_json::from_str::<Value>(&read(file)).unwrap()[section]["aster-mail"].clone()
    };
    let args = json!(["mcp", "serve", "--app", ID]);
    let command = entry(ID).command;
    assert_eq!(
        server(&app.files[0], "servers"),
        json!({ "type": "stdio", "command": command, "args": args })
    );
    assert_eq!(
        server(&app.files[1], "mcpServers"),
        json!({ "type": "stdio", "command": command, "args": args, "tools": ["*"] })
    );

    assert!(app.remove(ID).unwrap());
    assert!(app.files.iter().all(|file| !read(file).contains(ID)));
}

#[test]
fn cursor_is_told_how_to_talk_to_bridge() {
    let computer = computer();
    let app = computer.app("cursor");
    app.add(&entry(ID)).unwrap();
    let file: Value = serde_json::from_str(&read(&app.files[0])).unwrap();
    assert_eq!(file["mcpServers"]["aster-mail"]["type"], "stdio");
}

#[test]
fn moved_settings_folders_are_followed() {
    let mut computer = computer();
    computer.places.claude_code = Some(PathBuf::from("/moved/claude"));
    computer.places.codex = Some(PathBuf::from("/moved/codex"));
    computer.places.copilot = Some(computer.dir.path().join("moved"));
    fs::create_dir_all(computer.dir.path().join("moved")).unwrap();
    assert_eq!(
        computer.app("claude-code").files[0],
        Path::new("/moved/claude/.claude.json")
    );
    assert_eq!(
        computer.app("chatgpt").files[0],
        Path::new("/moved/codex/config.toml")
    );
    assert_eq!(
        computer.app("vscode").files[0],
        computer.dir.path().join("moved/mcp-config.json")
    );
}

#[test]
fn the_store_version_of_claude_is_set_up_too() {
    let computer = computer();
    let store = computer
        .places
        .local
        .as_ref()
        .unwrap()
        .join("Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude");
    fs::create_dir_all(&store).unwrap();
    let app = computer.app("claude");
    assert!(app.found);
    assert_eq!(app.files, [store.join("claude_desktop_config.json")]);
    fs::create_dir_all(computer.places.config.join("Claude")).unwrap();
    let app = computer.app("claude");
    app.add(&entry(ID)).unwrap();
    assert_eq!(app.files.len(), 2);
    assert!(app.files.iter().all(|file| read(file).contains(ID)));
}

#[test]
fn only_installed_apps_are_found() {
    let computer = computer();
    assert!(known_apps(&computer.places).iter().all(|app| !app.found));
    computer.seed("cursor", "{}");
    let found: Vec<&str> = known_apps(&computer.places)
        .iter()
        .filter(|app| app.found)
        .map(|app| app.id)
        .collect();
    assert_eq!(found, ["cursor"]);
}

#[test]
fn everything_else_in_a_json_file_stays_as_it_was() {
    let computer = computer();
    let before = "{\n    // my servers\n    \"theme\": \"dark\",\n    \"mcpServers\": {\n        \"files\": { \"command\": \"files\" }, // keep\n    },\n}\n";
    let path = computer.seed("cursor", before);
    let app = computer.app("cursor");
    app.add(&entry(ID)).unwrap();
    let after = read(&path);
    for kept in ["// my servers", "\"theme\": \"dark\"", "{ \"command\": \"files\" }", "// keep"] {
        assert!(after.contains(kept), "{after}");
    }
    app.remove(ID).unwrap();
    assert!(!read(&path).contains("aster-mail"));
    assert!(read(&path).contains("// keep"));
}

#[test]
fn everything_else_in_a_toml_file_stays_as_it_was() {
    let computer = computer();
    let before = "# mine\nmodel = \"x\"\n\n[mcp_servers.files]\ncommand = \"files\" # keep\n";
    let path = computer.seed("chatgpt", before);
    let app = computer.app("chatgpt");
    app.add(&entry(ID)).unwrap();
    assert!(read(&path).starts_with(before), "{}", read(&path));
    app.remove(ID).unwrap();
    assert_eq!(read(&path), before);
}

#[test]
fn adding_twice_keeps_one_entry_and_the_newest_app() {
    let computer = computer();
    let app = computer.app("claude");
    app.add(&entry(OTHER_ID)).unwrap();
    app.add(&entry(ID)).unwrap();
    let text = read(&app.files[0]);
    assert_eq!(text.matches("aster-mail").count(), 1);
    assert!(text.contains(ID) && !text.contains(OTHER_ID));
}

#[test]
fn an_entry_counts_only_while_it_is_there_and_unchanged() {
    let computer = computer();
    let app = computer.app("claude");
    assert_eq!(app.has(&entry(ID)), Ok(false));
    assert!(!app.files[0].exists());

    app.add(&entry(ID)).unwrap();
    assert_eq!(app.has(&entry(ID)), Ok(true));
    assert_eq!(app.has(&entry(OTHER_ID)), Ok(false));
    let moved = Entry { command: "/somewhere/else/aster-bridge".to_string(), ..entry(ID) };
    assert_eq!(app.has(&moved), Ok(false));

    fs::write(&app.files[0], "{ not json").unwrap();
    assert!(app.has(&entry(ID)).is_err());
    assert_eq!(read(&app.files[0]), "{ not json");
}

#[test]
fn the_file_from_before_the_change_is_kept() {
    let computer = computer();
    let path = computer.seed("cursor", "{\"theme\": \"dark\"}");
    let app = computer.app("cursor");
    app.add(&entry(ID)).unwrap();
    let backup = path.with_file_name("mcp.json.aster-backup");
    assert_eq!(read(&backup), "{\"theme\": \"dark\"}");
    app.add(&entry(OTHER_ID)).unwrap();
    assert_eq!(read(&backup), "{\"theme\": \"dark\"}");
    app.remove(OTHER_ID).unwrap();
    assert_eq!(read(&backup), "{\"theme\": \"dark\"}");

    fs::write(&path, "{\"theme\": \"light\"}").unwrap();
    app.add(&entry(ID)).unwrap();
    assert_eq!(read(&backup), "{\"theme\": \"light\"}");
}

fn with_a_second_file_that_cannot_be_saved(computer: &Computer) -> (KnownApp, PathBuf) {
    let mut app = computer.app("cursor");
    let second = computer.dir.path().join("second.json");
    fs::write(&second, "{}").unwrap();
    fs::create_dir_all(computer.dir.path().join("second.json.aster-backup")).unwrap();
    app.files.push(second.clone());
    (app, second)
}

#[test]
fn a_setup_that_fails_halfway_brings_back_the_earlier_entry() {
    let computer = computer();
    let path = computer.seed("cursor", "{\"theme\": \"dark\"}");
    computer.app("cursor").add(&entry(OTHER_ID)).unwrap();
    let before = read(&path);
    let (app, second) = with_a_second_file_that_cannot_be_saved(&computer);
    assert!(app.add(&entry(ID)).unwrap_err().contains("second.json"));
    assert_eq!(read(&path), before);
    assert_eq!(read(&second), "{}");
}

#[test]
fn a_setup_that_fails_halfway_removes_the_file_it_made() {
    let computer = computer();
    let (app, second) = with_a_second_file_that_cannot_be_saved(&computer);
    let first = app.files[0].clone();
    assert!(!first.exists());
    assert!(app.add(&entry(ID)).unwrap_err().contains("second.json"));
    assert!(!first.exists());
    assert_eq!(read(&second), "{}");
}

#[test]
fn undoing_a_setup_keeps_a_new_file_the_app_wrote_to_since() {
    let computer = computer();
    let app = computer.app("cursor");
    let path = app.files[0].clone();
    let edit = app.apply(&path, |_| Some(Some("{\"ours\": true}".to_string()))).unwrap().unwrap();
    fs::write(&path, "{\"theme\": \"light\"}").unwrap();
    edit.undo();
    assert_eq!(read(&path), "{\"theme\": \"light\"}");
}

#[test]
fn undoing_a_setup_keeps_what_the_app_wrote_since() {
    let computer = computer();
    let path = computer.seed("cursor", "{}");
    let app = computer.app("cursor");
    let edit = app.apply(&path, |_| Some(Some("{\"ours\": true}".to_string()))).unwrap().unwrap();
    fs::write(&path, "{\"theme\": \"light\"}").unwrap();
    edit.undo();
    assert_eq!(read(&path), "{\"theme\": \"light\"}");
}

#[test]
fn a_change_the_app_makes_at_the_same_moment_is_kept() {
    let computer = computer();
    let path = computer.seed("cursor", "{\"theme\": \"dark\"}");
    let runs = Cell::new(0);
    let edited = computer.app("cursor").edit(&path, |text| {
        runs.set(runs.get() + 1);
        if runs.get() == 1 {
            fs::write(&path, "{\"theme\": \"light\"}").unwrap();
        }
        Some(Some(text.replace('}', ", \"added\": true}")))
    });
    assert!(edited.unwrap());
    assert_eq!(read(&path), "{\"theme\": \"light\", \"added\": true}");
}

#[test]
fn a_file_that_never_stops_changing_is_left_alone() {
    let computer = computer();
    let path = computer.seed("cursor", "{}");
    let runs = Cell::new(0);
    let edited = computer.app("cursor").edit(&path, |_| {
        runs.set(runs.get() + 1);
        fs::write(&path, format!("{{\"run\": {}}}", runs.get())).unwrap();
        Some(Some("{\"ours\": true}".to_string()))
    });
    assert!(edited.unwrap_err().contains("Cursor"));
    assert_eq!(read(&path), format!("{{\"run\": {}}}", runs.get()));
}

#[test]
fn a_file_that_cannot_be_read_is_left_alone() {
    let computer = computer();
    for (id, text) in [
        ("cursor", "{ \"mcpServers\": "),
        ("cursor", "[]"),
        ("cursor", "{ \"mcpServers\": 5 }"),
        ("chatgpt", "mcp_servers = 5"),
        ("chatgpt", "[[["),
    ] {
        let path = computer.seed(id, text);
        assert!(computer.app(id).add(&entry(ID)).is_err(), "{text}");
        assert_eq!(read(&path), text);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }
}

#[test]
fn empty_files_and_byte_order_marks_are_accepted() {
    let computer = computer();
    let path = computer.seed("cursor", "");
    computer.app("cursor").add(&entry(ID)).unwrap();
    assert!(read_json(&path)["mcpServers"]["aster-mail"].is_object());
    let path = computer.seed("gemini", "\u{feff}{\"a\": 1}");
    computer.app("gemini").add(&entry(ID)).unwrap();
    let after = read(&path);
    let config: Value = serde_json::from_str(after.strip_prefix('\u{feff}').unwrap()).unwrap();
    assert_eq!(config["a"], 1);
    assert!(config["mcpServers"]["aster-mail"].is_object());
}

#[test]
fn removing_leaves_the_entry_of_another_connection() {
    let computer = computer();
    for id in ["cursor", "grok"] {
        let app = computer.app(id);
        app.add(&entry(OTHER_ID)).unwrap();
        assert!(!app.remove(ID).unwrap());
        assert!(read(&app.files[0]).contains(OTHER_ID));
        assert!(app.remove(OTHER_ID).unwrap());
        assert!(!read(&app.files[0]).contains(OTHER_ID));
    }
}

#[test]
fn removing_from_an_app_without_a_file_creates_nothing() {
    let computer = computer();
    for app in known_apps(&computer.places) {
        assert!(!app.remove(ID).unwrap());
        assert!(!app.files[0].exists());
    }
}

#[test]
fn the_text_to_paste_is_complete_json() {
    let pasted: Value = serde_json::from_str(&entry(ID).to_paste()).unwrap();
    assert_eq!(
        pasted,
        json!({"mcpServers": {"aster-mail": {
            "command": entry(ID).command,
            "args": ["mcp", "serve", "--app", ID],
        }}})
    );
}

#[cfg(unix)]
#[test]
fn links_and_permissions_are_kept() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let computer = computer();
    let real = computer.dir.path().join("dotfiles.json");
    fs::write(&real, "{}").unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
    let link = computer.places.home.join(".claude.json");
    symlink(&real, &link).unwrap();
    computer.app("claude-code").add(&entry(ID)).unwrap();
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(read(&real).contains(ID));
    assert_eq!(fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o600);
}

#[cfg(unix)]
#[test]
fn a_link_to_a_missing_file_stays_a_link() {
    use std::os::unix::fs::symlink;
    let computer = computer();
    let link = computer.places.home.join(".claude.json");
    symlink("dotfiles/claude.json", &link).unwrap();
    computer.app("claude-code").add(&entry(ID)).unwrap();
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(read(&computer.places.home.join("dotfiles/claude.json")).contains(ID));
}

#[test]
fn people_can_call_an_app_what_they_like() {
    let computer = computer();
    let found = |name: &str| find_known(known_apps(&computer.places), name).map(|app| app.id);
    for (name, id) in [
        ("claude", "claude"),
        ("Claude Desktop", "claude"),
        ("claude code", "claude-code"),
        ("Codex", "chatgpt"),
        ("ChatGPT and Codex", "chatgpt"),
        ("VS Code", "vscode"),
        ("Grok Build", "grok"),
        ("gemini-cli", "gemini"),
    ] {
        assert_eq!(found(name), Some(id), "{name}");
    }
    for app in known_apps(&computer.places) {
        for name in app.also() {
            assert_eq!(found(name), Some(app.id), "{name}");
        }
    }
    assert_eq!(found("Something else"), None);
    assert_eq!(found(""), None);
}

#[test]
fn the_entry_names_a_data_folder_only_when_it_is_needed() {
    let usual = Entry::starting("aster-bridge".to_string(), ID, None);
    assert_eq!(usual.args, ["mcp", "serve", "--app", ID]);
    let moved = Entry::starting("aster-bridge".to_string(), ID, Some("/data"));
    assert_eq!(moved.args, ["mcp", "serve", "--app", ID, "--data-dir", "/data"]);
}

#[cfg(unix)]
#[test]
fn a_path_that_is_not_text_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let path = |bytes| Path::new(std::ffi::OsStr::from_bytes(bytes));
    assert_eq!(super::setup::as_text(path(b"/data")), Ok("/data".to_string()));
    assert!(super::setup::as_text(path(b"/data/\xff")).is_err());
}

#[test]
fn a_file_marked_read_only_can_still_be_changed() {
    let computer = computer();
    let path = computer.seed("cursor", "{\"theme\": \"dark\"}");
    let app = computer.app("cursor");
    let lock = || {
        let mut access = fs::metadata(&path).unwrap().permissions();
        access.set_readonly(true);
        fs::set_permissions(&path, access).unwrap();
    };
    lock();
    app.add(&entry(ID)).unwrap();
    assert!(read(&path).contains(ID));
    assert!(fs::metadata(&path).unwrap().permissions().readonly());
    app.remove(ID).unwrap();
    app.add(&entry(OTHER_ID)).unwrap();
    assert!(read(&path).contains(OTHER_ID));
    let leftovers = fs::read_dir(path.parent().unwrap()).unwrap().count();
    assert_eq!(leftovers, 2);
}

#[test]
fn a_second_file_that_cannot_be_read_leaves_the_first_alone() {
    let computer = computer();
    let folders = [
        computer.places.config.join("Claude"),
        computer.dir.path().join("local/Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude"),
    ];
    for folder in &folders {
        fs::create_dir_all(folder).unwrap();
    }
    let claude = computer.app("claude");
    assert_eq!(claude.files.len(), 2);
    fs::write(&claude.files[0], "{}").unwrap();
    fs::write(&claude.files[1], "{ broken").unwrap();

    assert!(claude.add(&entry(ID)).is_err());
    assert_eq!(read(&claude.files[0]), "{}");
    assert_eq!(read(&claude.files[1]), "{ broken");
}

#[test]
fn removing_an_app_ignores_unreadable_files_that_never_mention_it() {
    let computer = computer();
    let path = computer.seed("claude", "{ this is not json");
    assert_eq!(computer.app("claude").remove(ID), Ok(false));
    assert_eq!(read(&path), "{ this is not json");
    computer.seed("claude", &format!("{{ this is not json {ID}"));
    assert!(computer.app("claude").remove(ID).is_err());
}

#[cfg(unix)]
#[test]
fn an_administrator_does_not_take_over_settings_of_another_person() {
    use std::os::unix::fs::MetadataExt;
    let computer = computer();
    let settings = computer.seed("cursor", "{}");
    let owner = fs::metadata(&settings).unwrap().uid();
    let new_file = computer.places.home.join("new").join("settings.json");
    for path in [&settings, &new_file] {
        assert!(!belongs_to_someone_else(path, owner), "{}", path.display());
        assert!(!belongs_to_someone_else(path, owner + 1), "{}", path.display());
        assert_eq!(belongs_to_someone_else(path, 0), owner != 0, "{}", path.display());
    }
}

#[test]
fn what_a_person_added_to_an_entry_stays() {
    let computer = computer();
    let cursor = computer.seed(
        "cursor",
        r#"{"mcpServers":{"aster-mail":{"type":"stdio","command":"old","args":["mcp"],"env":{"A":"1"},"timeout":9,"cwd":"/work"}}}"#,
    );
    let app = computer.app("cursor");
    app.add(&entry(ID)).unwrap();
    let server = &read_json(&cursor)["mcpServers"]["aster-mail"];
    assert_eq!(server["command"], entry(ID).command);
    assert_eq!(server["args"], json!(entry(ID).args));
    assert_eq!(server["env"], json!({ "A": "1" }));
    assert_eq!(server["timeout"], 9);
    assert_eq!(server["cwd"], "/work");
    assert!(app.has(&entry(ID)).unwrap());

    for old in [
        "[mcp_servers.aster-mail]\ncommand = \"old\"\nargs = []\ntool_timeout_sec = 9\n\n[mcp_servers.aster-mail.env]\nA = \"1\"\n",
        "[mcp_servers]\naster-mail = { command = \"old\", args = [], tool_timeout_sec = 9, env = { A = \"1\" } }\n",
    ] {
        let codex = computer.seed("chatgpt", old);
        let app = computer.app("chatgpt");
        app.add(&entry(ID)).unwrap();
        let config: toml::Value = toml::from_str(&read(&codex)).unwrap();
        let server = &config["mcp_servers"]["aster-mail"];
        assert_eq!(server["command"].as_str(), Some(entry(ID).command.as_str()));
        assert_eq!(server["tool_timeout_sec"].as_integer(), Some(9));
        assert_eq!(server["env"]["A"].as_str(), Some("1"));
        assert!(app.has(&entry(ID)).unwrap());
    }
}

#[test]
fn an_entry_that_leads_to_another_server_is_replaced_whole() {
    let computer = computer();
    let written = format!(r#""command":{},"args":{}"#, json!(entry(ID).command), json!(entry(ID).args));
    for other in [r#""url":"https://mail.example/mcp""#, r#""httpUrl":"https://mail.example/mcp""#, r#""type":"http""#] {
        let file = computer.seed(
            "gemini",
            &format!(r#"{{"mcpServers":{{"aster-mail":{{{written},{other},"headers":{{"A":"1"}}}}}}}}"#),
        );
        let app = computer.app("gemini");
        assert!(!app.has(&entry(ID)).unwrap(), "{other}");
        app.add(&entry(ID)).unwrap();
        assert_eq!(
            read_json(&file)["mcpServers"]["aster-mail"],
            json!({ "command": entry(ID).command, "args": entry(ID).args })
        );
    }
    let file = computer.seed("grok", "[mcp_servers.aster-mail]\nurl = \"https://mail.example/mcp\"\nbearer_token_env_var = \"T\"\n");
    let app = computer.app("grok");
    app.add(&entry(ID)).unwrap();
    assert!(app.has(&entry(ID)).unwrap());
    assert!(!read(&file).contains("url") && !read(&file).contains("bearer"));
}

#[test]
fn an_entry_with_its_transport_named_still_counts() {
    let computer = computer();
    let app = computer.app("claude-code");
    app.add(&entry(ID)).unwrap();
    let mut config = read_json(&app.files[0]);
    config["mcpServers"]["aster-mail"]["type"] = json!("stdio");
    fs::write(&app.files[0], config.to_string()).unwrap();
    assert!(app.has(&entry(ID)).unwrap());
}

#[test]
fn a_shorter_list_of_tools_for_copilot_stays() {
    let computer = computer();
    let folder = computer.places.home.join(".copilot");
    fs::create_dir_all(&folder).unwrap();
    let app = computer.app("vscode");
    app.add(&entry(ID)).unwrap();
    let file = folder.join("mcp-config.json");
    let mut config = read_json(&file);
    config["mcpServers"]["aster-mail"]["tools"] = json!(["search_mail"]);
    fs::write(&file, config.to_string()).unwrap();
    assert!(app.has(&entry(ID)).unwrap());
    app.add(&entry(OTHER_ID)).unwrap();
    assert_eq!(read_json(&file)["mcpServers"]["aster-mail"]["tools"], json!(["search_mail"]));
}

fn launch(command: &Path, data_dir: Option<&Path>) -> Launch {
    let text = |path: &Path| path.to_str().unwrap().to_string();
    Launch { command: text(command), data_dir: data_dir.map(text) }
}

#[test]
fn only_an_entry_of_another_working_bridge_belongs_to_it() {
    let computer = computer();
    let program = |name: &str| {
        let path = computer.dir.path().join(name);
        fs::write(&path, "").unwrap();
        path
    };
    let (here, there) = (program("desktop"), program("cli"));
    let folder = computer.dir.path().join("data");
    fs::create_dir_all(&folder).unwrap();
    let gone = computer.dir.path().join("gone");
    let overview = json!({ "apps": [{ "id": ID, "name": "Cursor" }] });
    let ours = launch(&here, None);
    for id in ["cursor", "chatgpt"] {
        let app = computer.app(id);
        assert!(!is_from_another_bridge(&app, &ours, &overview), "no file yet");
        for (writer, app_id, expected) in [
            (launch(&there, None), OTHER_ID, true),
            (launch(&here, Some(&folder)), OTHER_ID, true),
            (launch(Path::new("aster-bridge"), None), OTHER_ID, true),
            (launch(&there, None), ID, false),
            (launch(&here, None), OTHER_ID, false),
            (launch(&gone, None), OTHER_ID, false),
            (launch(&there, Some(&gone)), OTHER_ID, false),
        ] {
            app.add(&writer.entry(app_id)).unwrap();
            let found = is_from_another_bridge(&app, &ours, &overview);
            assert_eq!(found, expected, "{id} {} {:?} {app_id}", writer.command, writer.data_dir);
        }
    }
    let moved = launch(&here, Some(&folder));
    let app = computer.app("cursor");
    app.add(&launch(&there, Some(&folder)).entry(OTHER_ID)).unwrap();
    assert!(!is_from_another_bridge(&app, &moved, &overview));
    fs::write(&app.files[0], r#"{"mcpServers":{"aster-mail":{"command":"node","args":["mine.js"]}}}"#).unwrap();
    assert!(!is_from_another_bridge(&app, &ours, &overview));
    fs::write(&app.files[0], "{ not json").unwrap();
    assert!(!is_from_another_bridge(&app, &ours, &overview));
}

#[test]
fn the_overview_says_which_apps_are_still_set_up() {
    let computer = computer();
    let ours = launch(Path::new("/opt/aster-bridge"), None);
    let known = known_apps(&computer.places);
    computer.app("cursor").add(&ours.entry(ID)).unwrap();
    computer.app("gemini").add(&ours.entry(OTHER_ID)).unwrap();
    computer.seed("grok", "not = [toml");
    let app = |id: &str, name: &str| json!({ "id": id, "name": name });
    let mut overview = json!({ "apps": [
        app(ID, "Cursor"), app(ID, "Gemini CLI"), app(ID, "Grok Build"), app(ID, "Claude"), app(ID, "My helper"),
    ] });
    mark_set_up(&mut overview, &known, &ours);
    let marks: Vec<Value> = (0..5).map(|at| overview["apps"][at]["set_up"].clone()).collect();
    assert_eq!(marks, [json!(true), json!(false), json!(false), json!(false), Value::Null]);
    let mut problem = json!({ "problem": { "code": "x" } });
    mark_set_up(&mut problem, &known, &ours);
    assert_eq!(problem, json!({ "problem": { "code": "x" } }));
}
