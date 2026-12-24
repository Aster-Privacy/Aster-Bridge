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
use aster_bridge_core::mcp::relay::note_plan;
use aster_bridge_core::mcp::requests::{Preview, Waiting};
use aster_bridge_core::mcp::setup::{known_apps, Entry, KnownApp, Places};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};

use super::{follow, notice, plan_ended, program, relay_from, with_state, Connection, Owner, Relayed};

const NOW: i64 = 1_766_000_000;

fn relayed(args: &[&str]) -> Relayed {
    relay_from(args.iter().map(|arg| arg.to_string()))
}

#[test]
fn an_ordinary_start_opens_the_app() {
    assert_eq!(relayed(&[]), Relayed::No);
    assert_eq!(relayed(&["--service"]), Relayed::No);
    assert_eq!(relayed(&["aster-bridge://link?code=mcp"]), Relayed::No);
}

#[test]
fn an_ai_app_starts_the_connection_instead() {
    assert_eq!(
        relayed(&["mcp", "serve", "--app", "a1"]),
        Relayed::Yes(Connection { app: "a1".to_string(), data_dir: None })
    );
    assert_eq!(
        relayed(&["mcp", "serve", "--data-dir", "/data", "--app", "a1"]),
        Relayed::Yes(Connection { app: "a1".to_string(), data_dir: Some(PathBuf::from("/data")) })
    );
}

#[test]
fn a_broken_connection_command_never_opens_a_window() {
    for args in [
        &["mcp"][..],
        &["mcp", "serve"],
        &["mcp", "serve", "--app"],
        &["mcp", "serve", "--app", ""],
        &["mcp", "serve", "--app", "a1", "--verbose"],
        &["mcp", "serve", "--app", "a1", "--data-dir"],
        &["mcp", "show"],
    ] {
        assert_eq!(relayed(args), Relayed::Broken, "{args:?}");
    }
}

#[test]
fn ai_apps_start_the_program_that_stays_put() {
    let exe = Path::new("/opt/aster/aster-bridge-desktop");
    let path = |wrapper: Option<&str>, image: Option<&str>| {
        program(wrapper.map(str::to_string), image.map(OsStr::new), exe)
    };
    assert_eq!(path(None, None).unwrap(), "/opt/aster/aster-bridge-desktop");
    assert_eq!(path(None, Some("/home/maya/Aster.AppImage")).unwrap(), "/home/maya/Aster.AppImage");
    assert_eq!(path(Some("/run/bin/aster"), Some("/x.AppImage")).unwrap(), "/run/bin/aster");
}

#[test]
fn a_long_windows_path_is_written_the_way_other_apps_expect() {
    let plain = |exe: &str| program(None, None, Path::new(exe)).unwrap();
    assert_eq!(
        plain(r"\\?\C:\Program Files\Aster Bridge\bridge.exe"),
        r"C:\Program Files\Aster Bridge\bridge.exe"
    );
    assert_eq!(
        plain(r"\\?\UNC\server\share\bridge.exe"),
        r"\\?\UNC\server\share\bridge.exe"
    );
}

#[test]
fn a_mac_app_that_was_not_installed_says_what_to_do() {
    for exe in [
        "/private/var/folders/ab/T/AppTranslocation/1F/d/Aster Bridge.app/Contents/MacOS/aster-bridge-desktop",
        "/Volumes/Aster Bridge/Aster Bridge.app/Contents/MacOS/aster-bridge-desktop",
    ] {
        let problem = program(None, None, Path::new(exe)).unwrap_err();
        assert!(problem.contains("Applications folder"), "{problem}");
    }
}

struct Computer {
    dir: tempfile::TempDir,
    owner: Owner,
}

fn computer() -> Computer {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open_with_key(dir.path(), &[5u8; 32]).unwrap());
    let owner = Owner { gateway: None, reachable: false, db, data_dir: dir.path().to_path_buf() };
    Computer { dir, owner }
}

impl Computer {
    fn known(&self) -> Vec<KnownApp> {
        let home = self.dir.path().join("home");
        known_apps(&Places {
            config: home.join("config"),
            home,
            local: None,
            claude_code: None,
            codex: None,
            copilot: None,
        })
    }

    fn claude_file(&self) -> PathBuf {
        self.known().into_iter().find(|app| app.id == "claude").unwrap().files[0].clone()
    }

    async fn connect(&self, name: &str) -> Value {
        self.owner
            .connect(self.known(), name, None, "/opt/aster-bridge".to_string(), false, NOW)
            .await
            .unwrap()
    }

    async fn apps(&self) -> usize {
        let overview = self.owner.send(json!({"do": "overview"}), NOW).await.unwrap();
        assert_eq!(overview["running"], json!(false));
        overview["apps"].as_array().unwrap().len()
    }
}

#[tokio::test]
async fn connecting_a_known_app_sets_it_up() {
    let computer = computer();
    let answer = computer.connect("Claude Desktop").await;
    assert_eq!(answer["app"]["name"], "Claude");
    assert_eq!(answer["added"], json!(true));
    assert_eq!(answer["paste"], json!(null));
    assert_eq!(answer["again"], json!(false));
    let settings = std::fs::read_to_string(computer.claude_file()).unwrap();
    assert!(settings.contains("/opt/aster-bridge"));
    assert!(settings.contains(answer["app"]["id"].as_str().unwrap()));

    let again = computer.connect("claude").await;
    assert_eq!(again["again"], json!(true));
    assert_eq!(computer.apps().await, 1);
}

#[tokio::test]
async fn any_other_app_gets_settings_to_paste() {
    let computer = computer();
    let answer = computer.connect("My helper").await;
    assert_eq!(answer["added"], json!(false));
    assert!(answer["paste"].as_str().unwrap().contains("/opt/aster-bridge"));
    assert!(!answer.to_string().contains("aster_mcp_"));
    assert!(!computer.claude_file().exists());
}

#[tokio::test]
async fn a_failed_setup_leaves_no_app_behind() {
    let computer = computer();
    let file = computer.claude_file();
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "{ broken").unwrap();
    let answer = computer.connect("claude").await;
    assert_eq!(answer["problem"]["code"], "setup");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{ broken");
    assert_eq!(computer.apps().await, 0);
}

#[test]
fn a_notification_shows_a_folder_name_as_written() {
    let title = "Move 2 messages to <b>Tom & Ana</b>";
    assert_eq!(notice(title, false), title);
    assert_eq!(notice(title, true), "Move 2 messages to &lt;b&gt;Tom &amp; Ana&lt;/b&gt;");
}

#[test]
fn an_app_hears_when_the_plan_is_why_bridge_stopped() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(plan_ended(dir.path()), None);
    note_plan(dir.path(), false);
    let why = plan_ended(dir.path()).unwrap();
    assert!(why.contains("plan") && why.contains("https://app.astermail.org/settings/billing"), "{why}");
    note_plan(dir.path(), true);
    assert_eq!(plan_ended(dir.path()), None);
    note_plan(dir.path(), true);
}

#[tokio::test]
async fn a_failed_reconnect_keeps_the_old_access() {
    let computer = computer();
    computer.connect("claude").await;
    let id = computer.owner.send(json!({ "do": "overview" }), NOW).await.unwrap()["apps"][0]["id"].clone();
    computer
        .owner
        .send(json!({ "do": "set_access", "app": id, "mode": "read_only" }), NOW)
        .await
        .unwrap();
    std::fs::write(computer.claude_file(), "{ broken").unwrap();
    let answer = computer
        .owner
        .connect(computer.known(), "claude", Some("automatic".into()), "/opt/aster-bridge".to_string(), false, NOW)
        .await
        .unwrap();
    assert_eq!(answer["problem"]["code"], "setup");
    let overview = computer.owner.send(json!({ "do": "overview" }), NOW).await.unwrap();
    assert_eq!(overview["apps"][0]["mode"], "read_only");
}

#[tokio::test]
async fn a_setup_that_fails_halfway_is_undone() {
    let computer = computer();
    let store = computer.dir.path().join("second.json");
    std::fs::write(&store, "{}").unwrap();
    std::fs::create_dir_all(computer.dir.path().join("second.json.aster-backup")).unwrap();
    let mut known = computer.known();
    let claude = known.iter_mut().find(|app| app.id == "claude").unwrap();
    claude.files.push(store.clone());
    let first = claude.files[0].clone();
    let answer = computer
        .owner
        .connect(known, "claude", None, "/opt/aster-bridge".to_string(), false, NOW)
        .await
        .unwrap();
    assert_eq!(answer["problem"]["code"], "setup");
    assert_eq!(computer.apps().await, 0);
    assert!(!std::fs::read_to_string(first).unwrap().contains("aster-mail"));
    assert_eq!(std::fs::read_to_string(store).unwrap(), "{}");
}

#[tokio::test]
async fn disconnecting_cleans_up_the_other_app() {
    let computer = computer();
    let id = computer.connect("claude").await["app"]["id"].as_str().unwrap().to_string();
    let answer = computer.owner.disconnect(computer.known(), &id, NOW).await.unwrap();
    assert_eq!(answer["removed"], json!(true));
    assert_eq!(answer["left"], json!([]));
    assert_eq!(computer.apps().await, 0);
    assert!(!std::fs::read_to_string(computer.claude_file()).unwrap().contains(&id));

    let again = computer.owner.disconnect(computer.known(), &id, NOW).await.unwrap();
    assert_eq!(again["problem"]["code"], "not_found");
}

#[test]
fn bridge_says_when_ai_apps_cannot_connect_to_it() {
    let state = |bridge_on, reachable| with_state(json!({"on": true}), bridge_on, reachable);
    assert_eq!(state(true, true), json!({"on": true, "running": true, "door_failed": false}));
    assert_eq!(state(true, false), json!({"on": true, "running": false, "door_failed": true}));
    assert_eq!(state(false, false), json!({"on": true, "running": false, "door_failed": false}));
}

#[tokio::test]
async fn no_request_is_waiting_while_bridge_is_stopped() {
    let computer = computer();
    let waiting = computer.owner.send(json!({"do": "waiting"}), NOW).await.unwrap();
    assert_eq!(waiting["waiting"], json!([]));
    let answer = json!({"do": "answer", "id": "one", "yes": true});
    let answered = computer.owner.send(answer, NOW).await.unwrap();
    assert_eq!(answered["problem"]["code"], "not_found");
}

#[tokio::test]
async fn open_requests_are_taken_off_the_screen_when_bridge_stops() {
    let request = Waiting {
        id: "one".to_string(),
        app_id: "claude".to_string(),
        app: "Claude".to_string(),
        preview: Preview {
            title: "Send an email".to_string(),
            fields: Vec::new(),
            body: None,
            people: Vec::new(),
        },
        seconds_left: 300,
        in_app: false,
    };
    let (change, changes) = watch::channel(());
    let (closed, closing) = oneshot::channel::<()>();
    let (shown, mut screen) = mpsc::unbounded_channel();
    let still_open = vec![request];
    let current = still_open.clone();
    tokio::spawn(follow(changes, closing, move || current.clone(), move |requests| {
        let _ = shown.send(requests);
    }));
    change.send_replace(());
    assert_eq!(screen.recv().await, Some(still_open));
    drop(closed);
    assert_eq!(screen.recv().await, Some(Vec::new()));
}

#[tokio::test]
async fn an_app_connected_to_another_bridge_is_replaced_only_when_the_person_agrees() {
    let computer = computer();
    let other = Entry::starting(std::env::current_exe().unwrap().to_str().unwrap().to_string(), "other", None);
    let claude = || computer.known().into_iter().find(|app| app.id == "claude").unwrap();
    claude().add(&other).unwrap();

    let asked = computer.connect("claude").await;
    assert_eq!(asked["problem"]["code"], "other_bridge", "{asked}");
    assert!(claude().has(&other).unwrap());
    assert_eq!(computer.apps().await, 0);

    let agreed = computer
        .owner
        .connect(computer.known(), "claude", None, "/opt/aster-bridge".to_string(), true, NOW)
        .await
        .unwrap();
    assert_eq!(agreed["added"], json!(true));
    assert!(!claude().has(&other).unwrap());
    assert_eq!(computer.connect("claude").await["again"], json!(true));
}

#[tokio::test]
async fn the_overview_shows_an_app_whose_entry_leads_elsewhere() {
    let computer = computer();
    computer.connect("claude").await;
    let program = || Ok("/opt/aster-bridge".to_string());
    let overview = |program| computer.owner.request(computer.known(), program, json!({ "do": "overview" }), NOW);
    assert_eq!(overview(program()).await.unwrap()["apps"][0]["set_up"], json!(true));

    std::fs::write(computer.claude_file(), "{ damaged").unwrap();
    assert_eq!(overview(program()).await.unwrap()["apps"][0]["set_up"], json!(false));
    let unknown = overview(Err("no program".to_string())).await.unwrap();
    assert_eq!(unknown["apps"][0]["set_up"], Value::Null);
}
