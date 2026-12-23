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
use std::sync::Mutex;
use tauri::{
    menu::{IsMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, Wry,
};

use aster_bridge_core::runtime::StopReason;

use crate::{AppState, SharedBridgeState};

pub const HELP_URL: &str = "https://astermail.org/help";
pub const ISSUE_URL: &str = "https://astermail.org/issue";
const QUIT_DRAIN_TIMEOUT_SECS: u64 = 8;
const QUIT_STOP_TIMEOUT_SECS: u64 = 12;

pub struct TrayItems {
    status: MenuItem<Wry>,
    toggle: MenuItem<Wry>,
    sync: MenuItem<Wry>,
}

pub struct TrayMenuState(pub Mutex<Option<TrayItems>>);

pub struct QuitState(pub std::sync::atomic::AtomicBool);

pub struct CloseToTrayState(pub std::sync::atomic::AtomicBool);

pub fn show_main_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

pub fn hide_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
}

fn emit_action(app: &AppHandle, action: &str) {
    if matches!(action, "settings" | "status" | "passwords" | "ai_apps" | "check_updates") {
        show_main_window(app);
    }
    let _ = app.emit("menu_action", action);
}

pub fn open_external(url: &str) {
    let _ = open::that(url);
}

#[cfg(target_os = "macos")]
pub fn install_app_menu(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{AboutMetadataBuilder, Submenu};

    let about_metadata = AboutMetadataBuilder::new()
        .name(Some("Aster Bridge"))
        .version(Some(env!("CARGO_PKG_VERSION")))
        .copyright(Some("Copyright 2026 Aster Communications Inc."))
        .website(Some("https://astermail.org/bridge"))
        .license(Some("AGPL-3.0-or-later"))
        .build();

    let app_menu = Submenu::with_items(
        app,
        "Aster Bridge",
        true,
        &[
            &PredefinedMenuItem::about(app, Some("About Aster Bridge"), Some(about_metadata))?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "check_updates", "Check for Updates…", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "settings", "Settings…", true, Some("CmdOrCtrl+,"))?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::services(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, Some("Hide Aster Bridge"))?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::show_all(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "quit", "Quit Aster Bridge", true, Some("CmdOrCtrl+Q"))?,
        ],
    )?;

    let edit_menu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;

    let view_menu = Submenu::with_items(
        app,
        "View",
        true,
        &[
            &MenuItem::with_id(app, "status", "Status", true, Some("CmdOrCtrl+1"))?,
            &MenuItem::with_id(app, "passwords", "App Passwords", true, Some("CmdOrCtrl+2"))?,
            &MenuItem::with_id(app, "ai_apps", "AI Apps", true, Some("CmdOrCtrl+3"))?,
            &MenuItem::with_id(app, "settings", "Settings", true, Some("CmdOrCtrl+4"))?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "sync_now", "Sync Now", true, Some("CmdOrCtrl+R"))?,
            &MenuItem::with_id(app, "toggle_bridge", "Start or Stop Bridge", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::fullscreen(app, None)?,
        ],
    )?;

    let window_menu = Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, Some("Zoom"))?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "show", "Aster Bridge", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;

    let help_menu = Submenu::with_items(
        app,
        "Help",
        true,
        &[
            &MenuItem::with_id(app, "help", "Aster Bridge Help", true, None::<&str>)?,
            &MenuItem::with_id(app, "report_issue", "Report an Issue…", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "open_logs", "Open Data Folder", true, None::<&str>)?,
        ],
    )?;

    let menu = Menu::with_items(app, &[&app_menu, &edit_menu, &view_menu, &window_menu, &help_menu])?;
    app.set_menu(menu)?;
    Ok(())
}

pub fn handle_menu_action(app: &AppHandle, id: &str) {
    match id {
        "show" => show_main_window(app),
        "quit" => request_quit(app),
        "help" => open_external(HELP_URL),
        "report_issue" => open_external(ISSUE_URL),
        "open_logs" => {
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state: tauri::State<AppState> = handle.state();
                let dir = state.0.lock().await.config.data_dir.clone();
                let _ = open::that(dir);
            });
        }
        "settings" | "status" | "passwords" | "ai_apps" | "check_updates" | "sync_now"
        | "toggle_bridge" => {
            emit_action(app, id)
        }
        _ => {}
    }
}

#[cfg(target_os = "macos")]
fn tray_icon_bytes(_app: &tauri::App) -> &'static [u8] {
    include_bytes!("../icons/tray_template@2x.png")
}

#[cfg(target_os = "windows")]
fn tray_icon_bytes(app: &tauri::App) -> &'static [u8] {
    let scale = app
        .handle()
        .primary_monitor()
        .ok()
        .flatten()
        .map(|monitor| monitor.scale_factor())
        .unwrap_or(1.0);
    if scale >= 1.75 {
        include_bytes!("../icons/tray_32.png")
    } else if scale >= 1.375 {
        include_bytes!("../icons/tray_24.png")
    } else if scale >= 1.125 {
        include_bytes!("../icons/tray_20.png")
    } else {
        include_bytes!("../icons/tray_16.png")
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn tray_icon_bytes(_app: &tauri::App) -> &'static [u8] {
    include_bytes!("../icons/tray_32.png")
}

pub fn build_tray(app: &tauri::App) -> tauri::Result<tauri::tray::TrayIcon> {
    let status = MenuItem::with_id(app, "tray_status", "Bridge: Starting…", false, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle_bridge", "Start Bridge", false, None::<&str>)?;
    let sync = MenuItem::with_id(app, "sync_now", "Sync Now", false, None::<&str>)?;
    let show = MenuItem::with_id(app, "show", "Open Aster Bridge", true, None::<&str>)?;
    let settings = MenuItem::with_id(app, "settings", "Settings…", true, None::<&str>)?;
    let updates = MenuItem::with_id(app, "check_updates", "Check for Updates…", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Aster Bridge", true, None::<&str>)?;
    let status_separator = PredefinedMenuItem::separator(app)?;
    let actions_separator = PredefinedMenuItem::separator(app)?;
    let quit_separator = PredefinedMenuItem::separator(app)?;
    let mut items: Vec<&dyn IsMenuItem<Wry>> = vec![
        &status,
        &status_separator,
        &toggle,
        &sync,
        &actions_separator,
        &show,
        &settings,
    ];
    if !crate::package_managed::updater_disabled() {
        items.push(&updates);
    }
    items.push(&quit_separator);
    items.push(&quit);
    let menu = Menu::with_items(app, &items)?;

    let icon = tauri::image::Image::from_bytes(tray_icon_bytes(app))?;

    let builder = TrayIconBuilder::with_id("aster-bridge")
        .icon(icon)
        .icon_as_template(cfg!(target_os = "macos"))
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .tooltip("Aster Bridge")
        .on_menu_event(|app, event| handle_menu_action(app, event.id.as_ref()))
        .on_tray_icon_event(|tray, event| {
            if cfg!(target_os = "macos") {
                return;
            }
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    let tray = builder.build(app)?;
    let items: tauri::State<TrayMenuState> = app.state();
    if let Ok(mut guard) = items.0.lock() {
        *guard = Some(TrayItems { status, toggle, sync });
    }
    Ok(tray)
}

pub fn refresh_tray(app: &AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let state: tauri::State<AppState> = handle.state();
        let (signed_in, linked, running, port, db) = {
            let guard = state.0.lock().await;
            (
                guard.session.is_some(),
                guard.identity.device_id.is_some(),
                guard.running(),
                guard.bound_ports().imap,
                guard.db.clone(),
            )
        };
        let pending = db.outbox_pending_count().unwrap_or(0);
        let status_text = crate::guard_status::tray_status_text(
            signed_in,
            linked,
            crate::guard_status::restore_state(),
            running,
            pending,
            port,
        );
        let toggle_text = if running { "Stop Bridge" } else { "Start Bridge" };
        let menu_state: tauri::State<TrayMenuState> = handle.state();
        let guard = menu_state.0.lock();
        if let Ok(guard) = guard {
            if let Some(items) = guard.as_ref() {
                let _ = items.status.set_text(&status_text);
                let _ = items.toggle.set_text(toggle_text);
                let _ = items.toggle.set_enabled(signed_in);
                let _ = items.sync.set_enabled(running);
            }
        }
    });
}

pub fn start_tray_refresh_loop(app: &AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tick.tick().await;
            refresh_tray(&handle);
        }
    });
}

async fn outbox_pending(state: &SharedBridgeState) -> usize {
    let db = {
        let guard = state.lock().await;
        if !guard.running() {
            return 0;
        }
        guard.db.clone()
    };
    db.outbox_pending_count().unwrap_or(0)
}

pub async fn finish_work(shared: &SharedBridgeState, on_wait: impl Fn()) -> bool {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(QUIT_DRAIN_TIMEOUT_SECS);
    let mut waited = false;
    while outbox_pending(shared).await > 0 && tokio::time::Instant::now() < deadline {
        if !waited {
            tracing::info!("quit: waiting for queued messages to send");
            waited = true;
            on_wait();
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let stop = async {
        let mut guard = shared.lock().await;
        let was_running = guard.running();
        guard.stop_runtime_and_wait(StopReason::UserRequested).await;
        was_running
    };
    match tokio::time::timeout(std::time::Duration::from_secs(QUIT_STOP_TIMEOUT_SECS), stop).await {
        Ok(was_running) => was_running,
        Err(_) => {
            tracing::warn!("quit: some work was still running");
            true
        }
    }
}

pub fn handle_close_request(app: &AppHandle) {
    use std::sync::atomic::Ordering;
    let keep_running = app.state::<CloseToTrayState>().0.load(Ordering::SeqCst);
    hide_main_window(app);
    if !keep_running {
        request_quit(app);
    }
}

pub fn request_quit(app: &AppHandle) {
    use std::sync::atomic::Ordering;
    let quitting: tauri::State<QuitState> = app.state();
    if quitting.0.swap(true, Ordering::SeqCst) {
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let state: tauri::State<AppState> = handle.state();
        let shared = state.0.clone();
        finish_work(&shared, || refresh_tray(&handle)).await;
        {
            use tauri_plugin_window_state::{AppHandleExt, StateFlags};
            let _ = handle.save_window_state(StateFlags::all());
        }
        tracing::info!("quit: exiting");
        handle.exit(0);
    });
}
