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
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(all(unix, not(target_os = "macos")))]
mod a11y_bus;
mod ai_apps;
mod autostart;
#[cfg(target_os = "macos")]
mod dock_icon;
mod guard_status;
mod package_managed;
mod shell;
mod webkit_sandbox;

use aster_bridge_core::{api_client, auth, cert_trust, config, crypto, data_owner, db, diagnostics, imap, ops, port_picker, runtime, sign_in_notice, sync, tls};

use aster_bridge_core::mcp::documents;
use aster_bridge_core::mcp::relay::note_plan;
use aster_bridge_core::mcp::requests::Waiting;
use aster_bridge_core::mcp::setup::{known_apps, KnownApp, Places};

use std::sync::Arc;
use tauri::{Emitter, Manager, State, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tracing_subscriber::EnvFilter;

const DATA_NOT_CLEARED: &str = "user_data_not_cleared";

struct BridgeState {
    config: config::BridgeConfig,
    session: Option<Arc<RwLock<auth::session::Session>>>,
    db: Arc<db::Database>,
    client: Arc<api_client::ApiClient>,
    passwords: Option<Arc<auth::app_passwords::AppPasswords>>,
    runtime: Option<runtime::RunningBridge>,
    stopped_runtimes: Vec<runtime::RunningBridge>,
    ai_apps: Option<ai_apps::Session>,
    tls_server_config: Option<Arc<rustls::ServerConfig>>,
    identity: auth::device_identity::DeviceIdentity,
    pending_code: Option<String>,
    pending_code_normalized: Option<String>,
    pending_expires_in: Option<u64>,
    display_name: Option<String>,
    profile_picture: Option<String>,
    profile_color: Option<String>,
    plan_code: Option<String>,
    has_bridge_access: bool,
    plan_info_loaded: bool,
    port_conflict: Option<PortConflict>,
}

#[derive(serde::Serialize, Clone)]
struct PortConflict {
    service: &'static str,
    port: u16,
    held_by_bridge: bool,
}

impl BridgeState {
    fn running(&self) -> bool {
        self.runtime.as_ref().is_some_and(|r| r.is_running())
    }

    fn bound_ports(&self) -> runtime::BoundPorts {
        self.runtime
            .as_ref()
            .filter(|r| r.is_running())
            .map(|r| r.bound_ports())
            .unwrap_or_default()
    }

    fn service_running(&self, service: runtime::Service) -> bool {
        self.runtime
            .as_ref()
            .is_some_and(|r| r.service_running(service))
    }

    fn stop_runtime(&mut self, reason: runtime::StopReason) {
        self.ai_apps = None;
        self.stopped_runtimes.retain(|r| !r.is_drained());
        if let Some(running) = self.runtime.take() {
            running.stop(reason);
            self.stopped_runtimes.push(running);
        }
    }

    async fn stop_runtime_and_wait(&mut self, reason: runtime::StopReason) {
        self.ai_apps = None;
        let stopped = std::mem::take(&mut self.stopped_runtimes);
        for running in self.runtime.take().into_iter().chain(stopped) {
            running.stop_and_wait(reason.clone()).await;
        }
    }
}

impl BridgeState {
    async fn make_room_for(&mut self, session: &auth::session::Session) -> Result<(), String> {
        self.stop_runtime_and_wait(runtime::StopReason::UserRequested).await;
        self.session = None;
        self.passwords = None;
        let user_id = session.user_id.to_string();
        let device_id = self.identity.device_id.map(|id| id.to_string()).unwrap_or_default();
        let addresses = session.addresses();
        let arrival = data_owner::Arrival { user_id: &user_id, device_id: &device_id, addresses: &addresses };
        let was_cleared = match data_owner::take_over(&self.db, &self.config.data_dir, &arrival, None) {
            Ok(was_cleared) => was_cleared,
            Err(e) => {
                tracing::error!("the previous account's data was not cleared: {}", e);
                self.forget_account();
                if matches!(e, data_owner::TakeOverError::NotCleared(_)) {
                    unlink_device(self);
                }
                return Err(DATA_NOT_CLEARED.to_string());
            }
        };
        if was_cleared {
            tracing::info!("cleared the data of the account that was linked before");
            self.forget_account();
        }
        session.use_only_its_storage_keys();
        Ok(())
    }

    async fn forget_discarded_sign_in(&self) {
        match &self.session {
            Some(session) => session.read().await.use_only_its_storage_keys(),
            None => crypto::envelope::forget_storage_envelope_keys(),
        }
    }

    fn forget_account(&mut self) {
        aster_bridge_core::crypto::own_address::clear_all_learned();
        aster_bridge_core::crypto::sender_key_directory::invalidate_all();
        crypto::envelope::forget_storage_envelope_keys();
        self.session = None;
        self.passwords = None;
        self.display_name = None;
        self.profile_picture = None;
        self.profile_color = None;
        self.plan_code = None;
        self.has_bridge_access = false;
        self.plan_info_loaded = false;
        self.pending_code = None;
        self.pending_code_normalized = None;
        self.pending_expires_in = None;
    }
}

type SharedBridgeState = Arc<AsyncMutex<BridgeState>>;

struct AppState(SharedBridgeState);

struct TrayState(std::sync::Mutex<Option<tauri::tray::TrayIcon>>);

struct PendingDeepLink(std::sync::Mutex<Option<String>>);

struct ServiceLaunch(std::sync::atomic::AtomicBool);

#[cfg(windows)]
fn read_text_scale_factor() -> f64 {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey("Software\\Microsoft\\Accessibility")
        .and_then(|key| key.get_value::<u32, _>("TextScaleFactor"))
        .map(|pct| (pct as f64 / 100.0).clamp(1.0, 2.25))
        .unwrap_or(1.0)
}

#[derive(serde::Serialize)]
struct BridgeStatusResponse {
    connected: bool,
    imap_running: bool,
    smtp_running: bool,
    jmap_running: bool,
    pop3_running: bool,
    carddav_running: bool,
    email: String,
    display_name: Option<String>,
    profile_picture: Option<String>,
    profile_color: Option<String>,
    plan_code: Option<String>,
    has_bridge_access: bool,
    plan_info_loaded: bool,
    import_progress: Option<imap::append::ImportProgress>,
    port_conflict: Option<PortConflict>,
    insecure_sign_in: Option<sign_in_notice::InsecureSignIn>,
    unverified_recipient_keys: Vec<String>,
    update_required: bool,
    activates_at: Option<String>,
    activation_pending: bool,
    sign_in_again: bool,
    linked: bool,
    reconnecting: bool,
    link_attention: Option<&'static str>,
}

#[derive(serde::Serialize, Default)]
struct UserPreferencesResponse {
    theme: Option<String>,
    color_theme: Option<String>,
    accent_color: Option<String>,
    accent_color_hover: Option<String>,
    custom_theme_seed: Option<String>,
    custom_theme_overrides: std::collections::HashMap<String, String>,
    font_choice: Option<String>,
    font_size_scale: Option<serde_json::Value>,
    reduce_motion: Option<bool>,
    compact_mode: Option<bool>,
    high_contrast: Option<bool>,
    reduce_transparency: Option<bool>,
    link_underlines: Option<bool>,
    dyslexia_font: Option<bool>,
    text_spacing: Option<bool>,
    color_vision_mode: Option<String>,
    toast_position: Option<String>,
}

#[derive(serde::Serialize)]
struct SetupCodeResponse {
    code: String,
    expires_in: u64,
    device_fingerprint: String,
}

#[derive(serde::Serialize)]
struct SetupStatusResponse {
    status: String,
    done: bool,
}

#[derive(serde::Serialize)]
struct ConnectionInfoResponse {
    imap_host: String,
    imap_port: u16,
    smtp_host: String,
    smtp_port: u16,
    jmap_host: String,
    jmap_port: u16,
    jmap_url: String,
    jmap_enabled: bool,
    tls_enabled: bool,
    imap_implicit_tls_port: u16,
    smtp_implicit_tls_port: u16,
    jmap_https_enabled: bool,
    pop3_port: u16,
    pop3s_port: u16,
    carddav_port: u16,
    carddav_url: String,
    caldav_url: String,
    carddav_enabled: bool,
    carddav_https_enabled: bool,
}

#[derive(serde::Serialize)]
struct TlsInfoResponse {
    tls_enabled: bool,
    fingerprint_sha256: Option<String>,
    cert_path: String,
    imap_implicit_tls_port: u16,
    smtp_implicit_tls_port: u16,
    jmap_https_enabled: bool,
}

#[derive(serde::Serialize)]
struct AppPasswordEntry {
    id: String,
    label: String,
    created_at: String,
    last_used_at: Option<i64>,
    last_client: Option<String>,
    use_count: i64,
}

#[tauri::command]
async fn get_bridge_status(state: State<'_, AppState>) -> Result<BridgeStatusResponse, String> {
    let guard = state.0.lock().await;

    let mut email = String::new();
    let mut connected = false;

    if let Some(ref session) = guard.session {
        let session_guard = session.read().await;
        email = session_guard.default_sender_address();
        connected = true;
    }

    let imap_running = guard.service_running(runtime::Service::Imap);
    let smtp_running = guard.service_running(runtime::Service::Smtp);
    let jmap_running = guard.service_running(runtime::Service::Jmap);
    let pop3_running = guard.service_running(runtime::Service::Pop3);
    let carddav_running = guard.service_running(runtime::Service::Carddav);

    Ok(BridgeStatusResponse {
        connected,
        imap_running,
        smtp_running,
        jmap_running,
        pop3_running,
        carddav_running,
        email,
        display_name: guard.display_name.clone(),
        profile_picture: guard.profile_picture.clone(),
        profile_color: guard.profile_color.clone(),
        plan_code: guard.plan_code.clone(),
        has_bridge_access: guard.has_bridge_access,
        plan_info_loaded: guard.plan_info_loaded,
        import_progress: imap::append::current_import_progress(),
        port_conflict: guard.port_conflict.clone(),
        insecure_sign_in: sign_in_notice::last_insecure(),
        unverified_recipient_keys: guard.db.recipient_pin_unverified_notice_marks().unwrap_or_default(),
        update_required: aster_bridge_core::account_state::current()
            == aster_bridge_core::account_state::AccountState::UpdateRequired,
        activates_at: guard_status::held_activation(&guard.config.data_dir, connected),
        activation_pending: guard_status::is_held(&guard.config.data_dir, connected),
        sign_in_again: aster_bridge_core::account_state::current()
            == aster_bridge_core::account_state::AccountState::SignInAgain,
        linked: guard.identity.device_id.is_some(),
        reconnecting: guard_status::reconnecting(
            guard.identity.device_id.is_some(),
            connected,
            guard_status::restore_state(),
        ),
        link_attention: guard_status::link_attention(
            guard.identity.device_id.is_some(),
            connected,
            guard_status::restore_state(),
            guard_status::restore_keystore_problem(),
        ),
    })
}

#[tauri::command]
async fn retry_restore(app_handle: tauri::AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    {
        let guard = state.0.lock().await;
        if guard.identity.device_id.is_none() || guard.session.is_some() {
            return Ok(false);
        }
    }
    let generation = guard_status::SIGN_IN_GENERATION.advance();
    guard_status::set_restore_state(guard_status::RestoreState::Reconnecting, false);
    let _ = app_handle.emit("state_updated", ());
    shell::refresh_tray(&app_handle);
    tauri::async_runtime::spawn(async move {
        restore_linked_device(&app_handle, generation).await;
    });
    Ok(true)
}

fn is_current<T>(current: &Option<Arc<T>>, used: &Arc<T>) -> bool {
    current.as_ref().is_some_and(|current| Arc::ptr_eq(current, used))
}

static APP: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();

fn show_requests() -> impl Fn(Vec<Waiting>) + Send + 'static {
    let shown = std::sync::Mutex::new(std::collections::HashSet::new());
    move |waiting| {
        let Some(app) = APP.get() else {
            return;
        };
        let _ = app.emit("ai_requests", &waiting);
        let mut shown = shown.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let asks_here = waiting.iter().filter(|request| !request.in_app);
        let newest = asks_here.clone().rev().find(|request| !shown.contains(&request.id));
        if let Some(request) = newest {
            use tauri_plugin_notification::NotificationExt;
            let _ = app
                .notification()
                .builder()
                .title(format!("{} is asking first", request.app))
                .body(ai_apps::notice(&request.preview.title, cfg!(target_os = "linux")))
                .show();
            shell::show_main_window(app);
        }
        *shown = asks_here.map(|request| request.id.clone()).collect();
    }
}

async fn ai_apps_owner(state: &State<'_, AppState>) -> ai_apps::Owner {
    let guard = state.0.lock().await;
    ai_apps::Owner {
        gateway: guard.ai_apps.as_ref().map(|session| session.gateway.clone()),
        reachable: guard.ai_apps.as_ref().is_some_and(ai_apps::Session::is_reachable),
        db: guard.db.clone(),
        data_dir: guard.config.data_dir.clone(),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

fn known_ai_apps() -> Vec<KnownApp> {
    Places::here().map(|places| known_apps(&places)).unwrap_or_default()
}

#[tauri::command]
async fn ai_apps_request(state: State<'_, AppState>, request: serde_json::Value) -> Result<serde_json::Value, String> {
    ai_apps_owner(&state)
        .await
        .request(known_ai_apps(), ai_apps::this_program(), request, unix_now())
        .await
}

#[tauri::command]
fn ai_apps_known() -> Vec<serde_json::Value> {
    known_ai_apps()
        .iter()
        .map(|app| serde_json::json!({ "id": app.id, "name": app.name, "also": app.also(), "found": app.found }))
        .collect()
}

#[tauri::command]
async fn ai_apps_connect(state: State<'_, AppState>, name: String, mode: Option<String>, replace: bool) -> Result<serde_json::Value, String> {
    if !state.0.lock().await.has_bridge_access {
        return Err("bridge_access_required".to_string());
    }
    let program = match ai_apps::this_program() {
        Ok(program) => program,
        Err(problem) => return Ok(serde_json::json!({ "problem": { "code": "setup", "text": problem } })),
    };
    ai_apps_owner(&state)
        .await
        .connect(known_ai_apps(), &name, mode, program, replace, unix_now())
        .await
}

#[tauri::command]
async fn ai_apps_disconnect(state: State<'_, AppState>, id: String) -> Result<serde_json::Value, String> {
    ai_apps_owner(&state).await.disconnect(known_ai_apps(), &id, unix_now()).await
}

fn notify_link_problem(app_handle: &tauri::AppHandle, keystore_problem: bool) {
    use tauri_plugin_notification::NotificationExt;
    let body = if keystore_problem {
        "Aster Bridge can't open its saved sign-in because your system's secure storage is locked or unavailable. Your email app won't get new mail until you open Aster Bridge."
    } else {
        "Aster Bridge couldn't reconnect to your account. Your email app won't get new mail until you open Aster Bridge."
    };
    let _ = app_handle
        .notification()
        .builder()
        .title("Aster Bridge isn't connected")
        .body(body)
        .show();
}

fn notify_update_required(app_handle: &tauri::AppHandle) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app_handle
        .notification()
        .builder()
        .title("Update Aster Bridge")
        .body("Your account requires a newer version. Open Aster Bridge, install the update and try again.")
        .show();
}

fn notify_link_removed(app_handle: &tauri::AppHandle) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app_handle
        .notification()
        .builder()
        .title("Link Aster Bridge again")
        .body("This device was removed from your account. Open Aster Bridge to link it again.")
        .show();
}

#[tauri::command]
async fn finish_work(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    let was_running = shell::finish_work(&state.0, || shell::refresh_tray(&app)).await;
    shell::refresh_tray(&app);
    Ok(was_running)
}

#[tauri::command]
async fn start_bridge(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let result = start_bridge_inner(&state).await;
    shell::refresh_tray(&app);
    result
}

async fn start_bridge_inner(state: &State<'_, AppState>) -> Result<(), String> {
    start_runtime(&state.0).await.map_err(|e| match e {
        runtime::StartError::PortUnavailable { .. } => e.code().to_string(),
        other => other.to_string(),
    })
}

const RESTART_ATTEMPTS: u32 = 6;
const RESTART_RETRY_DELAY_MS: u64 = 300;

#[tauri::command]
async fn restart_bridge(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.0.lock().await.stop_runtime(runtime::StopReason::UserRequested);
    let mut result = start_bridge_inner(&state).await;
    for _ in 1..RESTART_ATTEMPTS {
        if !matches!(&result, Err(code) if code == "port_unavailable") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(RESTART_RETRY_DELAY_MS)).await;
        result = start_bridge_inner(&state).await;
    }
    shell::refresh_tray(&app);
    let _ = app.emit("state_updated", ());
    result
}

#[tauri::command]
async fn use_alternate_ports(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    {
        let mut guard = state.0.lock().await;
        if guard.running() {
            return Err("bridge_running".to_string());
        }
        let (imap_port, smtp_port) =
            port_picker::pick_alternate_ports(runtime::LOOPBACK_HOST, &guard.config)?;
        let mut candidate = guard.config.clone();
        candidate.imap_port = imap_port;
        candidate.smtp_port = smtp_port;
        config::validate_ports(&candidate)?;
        config::save_config(&candidate)?;
        tracing::info!("moved IMAP to port {} and SMTP to port {}", imap_port, smtp_port);
        guard.config = candidate;
        guard.port_conflict = None;
    }
    let result = start_bridge_inner(&state).await;
    shell::refresh_tray(&app);
    let _ = app.emit("state_updated", ());
    result
}

async fn start_runtime(shared: &SharedBridgeState) -> Result<(), runtime::StartError> {
    let result = start_runtime_inner(shared).await;
    let mut guard = shared.lock().await;
    guard.port_conflict = match &result {
        Err(runtime::StartError::PortUnavailable {
            service,
            port,
            held_by_bridge,
            ..
        }) => Some(PortConflict {
            service: service.label(),
            port: *port,
            held_by_bridge: *held_by_bridge,
        }),
        _ => None,
    };
    result
}

async fn start_runtime_inner(shared: &SharedBridgeState) -> Result<(), runtime::StartError> {
    let (session, client, retry_delay) = {
        let guard = shared.lock().await;
        if guard.running() {
            return Ok(());
        }
        let session = guard
            .session
            .clone()
            .ok_or(runtime::StartError::NotSignedIn)?;
        let tuning = runtime::RuntimeTuning::for_config(&guard.config);
        (session, guard.client.clone(), tuning.plan_retry_delay)
    };

    let plan_result = runtime::check_bridge_access(&client, &session, retry_delay).await;

    let mut guard = shared.lock().await;
    if guard.running() {
        return Ok(());
    }
    if !is_current(&guard.session, &session) {
        return Err(runtime::StartError::NotSignedIn);
    }
    let grant = match plan_result {
        Ok(grant) => {
            guard.has_bridge_access = true;
            guard.plan_code = Some(grant.plan_code().to_string());
            guard.plan_info_loaded = true;
            note_plan(&guard.config.data_dir, true);
            grant
        }
        Err(e) => {
            if let runtime::StartError::BridgeAccessRequired { plan_code } = &e {
                guard.has_bridge_access = false;
                if plan_code.is_some() {
                    guard.plan_code = plan_code.clone();
                }
                guard.plan_info_loaded = true;
                note_plan(&guard.config.data_dir, false);
            }
            return Err(e);
        }
    };
    let device_id = guard
        .identity
        .device_id
        .ok_or(runtime::StartError::NotSignedIn)?;

    let passwords = match guard.passwords.as_ref() {
        Some(p) => p.clone(),
        None => {
            let pw = Arc::new(auth::app_passwords::AppPasswords::new(guard.db.clone()));
            guard.passwords = Some(pw.clone());
            pw
        }
    };

    let deps = runtime::RuntimeDeps {
        session: session.clone(),
        db: guard.db.clone(),
        client: client.clone(),
        passwords,
    };
    let opts = runtime::StartOptions {
        config: guard.config.clone(),
        tls: guard.tls_server_config.clone(),
        device_id,
        signing_key: guard.identity.ed25519_signing_key.clone(),
        profile: runtime::ClientProfile::Desktop,
        tuning: runtime::RuntimeTuning::for_config(&guard.config),
        network: aster_bridge_core::network::NetworkPolicy::loopback(),
    };
    let running = runtime::BridgeRuntime::start(grant, deps, opts).await?;
    if running.bound_ports().apply_to_config(&mut guard.config) {
        let _ = config::save_config(&guard.config);
    }
    let gateway = running.ai_apps(session, guard.db.clone(), client);
    guard.runtime = Some(running);
    guard.ai_apps = Some(ai_apps::Session::open(&guard.config.data_dir, gateway, show_requests()).await);
    Ok(())
}

#[tauri::command]
async fn stop_bridge(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let result = stop_bridge_inner(&state).await;
    shell::refresh_tray(&app);
    result
}

async fn stop_bridge_inner(state: &State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.0.lock().await;

    guard.stop_runtime(runtime::StopReason::UserRequested);

    tracing::info!("bridge stopped");

    Ok(())
}

fn forget_ai_app_keys(data_dir: &std::path::Path) {
    if let Err(e) = aster_bridge_core::mcp::keys::remove_all(data_dir) {
        tracing::warn!("the keys of AI apps were not removed: {}", e);
    }
}

async fn clear_signed_out_storage(db: &db::Database, data_dir: &std::path::Path) -> Result<(), String> {
    let cleared = db.clear_user_data_or_defer(data_dir).await;
    aster_bridge_core::guard::pending::clear(data_dir);
    forget_ai_app_keys(data_dir);
    cleared
}

fn finish_earlier_sign_out(
    db: &db::Database,
    data_dir: &std::path::Path,
    device_linked: bool,
) -> Result<(), String> {
    match db.finish_pending_clear(data_dir, device_linked) {
        Ok(true) => {
            tracing::info!("finished clearing user data left by an earlier sign-out");
            Ok(())
        }
        Ok(false) => Ok(()),
        Err(e) => {
            tracing::error!("stored user data is still waiting to be cleared: {}", e);
            Err("user_data_not_cleared".to_string())
        }
    }
}

fn unlink_device(guard: &mut BridgeState) {
    let data_dir = guard.config.data_dir.clone();
    note_plan(&data_dir, true);
    let _ = auth::device_identity::clear_device_id(&data_dir);
    auth::device_identity::clear_passphrase(&data_dir);
    aster_bridge_core::guard::pending::clear(&data_dir);
    guard.identity.device_id = None;
    guard.session = None;
    guard.display_name = None;
    guard.profile_picture = None;
    guard.profile_color = None;
    guard.plan_code = None;
    guard.has_bridge_access = false;
    guard.passwords = None;
    guard.stop_runtime(runtime::StopReason::UserRequested);
    crypto::envelope::forget_storage_envelope_keys();
}

fn note_pairing(guard: &BridgeState) -> Result<(), String> {
    let device_id = guard.identity.device_id.map(|id| id.to_string()).unwrap_or_default();
    guard.db.note_pairing(&device_id)
}

fn note_new_link(guard: &mut BridgeState) -> Result<(), String> {
    if let Err(e) = note_pairing(guard) {
        tracing::error!("could not note the new link: {}", e);
        unlink_device(guard);
        return Err("user_data_not_cleared".to_string());
    }
    Ok(())
}

#[test]
fn a_new_sign_in_starts_only_after_an_earlier_sign_out_is_finished() {
    let dir = tempfile::tempdir().unwrap();
    let db = db::Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
    db.set_sync_state("cursor", "earlier").unwrap();
    let note = dir.path().join("user_data_clear_pending");
    std::fs::write(&note, b"").unwrap();

    db.with_conn(|conn| conn.execute_batch("ALTER TABLE outbox RENAME TO outbox_aside;"))
        .unwrap();
    assert_eq!(
        finish_earlier_sign_out(&db, dir.path(), false),
        Err("user_data_not_cleared".to_string())
    );
    assert!(note.exists());

    db.with_conn(|conn| conn.execute_batch("ALTER TABLE outbox_aside RENAME TO outbox;"))
        .unwrap();
    assert_eq!(finish_earlier_sign_out(&db, dir.path(), false), Ok(()));
    assert!(!note.exists());
    assert!(db.get_sync_state("cursor").unwrap().is_none());

    db.set_sync_state("cursor", "current").unwrap();
    assert_eq!(finish_earlier_sign_out(&db, dir.path(), true), Ok(()));
    assert_eq!(finish_earlier_sign_out(&db, dir.path(), false), Ok(()));
    assert_eq!(db.get_sync_state("cursor").unwrap().as_deref(), Some("current"));
}

#[test]
fn a_new_link_is_not_kept_when_it_cannot_be_noted() {
    let dir = tempfile::tempdir().unwrap();
    use_test_secrets();
    let db = Arc::new(db::Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
    let mut identity = auth::device_identity::get_or_create_identity(dir.path()).unwrap();
    let device_id = "11111111-1111-4111-8111-111111111111".parse().unwrap();
    auth::device_identity::set_device_id(dir.path(), device_id).unwrap();
    identity.device_id = Some(device_id);
    let mut guard = BridgeState {
        config: config::BridgeConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        },
        session: None,
        db: db.clone(),
        client: Arc::new(api_client::ApiClient::new()),
        passwords: None,
        runtime: None,
        stopped_runtimes: Vec::new(),
        tls_server_config: None,
        identity,
        pending_code: None,
        pending_code_normalized: None,
        pending_expires_in: None,
        display_name: None,
        profile_picture: None,
        profile_color: None,
        plan_code: None,
        has_bridge_access: false,
        plan_info_loaded: false,
        port_conflict: None,
        ai_apps: None,
    };

    assert_eq!(note_new_link(&mut guard), Ok(()));
    assert_eq!(guard.identity.device_id, Some(device_id));

    let held = dir.path().join("guard_pending.json");
    std::fs::write(&held, b"{}").unwrap();
    db.with_conn(|conn| conn.execute_batch("ALTER TABLE sync_state RENAME TO sync_state_aside;"))
        .unwrap();
    assert_eq!(
        note_new_link(&mut guard),
        Err("user_data_not_cleared".to_string())
    );
    assert_eq!(guard.identity.device_id, None);
    assert!(!held.exists());
    let stored = auth::device_identity::get_or_create_identity(dir.path()).unwrap();
    assert_eq!(stored.device_id, None);
}

#[tokio::test]
async fn desktop_sign_out_preserves_account_history_and_clears_session_data() {
    let dir = tempfile::tempdir().unwrap();
    let db = db::Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
    db.set_sync_state("cursor", "last").unwrap();
    let first = db.claim_opening("one", "record", "item", true).unwrap();
    let pending = dir.path().join("guard_pending.json");
    std::fs::write(&pending, b"{}").unwrap();
    let floors = dir.path().join("vault_floor");
    std::fs::create_dir_all(&floors).unwrap();
    let record = floors.join("one");
    std::fs::write(&record, b"saved").unwrap();
    let app = "6f1c2c5e-8f0a-4a55-9a51-0d6d0f5b7a11";
    aster_bridge_core::mcp::keys::save(dir.path(), app, "one").unwrap();

    clear_signed_out_storage(&db, dir.path()).await.unwrap();

    assert!(!pending.exists());
    assert!(aster_bridge_core::mcp::keys::load(dir.path(), app).unwrap().is_none());
    assert!(db.get_sync_state("cursor").unwrap().is_none());
    assert_eq!(std::fs::read(record).unwrap(), b"saved");
    assert_eq!(db.claim_opening("one", "record", "other", true).unwrap(), first);
}

#[cfg(test)]
fn use_test_secrets() {
    static KEY_FILE: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    KEY_FILE.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        aster_bridge_core::secrets::install_backend(aster_bridge_core::secrets::SecretBackend::File {
            dir: dir.path().to_path_buf(),
            key: zeroize::Zeroizing::new([7u8; 32]),
        });
        dir
    });
}

#[cfg(test)]
fn state_in(data_dir: &std::path::Path) -> BridgeState {
    use_test_secrets();
    BridgeState {
        config: config::BridgeConfig { data_dir: data_dir.to_path_buf(), ..Default::default() },
        session: None,
        db: Arc::new(db::Database::open_with_key(data_dir, &[7u8; 32]).unwrap()),
        client: Arc::new(api_client::ApiClient::new()),
        passwords: None,
        runtime: None,
        stopped_runtimes: Vec::new(),
        ai_apps: None,
        tls_server_config: None,
        identity: auth::device_identity::get_or_create_identity(data_dir).unwrap(),
        pending_code: None,
        pending_code_normalized: None,
        pending_expires_in: None,
        display_name: Some("Maya".to_string()),
        profile_picture: None,
        profile_color: None,
        plan_code: Some("nova".to_string()),
        has_bridge_access: true,
        plan_info_loaded: true,
        port_conflict: None,
    }
}

#[cfg(test)]
static STORAGE_KEYS_IN_USE: AsyncMutex<()> = AsyncMutex::const_new(());

#[cfg(test)]
struct Account {
    user_id: &'static str,
    key: [u8; 32],
    encoded_key: &'static str,
    older_key: [u8; 32],
}

#[cfg(test)]
const ONE: Account = Account {
    user_id: "8d4f2b1e-3c6a-4e5f-9a7b-1c2d3e4f5a6b",
    key: [1u8; 32],
    encoded_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    older_key: [3u8; 32],
};

#[cfg(test)]
const TWO: Account = Account {
    user_id: "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed",
    key: [2u8; 32],
    encoded_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    older_key: [4u8; 32],
};

#[cfg(test)]
impl Account {
    fn sign_in(&self) -> auth::session::Session {
        let mut ratchet_recovery = crypto::ratchet_recovery::RecoveryMaterial::default();
        ratchet_recovery.storage_keys = vec![zeroize::Zeroizing::new(self.older_key)];
        crypto::envelope::remember_storage_envelope_keys(Some(self.encoded_key), &ratchet_recovery.storage_keys);
        crypto::envelope_v2::begin_envelope_v2_unlock(Some(self.encoded_key));
        auth::session::Session {
            user_id: self.user_id.parse().unwrap(),
            username: "maya".to_string(),
            email: "maya@astermail.org".to_string(),
            access_token: zeroize::Zeroizing::new("token".to_string()),
            refresh_token: None,
            vault_passphrase: Vec::new(),
            identity_key: None,
            data_kek: Some(zeroize::Zeroizing::new(self.encoded_key.to_string())),
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            send_identities: Vec::new(),
            default_sender_id: None,
            account_keys: Vec::new(),
            previous_keys: Default::default(),
            ratchet_recovery,
            external_pgp_key: None,
        }
    }

    fn can_open_its_mail(&self) -> bool {
        let opens = |key: &[u8; 32]| {
            let sealed = crypto::envelope::encrypt_storage_key_envelope("mail", key).unwrap();
            let nonce = crypto::envelope::storage_key_envelope_nonce_marker();
            crypto::envelope::decrypt_envelope(&sealed, Some(&nonce), b"", None, &[]).is_ok()
        };
        let (current, older) = (opens(&self.key), opens(&self.older_key));
        assert_eq!(current, older);
        current
    }
}

#[tokio::test]
async fn another_account_opens_its_own_mail_and_not_the_mail_of_the_one_before() {
    let _keys = STORAGE_KEYS_IN_USE.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let mut state = state_in(dir.path());
    crypto::envelope::forget_storage_envelope_keys();

    state.make_room_for(&ONE.sign_in()).await.unwrap();
    assert!(ONE.can_open_its_mail());

    state.make_room_for(&TWO.sign_in()).await.unwrap();
    assert!(TWO.can_open_its_mail());
    assert!(!ONE.can_open_its_mail());

    state.make_room_for(&TWO.sign_in()).await.unwrap();
    assert!(TWO.can_open_its_mail());
}

#[tokio::test]
async fn keys_of_an_earlier_account_go_even_when_no_data_was_left() {
    let _keys = STORAGE_KEYS_IN_USE.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let mut state = state_in(dir.path());
    crypto::envelope::forget_storage_envelope_keys();
    ONE.sign_in();

    state.make_room_for(&TWO.sign_in()).await.unwrap();
    assert!(TWO.can_open_its_mail());
    assert!(!ONE.can_open_its_mail());
}

#[tokio::test]
async fn a_discarded_sign_in_leaves_only_the_keys_of_the_current_account() {
    let _keys = STORAGE_KEYS_IN_USE.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let mut state = state_in(dir.path());
    crypto::envelope::forget_storage_envelope_keys();
    state.session = Some(Arc::new(RwLock::new(ONE.sign_in())));

    TWO.sign_in();
    state.forget_discarded_sign_in().await;
    assert!(ONE.can_open_its_mail());
    assert!(!TWO.can_open_its_mail());

    state.session = None;
    state.forget_discarded_sign_in().await;
    assert!(!ONE.can_open_its_mail());
}

#[tokio::test]
async fn another_account_starts_without_the_data_of_the_one_before() {
    let _keys = STORAGE_KEYS_IN_USE.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let app = "6f1c2c5e-8f0a-4a55-9a51-0d6d0f5b7a11";
    let mut state = state_in(dir.path());
    state.db.set_sync_state("cursor", "last").unwrap();
    aster_bridge_core::mcp::keys::save(dir.path(), app, "one").unwrap();

    state.make_room_for(&ONE.sign_in()).await.unwrap();
    state.make_room_for(&ONE.sign_in()).await.unwrap();
    assert!(state.db.get_sync_state("cursor").unwrap().is_some());
    assert!(aster_bridge_core::mcp::keys::load(dir.path(), app).unwrap().is_some());
    assert_eq!(state.display_name.as_deref(), Some("Maya"));

    state.make_room_for(&TWO.sign_in()).await.unwrap();
    assert!(state.db.get_sync_state("cursor").unwrap().is_none());
    assert!(aster_bridge_core::mcp::keys::load(dir.path(), app).unwrap().is_none());
    assert_eq!(state.display_name, None);
    assert_eq!(state.plan_code, None);
    assert!(!state.has_bridge_access);
}

#[tokio::test]
async fn another_account_does_not_start_when_the_old_data_stays() {
    let _keys = STORAGE_KEYS_IN_USE.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let mut state = state_in(dir.path());
    state.pending_code = Some("code".to_string());
    state.make_room_for(&ONE.sign_in()).await.unwrap();
    state.identity.device_id = "00000000-0000-0000-0000-000000000007".parse().ok();
    state
        .db
        .with_conn(|conn| conn.execute_batch("ALTER TABLE outbox RENAME TO outbox_aside;"))
        .unwrap();

    assert_eq!(state.make_room_for(&TWO.sign_in()).await, Err(DATA_NOT_CLEARED.to_string()));
    assert!(state.session.is_none());
    assert_eq!(state.identity.device_id, None);
    assert!(!ONE.can_open_its_mail());
    assert!(!TWO.can_open_its_mail());
    assert_eq!(state.pending_code, None);

    state
        .db
        .with_conn(|conn| conn.execute_batch("ALTER TABLE outbox_aside RENAME TO outbox;"))
        .unwrap();
    state.make_room_for(&TWO.sign_in()).await.unwrap();
    assert!(TWO.can_open_its_mail());
}

#[tauri::command]
async fn sign_out(state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<(), String> {
    let mut guard = state.0.lock().await;
    guard_status::SIGN_IN_GENERATION.advance();

    guard.stop_runtime_and_wait(runtime::StopReason::UserRequested).await;

    aster_bridge_core::crypto::own_address::clear_all_learned();
    aster_bridge_core::crypto::sender_key_directory::invalidate_all();
    guard.session = None;
    guard.passwords = None;
    guard.display_name = None;
    guard.profile_picture = None;
    guard.profile_color = None;
    guard.plan_code = None;
    guard.has_bridge_access = false;
    guard.plan_info_loaded = false;
    guard.pending_code = None;
    guard.pending_code_normalized = None;
    guard.pending_expires_in = None;

    let data_dir = guard.config.data_dir.clone();
    let cleared = clear_signed_out_storage(&guard.db, &data_dir).await;
    note_plan(&data_dir, true);
    aster_bridge_core::account_state::clear_guard_state();
    auth::device_identity::clear_identity(&data_dir);
    auth::device_identity::clear_passphrase(&data_dir);
    guard.identity.device_id = None;
    crypto::envelope::forget_storage_envelope_keys();

    drop(guard);
    let _ = app_handle.emit("state_updated", ());

    if let Err(e) = cleared {
        tracing::error!("signed out, but stored user data was not cleared: {}", e);
        return Err(DATA_NOT_CLEARED.to_string());
    }

    tracing::info!("signed out");

    Ok(())
}

#[tauri::command]
async fn reset_bridge_data(state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.0.lock().await;
    guard.stop_runtime_and_wait(runtime::StopReason::UserRequested).await;
    aster_bridge_core::crypto::own_address::clear_all_learned();
    aster_bridge_core::crypto::sender_key_directory::invalidate_all();
    aster_bridge_core::crypto::derived_key_cache::clear();
    guard.db.clear_all_user_data().map_err(|e| e.to_string())?;
    forget_ai_app_keys(&guard.config.data_dir);
    guard.db.forget_openings().map_err(|e| e.to_string())?;
    if let Err(e) = auth::vault_floor::forget_all(&guard.config.data_dir) {
        tracing::warn!("the saved record of account keys was not removed: {}", e);
    }
    if let Some(session) = guard.session.clone() {
        let user_id = {
            let session = session.read().await;
            aster_bridge_core::crypto::derived_key_cache::open(&session.vault_passphrase);
            session.user_id.to_string()
        };
        if let Err(e) = guard.db.record_cache_owner(&user_id) {
            tracing::warn!("could not record whose data is stored: {}", e);
        }
    }
    tracing::info!("bridge data reset");
    Ok(())
}

#[tauri::command]
async fn refresh_plan_info(state: State<'_, AppState>) -> Result<(), String> {
    let guard = state.0.lock().await;
    let session_arc = match &guard.session {
        Some(s) => s.clone(),
        None => return Err("not authenticated".to_string()),
    };
    let client = guard.client.clone();
    drop(guard);

    let plan_token = {
        let s = session_arc.read().await;
        (*s.access_token).clone()
    };

    let mut plan_result = client.get_plan_info(&plan_token).await;
    for attempt in 0..2u8 {
        if plan_result.is_ok() {
            break;
        }
        tracing::warn!("refresh_plan_info attempt {} failed, retrying", attempt + 1);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        plan_result = client.get_plan_info(&plan_token).await;
    }

    let plan_info = plan_result.map_err(|e| e.to_string())?;

    let mut guard = state.0.lock().await;
    if !is_current(&guard.session, &session_arc) {
        return Err("not authenticated".to_string());
    }
    guard.has_bridge_access = plan_info.has_bridge_access;
    guard.plan_code = Some(plan_info.plan_code);
    guard.plan_info_loaded = true;
    note_plan(&guard.config.data_dir, guard.has_bridge_access);

    Ok(())
}

#[tauri::command]
async fn get_user_preferences(
    state: State<'_, AppState>,
) -> Result<UserPreferencesResponse, String> {
    let guard = state.0.lock().await;
    let session_arc = match &guard.session {
        Some(s) => s.clone(),
        None => return Ok(UserPreferencesResponse::default()),
    };
    let client = guard.client.clone();
    drop(guard);

    let (token, owner, identity_key, previous_keys, account_keys) = {
        let s = session_arc.read().await;
        match &s.identity_key {
            Some(k) => ((*s.access_token).clone(), s.user_id, k.clone(), s.previous_keys.clone(), s.account_keys.clone()),
            None => return Ok(UserPreferencesResponse::default()),
        }
    };

    let prefs = match client.get_preferences(&token).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("get_user_preferences: preferences fetch failed: {}", e);
            return Ok(UserPreferencesResponse::default());
        }
    };

    let keys = crypto::preferences::PreferencesKeys {
        identity_key: Some(&identity_key),
        previous_keys: &previous_keys,
        account_keys: &account_keys,
    };
    match crypto::preferences::read_account_preferences(&owner, &keys, &prefs) {
        Ok(None) => Ok(UserPreferencesResponse::default()),
        Ok(Some(p)) => Ok(UserPreferencesResponse {
            theme: p.theme,
            color_theme: p.color_theme,
            accent_color: p.accent_color,
            accent_color_hover: p.accent_color_hover,
            custom_theme_seed: p.custom_theme_seed,
            custom_theme_overrides: p.custom_theme_overrides,
            font_choice: p.font_choice,
            font_size_scale: p.font_size_scale,
            reduce_motion: p.reduce_motion,
            compact_mode: p.compact_mode,
            high_contrast: p.high_contrast,
            reduce_transparency: p.reduce_transparency,
            link_underlines: p.link_underlines,
            dyslexia_font: p.dyslexia_font,
            text_spacing: p.text_spacing,
            color_vision_mode: p.color_vision_mode,
            toast_position: p.toast_position,
        }),
        Err(e) => {
            tracing::warn!("get_user_preferences: preferences decrypt failed: {}", e);
            Ok(UserPreferencesResponse::default())
        }
    }
}

#[tauri::command]
async fn get_setup_code(state: State<'_, AppState>) -> Result<SetupCodeResponse, String> {
    let mut guard = state.0.lock().await;
    guard_status::SIGN_IN_GENERATION.advance();
    guard_status::set_restore_state(guard_status::RestoreState::Idle, false);
    finish_earlier_sign_out(
        &guard.db,
        &guard.config.data_dir,
        guard.identity.device_id.is_some(),
    )?;
    let code = ops::request_device_code(
        &guard.client,
        &guard.identity,
        runtime::ClientProfile::Desktop,
    )
    .await
    .map_err(|e| e.to_string())?;
    guard.pending_code = Some(code.code.clone());
    guard.pending_code_normalized = Some(code.normalized);
    guard.pending_expires_in = Some(code.expires_in);
    Ok(SetupCodeResponse {
        code: code.code,
        expires_in: code.expires_in,
        device_fingerprint: code.device_fingerprint,
    })
}

#[tauri::command]
async fn check_setup_status(
    app_handle: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<SetupStatusResponse, String> {
    let mut guard = state.0.lock().await;

    let code_normalized = guard
        .pending_code_normalized
        .as_ref()
        .ok_or_else(|| "no pending setup code - call get_setup_code first".to_string())?
        .clone();
    let client = guard.client.clone();
    let data_dir = guard.config.data_dir.clone();
    data_owner::settle(&guard.db, &data_dir)?;

    let poll = ops::poll_device_sign_in(&client, &mut guard.identity, &data_dir, &code_normalized)
        .await
        .map_err(|e| e.to_string())?;

    match poll {
        ops::SignInPoll::Confirmed(session) => {
            let prepared = match note_new_link(&mut guard) {
                Ok(()) => guard.make_room_for(&session).await,
                Err(e) => Err(e),
            };
            if let Err(e) = prepared {
                unlink_device(&mut guard);
                guard.pending_code = None;
                guard.pending_code_normalized = None;
                guard.pending_expires_in = None;
                guard_status::set_restore_state(guard_status::RestoreState::Idle, false);
                drop(guard);
                let _ = app_handle.emit("state_updated", ());
                shell::refresh_tray(&app_handle);
                return Err(e);
            }
            aster_bridge_core::account_state::clear_guard_state();
            let token = session.access_token.clone();
            guard.session = Some(Arc::new(RwLock::new(*session)));

            if let Ok(profile) = client.get_user_profile(&token).await {
                guard.display_name = profile.display_name;
                guard.profile_picture = profile.profile_picture;
                guard.profile_color = profile.profile_color;
            }

            let plan_token = (*token).clone();
            drop(guard);
            let mut plan_result = client.get_plan_info(&plan_token).await;
            for attempt in 0..2u8 {
                if plan_result.is_ok() {
                    break;
                }
                tracing::warn!(
                    "plan check attempt {} failed during setup, retrying",
                    attempt + 1
                );
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                plan_result = client.get_plan_info(&plan_token).await;
            }
            let mut guard = state.0.lock().await;
            if let Ok(plan_info) = plan_result {
                guard.has_bridge_access = plan_info.has_bridge_access;
                guard.plan_code = Some(plan_info.plan_code);
            } else {
                guard.has_bridge_access = false;
            }
            guard.plan_info_loaded = true;

            let passwords = Arc::new(auth::app_passwords::AppPasswords::new(guard.db.clone()));
            guard.passwords = Some(passwords);

            guard.pending_code = None;
            guard.pending_code_normalized = None;
            guard.pending_expires_in = None;

            Ok(SetupStatusResponse {
                status: "confirmed".to_string(),
                done: true,
            })
        }
        ops::SignInPoll::Expired => {
            guard.pending_code = None;
            guard.pending_code_normalized = None;
            guard.pending_expires_in = None;

            Ok(SetupStatusResponse {
                status: "expired".to_string(),
                done: true,
            })
        }
        ops::SignInPoll::Denied => {
            guard.pending_code = None;
            guard.pending_code_normalized = None;
            guard.pending_expires_in = None;

            Ok(SetupStatusResponse {
                status: "denied".to_string(),
                done: true,
            })
        }
        ops::SignInPoll::Pending(status) => Ok(SetupStatusResponse {
            status,
            done: false,
        }),
        ops::SignInPoll::ActivationPending { activates_at, .. } => {
            guard.pending_code = None;
            guard.pending_code_normalized = None;
            guard.pending_expires_in = None;
            note_new_link(&mut guard)?;
            aster_bridge_core::account_state::record_pending(activates_at);
            drop(guard);
            watch_activation(app_handle.clone());
            let _ = app_handle.emit("state_updated", ());

            Ok(SetupStatusResponse {
                status: "activation_pending".to_string(),
                done: true,
            })
        }
    }
}

async fn adopt_session(
    app_handle: &tauri::AppHandle,
    session: auth::session::Session,
    generation: u64,
) -> Result<(), String> {
    let app_state: State<AppState> = app_handle.state();
    let client = app_state.0.lock().await.client.clone();
    let profile = client.get_user_profile(&session.access_token).await.ok();

    let mut guard = app_state.0.lock().await;
    if !guard_status::may_adopt(
        guard_status::SIGN_IN_GENERATION.is_current(generation),
        guard.identity.device_id.is_some(),
        guard.session.is_some(),
    ) {
        tracing::info!("a sign-in finished after it was canceled; discarding it");
        guard.forget_discarded_sign_in().await;
        let data_dir = guard.config.data_dir.clone();
        let signed_out = guard.identity.device_id.is_none();
        drop(guard);
        if signed_out {
            aster_bridge_core::guard::pending::clear(&data_dir);
        }
        return Ok(());
    }
    if let Err(e) = guard.make_room_for(&session).await {
        let unlinked = guard.identity.device_id.is_none();
        drop(guard);
        let _ = app_handle.emit(if unlinked { "session_expired" } else { "state_updated" }, ());
        shell::refresh_tray(app_handle);
        return Err(e);
    }
    aster_bridge_core::account_state::clear_guard_state();
    guard.session = Some(Arc::new(RwLock::new(session)));
    if let Some(profile) = profile {
        guard.display_name = profile.display_name;
        guard.profile_picture = profile.profile_picture;
        guard.profile_color = profile.profile_color;
    }
    if guard.passwords.is_none() {
        guard.passwords = Some(Arc::new(auth::app_passwords::AppPasswords::new(guard.db.clone())));
    }

    drop(guard);
    let shared = app_state.0.clone();
    match start_runtime(&shared).await {
        Ok(()) => tracing::info!("auto-started bridge"),
        Err(runtime::StartError::PlanCheckFailed(e)) => {
            tracing::warn!("bridge auto-start could not confirm the plan: {}", e);
            let mut guard = shared.lock().await;
            guard.has_bridge_access = false;
            guard.plan_info_loaded = true;
        }
        Err(e) => tracing::warn!("bridge auto-start did not start: {}", e),
    }
    let _ = app_handle.emit("state_updated", ());
    shell::refresh_tray(app_handle);
    Ok(())
}

async fn adopt_restored_session(
    app_handle: &tauri::AppHandle,
    session: auth::session::Session,
    generation: u64,
) {
    let state = match adopt_session(app_handle, session, generation).await {
        Ok(()) => guard_status::RestoreState::Idle,
        Err(_) => guard_status::RestoreState::NeedsAttention,
    };
    if guard_status::SIGN_IN_GENERATION.is_current(generation) {
        guard_status::set_restore_state(state, false);
    }
    let _ = app_handle.emit("state_updated", ());
    shell::refresh_tray(app_handle);
}

async fn discard_stale_sign_in(app_handle: &tauri::AppHandle) {
    let app_state: State<AppState> = app_handle.state();
    let guard = app_state.0.lock().await;
    guard.forget_discarded_sign_in().await;
    if guard.identity.device_id.is_none() {
        aster_bridge_core::guard::pending::clear(&guard.config.data_dir);
    }
}

async fn forget_device(app_handle: &tauri::AppHandle, generation: u64) {
    let app_state: State<AppState> = app_handle.state();
    let mut guard = app_state.0.lock().await;
    if !guard_status::SIGN_IN_GENERATION.is_current(generation) {
        return;
    }
    unlink_device(&mut guard);
    drop(guard);
    let _ = app_handle.emit("session_expired", ());
}

async fn end_held_sign_in(app_handle: &tauri::AppHandle, generation: u64, ending: &'static str) {
    let app_state: State<AppState> = app_handle.state();
    let mut guard = app_state.0.lock().await;
    if !guard_status::SIGN_IN_GENERATION.is_current(generation) || guard.session.is_some() {
        return;
    }
    let data_dir = guard.config.data_dir.clone();
    guard.identity.device_id = auth::device_identity::get_or_create_identity(&data_dir)
        .ok()
        .and_then(|stored| stored.device_id);
    guard.pending_code = None;
    guard.pending_code_normalized = None;
    guard.pending_expires_in = None;
    drop(guard);
    aster_bridge_core::account_state::clear_guard_state();
    let _ = app_handle.emit("sign_in_ended", ending);
    let _ = app_handle.emit("state_updated", ());
    shell::refresh_tray(app_handle);
}

async fn keep_waiting_on_held_code(app_handle: &tauri::AppHandle) -> bool {
    let data_dir = {
        let app_state: State<AppState> = app_handle.state();
        let guard = app_state.0.lock().await;
        guard.config.data_dir.clone()
    };
    let Some(held) = aster_bridge_core::guard::pending::load(&data_dir).filter(|held| held.code.is_some()) else {
        return false;
    };
    tracing::info!("the held sign-in could not be checked; trying again later");
    aster_bridge_core::account_state::record_pending(held.activates_at);
    watch_activation(app_handle.clone());
    let _ = app_handle.emit("state_updated", ());
    true
}

async fn restore_linked_device(app_handle: &tauri::AppHandle, generation: u64) {
    guard_status::set_restore_state(guard_status::RestoreState::Reconnecting, false);
    let mut attempt: u32 = 0;
    let mut definitive_failures: u32 = 0;
    loop {
        attempt = attempt.saturating_add(1);
        let (config, identity, client) = {
            let app_state: State<AppState> = app_handle.state();
            let guard = app_state.0.lock().await;
            if guard.identity.device_id.is_none() || guard.session.is_some() {
                guard_status::set_restore_state(guard_status::RestoreState::Idle, false);
                return;
            }
            (guard.config.clone(), guard.identity.clone(), guard.client.clone())
        };

        let restore_result = auth::session::restore_or_login(&config, &identity, &client).await;
        drop(identity);

        let e = match restore_result {
            Ok(session) => {
                adopt_restored_session(app_handle, session, generation).await;
                return;
            }
            Err(e) => e,
        };
        if runtime::is_definitive_device_failure(&e) {
            definitive_failures = definitive_failures.saturating_add(1);
        } else {
            definitive_failures = 0;
        }
        let Some(wait) =
            handle_restore_failure(app_handle, e, generation, definitive_failures, attempt).await
        else {
            return;
        };
        tokio::time::sleep(wait).await;
        if !guard_status::SIGN_IN_GENERATION.is_current(generation) {
            return;
        }
    }
}

async fn handle_restore_failure(
    app_handle: &tauri::AppHandle,
    e: aster_bridge_core::error::BridgeError,
    generation: u64,
    definitive_failures: u32,
    attempt: u32,
) -> Option<std::time::Duration> {
    use aster_bridge_core::error::BridgeError;
    if !guard_status::SIGN_IN_GENERATION.is_current(generation) {
        discard_stale_sign_in(app_handle).await;
        return None;
    }
    match &e {
        BridgeError::GuardPending { .. } => {
            tracing::info!("this device is waiting for activation");
            aster_bridge_core::account_state::record_error(&e);
            watch_activation(app_handle.clone());
            let _ = app_handle.emit("state_updated", ());
            return None;
        }
        BridgeError::SignInDenied => {
            tracing::info!("the held sign-in was declined");
            end_held_sign_in(app_handle, generation, "denied").await;
            return None;
        }
        BridgeError::SignInExpired => {
            tracing::info!("the held sign-in code expired");
            end_held_sign_in(app_handle, generation, "expired").await;
            return None;
        }
        BridgeError::GuardRequired(_) => {
            tracing::warn!("this device needs to sign in again; its stored sign-in is kept");
            aster_bridge_core::account_state::record(
                aster_bridge_core::account_state::AccountState::SignInAgain,
            );
            guard_status::set_restore_state(guard_status::RestoreState::NeedsAttention, false);
            notify_link_problem(app_handle, false);
            let _ = app_handle.emit("state_updated", ());
            shell::refresh_tray(app_handle);
            return None;
        }
        BridgeError::Network(_) => {
            if keep_waiting_on_held_code(app_handle).await {
                return None;
            }
        }
        BridgeError::Api(msg) if msg.starts_with("429") || msg.starts_with('5') => {
            if keep_waiting_on_held_code(app_handle).await {
                return None;
            }
        }
        _ => {}
    }
    if matches!(e, BridgeError::ClientUpgradeRequired(_)) {
        tracing::warn!("auto-login failed, update required: {}", e);
        aster_bridge_core::account_state::record(
            aster_bridge_core::account_state::AccountState::UpdateRequired,
        );
        guard_status::set_restore_state(guard_status::RestoreState::NeedsAttention, false);
        notify_update_required(app_handle);
        let _ = app_handle.emit("state_updated", ());
        shell::refresh_tray(app_handle);
        return None;
    }
    let step = runtime::restore_failure_step(&e, definitive_failures, attempt);
    let keystore_problem = matches!(e, BridgeError::KeystoreUnavailable(_));
    let attention = runtime::restore_needs_attention(step, attempt);
    match step {
        runtime::RestoreStep::ForgetDevice => guard_status::set_restore_state(guard_status::RestoreState::Idle, false),
        runtime::RestoreStep::KeepLink => {
            guard_status::set_restore_state(guard_status::RestoreState::NeedsAttention, keystore_problem)
        }
        runtime::RestoreStep::RetryIn(_) => {
            guard_status::set_restore_state(guard_status::RestoreState::Reconnecting, keystore_problem)
        }
    }
    let _ = app_handle.emit("state_updated", ());
    shell::refresh_tray(app_handle);
    if attention {
        match step {
            runtime::RestoreStep::ForgetDevice => notify_link_removed(app_handle),
            _ => notify_link_problem(app_handle, keystore_problem),
        }
    }
    match step {
        runtime::RestoreStep::ForgetDevice => {
            tracing::warn!("the server no longer accepts this device, setup required: {}", e);
            forget_device(app_handle, generation).await;
            None
        }
        runtime::RestoreStep::RetryIn(wait) => {
            tracing::warn!(
                "auto-login failed (attempt {}), keeping this device linked and retrying in {}s: {}",
                attempt,
                wait.as_secs(),
                e
            );
            Some(wait)
        }
        runtime::RestoreStep::KeepLink => {
            tracing::warn!("auto-login failed, this device stays linked and needs attention: {}", e);
            None
        }
    }
}

fn watch_activation(app_handle: tauri::AppHandle) {
    let generation = guard_status::SIGN_IN_GENERATION.advance();
    tauri::async_runtime::spawn(async move {
        loop {
            let data_dir = {
                let app_state: State<AppState> = app_handle.state();
                let guard = app_state.0.lock().await;
                guard.config.data_dir.clone()
            };
            let Some(held) = aster_bridge_core::guard::pending::load(&data_dir) else {
                break;
            };
            tokio::time::sleep(runtime::guard_pending_wait_from_now(held.activates_at)).await;

            let (config, identity, client) = {
                let app_state: State<AppState> = app_handle.state();
                let guard = app_state.0.lock().await;
                if !guard_status::SIGN_IN_GENERATION.is_current(generation)
                    || guard.session.is_some()
                    || aster_bridge_core::guard::pending::load(&guard.config.data_dir).is_none()
                {
                    break;
                }
                (guard.config.clone(), guard.identity.clone(), guard.client.clone())
            };
            let result = auth::session::restore_or_login(&config, &identity, &client).await;
            drop(identity);
            if !guard_status::SIGN_IN_GENERATION.is_current(generation) {
                discard_stale_sign_in(&app_handle).await;
                break;
            }
            match result {
                Ok(session) => {
                    adopt_restored_session(&app_handle, session, generation).await;
                    break;
                }
                Err(e @ aster_bridge_core::error::BridgeError::GuardPending { .. }) => {
                    aster_bridge_core::account_state::record_error(&e);
                    let _ = app_handle.emit("state_updated", ());
                }
                Err(e) => {
                    let definitive_failures = u32::from(runtime::is_definitive_device_failure(&e));
                    if let Some(wait) =
                        handle_restore_failure(&app_handle, e, generation, definitive_failures, 1).await
                    {
                        tokio::time::sleep(wait).await;
                        if guard_status::SIGN_IN_GENERATION.is_current(generation) {
                            restore_linked_device(&app_handle, generation).await;
                        }
                    }
                    break;
                }
            }
        }
    });
}

#[derive(serde::Serialize)]
struct SendIdentityEntry {
    address: String,
    kind: String,
    display_name: Option<String>,
    enabled: bool,
    sending_disabled: bool,
    sender_id: String,
}

#[tauri::command]
async fn list_send_identities(
    state: State<'_, AppState>,
) -> Result<Vec<SendIdentityEntry>, String> {
    let guard = state.0.lock().await;
    let session = guard
        .session
        .as_ref()
        .ok_or_else(|| "not authenticated".to_string())?
        .clone();
    let client = guard.client.clone();
    drop(guard);

    auth::session::refresh_sending_blocks(&session, &client).await;
    let s = session.read().await;
    Ok(s.send_identities
        .iter()
        .map(|i| SendIdentityEntry {
            address: i.address.clone(),
            kind: i.kind.as_str().to_string(),
            display_name: i.display_name.clone(),
            enabled: i.enabled,
            sending_disabled: i.sending_disabled,
            sender_id: i.sender_id.clone(),
        })
        .collect())
}

#[tauri::command]
async fn get_default_sender(state: State<'_, AppState>) -> Result<Option<String>, String> {
    let guard = state.0.lock().await;
    let session_arc = match &guard.session {
        Some(s) => s.clone(),
        None => return Err("not authenticated".to_string()),
    };
    let client = guard.client.clone();
    drop(guard);

    let token = { (*session_arc.read().await.access_token).clone() };
    client
        .get_default_sender(&token)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_display_address(
    state: State<'_, AppState>,
) -> Result<api_client::DisplayAddressPreference, String> {
    let guard = state.0.lock().await;
    let session_arc = match &guard.session {
        Some(s) => s.clone(),
        None => return Err("not authenticated".to_string()),
    };
    let client = guard.client.clone();
    drop(guard);

    let token = { (*session_arc.read().await.access_token).clone() };
    let preference = client
        .get_display_address(&token)
        .await
        .map_err(|e| e.to_string())?;

    let needs_refresh = {
        let s = session_arc.read().await;
        auth::session::display_sender_is_unknown(
            preference.display_sender_id.as_deref(),
            &s.send_identities,
        )
    };
    if needs_refresh {
        auth::session::refresh_send_identities(&session_arc, &client).await;
    }

    Ok(preference)
}

#[tauri::command(rename_all = "snake_case")]
async fn set_default_sender(
    state: State<'_, AppState>,
    sender_id: Option<String>,
) -> Result<(), String> {
    let guard = state.0.lock().await;
    let session_arc = match &guard.session {
        Some(s) => s.clone(),
        None => return Err("not authenticated".to_string()),
    };
    let client = guard.client.clone();
    drop(guard);

    let token = { (*session_arc.read().await.access_token).clone() };
    client
        .set_default_sender(&token, sender_id.as_deref())
        .await
        .map_err(|e| e.to_string())?;

    session_arc.write().await.default_sender_id = sender_id;
    Ok(())
}

#[derive(serde::Serialize)]
struct BuiltinTagSlotEntry {
    slot: usize,
    mode: &'static str,
    chosen_token: Option<String>,
    matched_token: Option<String>,
}

#[derive(serde::Serialize)]
struct BuiltinTagLabel {
    tag_token: String,
    name: String,
}

#[derive(serde::Serialize)]
struct BuiltinTagSlotsResponse {
    slots: Vec<BuiltinTagSlotEntry>,
    labels: Vec<BuiltinTagLabel>,
}

fn builtin_tag_slots_on(db: &db::Database) -> Result<BuiltinTagSlotsResponse, String> {
    let assigned = db.builtin_tag_slots()?;
    let overrides = db.builtin_tag_slot_overrides()?;
    let mut labels: Vec<BuiltinTagLabel> = db
        .list_custom_tags()?
        .into_iter()
        .map(|tag| BuiltinTagLabel { tag_token: tag.tag_token, name: tag.name })
        .collect();
    labels.sort_by_key(|label| label.name.to_lowercase());
    let slots = assigned
        .into_iter()
        .enumerate()
        .map(|(index, matched_token)| {
            let slot = index + 1;
            let (mode, chosen_token) = match overrides.get(&slot) {
                Some(aster_bridge_core::tags::SlotOverride::Off) => ("off", None),
                Some(aster_bridge_core::tags::SlotOverride::Label(token))
                    if matched_token.as_deref() == Some(token.as_str()) =>
                {
                    ("label", Some(token.clone()))
                }
                _ => ("auto", None),
            };
            BuiltinTagSlotEntry { slot, mode, chosen_token, matched_token }
        })
        .collect();
    Ok(BuiltinTagSlotsResponse { slots, labels })
}

#[tauri::command]
async fn get_builtin_tag_slots(state: State<'_, AppState>) -> Result<BuiltinTagSlotsResponse, String> {
    let db = state.0.lock().await.db.clone();
    builtin_tag_slots_on(&db)
}

#[tauri::command(rename_all = "snake_case")]
async fn set_builtin_tag_slot(
    state: State<'_, AppState>,
    slot: usize,
    mode: String,
    tag_token: Option<String>,
) -> Result<BuiltinTagSlotsResponse, String> {
    let choice = match (mode.as_str(), tag_token) {
        ("auto", _) => None,
        ("off", _) => Some(aster_bridge_core::tags::SlotOverride::Off),
        ("label", Some(token)) if !token.is_empty() => Some(aster_bridge_core::tags::SlotOverride::Label(token)),
        _ => return Err("unknown tag choice".to_string()),
    };
    let (db, trigger) = {
        let guard = state.0.lock().await;
        (guard.db.clone(), guard.runtime.as_ref().and_then(|r| r.sync_trigger()))
    };
    let changed = db.set_builtin_tag_slot(slot, choice.as_ref())?;
    if !changed.is_empty() {
        let refs: Vec<&str> = changed.iter().map(|id| id.as_str()).collect();
        let _ = db.jmap_record_updated_batch("Email", &refs);
    }
    if let Some(trigger) = trigger {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let _ = trigger.send(sync::poller::SyncTrigger { done: tx }).await;
    }
    builtin_tag_slots_on(&db)
}

#[tauri::command(rename_all = "snake_case")]
async fn create_builtin_tag_label(
    state: State<'_, AppState>,
    slot: usize,
    name: String,
) -> Result<BuiltinTagSlotsResponse, String> {
    if !(1..=aster_bridge_core::tags::BUILTIN_TAG_SLOTS).contains(&slot) {
        return Err("unknown tag slot".to_string());
    }
    let (db, client, session_arc) = {
        let guard = state.0.lock().await;
        let session_arc = guard.session.clone().ok_or_else(|| "not authenticated".to_string())?;
        (guard.db.clone(), guard.client.clone(), session_arc)
    };
    let (token, identity_key) = {
        let s = session_arc.read().await;
        ((*s.access_token).clone(), s.identity_key.clone())
    };
    let label = aster_bridge_core::tag_ops::create_label(&db, &client, &token, identity_key.as_deref(), &name)
        .await
        .map_err(|e| match e {
            aster_bridge_core::tag_ops::TagOpError::LimitReached => "label_limit".to_string(),
            aster_bridge_core::tag_ops::TagOpError::Invalid(_) => "label_invalid".to_string(),
            _ => "label_failed".to_string(),
        })?;
    set_builtin_tag_slot(state, slot, "label".to_string(), Some(label.tag_token)).await
}

#[tauri::command]
async fn get_app_passwords(state: State<'_, AppState>) -> Result<Vec<AppPasswordEntry>, String> {
    let guard = state.0.lock().await;

    let passwords = guard
        .passwords
        .as_ref()
        .ok_or_else(|| "not authenticated".to_string())?;

    let entries = passwords.list();

    Ok(entries
        .into_iter()
        .map(|e| AppPasswordEntry {
            id: e.id,
            label: e.label,
            created_at: e.created_at,
            last_used_at: e.last_used_at,
            last_client: e.last_client,
            use_count: e.use_count,
        })
        .collect())
}

#[tauri::command]
async fn generate_app_password(
    label: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let guard = state.0.lock().await;

    let passwords = guard
        .passwords
        .as_ref()
        .ok_or_else(|| "not authenticated".to_string())?;

    let password = auth::app_passwords::generate_app_password();
    let store_label = auth::app_passwords::clean_label(&label, "App Password");
    passwords.store(&store_label, &password)?;

    Ok(password)
}

#[tauri::command]
async fn delete_app_password(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let guard = state.0.lock().await;

    let passwords = guard
        .passwords
        .as_ref()
        .ok_or_else(|| "not authenticated".to_string())?;

    passwords.delete(&id)
}

#[tauri::command]
async fn get_connection_info(state: State<'_, AppState>) -> Result<ConnectionInfoResponse, String> {
    let guard = state.0.lock().await;

    let imap_port = if guard.running() {
        guard.bound_ports().imap
    } else {
        guard.config.imap_port
    };
    let smtp_port = if guard.running() {
        guard.bound_ports().smtp
    } else {
        guard.config.smtp_port
    };
    let jmap_port = if guard.running() {
        guard.bound_ports().jmap
    } else {
        guard.config.jmap_port
    };
    let carddav_port = if guard.running() && guard.bound_ports().carddav != 0 {
        guard.bound_ports().carddav
    } else {
        guard.config.carddav_port
    };

    let tls_enabled = guard.config.tls_enabled && guard.tls_server_config.is_some();
    let jmap_https_enabled = guard.config.jmap_https_enabled && tls_enabled;
    let jmap_scheme = if jmap_https_enabled { "https" } else { "http" };
    let carddav_https_enabled = guard.config.carddav_https_enabled && tls_enabled;
    let carddav_scheme = if carddav_https_enabled {
        "https"
    } else {
        "http"
    };
    let pop3_port = if guard.running() && guard.bound_ports().pop3 != 0 {
        guard.bound_ports().pop3
    } else {
        guard.config.pop3_port
    };
    let pop3s_port = if guard.running() && guard.bound_ports().pop3s != 0 {
        guard.bound_ports().pop3s
    } else {
        guard.config.pop3s_port
    };
    Ok(ConnectionInfoResponse {
        imap_host: "127.0.0.1".to_string(),
        imap_port,
        smtp_host: "127.0.0.1".to_string(),
        smtp_port,
        jmap_host: "127.0.0.1".to_string(),
        jmap_port,
        jmap_url: format!("{}://127.0.0.1:{}/jmap/session", jmap_scheme, jmap_port),
        jmap_enabled: guard.config.jmap_enabled,
        tls_enabled,
        imap_implicit_tls_port: if tls_enabled && guard.running() && guard.bound_ports().imaps != 0 {
            guard.bound_ports().imaps
        } else {
            guard.config.imap_implicit_tls_port
        },
        smtp_implicit_tls_port: if tls_enabled && guard.running() && guard.bound_ports().smtps != 0 {
            guard.bound_ports().smtps
        } else {
            guard.config.smtp_implicit_tls_port
        },
        jmap_https_enabled,
        pop3_port,
        pop3s_port,
        carddav_port,
        carddav_url: format!("{}://127.0.0.1:{}/", carddav_scheme, carddav_port),
        caldav_url: format!("{}://127.0.0.1:{}/calendars/user/", carddav_scheme, carddav_port),
        carddav_enabled: guard.config.carddav_enabled,
        carddav_https_enabled,
    })
}

#[tauri::command]
async fn get_tls_info(state: State<'_, AppState>) -> Result<TlsInfoResponse, String> {
    let guard = state.0.lock().await;
    let tls_enabled = guard.config.tls_enabled && guard.tls_server_config.is_some();
    let jmap_https_enabled = guard.config.jmap_https_enabled && tls_enabled;
    let cert_path = tls::cert_pem_path(&guard.config.data_dir)
        .to_string_lossy()
        .to_string();
    let fingerprint = if tls_enabled {
        tls::cert_fingerprint_sha256(&guard.config.data_dir)
    } else {
        None
    };
    Ok(TlsInfoResponse {
        tls_enabled,
        fingerprint_sha256: fingerprint,
        cert_path,
        imap_implicit_tls_port: if tls_enabled && guard.running() && guard.bound_ports().imaps != 0 {
            guard.bound_ports().imaps
        } else {
            guard.config.imap_implicit_tls_port
        },
        smtp_implicit_tls_port: if tls_enabled && guard.running() && guard.bound_ports().smtps != 0 {
            guard.bound_ports().smtps
        } else {
            guard.config.smtp_implicit_tls_port
        },
        jmap_https_enabled,
    })
}

#[tauri::command]
async fn open_tls_cert(state: State<'_, AppState>) -> Result<(), String> {
    let dir = {
        let guard = state.0.lock().await;
        let cert_path = tls::cert_pem_path(&guard.config.data_dir);
        cert_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| guard.config.data_dir.clone())
    };
    open::that(dir).map_err(|e| e.to_string())
}

#[derive(serde::Serialize)]
struct TlsTrustStatusResponse {
    supported: bool,
    trusted: bool,
}

#[derive(serde::Serialize)]
struct TlsTrustResponse {
    trusted: bool,
    already_trusted: bool,
    error: Option<String>,
}

async fn tls_trust_data_dir(state: &State<'_, AppState>) -> Option<std::path::PathBuf> {
    let guard = state.0.lock().await;
    let ready = cert_trust::is_supported() && guard.config.tls_enabled && guard.tls_server_config.is_some();
    ready.then(|| guard.config.data_dir.clone())
}

#[tauri::command]
async fn get_tls_trust_status(state: State<'_, AppState>) -> Result<TlsTrustStatusResponse, String> {
    let Some(data_dir) = tls_trust_data_dir(&state).await else {
        return Ok(TlsTrustStatusResponse { supported: false, trusted: false });
    };
    let trusted = tauri::async_runtime::spawn_blocking(move || cert_trust::is_trusted(&data_dir))
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or(false);
    Ok(TlsTrustStatusResponse { supported: true, trusted })
}

#[tauri::command]
async fn trust_tls_cert(state: State<'_, AppState>) -> Result<TlsTrustResponse, String> {
    let Some(data_dir) = tls_trust_data_dir(&state).await else {
        return Ok(TlsTrustResponse {
            trusted: false,
            already_trusted: false,
            error: Some(cert_trust::CertTrustError::Unsupported.code().to_string()),
        });
    };
    let outcome = tauri::async_runtime::spawn_blocking(move || cert_trust::trust(&data_dir))
        .await
        .map_err(|e| e.to_string())?;
    Ok(match outcome {
        Ok(result) => TlsTrustResponse {
            trusted: true,
            already_trusted: result == cert_trust::TrustOutcome::AlreadyTrusted,
            error: None,
        },
        Err(e) => {
            tracing::warn!("trusting the local certificate failed: {}", e);
            TlsTrustResponse { trusted: false, already_trusted: false, error: Some(e.code().to_string()) }
        }
    })
}

#[tauri::command]
async fn set_tls_enabled(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let mut guard = state.0.lock().await;
    if enabled && guard.tls_server_config.is_none() {
        let (certs, key) = tls::ensure_cert(&guard.config.data_dir).map_err(|e| {
            tracing::warn!("ensure_cert failed: {}", e);
            format!("Could not create the TLS certificate: {}", e)
        })?;
        let sc = tls::server_config(certs, key).map_err(|e| {
            tracing::warn!("TLS server config failed: {}", e);
            format!("Could not load the TLS certificate: {}", e)
        })?;
        guard.tls_server_config = Some(sc);
    }
    guard.config.tls_enabled = enabled;
    config::save_config(&guard.config)
}

#[tauri::command]
async fn get_data_directory(state: State<'_, AppState>) -> Result<String, String> {
    let guard = state.0.lock().await;
    Ok(guard.config.data_dir.to_string_lossy().to_string())
}

#[tauri::command]
async fn open_data_directory(state: State<'_, AppState>) -> Result<(), String> {
    let guard = state.0.lock().await;
    let dir = guard.config.data_dir.clone();
    drop(guard);
    let canonical = std::fs::canonicalize(&dir).map_err(|e| e.to_string())?;
    if !canonical.is_dir() {
        return Err("data_dir is not a directory".to_string());
    }
    open::that(&canonical).map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
async fn update_connection_settings(
    state: State<'_, AppState>,
    imap_port: u16,
    smtp_port: u16,
) -> Result<(), String> {
    ops::validate_port(imap_port).map_err(|_| "port_reserved".to_string())?;
    ops::validate_port(smtp_port).map_err(|_| "port_reserved".to_string())?;
    let mut guard = state.0.lock().await;
    let mut candidate = guard.config.clone();
    candidate.imap_port = imap_port;
    candidate.smtp_port = smtp_port;
    if config::shared_port(&candidate).is_some() {
        return Err("port_shared".to_string());
    }
    config::validate_ports(&candidate)?;
    guard.config.imap_port = imap_port;
    guard.config.smtp_port = smtp_port;
    config::save_config(&guard.config)
}

#[derive(serde::Serialize)]
struct ProvisionBundle {
    password_id: String,
    email: String,
    app_password: String,
    label: String,
    imap_host: String,
    imap_port: u16,
    smtp_host: String,
    smtp_port: u16,
    jmap_host: String,
    jmap_port: u16,
    jmap_url: String,
    jmap_enabled: bool,
    carddav_port: u16,
    carddav_url: String,
    caldav_url: String,
    carddav_enabled: bool,
}

#[tauri::command]
fn take_pending_deep_link(state: State<'_, PendingDeepLink>) -> Option<String> {
    state.0.lock().ok().and_then(|mut pending| pending.take())
}

#[tauri::command]
async fn provision_bundle(
    state: State<'_, AppState>,
    label: String,
) -> Result<ProvisionBundle, String> {
    let guard = state.0.lock().await;
    let passwords = guard
        .passwords
        .as_ref()
        .ok_or_else(|| "not authenticated".to_string())?;
    let session = guard
        .session
        .as_ref()
        .ok_or_else(|| "not authenticated".to_string())?;
    let email = session.read().await.email.clone();

    let store_label = auth::app_passwords::clean_label(&label, "Auto-provisioned");
    let password = auth::app_passwords::generate_app_password();
    let password_id = passwords.store(&store_label, &password)?;

    let imap_port = if guard.running() {
        guard.bound_ports().imap
    } else {
        guard.config.imap_port
    };
    let smtp_port = if guard.running() {
        guard.bound_ports().smtp
    } else {
        guard.config.smtp_port
    };
    let jmap_port = if guard.running() {
        guard.bound_ports().jmap
    } else {
        guard.config.jmap_port
    };
    let carddav_port = if guard.running() && guard.bound_ports().carddav != 0 {
        guard.bound_ports().carddav
    } else {
        guard.config.carddav_port
    };
    let carddav_scheme = if guard.config.carddav_https_enabled
        && guard.config.tls_enabled
        && guard.tls_server_config.is_some()
    {
        "https"
    } else {
        "http"
    };

    Ok(ProvisionBundle {
        password_id,
        email,
        app_password: password,
        label: store_label,
        imap_host: "127.0.0.1".to_string(),
        imap_port,
        smtp_host: "127.0.0.1".to_string(),
        smtp_port,
        jmap_host: "127.0.0.1".to_string(),
        jmap_port,
        jmap_url: format!(
            "{}://127.0.0.1:{}/jmap/session",
            if guard.config.jmap_https_enabled
                && guard.config.tls_enabled
                && guard.tls_server_config.is_some()
            {
                "https"
            } else {
                "http"
            },
            jmap_port
        ),
        jmap_enabled: guard.config.jmap_enabled,
        carddav_port,
        carddav_url: format!("{}://127.0.0.1:{}/", carddav_scheme, carddav_port),
        caldav_url: format!("{}://127.0.0.1:{}/calendars/user/", carddav_scheme, carddav_port),
        carddav_enabled: guard.config.carddav_enabled,
    })
}

#[derive(serde::Serialize)]
struct ServiceSettingsResponse {
    service_mode: bool,
    autostart: bool,
    close_to_tray: bool,
    require_post_quantum: bool,
}

#[tauri::command]
async fn get_service_settings(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ServiceSettingsResponse, String> {
    let system_autostart = match autostart_is_enabled(&app) {
        Ok(enabled) => Some(enabled),
        Err(error) => {
            tracing::warn!(code = error.code(), "could not read the autostart entry: {}", error.detail());
            None
        }
    };
    let mut guard = state.0.lock().await;
    if let Some(enabled) = system_autostart {
        guard.config.autostart = enabled;
    }
    Ok(ServiceSettingsResponse {
        service_mode: guard.config.service_mode,
        autostart: guard.config.autostart,
        close_to_tray: guard.config.close_to_tray,
        require_post_quantum: guard.config.require_post_quantum,
    })
}

const SETTINGS_SAVE_FAILED: &str = "settings_save_failed";

fn update_setting(
    config: &mut config::BridgeConfig,
    field: fn(&mut config::BridgeConfig) -> &mut bool,
    enabled: bool,
    setting: &str,
) -> Result<(), String> {
    let previous = std::mem::replace(field(config), enabled);
    if let Err(error) = config::save_config(config) {
        *field(config) = previous;
        tracing::warn!(setting, "could not save the setting: {}", autostart::redact_home(&error));
        return Err(SETTINGS_SAVE_FAILED.to_string());
    }
    Ok(())
}

#[tauri::command]
async fn get_full_mail_history(state: State<'_, AppState>) -> Result<bool, String> {
    let guard = state.0.lock().await;
    Ok(guard.config.full_mail_history)
}

#[tauri::command]
async fn set_full_mail_history(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let mut guard = state.0.lock().await;
    update_setting(&mut guard.config, |c| &mut c.full_mail_history, enabled, "full_mail_history")
}

#[tauri::command]
async fn set_require_post_quantum(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let mut guard = state.0.lock().await;
    update_setting(&mut guard.config, |c| &mut c.require_post_quantum, enabled, "require_post_quantum")
}

#[tauri::command]
async fn set_service_mode(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let mut guard = state.0.lock().await;
    update_setting(&mut guard.config, |c| &mut c.service_mode, enabled, "service_mode")
}

#[cfg(windows)]
fn autostart_command() -> Result<String, autostart::AutostartError> {
    let exe = std::env::current_exe()?;
    Ok(autostart::launch_command(
        &exe.display().to_string(),
        &package_managed::AUTOSTART_ARGS,
    ))
}

#[cfg(windows)]
fn autostart_is_enabled(app: &tauri::AppHandle) -> Result<bool, autostart::AutostartError> {
    autostart::is_enabled(&autostart::windows_registry::WindowsRegistry, &app.package_info().name)
}

#[cfg(not(windows))]
fn autostart_is_enabled(app: &tauri::AppHandle) -> Result<bool, autostart::AutostartError> {
    use autostart::AutostartError;
    #[cfg(target_os = "linux")]
    if let Some(command) = package_managed::launch_command() {
        let launcher = package_managed::launcher(&app.package_info().name, &command)
            .map_err(|e| AutostartError::from_message(&e))?;
        return launcher
            .is_enabled()
            .map_err(|e| AutostartError::from_message(&e.to_string()));
    }
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch()
        .is_enabled()
        .map_err(|e| AutostartError::from_message(&e.to_string()))
}

#[cfg(windows)]
fn apply_autostart(app: &tauri::AppHandle, enabled: bool) -> Result<(), autostart::AutostartError> {
    let registry = autostart::windows_registry::WindowsRegistry;
    let name = &app.package_info().name;
    if enabled {
        autostart::enable(&registry, name, &autostart_command()?)
    } else {
        autostart::disable(&registry, name)
    }
}

#[cfg(not(windows))]
fn run_autostart_change(app: &tauri::AppHandle, enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if let Some(command) = package_managed::launch_command() {
        let launcher = package_managed::launcher(&app.package_info().name, &command)?;
        let result = if enabled {
            launcher.enable()
        } else {
            launcher.disable()
        };
        return result.map_err(|e| e.to_string());
    }
    use tauri_plugin_autostart::ManagerExt;
    let manager = app.autolaunch();
    let result = if enabled {
        manager.enable()
    } else {
        manager.disable()
    };
    result.map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn apply_autostart(app: &tauri::AppHandle, enabled: bool) -> Result<(), autostart::AutostartError> {
    use autostart::AutostartError;
    run_autostart_change(app, enabled).map_err(|e| AutostartError::from_message(&e))?;
    if autostart_is_enabled(app)? == enabled {
        Ok(())
    } else {
        Err(AutostartError::NotApplied)
    }
}

#[cfg(target_os = "linux")]
fn refresh_autostart_entry(app: &tauri::AppHandle, configured: bool) {
    if configured && package_managed::launch_command().is_some() {
        if let Err(error) = apply_autostart(app, true) {
            tracing::warn!(code = error.code(), "could not refresh the autostart entry: {}", error.detail());
        }
    }
}

#[cfg(all(windows, not(debug_assertions)))]
fn refresh_autostart_entry(app: &tauri::AppHandle, _configured: bool) {
    let refreshed = autostart_command().and_then(|command| {
        autostart::refresh(
            &autostart::windows_registry::WindowsRegistry,
            &app.package_info().name,
            &command,
        )
    });
    match refreshed {
        Ok(true) => tracing::info!("updated the autostart entry to the current app location"),
        Ok(false) => {}
        Err(error) => tracing::warn!(code = error.code(), "could not refresh the autostart entry: {}", error.detail()),
    }
}

#[cfg(not(any(target_os = "linux", all(windows, not(debug_assertions)))))]
fn refresh_autostart_entry(_app: &tauri::AppHandle, _configured: bool) {}

#[tauri::command]
async fn set_autostart(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<bool, String> {
    let result = apply_autostart(&app, enabled);
    if let Err(error) = &result {
        tracing::warn!(
            code = error.code(),
            enabled,
            "could not update the autostart entry: {}",
            error.detail()
        );
    }
    let state_now = autostart_is_enabled(&app)
        .unwrap_or(if result.is_ok() { enabled } else { !enabled });
    {
        let mut guard = state.0.lock().await;
        if guard.config.autostart != state_now {
            guard.config.autostart = state_now;
            if let Err(error) = config::save_config(&guard.config) {
                tracing::warn!("could not save the autostart setting: {}", autostart::redact_home(&error));
            }
        }
    }
    result.map(|()| state_now).map_err(|error| error.code().to_string())
}

#[tauri::command]
async fn set_close_to_tray(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    let mut guard = state.0.lock().await;
    update_setting(&mut guard.config, |c| &mut c.close_to_tray, enabled, "close_to_tray")?;
    let running_as_service = app
        .state::<ServiceLaunch>()
        .0
        .load(std::sync::atomic::Ordering::SeqCst);
    app.state::<shell::CloseToTrayState>()
        .0
        .store(enabled || running_as_service, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
fn dismiss_insecure_sign_in(seq: u64) {
    sign_in_notice::dismiss_insecure(seq);
}

#[tauri::command]
async fn dismiss_unverified_recipient_keys(
    state: State<'_, AppState>,
    shown: Vec<String>,
) -> Result<(), String> {
    let db = state.0.lock().await.db.clone();
    db.recipient_pin_dismiss_unverified_notice(&shown)
}

#[tauri::command]
async fn trigger_sync(state: State<'_, AppState>) -> Result<(), String> {
    let trigger = {
        let guard = state.0.lock().await;
        guard.runtime.as_ref().and_then(|r| r.sync_trigger()).ok_or_else(|| "bridge is not running".to_string())?
            .clone()
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    trigger
        .send(sync::poller::SyncTrigger { done: tx })
        .await
        .map_err(|_| "sync worker not available".to_string())?;
    match rx.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("sync worker dropped completion channel".to_string()),
    }
}

#[derive(serde::Serialize)]
struct RecipientKeyResponse {
    accepted: bool,
    fingerprint: Option<String>,
    retired: bool,
}

async fn current_recipient_key(
    state: &State<'_, AppState>,
    address: &str,
) -> Result<(Arc<db::Database>, String, String, Option<String>), String> {
    let address = address.trim().to_lowercase();
    let well_formed = !address.contains(char::is_whitespace)
        && address
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty());
    if !well_formed {
        return Err("invalid address".to_string());
    }
    let (db, client, session) = {
        let guard = state.0.lock().await;
        let session = guard
            .session
            .clone()
            .ok_or_else(|| "not authenticated".to_string())?;
        (guard.db.clone(), guard.client.clone(), session)
    };
    let (account_id, token) = {
        let s = session.read().await;
        (s.user_id.to_string(), s.access_token.clone())
    };
    let key = crypto::recipient_trust::fetch_recipient_account_key(&client, &token, &address)
    .await
    .map_err(|e| e.to_string())?;
    Ok((db, account_id, address, key))
}

#[derive(serde::Serialize)]
struct RecipientKeyShown {
    fingerprint: Option<String>,
    previously_retired: bool,
}

#[tauri::command]
async fn recipient_key_fingerprint(state: State<'_, AppState>, address: String) -> Result<RecipientKeyShown, String> {
    let (db, account_id, address, key) = current_recipient_key(&state, &address).await?;
    use crypto::recipient_trust::{self, KeyToConfirm};
    Ok(match recipient_trust::recipient_key_to_confirm(&db, &account_id, &address, key.as_deref())? {
        KeyToConfirm::Fingerprint(fingerprint) => RecipientKeyShown {
            fingerprint: Some(recipient_trust::format_fingerprint(&fingerprint)),
            previously_retired: false,
        },
        KeyToConfirm::Retired(fingerprint) => RecipientKeyShown {
            fingerprint: Some(recipient_trust::format_fingerprint(&fingerprint)),
            previously_retired: true,
        },
        KeyToConfirm::Missing => RecipientKeyShown {
            fingerprint: None,
            previously_retired: false,
        },
    })
}

#[tauri::command]
async fn accept_recipient_key(
    state: State<'_, AppState>,
    address: String,
    fingerprint: String,
) -> Result<RecipientKeyResponse, String> {
    use crypto::recipient_trust::{self, KeyAcceptance};
    let (db, account_id, address, key) = current_recipient_key(&state, &address).await?;
    Ok(
        match recipient_trust::accept_recipient_key(&db, &account_id, &address, key.as_deref(), &fingerprint)? {
            KeyAcceptance::Accepted { fingerprint } => RecipientKeyResponse {
                accepted: true,
                fingerprint: Some(recipient_trust::format_fingerprint(&fingerprint)),
                retired: false,
            },
            KeyAcceptance::Mismatch { fingerprint } => RecipientKeyResponse {
                accepted: false,
                fingerprint: fingerprint.map(|current| recipient_trust::format_fingerprint(&current)),
                retired: false,
            },
            KeyAcceptance::Retired { fingerprint } => RecipientKeyResponse {
                accepted: false,
                fingerprint: Some(recipient_trust::format_fingerprint(&fingerprint)),
                retired: true,
            },
        },
    )
}

#[tauri::command]
async fn repair_cache(state: State<'_, AppState>) -> Result<(), String> {
    let (db, trigger) = {
        let guard = state.0.lock().await;
        if guard.session.is_none() {
            return Err("not authenticated".to_string());
        }
        (guard.db.clone(), guard.runtime.as_ref().and_then(|r| r.sync_trigger()))
    };
    db.repair_cache()?;
    if let Some(trigger) = trigger {
        let (tx, rx) = tokio::sync::oneshot::channel();
        trigger
            .send(sync::poller::SyncTrigger { done: tx })
            .await
            .map_err(|_| "sync worker not available".to_string())?;
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("sync worker dropped completion channel".to_string()),
        }
    } else {
        Ok(())
    }
}

#[tauri::command]
async fn get_recent_logs(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let dir = {
        let guard = state.0.lock().await;
        guard.config.data_dir.clone()
    };
    Ok(diagnostics::read_recent_lines(&dir))
}

#[derive(serde::Serialize)]
struct RedactedConfig {
    imap_port: u16,
    smtp_port: u16,
    jmap_port: u16,
    jmap_enabled: bool,
    service_mode: bool,
    autostart: bool,
    poll_interval_secs: u64,
}

#[derive(serde::Serialize)]
struct DbStats {
    messages: i64,
    passwords: i64,
    last_sync_ts: Option<String>,
}

#[derive(serde::Serialize)]
struct DiagnosticBundle {
    version: String,
    os: String,
    arch: String,
    config: RedactedConfig,
    recent_log_lines: Vec<String>,
    db_stats: DbStats,
}

#[derive(serde::Serialize)]
struct OutboxItem {
    id: i64,
    envelope_from: String,
    envelope_to: String,
    queued_at: i64,
    attempts: i64,
    last_attempt_at: Option<i64>,
    last_error: Option<String>,
    status: String,
    subject: Option<String>,
    size: i64,
}

fn parse_subject(raw_mime: &[u8]) -> Option<String> {
    aster_bridge_core::parsed_mail::parse_mail(raw_mime)
        .and_then(|p| p.subject().map(|s| s.to_string()))
}

#[tauri::command]
async fn outbox_list(state: State<'_, AppState>) -> Result<Vec<OutboxItem>, String> {
    let db = {
        let guard = state.0.lock().await;
        if guard.session.is_none() {
            return Err("not authenticated".to_string());
        }
        guard.db.clone()
    };
    let rows = db.outbox_list_pending()?;
    Ok(rows
        .into_iter()
        .map(|r| OutboxItem {
            id: r.id,
            envelope_from: r.envelope_from,
            envelope_to: r.envelope_to,
            queued_at: r.queued_at,
            attempts: r.attempts,
            last_attempt_at: r.last_attempt_at,
            last_error: r.last_error,
            status: r.status,
            subject: parse_subject(&r.raw_mime),
            size: r.raw_mime.len() as i64,
        })
        .collect())
}

#[tauri::command]
async fn outbox_count(state: State<'_, AppState>) -> Result<usize, String> {
    let db = {
        let guard = state.0.lock().await;
        if guard.session.is_none() {
            return Err("not authenticated".to_string());
        }
        guard.db.clone()
    };
    db.outbox_pending_count()
}

#[tauri::command(rename_all = "snake_case")]
async fn outbox_retry_now(state: State<'_, AppState>, id: i64, had_failed: bool) -> Result<(), String> {
    let request = aster_bridge_core::outbox::SendRequest::from_user(id, had_failed);
    let trigger = {
        let guard = state.0.lock().await;
        guard.runtime.as_ref().and_then(|r| r.outbox_trigger()).ok_or_else(|| "bridge is not running".to_string())?
            .clone()
    };
    trigger
        .send(request)
        .await
        .map_err(|_| "outbox worker not available".to_string())
}

#[tauri::command]
async fn copy_diagnostic_bundle(state: State<'_, AppState>) -> Result<String, String> {
    let (cfg_clone, data_dir, db) = {
        let guard = state.0.lock().await;
        (
            guard.config.clone(),
            guard.config.data_dir.clone(),
            guard.db.clone(),
        )
    };
    let (messages, passwords, last_sync_ts) = db.db_stats().unwrap_or((0, 0, None));
    let bundle = DiagnosticBundle {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        config: RedactedConfig {
            imap_port: cfg_clone.imap_port,
            smtp_port: cfg_clone.smtp_port,
            jmap_port: cfg_clone.jmap_port,
            jmap_enabled: cfg_clone.jmap_enabled,
            service_mode: cfg_clone.service_mode,
            autostart: cfg_clone.autostart,
            poll_interval_secs: cfg_clone.poll_interval_secs,
        },
        recent_log_lines: diagnostics::read_recent_lines(&data_dir),
        db_stats: DbStats {
            messages,
            passwords,
            last_sync_ts,
        },
    };
    let serialized = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    Ok(serialized)
}

struct TauriEvents(tauri::AppHandle);

impl aster_bridge_core::events::BridgeEvents for TauriEvents {
    fn sync_progress(&self, progress: &aster_bridge_core::events::SyncProgress) {
        let _ = self.0.emit("sync_progress", progress);
    }

    fn sync_done(&self, failed: bool) {
        let _ = self.0.emit("sync_done", serde_json::json!({ "failed": failed }));
    }

    fn history_progress(&self, progress: &aster_bridge_core::events::HistoryProgress) {
        let _ = self.0.emit("history_progress", progress);
    }

    fn import_progress(&self, progress: &imap::append::ImportProgress) {
        let _ = self.0.emit("import_progress", progress.clone());
    }

    fn send_failed(&self) {
        use tauri_plugin_notification::NotificationExt;
        let _ = self
            .0
            .notification()
            .builder()
            .title("Message not sent")
            .body("Aster Bridge couldn't send a message. Open Aster Bridge to retry it.")
            .show();
    }

    fn access_revoked(&self) {
        let handle = self.0.clone();
        tauri::async_runtime::spawn(async move {
            let state: State<AppState> = handle.state();
            {
                let mut guard = state.0.lock().await;
                if guard.session.is_some() {
                    guard.has_bridge_access = false;
                    guard.plan_info_loaded = true;
                    note_plan(&guard.config.data_dir, false);
                }
                guard.stop_runtime(runtime::StopReason::AccessRevoked);
            }
            shell::refresh_tray(&handle);
        });
        let _ = self.0.emit("bridge_access_revoked", serde_json::Value::Null);
    }

    fn session_expired(&self) {
        let _ = self.0.emit("session_expired", serde_json::Value::Null);
    }

    fn state_changed(&self) {
        let _ = self.0.emit("state_updated", ());
    }

    fn account_state_changed(&self, _state: aster_bridge_core::account_state::AccountState) {
        let _ = self.0.emit("state_updated", ());
    }
}

fn main() {
    if documents::asked(std::env::args_os()) {
        documents::serve();
    }
    match ai_apps::relay_from(std::env::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned())) {
        ai_apps::Relayed::No => {}
        ai_apps::Relayed::Yes(connection) => {
            let ended = ai_apps::relay(connection);
            if let Err(problem) = &ended {
                eprintln!("{}", problem);
            }
            std::process::exit(i32::from(ended.is_err()));
        }
        ai_apps::Relayed::Broken => {
            eprintln!("This command connects an AI app. Copy it again from AI apps in Aster Bridge.");
            std::process::exit(2);
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
        std::env::set_var("WEBKIT_DISABLE_THREADED_COMPOSITOR", "1");
        webkit_sandbox::apply_policy();
        a11y_bus::configure();
    }

    let preliminary_cfg = config::load_config();
    let log_guard = match &preliminary_cfg {
        Ok(c) => {
            let _ = diagnostics::ensure_log_dir(&c.data_dir);
            diagnostics::prune_old_logs(&c.data_dir);
            let file_appender =
                tracing_appender::rolling::daily(diagnostics::log_dir(&c.data_dir), "bridge.log");
            let (file_writer, file_guard) = tracing_appender::non_blocking(file_appender);
            let filter = EnvFilter::from_default_env()
                .add_directive("aster_bridge=info".parse().unwrap())
                .add_directive("pgp=error".parse().unwrap())
                .add_directive("html5ever=error".parse().unwrap())
                .add_directive("markup5ever=error".parse().unwrap());
            use tracing_subscriber::layer::SubscriberExt;
            use tracing_subscriber::util::SubscriberInitExt;
            let stdout_layer = tracing_subscriber::fmt::layer();
            let file_layer = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(file_writer);
            tracing_subscriber::registry()
                .with(filter)
                .with(stdout_layer)
                .with(file_layer)
                .init();
            Some(file_guard)
        }
        Err(_) => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::from_default_env()
                        .add_directive("aster_bridge=info".parse().unwrap())
                        .add_directive("pgp=error".parse().unwrap())
                        .add_directive("html5ever=error".parse().unwrap())
                        .add_directive("markup5ever=error".parse().unwrap()),
                )
                .init();
            None
        }
    };
    let _log_guard = log_guard;
    #[cfg(all(unix, not(target_os = "macos")))]
    webkit_sandbox::log_status();
    tracing::info!(
        "Aster Bridge {} starting (pid {})",
        env!("CARGO_PKG_VERSION"),
        std::process::id()
    );

    let updates_managed = package_managed::updater_disabled();
    if updates_managed {
        tracing::info!(
            "{} is set; updates come from the system package manager",
            package_managed::DISABLE_UPDATER_VAR
        );
    }
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            shell::show_main_window(app);
            for arg in argv.iter().skip(1) {
                if arg.starts_with("aster-mail://") {
                    tracing::info!("deep-link forwarded from second instance");
                    let _ = app.emit("deep_link", arg.clone());
                }
            }
        }))
        .plugin(tauri_plugin_window_state::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(package_managed::AUTOSTART_ARGS.to_vec()),
        ))
        .plugin(tauri_plugin_deep_link::init());
    let builder = if updates_managed {
        builder.plugin(package_managed::updates_managed_plugin())
    } else {
        builder.plugin(tauri_plugin_updater::Builder::new().build())
    };

    builder
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(TrayState(std::sync::Mutex::new(None)))
        .manage(shell::TrayMenuState(std::sync::Mutex::new(None)))
        .manage(shell::QuitState(std::sync::atomic::AtomicBool::new(false)))
        .manage(shell::CloseToTrayState(std::sync::atomic::AtomicBool::new(true)))
        .manage(PendingDeepLink(std::sync::Mutex::new(None)))
        .manage(ServiceLaunch(std::sync::atomic::AtomicBool::new(false)))
        .invoke_handler(tauri::generate_handler![
            get_bridge_status,
            finish_work,
            start_bridge,
            restart_bridge,
            use_alternate_ports,
            stop_bridge,
            sign_out,
            reset_bridge_data,
            refresh_plan_info,
            get_user_preferences,
            get_setup_code,
            check_setup_status,
            list_send_identities,
            get_display_address,
            get_default_sender,
            set_default_sender,
            get_builtin_tag_slots,
            set_builtin_tag_slot,
            create_builtin_tag_label,
            get_app_passwords,
            generate_app_password,
            delete_app_password,
            get_connection_info,
            update_connection_settings,
            get_data_directory,
            open_data_directory,
            get_service_settings,
            get_full_mail_history,
            set_full_mail_history,
            set_service_mode,
            set_require_post_quantum,
            set_autostart,
            set_close_to_tray,
            provision_bundle,
            webkit_sandbox::webkit_sandbox_status,
            take_pending_deep_link,
            trigger_sync,
            dismiss_insecure_sign_in,
            dismiss_unverified_recipient_keys,
            repair_cache,
            accept_recipient_key,
            recipient_key_fingerprint,
            get_recent_logs,
            copy_diagnostic_bundle,
            outbox_list,
            outbox_count,
            outbox_retry_now,
            retry_restore,
            get_tls_info,
            open_tls_cert,
            set_tls_enabled,
            get_tls_trust_status,
            trust_tls_cert,
            ai_apps_request,
            ai_apps_known,
            ai_apps_connect,
            ai_apps_disconnect,
        ])
        .setup(move |app| {
        let cfg = match preliminary_cfg {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed to load config: {}", e);
                std::process::exit(1);
            }
        };

        let launch_args: Vec<String> = std::env::args().collect();
        let launch_mode = config::launch_mode(cfg.service_mode, &launch_args);
        let service_mode = launch_mode.hides_window();
        app.state::<ServiceLaunch>()
            .0
            .store(service_mode, std::sync::atomic::Ordering::SeqCst);
        refresh_autostart_entry(app.handle(), cfg.autostart);
        app.state::<shell::CloseToTrayState>().0.store(
            service_mode || cfg.close_to_tray,
            std::sync::atomic::Ordering::SeqCst,
        );

        let db = match db::Database::open(&cfg.data_dir) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("failed to open database: {}", e);
                std::process::exit(1);
            }
        };

        let mut identity_attempt: u32 = 0;
        let identity = loop {
            identity_attempt = identity_attempt.saturating_add(1);
            match auth::device_identity::get_or_create_identity(&cfg.data_dir) {
                Ok(id) => break id,
                Err(e) => match runtime::identity_load_retry(&e, identity_attempt) {
                    Some(wait) => {
                        tracing::warn!("the system secure storage is not ready, trying again in {}s: {}", wait.as_secs(), e);
                        std::thread::sleep(wait);
                    }
                    None => {
                        tracing::error!("failed to load device identity: {}", e);
                        eprintln!("failed to load device identity: {}", e);
                        use tauri_plugin_notification::NotificationExt;
                        let _ = app
                            .notification()
                            .builder()
                            .title("Aster Bridge couldn't start")
                            .body("Aster Bridge can't open its saved sign-in because your system's secure storage is locked or unavailable. Unlock it, then open Aster Bridge again. Your link is kept.")
                            .show();
                        std::thread::sleep(std::time::Duration::from_secs(2));
                        std::process::exit(1);
                    }
                },
            }
        };

        let _ = finish_earlier_sign_out(&db, &cfg.data_dir, identity.device_id.is_some());
        if aster_bridge_core::guard::pending::load(&cfg.data_dir).is_some() {
            if let Err(e) = data_owner::settle(&db, &cfg.data_dir) {
                tracing::warn!("the owner of the stored data could not be read: {}", e);
            }
        }

        let client = Arc::new(api_client::ApiClient::new());
        let shared_db = Arc::new(db);

        tls::install_default_crypto_provider();
        let tls_server_config: Option<Arc<rustls::ServerConfig>> = if cfg.tls_enabled {
            match tls::ensure_cert(&cfg.data_dir) {
                Ok((certs, key)) => match tls::server_config(certs, key) {
                    Ok(sc) => Some(sc),
                    Err(e) => {
                        tracing::warn!("TLS server config build failed, disabling TLS: {}", e);
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!("TLS cert generation failed, disabling TLS: {}", e);
                    None
                }
            }
        } else {
            None
        };

        let has_device_id = identity.device_id.is_some();

        let bridge_state = Arc::new(AsyncMutex::new(BridgeState {
            config: cfg,
            session: None,
            db: shared_db,
            client,
            passwords: None,
            runtime: None,
            ai_apps: None,
            stopped_runtimes: Vec::new(),
            tls_server_config,
            identity,
            pending_code: None,
            pending_code_normalized: None,
            pending_expires_in: None,
            display_name: None,
            profile_picture: None,
            profile_color: None,
            plan_code: None,
            has_bridge_access: false,
            plan_info_loaded: false,
            port_conflict: None,
        }));
            let _ = APP.set(app.handle().clone());
        app.manage(AppState(bridge_state));

            aster_bridge_core::events::set_event_sink(Some(Arc::new(TauriEvents(app.handle().clone()))));

            #[cfg(target_os = "macos")]
            dock_icon::apply(
                app.get_webview_window("main")
                    .and_then(|w| w.theme().ok())
                    .unwrap_or(tauri::Theme::Light),
            );

            if service_mode {
                shell::hide_main_window(app.handle());
                tracing::info!("started in the background: {:?}", launch_mode);
            }

            #[cfg(windows)]
            {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_zoom(read_text_scale_factor());
                }
                let watcher_handle = app.handle().clone();
                std::thread::spawn(move || {
                    let mut last = read_text_scale_factor();
                    loop {
                        std::thread::sleep(std::time::Duration::from_millis(1000));
                        let current = read_text_scale_factor();
                        if (current - last).abs() > f64::EPSILON {
                            last = current;
                            let apply_handle = watcher_handle.clone();
                            let _ = watcher_handle.run_on_main_thread(move || {
                                if let Some(window) = apply_handle.get_webview_window("main") {
                                    let _ = window.set_zoom(current);
                                }
                            });
                        }
                    }
                });
            }

            {
                use tauri_plugin_deep_link::DeepLinkExt;
                let handle = app.handle().clone();
                if let Ok(Some(urls)) = app.deep_link().get_current() {
                    if let Some(url) = urls
                        .iter()
                        .map(|url| url.to_string())
                        .find(|url| url.starts_with("aster-mail://"))
                    {
                        tracing::info!("deep-link present at startup");
                        if let Ok(mut pending) = app.state::<PendingDeepLink>().0.lock() {
                            *pending = Some(url);
                        }
                    }
                }

                app.deep_link().on_open_url(move |event| {
                    for url in event.urls() {
                        let url_str = url.to_string();
                        if !url_str.starts_with("aster-mail://") {
                            continue;
                        }
                        tracing::info!("deep-link received");
                        if let Some(window) = handle.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.unminimize();
                            let _ = window.set_focus();
                        }
                        let _ = handle.emit("deep_link", url_str);
                    }
                });
            }


            if launch_mode.shows_tray() {
                #[cfg(target_os = "macos")]
                shell::install_app_menu(app)?;
                app.on_menu_event(|app, event| shell::handle_menu_action(app, event.id.as_ref()));
                match shell::build_tray(app) {
                    Ok(tray) => {
                        let tray_state: State<TrayState> = app.state();
                        if let Ok(mut tray_guard) = tray_state.0.lock() {
                            *tray_guard = Some(tray);
                        }
                        shell::start_tray_refresh_loop(app.handle());
                    }
                    Err(e) => {
                        tracing::error!("could not show the tray icon: {}", e);
                        shell::show_main_window(app.handle());
                    }
                }
            }

            if has_device_id {
                let app_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let generation = guard_status::SIGN_IN_GENERATION.current();
                    restore_linked_device(&app_handle, generation).await;
                });
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                shell::handle_close_request(window.app_handle());
            }
            #[cfg(target_os = "macos")]
            if let WindowEvent::ThemeChanged(theme) = event {
                dock_icon::apply(*theme);
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start aster bridge desktop")
        .run(|app, event| match event {
            tauri::RunEvent::ExitRequested { api, code, .. }
                if code.is_none() => {
                    api.prevent_exit();
                    shell::request_quit(app);
                }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => shell::show_main_window(app),
            _ => {}
        });
}
