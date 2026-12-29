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
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aster_bridge_core::account_state::{self, AccountState};
use aster_bridge_core::guard::pending as held_device;
use aster_bridge_core::api_client::ApiClient;
use aster_bridge_core::auth::app_passwords::AppPasswords;
use aster_bridge_core::auth::device_identity;
use aster_bridge_core::auth::session::{self, Session};
use aster_bridge_core::config::{self, BridgeConfig};
use aster_bridge_core::crypto::recipient_trust::RECIPIENT_TRUST_PROTOCOL;
use aster_bridge_core::db::Database;
use aster_bridge_core::mcp::door::Door;
use aster_bridge_core::mcp::gateway::Gateway;
use aster_bridge_core::network::{self, NetworkPolicy};
use aster_bridge_core::outbox::SendRequest;
use aster_bridge_core::runtime::{
    self, BridgeRuntime, ClientProfile, RunningBridge, RuntimeDeps, Service, StartError,
    StartOptions, StopReason, LOOPBACK_HOST,
};
use aster_bridge_core::tls;
use serde_json::{json, Value};
use tokio::sync::{Mutex, Notify, RwLock};
use zeroize::Zeroizing;

use super::common::{self, VERSION};
use super::guard_text;
use crate::context::{self, Context};
use crate::control;
use crate::events::{self, CliEvents, SinkGuard};
use crate::exit::{
    CliError, CliResult, CODE_CACHE_REBUILD, CODE_CONTROL_UNREACHABLE, CODE_NOT_SIGNED_IN, CODE_OUTBOX_ALREADY_SENT,
    CODE_CODE_EXPIRED, CODE_GUARD_PENDING, CODE_LOCKED, CODE_OUTBOX_NOT_FOUND, CODE_OUTBOX_READ, CODE_OUTBOX_RETRY, CODE_PLAN_CHECK, CODE_PORT_UNAVAILABLE,
    CODE_SERVER_START, CODE_SERVER_STOPPED, CODE_SYNC, CODE_TLS_CERTIFICATE, EXIT_ERROR,
    EXIT_NOT_READY, EXIT_OK,
};
use crate::lock::InstanceLock;
use crate::output::Tone;
use crate::secret_backend::{self, map_store_error};
use crate::signals;
use crate::spinner;
use crate::state::{self, AccountInfo, PlanInfo, StopInfo};

#[cfg(windows)]
fn owns_its_console() -> bool {
    use windows_sys::Win32::System::Console::GetConsoleProcessList;
    let mut pids = [0u32; 4];
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    count == 1
}

fn supervisor_restarts_every_failure() -> bool {
    cfg!(target_os = "macos")
}

#[derive(Debug, Clone, Default)]
pub struct ServeNetwork {
    pub listen: Option<String>,
    pub allow_from: Option<String>,
    pub hostnames: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

struct ResolvedNetwork {
    policy: NetworkPolicy,
    tls_files: Option<(PathBuf, PathBuf)>,
}

pub const SIGN_IN_ON_START_ENV: &str = "ASTER_BRIDGE_SIGN_IN_ON_START";

const CREDENTIAL_ENVS: &[&str] = &[
    "ASTER_BRIDGE_EMAIL",
    "ASTER_BRIDGE_USERNAME",
    "ASTER_BRIDGE_PASSWORD",
    "ASTER_BRIDGE_PASSWORD_FILE",
    "ASTER_BRIDGE_TOTP",
    "ASTER_BRIDGE_TOTP_FILE",
    "ASTER_BRIDGE_TOTP_SECRET",
    "ASTER_BRIDGE_2FA_CODE",
    "ASTER_BRIDGE_APP_PASSWORD",
    "ASTER_BRIDGE_APP_PASSWORD_FILE",
];

fn flag_enabled(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn sign_in_on_start() -> bool {
    flag_enabled(std::env::var(SIGN_IN_ON_START_ENV).ok().as_deref())
}

fn credentials_in_env(is_set: impl Fn(&str) -> bool) -> CliResult<()> {
    let found: Vec<&str> = CREDENTIAL_ENVS.iter().copied().filter(|name| is_set(name)).collect();
    if found.is_empty() {
        return Ok(());
    }
    Err(CliError::usage(format!(
        "Aster Bridge doesn't accept sign-in details from the environment, so it stopped instead of ignoring {}.",
        found.join(", ")
    ))
    .with_hint(format!(
        "Remove them from the container. Aster Bridge never uses your Aster Mail password: you approve each device in a browser where you're already signed in, including any two-factor step, and anyone who can run docker inspect can read environment variables. To sign in without opening a shell in the container, set {}=1 and approve the code that the container log shows.",
        SIGN_IN_ON_START_ENV
    )))
}

fn blank_to_none(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

fn resolve_network(raw: &ServeNetwork) -> CliResult<ResolvedNetwork> {
    let tls_files = match (&raw.tls_cert, &raw.tls_key) {
        (Some(cert), Some(key)) => Some((cert.clone(), key.clone())),
        (None, None) => None,
        _ => {
            return Err(CliError::usage(
                "To use your own certificate, give both --tls-cert and --tls-key.",
            ))
        }
    };
    let Some(listen) = blank_to_none(&raw.listen) else {
        if blank_to_none(&raw.allow_from).is_some() || blank_to_none(&raw.hostnames).is_some() {
            return Err(CliError::usage(
                "--allow-from and --hostname only apply when --listen is set to an address other than 127.0.0.1.",
            ));
        }
        return Ok(ResolvedNetwork {
            policy: NetworkPolicy::loopback(),
            tls_files,
        });
    };
    let bind: std::net::IpAddr = listen
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| {
            CliError::usage(format!(
                "{} isn't an IP address. Use an address such as 0.0.0.0 or 192.168.1.20.",
                listen
            ))
        })?;
    let peers = match blank_to_none(&raw.allow_from) {
        Some(ranges) => network::parse_peer_ranges(ranges).map_err(CliError::usage)?,
        None => Vec::new(),
    };
    let hostnames = blank_to_none(&raw.hostnames)
        .map(|names| {
            names
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|n| !n.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let policy = NetworkPolicy::network(bind, peers, hostnames).map_err(CliError::usage)?;
    Ok(ResolvedNetwork { policy, tls_files })
}

fn check_network_config(policy: &NetworkPolicy, config: &BridgeConfig) -> CliResult<()> {
    if !policy.is_network() {
        return Ok(());
    }
    let setting = if !config.tls_enabled {
        Some("tls_enabled")
    } else if config.jmap_enabled && !config.jmap_https_enabled {
        Some("jmap_https_enabled")
    } else if config.carddav_enabled && !config.carddav_https_enabled {
        Some("carddav_https_enabled")
    } else {
        None
    };
    match setting {
        Some(key) => Err(CliError::usage(format!(
            "Aster Bridge only accepts connections from other devices over encrypted connections, and {} is off.",
            key
        ))
        .with_hint(format!(
            "To turn it on, run: aster-bridge config set {} true",
            key
        ))),
        None => Ok(()),
    }
}

pub async fn run(ctx: &Context, json_events: bool, service: bool, network: ServeNetwork) -> CliResult<i32> {
    let network = resolve_network(&network)?;
    credentials_in_env(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))?;
    check_network_config(&network.policy, &common::load_config()?)?;
    #[cfg(windows)]
    if service && owns_its_console() {
        unsafe {
            windows_sys::Win32::System::Console::FreeConsole();
        }
    }
    let ndjson = json_events || ctx.out.json;
    let _log = context::init_logging(ctx, true);
    let base_delay = context::service_retry_delay();
    let mut delay = base_delay;
    let mut announced = false;
    loop {
        let attempt_started = std::time::Instant::now();
        match serve(ctx, ndjson, &network).await {
            Err(error) if error.code == CODE_GUARD_PENDING => {
                let activates_at = held_device::load(&ctx.data_dir)
                    .map(|held| held.activates_at)
                    .or_else(account_state::activates_at);
                let wait = context::guard_pending_wait(activates_at);
                if ndjson {
                    events::emit_line(
                        "guard_pending",
                        json!({
                            "activates_at": activates_at.map(|at| at.to_rfc3339()),
                            "retry_in_secs": wait.as_secs(),
                        }),
                    );
                } else if !announced {
                    announce_pending(ctx, activates_at);
                }
                announced = true;
                tracing::info!(
                    "this device is waiting for activation; trying again in {} seconds",
                    wait.as_secs()
                );
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = signals::shutdown() => return Ok(EXIT_OK),
                }
                delay = base_delay;
            }
            Err(error) if service && error.code == CODE_NOT_SIGNED_IN && !is_signed_in(&ctx.data_dir) => {
                tracing::warn!("aster-bridge is waiting for you to sign in");
                let waiting = crate::lock::WaitingLock::hold(&ctx.data_dir);
                let signed_in = if sign_in_on_start() {
                    sign_in_from_service(ctx).await
                } else {
                    ctx.out.error(&error);
                    wait_for_sign_in(&ctx.data_dir).await
                };
                drop(waiting);
                if !signed_in {
                    return Ok(EXIT_OK);
                }
                tracing::info!("signed in, starting aster-bridge");
                delay = base_delay;
            }
            Err(error) if service && error.exit_code >= EXIT_NOT_READY => {
                tracing::error!("aster-bridge stopped: {} ({})", error.message, error.code);
                ctx.out.error(&error);
                tokio::select! {
                    _ = tokio::time::sleep(context::service_failure_delay()) => {}
                    _ = signals::shutdown() => {}
                }
                if supervisor_restarts_every_failure() {
                    return Ok(EXIT_OK);
                }
                return Ok(error.exit_code);
            }
            Err(error) if service => {
                if attempt_started.elapsed() >= SERVICE_HEALTHY_RUN {
                    delay = base_delay;
                }
                tracing::error!(
                    "aster-bridge stopped: {} ({}); trying again in {} seconds",
                    error.message,
                    error.code,
                    delay.as_secs()
                );
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = signals::shutdown() => return Ok(EXIT_OK),
                }
                delay = (delay * 2).min(SERVICE_RETRY_MAX);
            }
            Err(error) => {
                tracing::error!("aster-bridge stopped: {} ({})", error.message, error.code);
                return Err(error);
            }
            Ok(code) => return Ok(code),
        }
    }
}

fn announce_pending(ctx: &Context, activates_at: Option<chrono::DateTime<chrono::Utc>>) {
    let out = &ctx.out;
    out.banner(Tone::Warn, guard_text::PENDING_LABEL);
    out.blank();
    out.line(guard_text::PENDING_MESSAGE);
    out.line(guard_text::GUARD_REASON);
    out.line(guard_text::activation_line(activates_at));
    out.line(out.dim(guard_text::SERVE_PENDING_NEXT));
    out.blank();
}

fn is_held(dir: &std::path::Path) -> bool {
    state::load(dir).account.is_none()
        && held_device::load(dir).is_some()
        && secret_backend::has_record(dir)
}

fn is_signed_in(dir: &std::path::Path) -> bool {
    (state::load(dir).account.is_some() && secret_backend::has_record(dir)) || is_held(dir)
}

fn ready_to_start(dir: &std::path::Path) -> bool {
    is_signed_in(dir) && InstanceLock::acquire(dir).is_ok()
}

async fn wait_for_sign_in(dir: &std::path::Path) -> bool {
    let shutdown = signals::shutdown();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = tokio::time::sleep(context::signed_out_poll_interval()) => {}
            _ = &mut shutdown => return false,
        }
        if ready_to_start(dir) {
            return true;
        }
    }
}

async fn sign_in_from_service(ctx: &Context) -> bool {
    loop {
        let result = tokio::select! {
            result = super::login::run(ctx, false) => result,
            _ = signals::shutdown() => return false,
        };
        match result {
            Ok(_) if is_signed_in(&ctx.data_dir) => return true,
            Ok(_) => {}
            Err(error) if error.code == CODE_CODE_EXPIRED => {
                tracing::info!("the sign-in code expired, asking for a new one");
                continue;
            }
            Err(error) if error.code == CODE_LOCKED => return wait_for_sign_in(&ctx.data_dir).await,
            Err(error) => ctx.out.error(&error),
        }
        tokio::select! {
            _ = tokio::time::sleep(context::service_retry_delay()) => {}
            _ = signals::shutdown() => return false,
        }
    }
}

const SERVICE_RETRY_MAX: Duration = Duration::from_secs(300);
const SERVICE_HEALTHY_RUN: Duration = Duration::from_secs(300);

fn plan_check_failed(detail: &str) -> CliError {
    CliError::new(
        EXIT_ERROR,
        CODE_PLAN_CHECK,
        "Couldn't confirm your plan with Aster Mail, so Aster Bridge didn't start.",
    )
    .with_hint(format!(
        "Check your internet connection and try again. Details: {}",
        detail
    ))
}

fn config_key(service: Service) -> Option<&'static str> {
    match service {
        Service::Imap => Some("imap_port"),
        Service::Imaps => Some("imap_implicit_tls_port"),
        Service::Smtp => Some("smtp_port"),
        Service::Smtps => Some("smtp_implicit_tls_port"),
        Service::Jmap => Some("jmap_port"),
        Service::Carddav => Some("carddav_port"),
        Service::Pop3 => Some("pop3_port"),
        Service::Pop3s => Some("pop3s_port"),
        _ => None,
    }
}

fn start_error(error: StartError) -> CliError {
    match error {
        StartError::PortUnavailable {
            service,
            port,
            message,
            held_by_bridge,
        } => {
            let hint = match config_key(service) {
                Some(key) => format!(
                    "To use a different port, run: aster-bridge config set {} <port>",
                    key
                ),
                None => "To use a different port, run: aster-bridge config set".to_string(),
            };
            if held_by_bridge {
                CliError::locked(format!(
                    "Port {} for {} is in use by another copy of Aster Bridge.",
                    port,
                    service.label()
                ))
                .with_hint(format!("To run both, quit the other copy or change the port. {}", hint))
            } else {
                CliError::new(
                    EXIT_ERROR,
                    CODE_PORT_UNAVAILABLE,
                    format!("Port {} for {} isn't available: {}", port, service.label(), message),
                )
                .with_hint(hint)
            }
        }
        StartError::BridgeAccessRequired { plan_code } => {
            common::access_denied(plan_code.as_deref())
        }
        StartError::PlanCheckFailed(detail) => plan_check_failed(&detail),
        StartError::NotSignedIn => CliError::not_signed_in(),
        StartError::DeviceRevoked => CliError::device_revoked(),
        StartError::Io(message) | StartError::Database(message) => {
            CliError::coded(CODE_SERVER_START, format!("Aster Bridge couldn't start: {}", message))
        }
    }
}

async fn serve(ctx: &Context, ndjson: bool, network: &ResolvedNetwork) -> CliResult<i32> {
    let dir = ctx.data_dir.clone();
    let _lock = InstanceLock::acquire(&dir)?;
    let cached = state::load(&dir);
    let held = if cached.account.is_none() {
        held_device::load(&dir)
    } else {
        None
    };
    if cached.account.is_none() && held.is_none() {
        return Err(CliError::not_signed_in());
    }
    if secret_backend::activate_existing(&dir, ctx.global.secret_backend)?.is_none() {
        return Err(CliError::not_signed_in());
    }
    tls::install_default_crypto_provider();
    let config = common::load_config()?;
    check_network_config(&network.policy, &config)?;
    let identity = device_identity::get_or_create_identity(&dir)
        .map_err(|e| map_store_error("Couldn't load the device identity", e))?;
    let Some(device_id) = identity.device_id else {
        return Err(CliError::not_signed_in());
    };
    if held.as_ref().is_some_and(|held| held.device_id != device_id) {
        held_device::clear(&dir);
        return Err(CliError::not_signed_in());
    }
    let db = Arc::new(
        Database::open(&dir).map_err(|e| map_store_error("Couldn't open the mail cache", e))?,
    );
    let client = Arc::new(context::api_client());

    tracing::info!("aster-bridge {} starting", VERSION);
    let session = spinner::while_working(
        &ctx.out,
        ndjson,
        "Signing in to Aster Mail",
        session::restore_or_login(&config, &identity, &client),
    )
    .await
    .map_err(|e| common::map_login_error(&dir, e))?;
    account_state::clear_guard_state();
    let user_id = session.user_id.to_string();
    common::take_over_data(&db, &dir, &session, identity.device_id, cached.cache_user_id.as_deref())?;
    session.keep_derived_keys();
    common::save_state(&dir, |s| s.cache_user_id = Some(user_id));
    let email = session.default_sender_address();
    let account = AccountInfo {
        user_id: session.user_id.to_string(),
        email: session.email.clone(),
        username: session.username.clone(),
        display_name: cached.account.as_ref().and_then(|a| a.display_name.clone()),
        sender_address: Some(email.clone()),
    };
    common::save_state(&dir, |s| {
        s.account = Some(account);
        s.account_state = AccountState::Active;
    });

    let session = Arc::new(RwLock::new(session));
    let tuning = context::tuning(&config);
    let access = spinner::while_working(
        &ctx.out,
        ndjson,
        "Checking your plan",
        runtime::check_bridge_access(&client, &session, tuning.plan_retry_delay),
    )
    .await;
    let grant = match access {
        Ok(grant) => grant,
        Err(StartError::BridgeAccessRequired { plan_code }) => {
            let code = plan_code.or_else(|| cached.plan.as_ref().and_then(|p| p.code.clone()));
            common::save_state(&dir, |s| {
                s.plan = Some(PlanInfo {
                    code: code.clone(),
                    has_bridge_access: false,
                    checked_at: state::now(),
                })
            });
            tracing::warn!("plan does not include Aster Bridge");
            return Err(common::access_denied(code.as_deref()));
        }
        Err(error) => return Err(start_error(error)),
    };
    let plan_code = grant.plan_code().to_string();
    common::save_state(&dir, |s| {
        s.plan = Some(PlanInfo {
            code: Some(plan_code.clone()),
            has_bridge_access: true,
            checked_at: state::now(),
        })
    });

    let tls_config = if config.tls_enabled {
        let material = match &network.tls_files {
            Some((cert, key)) => tls::load_cert_files(cert, key),
            None => tls::ensure_cert_with_names(&dir, &network.policy.tls_names()),
        };
        let server_config = material
            .and_then(|(certs, key)| tls::server_config(certs, key))
            .map_err(|e| {
                tracing::warn!("TLS certificate unavailable: {}", e);
                CliError::coded(
                    CODE_TLS_CERTIFICATE,
                    format!("Aster Bridge can't load its TLS certificate: {}", e),
                )
                .with_hint(
                    "To serve without encryption on this device, run: aster-bridge config set tls_enabled false",
                )
            })?;
        Some(server_config)
    } else {
        None
    };

    let passwords = Arc::new(AppPasswords::new(db.clone()));
    let _sink = SinkGuard::install(CliEvents::new(dir.clone(), ndjson));
    let running = spinner::while_working(
        &ctx.out,
        ndjson,
        "Starting the mail servers",
        BridgeRuntime::start(
            grant,
            RuntimeDeps {
                session: session.clone(),
                db: db.clone(),
                client: client.clone(),
                passwords: passwords.clone(),
            },
            StartOptions {
                config: config.clone(),
                tls: tls_config,
                device_id,
                signing_key: identity.ed25519_signing_key.clone(),
                profile: ClientProfile::Cli,
                tuning,
                network: network.policy.clone(),
            },
        ),
    )
    .await
    .map_err(start_error)?;
    drop(identity);

    let ports = running.bound_ports();
    if let Ok(mut saved) = config::load_config() {
        if ports.apply_to_config(&mut saved) {
            if let Err(e) = config::save_config(&saved) {
                tracing::warn!("couldn't save the selected ports: {}", e);
            }
        }
    }
    common::save_state(&dir, |s| s.ports = Some(ports.into()));

    let stop = Arc::new(Notify::new());
    let ai_apps = running.ai_apps(session.clone(), db.clone(), client.clone());
    let shared = Arc::new(Shared {
        ai_apps: ai_apps.clone(),
        data_dir: dir.clone(),
        running: running.clone(),
        db: db.clone(),
        passwords,
        client,
        session,
        stop: stop.clone(),
        started_at: state::now(),
        config,
        host: network.policy.bind_host(),
        refresh_lock: Mutex::new(()),
    });
    let control_server = control::start(&dir, handler(shared.clone()))
        .await
        .map(Some)
        .map_err(|e| {
            CliError::coded(
                CODE_CONTROL_UNREACHABLE,
                format!("Aster Bridge can't open its control channel: {}", e),
            )
            .with_hint(
                "Another copy might be using this data folder. Stop it, then run: aster-bridge serve",
            )
        })?;
    let ai_door = Door::open(&dir, ai_apps)
        .await
        .inspect_err(|e| tracing::warn!("AI apps can't connect: {}", e))
        .ok();

    let services = shared.services();
    if ndjson {
        events::emit_line(
            "ready",
            json!({
                "pid": std::process::id(),
                "version": VERSION,
                "account": email,
                "plan": plan_code,
                "services": services,
            }),
        );
    } else {
        print_banner(ctx, &email, &plan_code, &services);
    }
    tracing::info!("aster-bridge is running");

    let reason = wait_for_stop(ctx, &running, &db, &stop, ndjson).await;
    running.stop_and_wait(reason.clone()).await;
    drop(ai_door);
    drop(control_server);

    common::save_state(&dir, |s| {
        s.last_stop = Some(StopInfo {
            reason: reason.code().to_string(),
            at: state::now(),
        })
    });
    if ndjson {
        let detail = match &reason {
            StopReason::Fatal(message) => Some(message.clone()),
            _ => None,
        };
        events::emit_line("stopped", json!({ "reason": reason.code(), "detail": detail }));
    }

    match reason {
        StopReason::UserRequested => {
            if !ndjson {
                ctx.out.line("Aster Bridge stopped.");
            }
            Ok(EXIT_OK)
        }
        StopReason::AccessRevoked => {
            common::save_state(&dir, |s| {
                let code = s.plan.as_ref().and_then(|p| p.code.clone());
                s.plan = Some(PlanInfo {
                    code,
                    has_bridge_access: false,
                    checked_at: state::now(),
                });
            });
            Err(CliError::access_required(
                "Your plan no longer includes Aster Bridge, so Aster Bridge stopped.",
            ))
        }
        StopReason::DeviceRevoked => {
            common::forget_device(&dir);
            Err(CliError::device_revoked())
        }
        StopReason::Fatal(message) => Err(CliError::coded(
            CODE_SERVER_STOPPED,
            format!("Aster Bridge stopped because of an error: {}", message),
        )),
    }
}

fn print_banner(ctx: &Context, email: &str, plan_code: &str, services: &[Value]) {
    let out = &ctx.out;
    out.banner(Tone::Accent, "Aster Bridge is running");
    out.blank();
    out.fields(&[
        ("Account", email.to_string()),
        ("Plan", common::plan_label(Some(plan_code))),
    ]);
    out.blank();
    out.table(&["SERVICE", "ADDRESS", "SECURITY"], &service_rows(services));
    out.blank();
    out.line(format!(
        "To connect an email app, use {} as the username and an app password.",
        out.bold(email)
    ));
    out.line(format!(
        "To create one, run: {}",
        out.strong_accent("aster-bridge app-password create")
    ));
}

const RUNNING_LABEL: &str = "Listening for your email app";

fn uptime_label(started: std::time::Instant) -> String {
    let seconds = started.elapsed().as_secs();
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3600;
    let minutes = (seconds % 3600) / 60;
    if days > 0 {
        format!("{}d {}h", days, hours)
    } else if hours > 0 {
        format!("{}h {}m", hours, minutes)
    } else if minutes > 0 {
        format!("{}m {}s", minutes, seconds % 60)
    } else {
        format!("{}s", seconds)
    }
}

fn footer_detail(ctx: &Context, started: std::time::Instant) -> String {
    let separator = if ctx.out.unicode() { "\u{b7}" } else { "-" };
    format!(
        "up {}  {}  Press Control-C to stop.",
        uptime_label(started),
        separator
    )
}

async fn wait_for_stop(
    ctx: &Context,
    running: &RunningBridge,
    db: &Database,
    stop: &Notify,
    ndjson: bool,
) -> StopReason {
    let wait = running.wait();
    tokio::pin!(wait);
    let signal = signals::shutdown();
    tokio::pin!(signal);
    let notified = stop.notified();
    tokio::pin!(notified);

    if ndjson || !ctx.out.animates() {
        if !ndjson {
            ctx.out.blank();
            ctx.out.line(ctx.out.dim("Press Control-C to stop."));
        }
        return tokio::select! {
            reason = &mut wait => reason,
            _ = &mut signal => shutdown(ctx, running, db, ndjson).await,
            _ = &mut notified => shutdown(ctx, running, db, ndjson).await,
        };
    }

    ctx.out.blank();
    let started = std::time::Instant::now();
    let mut live = spinner::Spinner::start(&ctx.out, RUNNING_LABEL);
    live.set_detail(footer_detail(ctx, started));
    let mut tick = tokio::time::interval(spinner::FRAME_INTERVAL);
    loop {
        tokio::select! {
            reason = &mut wait => {
                live.clear();
                return reason;
            }
            _ = &mut signal => {
                live.clear();
                return shutdown(ctx, running, db, ndjson).await;
            }
            _ = &mut notified => {
                live.clear();
                return shutdown(ctx, running, db, ndjson).await;
            }
            _ = tick.tick() => {
                live.set_detail(footer_detail(ctx, started));
                live.tick();
            }
        }
    }
}

fn host_label(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

pub fn service_rows(services: &[Value]) -> Vec<Vec<String>> {
    services
        .iter()
        .map(|service| {
            vec![
                service["label"].as_str().unwrap_or_default().to_string(),
                format!(
                    "{}:{}",
                    host_label(service["host"].as_str().unwrap_or(LOOPBACK_HOST)),
                    service["port"].as_u64().unwrap_or_default()
                ),
                common::security_label(service["security"].as_str().unwrap_or_default())
                    .to_string(),
            ]
        })
        .collect()
}

async fn shutdown(ctx: &Context, running: &RunningBridge, db: &Database, ndjson: bool) -> StopReason {
    let waiting = |db: &Database| -> HashMap<i64, i64> {
        db.outbox_list_pending()
            .map(|rows| {
                rows.into_iter()
                    .filter(|row| row.status != "failed")
                    .map(|row| (row.id, row.attempts))
                    .collect()
            })
            .unwrap_or_default()
    };
    let initial = waiting(db);
    if !initial.is_empty() {
        if !ndjson {
            ctx.out.line(format!(
                "Sending {} before stopping...",
                common::plural(initial.len(), "queued message", "queued messages")
            ));
        }
        tracing::info!("draining {} queued messages before stopping", initial.len());
        if let Some(trigger) = running.outbox_trigger() {
            for id in initial.keys() {
                let _ = trigger.try_send(SendRequest::if_waiting(*id));
            }
        }
        let deadline = tokio::time::Instant::now() + context::drain_timeout();
        let settle = async {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let now_waiting = waiting(db);
                let unsettled = initial
                    .iter()
                    .any(|(id, attempts)| now_waiting.get(id).is_some_and(|a| a == attempts));
                if !unsettled {
                    break;
                }
            }
        };
        tokio::select! {
            _ = settle => {}
            _ = tokio::time::sleep_until(deadline) => {
                tracing::warn!("stopping before every queued message was sent");
            }
            _ = signals::shutdown() => {}
        }
    }
    running.stop(StopReason::UserRequested);
    StopReason::UserRequested
}

struct Shared {
    ai_apps: Arc<Gateway>,
    data_dir: PathBuf,
    running: RunningBridge,
    db: Arc<Database>,
    passwords: Arc<AppPasswords>,
    client: Arc<ApiClient>,
    session: Arc<RwLock<Session>>,
    stop: Arc<Notify>,
    started_at: i64,
    config: BridgeConfig,
    host: String,
    refresh_lock: Mutex<()>,
}

fn handler(shared: Arc<Shared>) -> control::Handler {
    Arc::new(move |op, args| {
        let shared = shared.clone();
        Box::pin(async move { shared.handle(&op, args).await })
    })
}

impl Shared {
    async fn handle(&self, op: &str, args: Value) -> CliResult<Value> {
        match op {
            "ping" => Ok(json!({
                "pid": std::process::id(),
                "version": VERSION,
                "recipient_trust": RECIPIENT_TRUST_PROTOCOL,
            })),
            "status" => Ok(self.status()),
            "sync_now" => {
                self.running
                    .sync_now()
                    .await
                    .map_err(|e| CliError::coded(CODE_SYNC, format!("Sync didn't finish: {}", e)))?;
                Ok(json!({ "synced": true }))
            }
            "mcp" => self
                .ai_apps
                .owner(&self.data_dir, args, state::now())
                .await
                .map_err(super::mcp::broken),
            "outbox_list" => common::outbox_list(&self.db),
            "outbox_retry" => self.outbox_retry(args.get("id").and_then(Value::as_i64)).await,
            "refresh_plan" => self.refresh_plan().await,
            "repair_cache" => {
                self.db
                    .repair_cache()
                    .map_err(|e| CliError::coded(CODE_CACHE_REBUILD, format!("Couldn't rebuild the cache: {}", e)))?;
                self.running
                    .sync_now()
                    .await
                    .map_err(|e| CliError::coded(CODE_SYNC, format!("The cache was rebuilt, but sync didn't finish: {}", e)))?;
                Ok(json!({ "repaired": true, "synced": true }))
            }
            "repair_threads" => {
                let moved = self
                    .db
                    .repair_threads()
                    .map_err(|e| CliError::coded(CODE_CACHE_REBUILD, format!("Couldn't regroup the conversations: {}", e)))?;
                Ok(json!({ "regrouped": moved }))
            }
            "recipient_key_show" => {
                let token = self.access_token().await;
                common::recipient_key_show(
                    &self.db,
                    &state::load(&self.data_dir),
                    &self.client,
                    &token,
                    args.get("address").and_then(Value::as_str).unwrap_or_default(),
                )
                .await
            }
            "recipient_key_accept" | "recipient_key_accept_v2" => {
                let token = self.access_token().await;
                common::recipient_key_accept(
                    &self.db,
                    &state::load(&self.data_dir),
                    &self.client,
                    &token,
                    args.get("address").and_then(Value::as_str).unwrap_or_default(),
                    args.get("fingerprint").and_then(Value::as_str).unwrap_or_default(),
                )
                .await
            }
            "app_password_create" => common::app_password_create(
                &self.passwords,
                &state::load(&self.data_dir),
                args.get("label").and_then(Value::as_str),
            ),
            "app_password_list" => Ok(common::app_password_list(&self.passwords)),
            "app_password_revoke" => common::app_password_revoke(
                &self.passwords,
                args.get("id").and_then(Value::as_str).unwrap_or_default(),
            ),
            "domains_list" | "domains_records" | "domains_check" => {
                let token = self.access_token().await;
                super::domains::answer(&self.client, &token, op, &args).await
            }
            "builtin_tags_list" => super::tags::list_on(&self.db),
            "builtin_tags_set" => {
                let (slot, choice) = super::tags::TagChoice::from_args(&args)?;
                let (token, identity_key) = {
                    let session = self.session.read().await;
                    (session.access_token.clone(), session.identity_key.clone())
                };
                let result =
                    super::tags::set_on(&self.db, &self.client, &token, identity_key.as_deref(), slot, choice)
                        .await?;
                if let Some(trigger) = self.running.sync_trigger() {
                    let (done, _) = tokio::sync::oneshot::channel();
                    let _ = trigger.try_send(aster_bridge_core::sync::poller::SyncTrigger { done });
                }
                Ok(result)
            }
            "stop" => {
                self.stop.notify_one();
                Ok(json!({ "stopping": true }))
            }
            other => Err(CliError::usage(format!("Unknown operation: {}", other))),
        }
    }

    fn services(&self) -> Vec<Value> {
        let ports = self.running.bound_ports();
        let tls = self.config.tls_enabled;
        let starttls = if tls { "starttls" } else { "none" };
        let web = |https: bool| if https && tls { "https" } else { "http" };
        [
            (Service::Imap, ports.imap, starttls),
            (Service::Imaps, ports.imaps, "tls"),
            (Service::Smtp, ports.smtp, starttls),
            (Service::Smtps, ports.smtps, "tls"),
            (Service::Pop3, ports.pop3, starttls),
            (Service::Pop3s, ports.pop3s, "tls"),
            (Service::Jmap, ports.jmap, web(self.config.jmap_https_enabled)),
            (Service::Carddav, ports.carddav, web(self.config.carddav_https_enabled)),
        ]
        .into_iter()
        .filter(|(_, port, _)| *port != 0)
        .map(|(service, port, security)| {
            let mut entry = json!({
                "name": service,
                "label": service.label(),
                "host": self.host,
                "port": port,
                "security": security,
                "running": self.running.service_running(service),
            });
            if service == Service::Carddav {
                entry["paths"] = json!({
                    "carddav": "/addressbooks/user/",
                    "caldav": "/calendars/user/",
                });
            }
            entry
        })
        .collect()
    }

    fn status(&self) -> Value {
        let outbox = self.db.outbox_stats().unwrap_or_default();
        let (messages, app_passwords, last_sync) = self.db.db_stats().unwrap_or((0, 0, None));
        let last_sync = last_sync.and_then(|value| value.trim().parse::<i64>().ok());
        json!({
            "running": self.running.is_running(),
            "pid": std::process::id(),
            "version": VERSION,
            "started_at": self.started_at,
            "services": self.services(),
            "tls_enabled": self.config.tls_enabled,
            "outbox": {
                "pending": outbox.pending,
                "failed": outbox.failed,
                "sent_24h": outbox.sent_24h,
            },
            "cache": {
                "messages": messages,
                "app_passwords": app_passwords,
                "last_sync": last_sync,
            },
        })
    }

    async fn outbox_retry(&self, id: Option<i64>) -> CliResult<Value> {
        let trigger = self
            .running
            .outbox_trigger()
            .ok_or_else(CliError::not_running)?;
        let requests: Vec<SendRequest> = match id {
            Some(id) => {
                let row = self
                    .db
                    .outbox_get(id)
                    .map_err(|e| CliError::coded(CODE_OUTBOX_READ, format!("Couldn't read the outbox: {}", e)))?
                    .ok_or_else(|| {
                        CliError::new(
                            EXIT_ERROR,
                            CODE_OUTBOX_NOT_FOUND,
                            format!("No queued message has the ID {}.", id),
                        )
                        .with_hint("To see queued messages and their IDs, run: aster-bridge outbox list")
                    })?;
                if row.status == "sent" {
                    return Err(CliError::new(
                        EXIT_ERROR,
                        CODE_OUTBOX_ALREADY_SENT,
                        format!("Message {} was already sent.", id),
                    ));
                }
                vec![SendRequest::from_user(id, row.status == "failed")]
            }
            None => self
                .db
                .outbox_list_pending()
                .map_err(|e| CliError::coded(CODE_OUTBOX_READ, format!("Couldn't read the outbox: {}", e)))?
                .into_iter()
                .filter(|row| row.status != "sending")
                .map(|row| SendRequest::from_user(row.id, row.status == "failed"))
                .collect(),
        };
        for request in &requests {
            match tokio::time::timeout(Duration::from_secs(5), trigger.send(*request)).await {
                Ok(Ok(())) => {}
                _ => {
                    return Err(CliError::coded(
                        CODE_OUTBOX_RETRY,
                        "The outbox is busy. Wait a moment and try again.",
                    ))
                }
            }
        }
        let queued: Vec<i64> = requests.iter().map(|request| request.id).collect();
        Ok(json!({ "queued": queued }))
    }

    async fn access_token(&self) -> Zeroizing<String> {
        self.session.read().await.access_token.clone()
    }

    async fn refresh_plan(&self) -> CliResult<Value> {
        let _guard = self.refresh_lock.lock().await;
        let current = state::load(&self.data_dir);
        if common::plan_is_fresh(&current) {
            return Ok(json!({ "refreshed": false, "plan": current.plan }));
        }
        let token = {
            let session = self.session.read().await;
            session.access_token.clone()
        };
        let result = self.client.get_plan_info(token.as_str()).await;
        let plan = common::plan_from_result(current.plan.as_ref(), result)?;
        common::save_state(&self.data_dir, |s| s.plan = Some(plan.clone()));
        if !plan.has_bridge_access {
            tracing::warn!("plan no longer includes Aster Bridge");
            self.running.stop(StopReason::AccessRevoked);
        }
        Ok(json!({ "refreshed": true, "plan": plan }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_on_start_accepts_common_true_values() {
        for value in ["1", "true", "YES", " on "] {
            assert!(flag_enabled(Some(value)), "{value}");
        }
        for value in ["", "0", "false", "no", "2"] {
            assert!(!flag_enabled(Some(value)), "{value}");
        }
        assert!(!flag_enabled(None));
    }

    #[test]
    fn sign_in_details_in_the_environment_are_refused_by_name() {
        assert!(credentials_in_env(|_| false).is_ok());
        let error = credentials_in_env(|name| name == "ASTER_BRIDGE_PASSWORD" || name == "ASTER_BRIDGE_TOTP").unwrap_err();
        assert_eq!(error.exit_code, crate::exit::EXIT_USAGE);
        assert!(error.message.contains("ASTER_BRIDGE_PASSWORD, ASTER_BRIDGE_TOTP"));
        let hint = error.hint.unwrap_or_default();
        assert!(hint.contains(SIGN_IN_ON_START_ENV));
    }

    fn raw(listen: Option<&str>, allow: Option<&str>, names: Option<&str>) -> ServeNetwork {
        ServeNetwork {
            listen: listen.map(str::to_string),
            allow_from: allow.map(str::to_string),
            hostnames: names.map(str::to_string),
            tls_cert: None,
            tls_key: None,
        }
    }

    #[test]
    fn no_listen_address_keeps_the_bridge_on_loopback() {
        let resolved = resolve_network(&raw(None, None, None)).unwrap();
        assert!(!resolved.policy.is_network());
        let resolved = resolve_network(&raw(Some("  "), None, None)).unwrap();
        assert!(!resolved.policy.is_network());
        let resolved = resolve_network(&raw(Some("127.0.0.1"), None, None)).unwrap();
        assert!(!resolved.policy.is_network());
    }

    #[test]
    fn a_wildcard_listen_address_uses_private_ranges_by_default() {
        let resolved = resolve_network(&raw(Some("0.0.0.0"), None, Some("nas.home.arpa, mail.lan"))).unwrap();
        assert!(resolved.policy.is_network());
        assert!(resolved.policy.peer_allowed("172.17.0.1".parse().unwrap()));
        assert!(!resolved.policy.peer_allowed("8.8.8.8".parse().unwrap()));
        assert_eq!(resolved.policy.hostnames(), ["nas.home.arpa", "mail.lan"]);
    }

    #[test]
    fn invalid_network_options_are_usage_errors() {
        assert!(resolve_network(&raw(Some("not-an-ip"), None, None)).is_err());
        assert!(resolve_network(&raw(Some("0.0.0.0"), Some("garbage/99"), None)).is_err());
        assert!(resolve_network(&raw(None, Some("10.0.0.0/8"), None)).is_err());
        let mut half = raw(None, None, None);
        half.tls_cert = Some(PathBuf::from("cert.pem"));
        assert!(resolve_network(&half).is_err());
    }

    #[test]
    fn network_mode_requires_encryption_on_every_enabled_service() {
        let policy = resolve_network(&raw(Some("0.0.0.0"), None, None)).unwrap().policy;
        let mut config = BridgeConfig::default();
        config.tls_enabled = true;
        config.jmap_https_enabled = true;
        config.carddav_https_enabled = true;
        assert!(check_network_config(&policy, &config).is_ok());
        config.tls_enabled = false;
        assert!(check_network_config(&policy, &config).is_err());
        assert!(check_network_config(&NetworkPolicy::loopback(), &config).is_ok());
        config.tls_enabled = true;
        config.jmap_enabled = true;
        config.jmap_https_enabled = false;
        assert!(check_network_config(&policy, &config).is_err());
    }

    #[test]
    fn ipv6_hosts_are_bracketed_in_service_rows() {
        assert_eq!(host_label("::"), "[::]");
        assert_eq!(host_label("0.0.0.0"), "0.0.0.0");
    }
}
