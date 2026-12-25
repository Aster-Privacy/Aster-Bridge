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
use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;

use aster_bridge_core::api_client::ApiClient;
use aster_bridge_core::config::BridgeConfig;
use aster_bridge_core::runtime::RuntimeTuning;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

use crate::cli::{GlobalArgs, LogLevel};
use crate::exit::{CliError, CliResult, CODE_DATA_DIR};
use crate::output::Output;

pub const DATA_DIR_NAME: &str = "com.astermail.bridge.cli";
const LOGIN_POLL_INTERVAL: Duration = Duration::from_secs(3);

pub struct Context {
    pub data_dir: PathBuf,
    pub global: GlobalArgs,
    pub out: Output,
}

pub fn default_data_dir() -> Option<PathBuf> {
    dirs::data_local_dir().map(|dir| dir.join(DATA_DIR_NAME))
}

pub fn folder_tag(data_dir: &std::path::Path) -> Option<String> {
    let folded = fold_path(data_dir);
    if default_data_dir().map(|dir| fold_path(&dir)).as_deref() == Some(folded.as_str()) {
        return None;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in folded.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    Some(format!("{:016x}", hash))
}

fn fold_path(data_dir: &std::path::Path) -> String {
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for part in data_dir.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let droppable = parts.len() > 1
                    && parts
                        .last()
                        .is_some_and(|last| last != std::ffi::OsStr::new(".."));
                if droppable {
                    parts.pop();
                } else {
                    parts.push(part.as_os_str().to_os_string());
                }
            }
            other => parts.push(other.as_os_str().to_os_string()),
        }
    }
    let joined: std::path::PathBuf = parts.iter().collect();
    let text = joined.to_string_lossy().to_string();
    if cfg!(any(windows, target_os = "macos")) {
        text.to_lowercase()
    } else {
        text
    }
}

#[cfg(unix)]
pub fn is_writable(dir: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return true;
    };
    unsafe { libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

#[cfg(not(unix))]
pub fn is_writable(_dir: &std::path::Path) -> bool {
    true
}

#[cfg(unix)]
pub fn not_writable_hint(dir: &std::path::Path) -> String {
    access_hint(dir)
}

#[cfg(not(unix))]
pub fn not_writable_hint(dir: &std::path::Path) -> String {
    format!("Check that you can write to {}, or pass --data-dir.", dir.display())
}

#[cfg(unix)]
pub fn access_hint(path: &std::path::Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let found = path
        .ancestors()
        .find_map(|p| std::fs::metadata(p).ok().map(|meta| (p, (meta.uid(), meta.gid()))));
    match found {
        Some((p, owner)) => owner_hint(p, (uid, gid), Some(owner), crate::container::in_container()),
        None => owner_hint(path, (uid, gid), None, crate::container::in_container()),
    }
}

#[cfg(not(unix))]
pub fn access_hint(path: &std::path::Path) -> String {
    format!("Check that you can read and write {}, or pass --data-dir.", path.display())
}

#[cfg(any(unix, test))]
pub fn owner_hint(path: &std::path::Path, user: (u32, u32), owner: Option<(u32, u32)>, in_container: bool) -> String {
    let (uid, gid) = user;
    let chown = format!("sudo chown -R {}:{} <folder>", uid, gid);
    match owner {
        Some((o, g)) if (o, g) != (uid, gid) && in_container && o != 0 => format!(
            "Aster Bridge runs as user {uid} and group {gid}, but {} belongs to user {o} and group {g}. To run Aster Bridge as the owner, set PUID={o} and PGID={g} on the container. To keep user {uid} instead, change the owner of the folder you mounted on the host with: {chown}",
            path.display()
        ),
        Some((0, g)) if uid != 0 => format!(
            "Aster Bridge runs as user {uid} and group {gid}, but {} belongs to user 0 (root) and group {g}. To let Aster Bridge use it, change the owner with: {chown}",
            path.display()
        ),
        Some((o, g)) if (o, g) != (uid, gid) => format!(
            "Aster Bridge runs as user {uid} and group {gid}, but {} belongs to user {o} and group {g}. Run Aster Bridge as that user, or change the owner with: {chown}",
            path.display()
        ),
        _ => format!(
            "Aster Bridge runs as user {uid} and group {gid}, which can't use {}. Check the permissions of the folder and the folders above it. If you mounted a folder from your computer there, change its owner on the host with: {chown}",
            path.display()
        ),
    }
}

pub fn signed_out_poll_interval() -> Duration {
    #[cfg(feature = "test-support")]
    if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_SIGN_IN_POLL_MS") {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(3)
}

pub fn service_retry_delay() -> Duration {
    #[cfg(feature = "test-support")]
    if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_SERVICE_RETRY_MS") {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(10)
}

impl Context {
    pub fn new(global: GlobalArgs, out: Output) -> CliResult<Self> {
        let requested = global
            .data_dir
            .clone()
            .filter(|dir| !dir.as_os_str().is_empty());
        let dir = match requested {
            Some(dir) => dir,
            None => default_data_dir().ok_or_else(|| {
                CliError::usage("Aster Bridge can't find a folder for its data on this system.")
                    .with_hint("To choose one, pass --data-dir or set ASTER_BRIDGE_DATA_DIR.")
            })?,
        };
        let dir = std::path::absolute(&dir).map_err(|e| {
            CliError::usage(format!("The data folder {} isn't valid: {}", dir.display(), e))
        })?;
        std::fs::create_dir_all(&dir).map_err(|e| {
            CliError::coded(
                CODE_DATA_DIR,
                format!("Couldn't create the data folder {}: {}", dir.display(), e),
            )
        })?;
        if !is_writable(&dir) {
            return Err(CliError::coded(
                CODE_DATA_DIR,
                format!("Aster Bridge can't write to its data folder {}.", dir.display()),
            )
            .with_hint(not_writable_hint(&dir)));
        }
        aster_bridge_core::secrets::restrict_permissions(&dir, true);
        aster_bridge_core::secrets::set_data_dir_override(Some(dir.clone()));
        Ok(Self {
            data_dir: dir,
            global,
            out,
        })
    }
}

#[cfg(feature = "test-support")]
fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok())
}

pub fn guard_pending_wait(activates_at: Option<chrono::DateTime<chrono::Utc>>) -> Duration {
    #[cfg(feature = "test-support")]
    if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_GUARD_WAIT_MS") {
        return Duration::from_millis(ms);
    }
    let now = chrono::Utc::now();
    aster_bridge_core::runtime::guard_pending_wait(
        activates_at.unwrap_or(now),
        now,
        aster_bridge_core::guard::error::retry_wait(),
    )
}

pub fn api_client() -> ApiClient {
    #[cfg(feature = "test-support")]
    if let Some(base) = std::env::var("ASTER_BRIDGE_TEST_API_BASE")
        .ok()
        .filter(|v| !v.is_empty())
    {
        return ApiClient::new_with_base_url(&base);
    }
    ApiClient::new()
}

pub fn tuning(config: &BridgeConfig) -> RuntimeTuning {
    #[allow(unused_mut)]
    let mut tuning = RuntimeTuning::for_config(config);
    #[cfg(feature = "test-support")]
    {
        if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_POLL_MS") {
            tuning.poll.interval = Duration::from_millis(ms);
        }
        if let Some(every) = env_u64("ASTER_BRIDGE_TEST_PLAN_EVERY") {
            tuning.poll.plan_check_every = every as u32;
        }
        if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_PLAN_RETRY_MS") {
            tuning.plan_retry_delay = Duration::from_millis(ms);
        }
        if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_TOKEN_REFRESH_MS") {
            tuning.token_refresh_interval = Duration::from_millis(ms);
            tuning.token_retry_interval = Duration::from_millis(ms);
        }
    }
    tuning
}

pub fn login_poll_interval() -> Duration {
    #[cfg(feature = "test-support")]
    if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_LOGIN_POLL_MS") {
        return Duration::from_millis(ms);
    }
    LOGIN_POLL_INTERVAL
}

pub fn refresh_rate_limit() -> Duration {
    #[cfg(feature = "test-support")]
    if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_REFRESH_LIMIT_MS") {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(30)
}

pub fn service_failure_delay() -> Duration {
    #[cfg(feature = "test-support")]
    if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_SERVICE_DELAY_MS") {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(60)
}

pub fn drain_timeout() -> Duration {
    #[cfg(feature = "test-support")]
    if let Some(ms) = env_u64("ASTER_BRIDGE_TEST_DRAIN_MS") {
        return Duration::from_millis(ms);
    }
    if cfg!(windows) {
        return Duration::from_secs(4);
    }
    Duration::from_secs(8)
}

fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

fn stderr_level(explicit: Option<LogLevel>, write_file: bool, stderr_is_terminal: bool) -> LevelFilter {
    if let Some(level) = explicit {
        return level_filter(level);
    }
    if !write_file {
        return LevelFilter::ERROR;
    }
    if stderr_is_terminal {
        LevelFilter::WARN
    } else {
        LevelFilter::INFO
    }
}

pub struct LogGuard {
    _file: Option<WorkerGuard>,
}

const NOISY_DEPENDENCY_TARGETS: [&str; 3] = ["pgp", "html5ever", "markup5ever"];

fn dependency_noise_filter(level: LevelFilter) -> Targets {
    let mut targets = Targets::new().with_default(level);
    for target in NOISY_DEPENDENCY_TARGETS {
        targets = targets.with_target(target, LevelFilter::ERROR);
    }
    targets
}

pub fn init_logging(ctx: &Context, write_file: bool) -> LogGuard {
    let stderr_level = stderr_level(ctx.global.log_level, write_file, std::io::stderr().is_terminal());
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(!no_color && std::io::stderr().is_terminal())
        .with_target(false)
        .with_filter(dependency_noise_filter(stderr_level));

    let mut guard = None;
    let file_layer = if write_file {
        match aster_bridge_core::diagnostics::ensure_log_dir(&ctx.data_dir) {
            Ok(dir) => {
                aster_bridge_core::diagnostics::prune_old_logs(&ctx.data_dir);
                let appender = tracing_appender::rolling::daily(dir, "bridge.log");
                let (writer, file_guard) = tracing_appender::non_blocking(appender);
                guard = Some(file_guard);
                let file_level = std::cmp::max(stderr_level, LevelFilter::INFO);
                Some(
                    tracing_subscriber::fmt::layer()
                        .with_writer(writer)
                        .with_ansi(false)
                        .with_filter(dependency_noise_filter(file_level)),
                )
            }
            Err(e) => {
                ctx.out
                    .warn(format!("Couldn't create the log folder, so logs go to stderr only: {}", e));
                None
            }
        }
    } else {
        None
    };

    let _ = tracing_subscriber::registry()
        .with(stderr_layer)
        .with(file_layer)
        .try_init();
    LogGuard { _file: guard }
}

#[cfg(test)]
mod noise_filter_tests {
    use super::*;
    use tracing::Level;

    #[test]
    fn the_pgp_dependency_cannot_warn_on_the_terminal() {
        let filter = dependency_noise_filter(LevelFilter::INFO);
        assert!(!filter.would_enable("pgp::composed::message::types", &Level::WARN));
        assert!(filter.would_enable("pgp::composed::message::types", &Level::ERROR));
    }

    #[test]
    fn the_page_reader_never_logs_the_mail_it_reads() {
        let filter = dependency_noise_filter(LevelFilter::TRACE);
        for target in ["html5ever::tree_builder", "markup5ever::interface"] {
            assert!(!filter.would_enable(target, &Level::DEBUG), "{target}");
            assert!(!filter.would_enable(target, &Level::WARN), "{target}");
        }
    }

    #[test]
    fn our_own_targets_keep_their_level() {
        let filter = dependency_noise_filter(LevelFilter::INFO);
        assert!(filter.would_enable("aster_bridge_core::sync::poller", &Level::INFO));
        assert!(!filter.would_enable("aster_bridge_core::sync::poller", &Level::DEBUG));
    }
}

#[cfg(test)]
mod stderr_level_tests {
    use super::*;

    #[test]
    fn serving_to_a_terminal_leaves_the_rendered_output_alone() {
        assert_eq!(stderr_level(None, true, true), LevelFilter::WARN);
    }

    #[test]
    fn serving_to_a_pipe_keeps_full_logs() {
        assert_eq!(stderr_level(None, true, false), LevelFilter::INFO);
    }

    #[test]
    fn short_commands_only_report_errors() {
        assert_eq!(stderr_level(None, false, true), LevelFilter::ERROR);
        assert_eq!(stderr_level(None, false, false), LevelFilter::ERROR);
    }

    #[test]
    fn an_explicit_level_always_wins() {
        assert_eq!(stderr_level(Some(LogLevel::Info), true, true), LevelFilter::INFO);
        assert_eq!(stderr_level(Some(LogLevel::Trace), false, true), LevelFilter::TRACE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_hint_names_both_users_and_the_fix() {
        let path = std::path::Path::new("/data");
        let hint = owner_hint(path, (10001, 10001), Some((1000, 1000)), true);
        assert!(hint.contains("user 10001 and group 10001"));
        assert!(hint.contains("belongs to user 1000 and group 1000"));
        assert!(hint.contains("PUID=1000 and PGID=1000"));
        assert!(hint.contains("sudo chown -R 10001:10001"));
        let root_owned = owner_hint(path, (1000, 1000), Some((0, 0)), true);
        assert!(!root_owned.contains("PUID"));
        assert!(root_owned.contains("belongs to user 0 (root) and group 0"));
        assert!(root_owned.contains("sudo chown -R 1000:1000"));
        let host = owner_hint(path, (501, 20), Some((0, 0)), false);
        assert!(!host.contains("PUID"));
        let same = owner_hint(path, (1000, 1000), Some((1000, 1000)), true);
        assert!(same.contains("can't use /data"));
    }
}
