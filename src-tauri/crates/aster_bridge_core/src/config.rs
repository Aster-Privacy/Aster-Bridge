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
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeConfig {
    pub imap_port: u16,
    pub smtp_port: u16,
    #[serde(default = "default_jmap_port")]
    pub jmap_port: u16,
    #[serde(default = "default_jmap_enabled")]
    pub jmap_enabled: bool,
    #[serde(default)]
    pub service_mode: bool,
    #[serde(default)]
    pub autostart: bool,
    #[serde(default = "default_close_to_tray")]
    pub close_to_tray: bool,
    #[serde(default = "default_tls_enabled")]
    pub tls_enabled: bool,
    #[serde(default = "default_imap_implicit_tls_port")]
    pub imap_implicit_tls_port: u16,
    #[serde(default = "default_smtp_implicit_tls_port")]
    pub smtp_implicit_tls_port: u16,
    #[serde(default = "default_jmap_https_enabled")]
    pub jmap_https_enabled: bool,
    #[serde(default = "default_pop3_port")]
    pub pop3_port: u16,
    #[serde(default = "default_pop3s_port")]
    pub pop3s_port: u16,
    #[serde(default = "default_carddav_port")]
    pub carddav_port: u16,
    #[serde(default = "default_carddav_enabled")]
    pub carddav_enabled: bool,
    #[serde(default = "default_carddav_https_enabled")]
    pub carddav_https_enabled: bool,
    pub poll_interval_secs: u64,
    #[serde(default = "default_full_mail_history")]
    pub full_mail_history: bool,
    #[serde(default)]
    pub require_post_quantum: bool,
    #[serde(default)]
    pub floor_defaults_version: u8,
    #[serde(default = "default_floor")]
    pub enforce_vault_binding_floor: bool,
    #[serde(default = "default_floor")]
    pub enforce_remembered_handshake_floor: bool,
    #[serde(skip)]
    pub data_dir: PathBuf,
}

fn default_jmap_port() -> u16 {
    1080
}

fn default_close_to_tray() -> bool {
    true
}

fn default_jmap_enabled() -> bool {
    true
}

fn default_tls_enabled() -> bool {
    true
}

fn default_imap_implicit_tls_port() -> u16 {
    1993
}

fn default_smtp_implicit_tls_port() -> u16 {
    1465
}

fn default_jmap_https_enabled() -> bool {
    true
}

fn default_pop3_port() -> u16 {
    1110
}

fn default_pop3s_port() -> u16 {
    1995
}

fn default_carddav_port() -> u16 {
    1081
}

fn default_carddav_enabled() -> bool {
    true
}

fn default_carddav_https_enabled() -> bool {
    true
}

fn default_floor() -> bool {
    true
}

fn default_full_mail_history() -> bool {
    true
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            imap_port: 1143,
            smtp_port: 1025,
            jmap_port: default_jmap_port(),
            jmap_enabled: default_jmap_enabled(),
            service_mode: false,
            autostart: false,
            close_to_tray: default_close_to_tray(),
            tls_enabled: default_tls_enabled(),
            imap_implicit_tls_port: default_imap_implicit_tls_port(),
            smtp_implicit_tls_port: default_smtp_implicit_tls_port(),
            jmap_https_enabled: default_jmap_https_enabled(),
            pop3_port: default_pop3_port(),
            pop3s_port: default_pop3s_port(),
            carddav_port: default_carddav_port(),
            carddav_enabled: default_carddav_enabled(),
            carddav_https_enabled: default_carddav_https_enabled(),
            poll_interval_secs: 30,
            full_mail_history: default_full_mail_history(),
            require_post_quantum: false,
            floor_defaults_version: 1,
            enforce_vault_binding_floor: default_floor(),
            enforce_remembered_handshake_floor: default_floor(),
            data_dir: PathBuf::new(),
        }
    }
}

pub fn data_dir() -> Result<PathBuf, String> {
    let dir = match crate::secrets::data_dir_override() {
        Some(dir) => dir,
        None => dirs::data_local_dir()
            .ok_or_else(|| "cannot resolve local data directory".to_string())?
            .join("com.astermail.bridge"),
    };
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

pub fn load_config() -> Result<BridgeConfig, String> {
    load_config_from(data_dir()?)
}

pub fn require_post_quantum() -> bool {
    match data_dir() {
        Ok(dir) => require_post_quantum_in(&dir),
        Err(_) => true,
    }
}

pub fn enforce_vault_binding_floor() -> bool {
    floor_switch(|config| config.enforce_vault_binding_floor)
}

pub fn enforce_remembered_handshake_floor() -> bool {
    floor_switch(|config| config.enforce_remembered_handshake_floor)
}

fn floor_switch(read: fn(&BridgeConfig) -> bool) -> bool {
    match data_dir() {
        Ok(dir) => floor_switch_in(&dir, read),
        Err(_) => true,
    }
}

fn require_post_quantum_in(dir: &std::path::Path) -> bool {
    config_switch_in(dir, |config| config.require_post_quantum, true)
}

fn floor_switch_in(dir: &std::path::Path, read: fn(&BridgeConfig) -> bool) -> bool {
    config_switch_in(dir, read, true)
}

fn parse_config(contents: &str) -> Result<BridgeConfig, toml::de::Error> {
    let mut config = toml::from_str::<BridgeConfig>(contents)?;
    if config.floor_defaults_version == 0 {
        config.enforce_vault_binding_floor = true;
        config.enforce_remembered_handshake_floor = true;
        config.floor_defaults_version = 1;
    }
    Ok(config)
}

fn config_switch_in(
    dir: &std::path::Path,
    read: fn(&BridgeConfig) -> bool,
    unreadable: bool,
) -> bool {
    let config_path = dir.join("config.toml");
    if !config_path.exists() {
        return read(&BridgeConfig::default());
    }
    std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|contents| parse_config(&contents).ok())
        .map(|config| read(&config))
        .unwrap_or(unreadable)
}

fn load_config_from(dir: PathBuf) -> Result<BridgeConfig, String> {
    let config_path = dir.join("config.toml");

    let mut config = if config_path.exists() {
        let contents = std::fs::read_to_string(&config_path).map_err(|e| e.to_string())?;
        parse_config(&contents).map_err(|e| e.to_string())?
    } else {
        let default = BridgeConfig::default();
        let contents = toml::to_string_pretty(&default).map_err(|e| e.to_string())?;
        crate::atomic_file::write(&config_path, contents.as_bytes())?;
        default
    };

    config.data_dir = dir;
    if let Err(e) = validate_ports(&config) {
        let reset = repair_ports(&mut config);
        eprintln!(
            "invalid port configuration ({}); reset {} to free defaults",
            e,
            reset.join(", ")
        );
        validate_ports(&config)?;
        save_config(&config)?;
    }

    const MIN_POLL_INTERVAL_SECS: u64 = 5;
    const MAX_POLL_INTERVAL_SECS: u64 = 86_400;
    if config.poll_interval_secs < MIN_POLL_INTERVAL_SECS {
        tracing::warn!(
            "poll_interval_secs {} below minimum, clamping to {}",
            config.poll_interval_secs,
            MIN_POLL_INTERVAL_SECS
        );
        config.poll_interval_secs = MIN_POLL_INTERVAL_SECS;
    } else if config.poll_interval_secs > MAX_POLL_INTERVAL_SECS {
        config.poll_interval_secs = MAX_POLL_INTERVAL_SECS;
    }

    Ok(config)
}

pub fn shared_port(c: &BridgeConfig) -> Option<u16> {
    let mut ports = [
        c.imap_port, c.imap_implicit_tls_port, c.smtp_port, c.smtp_implicit_tls_port,
        c.jmap_port, c.pop3_port, c.pop3s_port, c.carddav_port,
    ];
    ports.sort();
    ports.windows(2).find(|w| w[0] == w[1]).map(|w| w[0])
}

pub fn validate_ports(c: &BridgeConfig) -> Result<(), String> {
    for (name, port) in [
        ("imap_port", c.imap_port),
        ("imap_implicit_tls_port", c.imap_implicit_tls_port),
        ("smtp_port", c.smtp_port),
        ("smtp_implicit_tls_port", c.smtp_implicit_tls_port),
        ("jmap_port", c.jmap_port),
        ("pop3_port", c.pop3_port),
        ("pop3s_port", c.pop3s_port),
        ("carddav_port", c.carddav_port),
    ] {
        if port < 1024 {
            return Err(format!("{} must be >= 1024 (got {})", name, port));
        }
    }
    if let Some(port) = shared_port(c) {
        return Err(format!("port {} is assigned to multiple protocols", port));
    }
    Ok(())
}

fn repair_ports(c: &mut BridgeConfig) -> Vec<&'static str> {
    let d = BridgeConfig::default();
    let mut slots = [
        ("imap_port", &mut c.imap_port, d.imap_port),
        ("imap_implicit_tls_port", &mut c.imap_implicit_tls_port, d.imap_implicit_tls_port),
        ("smtp_port", &mut c.smtp_port, d.smtp_port),
        ("smtp_implicit_tls_port", &mut c.smtp_implicit_tls_port, d.smtp_implicit_tls_port),
        ("jmap_port", &mut c.jmap_port, d.jmap_port),
        ("pop3_port", &mut c.pop3_port, d.pop3_port),
        ("pop3s_port", &mut c.pop3s_port, d.pop3s_port),
        ("carddav_port", &mut c.carddav_port, d.carddav_port),
    ];
    let values: Vec<u16> = slots.iter().map(|(_, port, _)| **port).collect();
    let keep: Vec<bool> = (0..slots.len())
        .map(|i| {
            if values[i] < 1024 {
                return false;
            }
            let sharing: Vec<usize> = (0..slots.len()).filter(|&j| values[j] == values[i]).collect();
            let owner = sharing
                .iter()
                .copied()
                .find(|&j| values[j] == slots[j].2)
                .unwrap_or(sharing[0]);
            owner == i
        })
        .collect();
    let mut used: Vec<u16> = (0..slots.len()).filter(|&i| keep[i]).map(|i| values[i]).collect();
    let mut reset = Vec::new();
    for (i, (name, port, default)) in slots.iter_mut().enumerate() {
        if keep[i] {
            continue;
        }
        let mut candidate = *default;
        while used.contains(&candidate) {
            candidate = candidate.checked_add(1).unwrap_or(1024).max(1024);
        }
        **port = candidate;
        used.push(candidate);
        reset.push(*name);
    }
    reset
}

pub fn save_config(config: &BridgeConfig) -> Result<(), String> {
    let config_path = config.data_dir.join("config.toml");
    let contents = toml::to_string_pretty(config).map_err(|e| e.to_string())?;
    crate::atomic_file::write(&config_path, contents.as_bytes())
}

pub const BACKGROUND_LAUNCH_ARGS: [&str; 2] = ["--service", "--background"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    Window,
    Background,
    Headless,
}

impl LaunchMode {
    pub fn hides_window(self) -> bool {
        self != LaunchMode::Window
    }

    pub fn shows_tray(self) -> bool {
        self != LaunchMode::Headless
    }
}

pub fn launch_mode<S: AsRef<str>>(service_mode_setting: bool, args: &[S]) -> LaunchMode {
    if service_mode_setting {
        return LaunchMode::Headless;
    }
    if args
        .iter()
        .any(|arg| BACKGROUND_LAUNCH_ARGS.contains(&arg.as_ref()))
    {
        return LaunchMode::Background;
    }
    LaunchMode::Window
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_launch_keeps_the_tray_so_problems_stay_visible() {
        assert_eq!(launch_mode(false, &["aster-bridge", "--service"]), LaunchMode::Background);
        assert_eq!(launch_mode(false, &["aster-bridge", "--background"]), LaunchMode::Background);
        assert!(launch_mode(false, &["aster-bridge", "--service"]).shows_tray());
        assert!(launch_mode(false, &["aster-bridge", "--service"]).hides_window());
        assert_eq!(launch_mode(false, &["aster-bridge"]), LaunchMode::Window);
        assert!(!LaunchMode::Window.hides_window());
    }

    #[test]
    fn the_run_silently_setting_still_runs_without_a_tray() {
        assert_eq!(launch_mode(true, &["aster-bridge"]), LaunchMode::Headless);
        assert_eq!(launch_mode(true, &["aster-bridge", "--service"]), LaunchMode::Headless);
        assert!(!LaunchMode::Headless.shows_tray());
        assert!(LaunchMode::Headless.hides_window());
    }

    #[test]
    fn defaults_are_sensible_and_distinct() {
        let c = BridgeConfig::default();
        assert_eq!(c.imap_port, 1143);
        assert_eq!(c.smtp_port, 1025);
        assert_eq!(c.jmap_port, 1080);
        assert_eq!(c.poll_interval_secs, 30);
        assert!(c.jmap_enabled);
        assert!(c.tls_enabled);
        assert!(!c.service_mode);
        validate_ports(&c).expect("default ports must validate");
    }

    #[test]
    fn post_quantum_is_required_only_when_the_setting_is_on() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!BridgeConfig::default().require_post_quantum);
        assert!(!require_post_quantum_in(dir.path()));

        let mut c = BridgeConfig::default();
        c.data_dir = dir.path().to_path_buf();
        save_config(&c).unwrap();
        assert!(!require_post_quantum_in(dir.path()));

        c.require_post_quantum = true;
        save_config(&c).unwrap();
        assert!(require_post_quantum_in(dir.path()));
        assert!(load_config_from(dir.path().to_path_buf()).unwrap().require_post_quantum);

        std::fs::write(dir.path().join("config.toml"), "imap_port = 1143\nsmtp_port = 1025\npoll_interval_secs = 30\n").unwrap();
        assert!(!require_post_quantum_in(dir.path()));

        std::fs::write(dir.path().join("config.toml"), "not toml at all [").unwrap();
        assert!(require_post_quantum_in(dir.path()));
    }

    #[test]
    fn remembered_handshake_floor_defaults_on_for_new_and_existing_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let vault_floor = |config: &BridgeConfig| config.enforce_vault_binding_floor;
        let handshake_floor = |config: &BridgeConfig| config.enforce_remembered_handshake_floor;
        assert!(BridgeConfig::default().enforce_vault_binding_floor);
        assert!(BridgeConfig::default().enforce_remembered_handshake_floor);
        assert!(floor_switch_in(dir.path(), vault_floor));
        assert!(floor_switch_in(dir.path(), handshake_floor));

        std::fs::write(
            dir.path().join("config.toml"),
            "imap_port = 1143
smtp_port = 1025
poll_interval_secs = 30
require_post_quantum = true
",
        )
        .unwrap();
        let loaded = load_config_from(dir.path().to_path_buf()).unwrap();
        assert!(loaded.require_post_quantum);
        assert!(loaded.enforce_vault_binding_floor);
        assert!(loaded.enforce_remembered_handshake_floor);
        assert!(floor_switch_in(dir.path(), vault_floor));
        assert!(floor_switch_in(dir.path(), handshake_floor));

        let mut c = loaded;
        c.enforce_vault_binding_floor = true;
        save_config(&c).unwrap();
        assert!(floor_switch_in(dir.path(), vault_floor));
        assert!(floor_switch_in(dir.path(), handshake_floor));

        c.enforce_remembered_handshake_floor = true;
        save_config(&c).unwrap();
        assert!(floor_switch_in(dir.path(), handshake_floor));
        assert!(
            load_config_from(dir.path().to_path_buf())
                .unwrap()
                .enforce_remembered_handshake_floor
        );
    }

    #[test]
    fn serialized_old_defaults_do_not_override_the_migration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let legacy = "imap_port = 1143\nsmtp_port = 1025\npoll_interval_secs = 30\nenforce_vault_binding_floor = false\nenforce_remembered_handshake_floor = false\n";
        std::fs::write(&path, legacy).unwrap();
        assert!(floor_switch_in(dir.path(), |config| config.enforce_vault_binding_floor));
        assert!(floor_switch_in(dir.path(), |config| config.enforce_remembered_handshake_floor));
        let mut config = load_config_from(dir.path().to_owned()).unwrap();
        assert_eq!(config.floor_defaults_version, 1);
        config.enforce_remembered_handshake_floor = false;
        save_config(&config).unwrap();
        assert!(!floor_switch_in(dir.path(), |config| config.enforce_remembered_handshake_floor));
        assert!(floor_switch_in(dir.path(), |config| config.enforce_vault_binding_floor));
    }

    #[test]
    fn an_unreadable_config_defaults_to_protected_handshakes() {
        let dir = tempfile::tempdir().unwrap();
        let vault_floor = |config: &BridgeConfig| config.enforce_vault_binding_floor;
        let handshake_floor = |config: &BridgeConfig| config.enforce_remembered_handshake_floor;
        std::fs::write(dir.path().join("config.toml"), "not toml at all [").unwrap();
        assert!(require_post_quantum_in(dir.path()));
        assert!(floor_switch_in(dir.path(), vault_floor));
        assert!(config_switch_in(dir.path(), handshake_floor, true));

        std::fs::write(
            dir.path().join("config.toml"),
            "imap_port = 1143
smtp_port = 1025
poll_interval_secs = 30
enforce_vault_binding_floor = true
enforce_remembered_handshake_floor = true
",
        )
        .unwrap();
        assert!(floor_switch_in(dir.path(), vault_floor));
        assert!(floor_switch_in(dir.path(), handshake_floor));
        assert!(!require_post_quantum_in(dir.path()));
    }

    #[test]
    fn validate_ports_rejects_privileged_port() {
        let mut c = BridgeConfig::default();
        c.imap_port = 143;
        let err = validate_ports(&c).unwrap_err();
        assert!(err.contains("imap_port"));
    }

    #[test]
    fn shared_port_names_the_port_two_protocols_use() {
        let mut c = BridgeConfig::default();
        assert_eq!(shared_port(&c), None);
        c.smtp_port = c.pop3_port;
        assert_eq!(shared_port(&c), Some(c.pop3_port));
        assert!(validate_ports(&c).unwrap_err().contains("multiple protocols"));
    }

    #[test]
    fn validate_ports_accepts_distinct_custom_ports() {
        let mut c = BridgeConfig::default();
        c.imap_port = 1145;
        validate_ports(&c).expect("distinct custom ports must validate");
    }

    #[test]
    fn validate_ports_rejects_duplicate_ports() {
        let mut c = BridgeConfig::default();
        c.smtp_port = c.imap_port;
        let err = validate_ports(&c).unwrap_err();
        assert!(err.contains("multiple protocols"));
    }

    #[test]
    fn validate_ports_rejects_collision_with_reserved_port() {
        let mut c = BridgeConfig::default();
        c.imap_port = c.imap_implicit_tls_port;
        let err = validate_ports(&c).unwrap_err();
        assert!(err.contains("multiple protocols"));

        let mut c = BridgeConfig::default();
        c.smtp_port = c.pop3s_port;
        let err = validate_ports(&c).unwrap_err();
        assert!(err.contains("multiple protocols"));
    }

    #[test]
    fn toml_round_trip_preserves_fields() {
        let c = BridgeConfig::default();
        let serialized = toml::to_string_pretty(&c).unwrap();
        let parsed: BridgeConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(parsed.imap_port, c.imap_port);
        assert_eq!(parsed.pop3s_port, c.pop3s_port);
        assert_eq!(parsed.poll_interval_secs, c.poll_interval_secs);
    }

    #[test]
    fn missing_optional_fields_fall_back_to_defaults() {
        let minimal = "imap_port = 1143\nsmtp_port = 1025\npoll_interval_secs = 30\n";
        let parsed: BridgeConfig = toml::from_str(minimal).unwrap();
        assert_eq!(parsed.jmap_port, default_jmap_port());
        assert!(parsed.jmap_enabled);
        assert_eq!(parsed.pop3_port, default_pop3_port());
        assert!(!parsed.service_mode);
        assert!(parsed.close_to_tray);
    }

    #[test]
    fn save_config_writes_toml_that_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BridgeConfig::default();
        c.data_dir = dir.path().to_path_buf();
        c.smtp_port = 2025;
        save_config(&c).unwrap();

        let contents = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        let parsed: BridgeConfig = toml::from_str(&contents).unwrap();
        assert_eq!(parsed.smtp_port, 2025);
    }

    #[test]
    fn repair_moves_a_drifted_port_back_and_keeps_the_owner() {
        let mut c = BridgeConfig::default();
        c.jmap_port = c.carddav_port;
        let reset = repair_ports(&mut c);
        assert_eq!(reset, vec!["jmap_port"]);
        assert_eq!(c.jmap_port, default_jmap_port());
        assert_eq!(c.carddav_port, default_carddav_port());
        validate_ports(&c).expect("repaired ports must validate");
    }

    #[test]
    fn repair_picks_the_next_free_port_when_the_default_is_taken() {
        let mut c = BridgeConfig::default();
        c.imap_port = 2000;
        c.smtp_port = 2000;
        c.jmap_port = default_carddav_port();
        c.carddav_port = default_jmap_port();
        c.pop3_port = 80;
        let reset = repair_ports(&mut c);
        assert_eq!(reset, vec!["smtp_port", "pop3_port"]);
        assert_eq!(c.imap_port, 2000);
        assert_eq!(c.smtp_port, 1025);
        assert_eq!(c.pop3_port, default_pop3_port());
        validate_ports(&c).expect("repaired ports must validate");
    }

    #[test]
    fn repair_resolves_a_custom_port_sitting_on_a_default() {
        let mut c = BridgeConfig::default();
        c.carddav_port = c.jmap_port;
        c.pop3_port = default_carddav_port();
        let reset = repair_ports(&mut c);
        validate_ports(&c).expect("repaired ports must validate");
        assert_eq!(reset, vec!["carddav_port"]);
        assert_eq!(c.jmap_port, default_jmap_port());
        assert_eq!(c.pop3_port, default_carddav_port());
        assert_eq!(c.carddav_port, default_carddav_port() + 1);
    }

    #[test]
    fn load_config_recovers_from_jmap_and_carddav_sharing_a_port() {
        let dir = tempfile::tempdir().unwrap();
        let mut stored = BridgeConfig::default();
        stored.jmap_port = 1081;
        stored.carddav_port = 1081;
        let contents = toml::to_string_pretty(&stored).unwrap();
        std::fs::write(dir.path().join("config.toml"), contents).unwrap();

        let loaded = load_config_from(dir.path().to_path_buf()).expect("config must load");
        assert_eq!(loaded.carddav_port, 1081);
        assert_eq!(loaded.jmap_port, 1080);
        validate_ports(&loaded).unwrap();

        let saved = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        let saved: BridgeConfig = toml::from_str(&saved).unwrap();
        assert_eq!(saved.jmap_port, 1080);
        assert_eq!(saved.carddav_port, 1081);
    }

    #[test]
    fn concurrent_saves_never_fail_or_leave_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let handles: Vec<_> = (0..8u16)
            .map(|i| {
                let data_dir = dir.path().to_path_buf();
                std::thread::spawn(move || {
                    let mut c = BridgeConfig::default();
                    c.data_dir = data_dir;
                    c.smtp_port = 3000 + i;
                    for _ in 0..25 {
                        save_config(&c).expect("a concurrent save must not fail");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let contents = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
        let parsed: BridgeConfig = toml::from_str(&contents).unwrap();
        assert!((3000..3008).contains(&parsed.smtp_port));
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["config.toml".to_string()]);
    }

    #[test]
    fn data_dir_is_not_serialized() {
        let c = BridgeConfig::default();
        let serialized = toml::to_string_pretty(&c).unwrap();
        assert!(!serialized.contains("data_dir"));
    }
}
