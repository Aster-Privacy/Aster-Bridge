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
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use zeroize::{Zeroize, Zeroizing};

pub const DESKTOP_KEYRING_SERVICE: &str = "com.astermail.bridge";
pub const CLI_KEYRING_SERVICE: &str = "com.astermail.bridge.cli";
const FILE_MAGIC: &[u8; 8] = b"ASTERSF\x01";

#[derive(Clone)]
pub enum SecretBackend {
    Keyring { service: String },
    File { dir: PathBuf, key: Zeroizing<[u8; 32]> },
}

impl SecretBackend {
    pub fn name(&self) -> &'static str {
        match self {
            SecretBackend::Keyring { .. } => "keyring",
            SecretBackend::File { .. } => "file",
        }
    }
}

static BACKEND: OnceLock<RwLock<SecretBackend>> = OnceLock::new();
static DATA_DIR_OVERRIDE: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();

fn backend_cell() -> &'static RwLock<SecretBackend> {
    BACKEND.get_or_init(|| {
        RwLock::new(SecretBackend::Keyring {
            service: DESKTOP_KEYRING_SERVICE.to_string(),
        })
    })
}

pub fn install_backend(backend: SecretBackend) {
    if let Ok(mut guard) = backend_cell().write() {
        *guard = backend;
    }
}

pub fn current_backend() -> SecretBackend {
    backend_cell()
        .read()
        .map(|g| g.clone())
        .unwrap_or(SecretBackend::Keyring {
            service: DESKTOP_KEYRING_SERVICE.to_string(),
        })
}

pub fn set_data_dir_override(dir: Option<PathBuf>) {
    let cell = DATA_DIR_OVERRIDE.get_or_init(|| RwLock::new(None));
    if let Ok(mut guard) = cell.write() {
        *guard = dir;
    }
}

pub fn data_dir_override() -> Option<PathBuf> {
    DATA_DIR_OVERRIDE
        .get()
        .and_then(|cell| cell.read().ok().and_then(|g| g.clone()))
}

pub fn get(user: &str) -> Result<Option<String>, String> {
    match current_backend() {
        SecretBackend::Keyring { service } => {
            let entry = keyring::Entry::new(&service, user)
                .map_err(|e| format!("keyring init: {}", e))?;
            match entry.get_password() {
                Ok(v) => Ok(Some(v)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(format!("keyring get: {}", e)),
            }
        }
        SecretBackend::File { dir, key } => file_get(&dir, &key, user),
    }
}

pub fn set(user: &str, value: &str) -> Result<(), String> {
    match current_backend() {
        SecretBackend::Keyring { service } => {
            let entry = keyring::Entry::new(&service, user)
                .map_err(|e| format!("keyring init: {}", e))?;
            entry
                .set_password(value)
                .map_err(|e| format!("keyring set: {}", e))
        }
        SecretBackend::File { dir, key } => file_set(&dir, &key, user, value),
    }
}

pub fn delete(user: &str) -> Result<(), String> {
    match current_backend() {
        SecretBackend::Keyring { service } => {
            let entry = keyring::Entry::new(&service, user)
                .map_err(|e| format!("keyring init: {}", e))?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(format!("keyring delete: {}", e)),
            }
        }
        SecretBackend::File { dir, .. } => {
            let path = file_path(&dir, user)?;
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("secret delete: {}", e)),
            }
        }
    }
}

pub fn probe_keyring(service: &str) -> Result<(), String> {
    let user = format!("probe-{}", uuid::Uuid::new_v4());
    let entry =
        keyring::Entry::new(service, &user).map_err(|e| format!("keyring init: {}", e))?;
    let token = uuid::Uuid::new_v4().to_string();
    entry
        .set_password(&token)
        .map_err(|e| format!("keyring set: {}", e))?;
    let read = entry.get_password();
    let _ = entry.delete_credential();
    match read {
        Ok(v) if v == token => Ok(()),
        Ok(_) => Err("keyring returned a different value".to_string()),
        Err(e) => Err(format!("keyring get: {}", e)),
    }
}

pub fn create_key_file(path: &Path) -> Result<(), String> {
    use std::io::Write;
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(key.as_mut());
    let mut text = Zeroizing::new(String::with_capacity(65));
    for byte in key.iter() {
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    text.push('\n');
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("{} already exists, so it was left unchanged", path.display())
        } else {
            format!("cannot create secret key file {}: {}", path.display(), e)
        }
    })?;
    drop(file);
    crate::system_tools::limit_or_discard(path, crate::system_tools::restrict_to_current_user)?;
    let written = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        });
    if let Err(e) = written {
        let _ = std::fs::remove_file(path);
        return Err(format!("cannot write secret key file {}: {}", path.display(), e));
    }
    Ok(())
}

pub fn load_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    #[cfg(unix)]
    {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot read secret key file {}: {}", path.display(), e))?;
        check_key_file_access(path, &meta)?;
    }
    let mut raw = std::fs::read(path)
        .map_err(|e| format!("cannot read secret key file {}: {}", path.display(), e))?;
    let result = parse_key_bytes(&raw);
    raw.zeroize();
    result.map_err(|e| format!("secret key file {}: {}", path.display(), e))
}

pub const SECRET_MOUNT_DIR: &str = "/run/secrets";

#[cfg(unix)]
fn check_key_file_access(path: &Path, meta: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let mode = meta.mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "secret key file {} can be changed by other users; run chmod 600 on it",
            path.display()
        ));
    }
    if mode & 0o077 == 0 {
        return Ok(());
    }
    let owner = meta.uid();
    let trusted_owner = owner == 0 || owner == effective_uid();
    let read_only_for_others = mode & 0o033 == 0;
    if read_only_for_others
        && trusted_owner
        && meta.is_file()
        && is_in_secret_mount(path, Path::new(SECRET_MOUNT_DIR))
    {
        return Ok(());
    }
    Err(format!(
        "secret key file {} is readable by other users; run chmod 600 on it",
        path.display()
    ))
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn is_in_secret_mount(path: &Path, mount: &Path) -> bool {
    match (std::fs::canonicalize(path), std::fs::canonicalize(mount)) {
        (Ok(file), Ok(mount)) => file != mount && file.starts_with(&mount),
        _ => false,
    }
}

fn parse_key_bytes(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    let trimmed: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let trimmed = Zeroizing::new(trimmed);
    if trimmed.len() == 64 && trimmed.iter().all(|b| b.is_ascii_hexdigit()) {
        for (i, chunk) in trimmed.as_chunks::<2>().0.iter().enumerate() {
            let hi = (chunk[0] as char).to_digit(16).unwrap_or(0);
            let lo = (chunk[1] as char).to_digit(16).unwrap_or(0);
            key[i] = ((hi << 4) | lo) as u8;
        }
        return Ok(key);
    }
    if raw.len() == 32 {
        key.copy_from_slice(raw);
        return Ok(key);
    }
    use base64::Engine as _;
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed.as_slice()) {
        let decoded = Zeroizing::new(decoded);
        if decoded.len() == 32 {
            key.copy_from_slice(&decoded);
            return Ok(key);
        }
    }
    Err("expected 32 bytes as raw, 64 hex characters, or base64".to_string())
}

fn file_path(dir: &Path, user: &str) -> Result<PathBuf, String> {
    if user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || user.starts_with('.')
    {
        return Err("invalid secret name".to_string());
    }
    Ok(dir.join(format!("{}.sealed", user)))
}

fn file_get(dir: &Path, key: &[u8; 32], user: &str) -> Result<Option<String>, String> {
    let path = file_path(dir, user)?;
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("secret read: {}", e)),
    };
    if data.len() < 8 + 24 + 16 || &data[..8] != FILE_MAGIC {
        return Err(format!("secret {} is corrupt", user));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&data[8..32]);
    let mut plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &data[32..],
                aad: user.as_bytes(),
            },
        )
        .map_err(|_| format!("secret {} cannot be opened with this key", user))?;
    let value = String::from_utf8(plain.clone()).map_err(|_| "secret is not utf-8".to_string());
    plain.zeroize();
    value.map(Some)
}

fn file_set(dir: &Path, key: &[u8; 32], user: &str, value: &str) -> Result<(), String> {
    let path = file_path(dir, user)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("secret dir: {}", e))?;
    restrict_permissions(dir, true);
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: value.as_bytes(),
                aad: user.as_bytes(),
            },
        )
        .map_err(|_| "secret seal failed".to_string())?;
    let mut out = Vec::with_capacity(8 + 24 + ct.len());
    out.extend_from_slice(FILE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    let tmp = path.with_extension("sealed.tmp");
    let _ = std::fs::remove_file(&tmp);
    crate::system_tools::write_limited_file(&tmp, &out, crate::system_tools::restrict_to_current_user)
        .map_err(|e| format!("secret write: {}", e))?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("secret write: {}", e)
    })?;
    Ok(())
}

pub fn restrict_permissions(path: &Path, is_dir: bool) {
    if let Err(e) = try_restrict_permissions(path, is_dir) {
        tracing::warn!(error = %e, "could not limit access to {} to your account", path.display());
    }
}

pub fn try_restrict_permissions(path: &Path, is_dir: bool) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("could not restrict {}: {}", path.display(), e))
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let user = whoami::fallible::username()
            .unwrap_or_else(|_| std::env::var("USERNAME").unwrap_or_default());
        if user.is_empty() {
            return Err(format!("could not restrict {}: the account name is unknown", path.display()));
        }
        let grant = if is_dir {
            format!("{}:(OI)(CI)F", user)
        } else {
            format!("{}:(F)", user)
        };
        let output = crate::system_tools::icacls_command()
            .args([
                path.to_string_lossy().as_ref(),
                "/inheritance:r",
                "/grant:r",
                &grant,
            ])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("could not restrict {}: {}", path.display(), e))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("could not restrict {}: icacls exited with {}", path.display(), output.status))
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, is_dir);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) async fn test_backend_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static ROUND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let guard = LOCK.lock().await;
    let round = ROUND.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "aster-bridge-test-secrets-{}-{}",
        std::process::id(),
        round
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(key.as_mut());
    install_backend(SecretBackend::File { dir, key });
    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_key_file_loads_and_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret-key");
        create_key_file(&path).unwrap();
        let first = load_key_file(&path).unwrap();
        assert_ne!(*first, [0u8; 32]);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.trim_end().len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let err = create_key_file(&path).unwrap_err();
        assert!(err.contains("already exists"));
        assert_eq!(*load_key_file(&path).unwrap(), *first);
        let other = dir.path().join("other-key");
        create_key_file(&other).unwrap();
        assert_ne!(*load_key_file(&other).unwrap(), *first);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_readable_by_others_is_refused_outside_a_secret_mount() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret-key");
        create_key_file(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let err = load_key_file(&path).unwrap_err();
        assert!(err.contains("readable by other users"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        load_key_file(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        let err = load_key_file(&path).unwrap_err();
        assert!(err.contains("can be changed by other users"));
    }

    #[cfg(unix)]
    #[test]
    fn secret_mount_check_needs_a_file_inside_the_mount() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("secrets");
        std::fs::create_dir(&mount).unwrap();
        let inside = mount.join("key");
        std::fs::write(&inside, b"x").unwrap();
        let outside = dir.path().join("key");
        std::fs::write(&outside, b"x").unwrap();
        assert!(is_in_secret_mount(&inside, &mount));
        assert!(!is_in_secret_mount(&outside, &mount));
        assert!(!is_in_secret_mount(&mount, &mount));
        assert!(!is_in_secret_mount(&mount.join("..").join("key"), &mount));
        std::os::unix::fs::symlink(&outside, mount.join("link")).unwrap();
        assert!(!is_in_secret_mount(&mount.join("link"), &mount));
    }

    #[test]
    fn file_store_round_trips_and_binds_name() {
        let dir = tempfile::tempdir().unwrap();
        let key = [7u8; 32];
        file_set(dir.path(), &key, "vault-passphrase", "hunter2").unwrap();
        assert_eq!(
            file_get(dir.path(), &key, "vault-passphrase").unwrap().as_deref(),
            Some("hunter2")
        );
        std::fs::copy(
            dir.path().join("vault-passphrase.sealed"),
            dir.path().join("db-encryption-key-v1.sealed"),
        )
        .unwrap();
        assert!(file_get(dir.path(), &key, "db-encryption-key-v1").is_err());
        assert!(file_get(dir.path(), &[8u8; 32], "vault-passphrase").is_err());
        assert_eq!(file_get(dir.path(), &key, "missing").unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn restricting_a_folder_limits_it_to_the_owner_and_reports_failures() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("aster-bridge-restrict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        try_restrict_permissions(&dir, true).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(try_restrict_permissions(&dir, true).is_err());
        restrict_permissions(&dir, true);
    }

    #[test]
    fn file_store_rejects_path_traversal_names() {
        let dir = tempfile::tempdir().unwrap();
        assert!(file_set(dir.path(), &[1u8; 32], "../escape", "x").is_err());
        assert!(file_set(dir.path(), &[1u8; 32], "", "x").is_err());
        assert!(file_set(dir.path(), &[1u8; 32], ".hidden", "x").is_err());
    }

    #[test]
    fn key_file_accepts_hex_raw_and_base64() {
        let hex = "00".repeat(31) + "ff\n";
        assert_eq!(parse_key_bytes(hex.as_bytes()).unwrap()[31], 0xff);
        assert_eq!(parse_key_bytes(&[9u8; 32]).unwrap()[0], 9);
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        assert_eq!(parse_key_bytes(b64.as_bytes()).unwrap()[5], 3);
        assert!(parse_key_bytes(b"short").is_err());
    }
}
