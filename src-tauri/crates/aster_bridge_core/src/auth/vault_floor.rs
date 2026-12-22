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
// AGPLv3 for more details.
//
// You should have received a copy of the AGPLv3
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::session::VaultKeyMaterial;
use crate::crypto::vault::VaultContents;

const FLOOR_DIR: &str = "vault_floor";
const FLOOR_DOMAIN: &[u8] = b"aster-bridge-vault-floor-v1";
const MAX_ADMITTED_UNBOUND: usize = 4;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFloor {
    #[serde(default)]
    current_identity: Option<String>,
    #[serde(default)]
    current_storage_key: Option<String>,
    #[serde(default)]
    retired: BTreeSet<String>,
    #[serde(default)]
    pq_seen: bool,
    #[serde(default)]
    bound_seen: bool,
    #[serde(default)]
    admitted_unbound: Vec<String>,
    #[serde(default)]
    recovery_seen: Option<i64>,
    #[serde(default)]
    max_iterations: u32,
    #[serde(default)]
    account_serial: u64,
    #[serde(default)]
    preferences: Option<(u64, String)>,
}

fn floors() -> &'static Mutex<HashMap<Uuid, VaultFloor>> {
    static FLOORS: OnceLock<Mutex<HashMap<Uuid, VaultFloor>>> = OnceLock::new();
    FLOORS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn floor_root() -> &'static Mutex<Option<PathBuf>> {
    static ROOT: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    ROOT.get_or_init(|| Mutex::new(None))
}

pub fn use_data_dir(data_dir: &Path) {
    let mut records = floors().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(mut root) = floor_root().lock() {
        let next = data_dir.join(FLOOR_DIR);
        if root.as_ref() != Some(&next) {
            records.clear();
        }
        *root = Some(next);
    }
}

fn tagged(kind: &[u8], material: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FLOOR_DOMAIN);
    hasher.update([kind.len() as u8]);
    hasher.update(kind);
    hasher.update(material);
    hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

fn identity_id(armored: &str) -> Option<String> {
    let normalized: String = armored.chars().filter(|c| !c.is_whitespace()).collect();
    (!normalized.is_empty()).then(|| tagged(b"identity", normalized.as_bytes()))
}

fn unbound_vault_id(vault_digest: &str) -> Option<String> {
    (!vault_digest.is_empty()).then(|| tagged(b"unbound", vault_digest.as_bytes()))
}

fn storage_key_id(b64: &str) -> Option<String> {
    let bytes = Zeroizing::new(STANDARD.decode(b64.trim()).ok()?);
    (bytes.len() == 32).then(|| tagged(b"storage", &bytes))
}

impl VaultFloor {
    pub fn admits(&self, material: &VaultKeyMaterial) -> bool {
        material.opened_iterations >= self.max_iterations
            && self.admits_keys(&material.identity_key, material.data_kek.as_deref().map(String::as_str))
    }

    fn admits_binding(
        &self,
        vault_bound: bool,
        enforce_binding: bool,
        vault_digest: &str,
        _recovered_write_count: Option<i64>,
    ) -> bool {
        vault_bound
            || !enforce_binding
            || !self.bound_seen
            || unbound_vault_id(vault_digest)
                .is_some_and(|id| self.admitted_unbound.iter().any(|known| *known == id))
    }

    fn admit_unbound(&mut self, vault_digest: &str) {
        let Some(id) = unbound_vault_id(vault_digest) else {
            return;
        };
        self.admitted_unbound.retain(|known| *known != id);
        self.admitted_unbound.push(id);
        let excess = self.admitted_unbound.len().saturating_sub(MAX_ADMITTED_UNBOUND);
        self.admitted_unbound.drain(..excess);
    }

    fn admits_keys(&self, identity_key: &str, data_kek: Option<&str>) -> bool {
        let identity_retired = identity_id(identity_key).is_some_and(|id| self.retired.contains(&id));
        let storage_retired = data_kek
            .and_then(storage_key_id)
            .is_some_and(|id| self.retired.contains(&id));
        !identity_retired && !storage_retired
    }

    pub fn advance(&mut self, material: &VaultKeyMaterial, enforce_binding: bool) {
        self.max_iterations = self.max_iterations.max(material.opened_iterations);
        if enforce_binding && material.vault_bound {
            self.bound_seen = true;
        }
        let identity = identity_id(&material.identity_key);
        for previous in material.previous_keys.iter() {
            if let Some(id) = identity_id(previous) {
                if Some(&id) != identity.as_ref() {
                    self.retired.insert(id);
                }
            }
        }
        if let Some(identity) = identity {
            if let Some(former) = self.current_identity.replace(identity.clone()) {
                if former != identity {
                    self.retired.insert(former);
                }
            }
        }
        if let Some(storage) = material.data_kek.as_deref().and_then(|key| storage_key_id(key)) {
            if let Some(former) = self.current_storage_key.replace(storage.clone()) {
                if former != storage {
                    self.retired.insert(former);
                }
            }
        }
    }
}

fn floor_file(root: &Path, user_id: &Uuid) -> PathBuf {
    root.join(format!("{}.json", user_id.simple()))
}

fn current_root() -> Result<PathBuf, String> {
    floor_root()
        .lock()
        .ok()
        .and_then(|root| root.clone())
        .ok_or_else(|| "the key record folder is not set".to_string())
}

fn load_floor(user_id: &Uuid) -> Result<VaultFloor, String> {
    let root = current_root()?;
    match std::fs::read(floor_file(&root, user_id)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("the key record could not be read: {}", e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(VaultFloor::default()),
        Err(e) => Err(format!("the key record could not be read: {}", e)),
    }
}

fn store_floor(user_id: &Uuid, floor: &VaultFloor) -> Result<(), String> {
    let root = current_root()?;
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec(floor).map_err(|e| e.to_string())?;
    crate::auth::device_identity::write_private_file(&floor_file(&root, user_id), &bytes)
}

fn with_floor<R>(user_id: &Uuid, f: impl FnOnce(&mut VaultFloor) -> R) -> Result<R, String> {
    let mut guard = floors().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.contains_key(user_id) {
        let loaded = load_floor(user_id)?;
        guard.insert(*user_id, loaded);
    }
    let floor = guard.get_mut(user_id).ok_or_else(|| "the key record is missing".to_string())?;
    Ok(f(floor))
}

pub fn check_vault(user_id: &Uuid, material: &VaultKeyMaterial) -> Result<bool, String> {
    check_vault_with(
        user_id,
        material,
        crate::config::enforce_vault_binding_floor(),
    )
}

fn check_vault_with(
    user_id: &Uuid,
    material: &VaultKeyMaterial,
    enforce_binding: bool,
) -> Result<bool, String> {
    with_floor(user_id, |floor| {
        floor.admits(material)
            && floor.admits_binding(
                material.vault_bound,
                enforce_binding,
                &material.vault_digest,
                material.recovered_write_count,
            )
    })
}

pub fn check_vault_contents(
    user_id: &Uuid,
    vault: &VaultContents,
    recovered_write_count: Option<i64>,
) -> Result<bool, String> {
    check_vault_contents_with(user_id, vault, crate::config::enforce_vault_binding_floor(), recovered_write_count)
}

fn check_vault_contents_with(
    user_id: &Uuid,
    vault: &VaultContents,
    enforce_binding: bool,
    recovered_write_count: Option<i64>,
) -> Result<bool, String> {
    with_floor(user_id, |floor| {
        vault.opened_iterations >= floor.max_iterations
            && floor.admits_keys(&vault.identity_key, vault.data_kek.as_deref())
            && floor.admits_binding(vault.vault_bound, enforce_binding, &vault.vault_digest, recovered_write_count)
    })
}

pub fn admit_vault(user_id: &Uuid, material: &VaultKeyMaterial) -> bool {
    match check_vault(user_id, material) {
        Ok(admitted) => admitted,
        Err(e) => {
            tracing::warn!("the saved record of this account's keys could not be checked: {}", e);
            false
        }
    }
}

pub fn record_vault(user_id: &Uuid, material: &VaultKeyMaterial) -> Result<(), String> {
    record_vault_with(user_id, material, crate::config::enforce_vault_binding_floor(), false)
}

pub fn check_paired_vault(user_id: &Uuid, material: &VaultKeyMaterial) -> Result<bool, String> {
    check_paired_vault_with(user_id, material, crate::config::enforce_vault_binding_floor())
}

fn check_paired_vault_with(
    user_id: &Uuid,
    material: &VaultKeyMaterial,
    enforce_binding: bool,
) -> Result<bool, String> {
    check_vault_with(user_id, material, enforce_binding)
}

pub fn record_paired_vault(user_id: &Uuid, material: &VaultKeyMaterial) -> Result<(), String> {
    record_vault_with(user_id, material, crate::config::enforce_vault_binding_floor(), true)
}

fn record_vault_with(
    user_id: &Uuid,
    material: &VaultKeyMaterial,
    enforce_binding: bool,
    paired: bool,
) -> Result<(), String> {
    with_floor(user_id, |floor| {
        let first_unbound = enforce_binding && paired && !material.vault_bound && !floor.bound_seen;
        if !floor.admits(material) || !floor.admits_binding(
            material.vault_bound, enforce_binding, &material.vault_digest, material.recovered_write_count,
        ) {
            return Err("vault rollback refused".to_string());
        }
        let mut next = floor.clone();
        next.advance(material, enforce_binding);
        if first_unbound {
            next.admit_unbound(&material.vault_digest);
        }
        if let Some(reported) = material.recovered_write_count.filter(|count| *count >= 0) {
            if next.recovery_seen.map_or(true, |seen| reported > seen) {
                next.recovery_seen = Some(reported);
            }
        }
        if next == *floor {
            return Ok(());
        }
        store_floor(user_id, &next)?;
        *floor = next;
        Ok(())
    })?
}

pub(crate) fn admit_account_serial(user_id: &Uuid, current: u64, highest: u64) -> Result<bool, String> {
    with_floor(user_id, |floor| {
        let observed = highest.max(current);
        if observed > floor.account_serial {
            let mut next = floor.clone();
            next.account_serial = observed;
            store_floor(user_id, &next)?;
            *floor = next;
        }
        Ok(current >= floor.account_serial)
    })?
}

pub(crate) fn admit_preferences(
    user_id: &Uuid,
    authenticated: Option<(u64, [u8; 32])>,
) -> Result<bool, String> {
    with_floor(user_id, |floor| {
        let Some((version, digest)) = authenticated else {
            return Ok(floor.preferences.is_none());
        };
        let fingerprint = tagged(b"preferences", &digest);
        if let Some((known, prior)) = &floor.preferences {
            if version <= *known {
                return Ok(version == *known && prior == &fingerprint);
            }
        }
        let mut next = floor.clone();
        next.preferences = Some((version, fingerprint));
        store_floor(user_id, &next)?;
        *floor = next;
        Ok(true)
    })?
}

pub fn pq_seen(user_id: &Uuid) -> Result<bool, String> {
    with_floor(user_id, |floor| floor.pq_seen)
}

pub fn record_pq(user_id: &Uuid) -> Result<(), String> {
    with_floor(user_id, |floor| {
        if floor.pq_seen {
            return Ok(());
        }
        let mut next = floor.clone();
        next.pq_seen = true;
        store_floor(user_id, &next)?;
        *floor = next;
        Ok(())
    })?
}

pub fn known_accounts(data_dir: &Path) -> Vec<Uuid> {
    let Ok(files) = std::fs::read_dir(data_dir.join(FLOOR_DIR)) else {
        return Vec::new();
    };
    files
        .flatten()
        .filter_map(|file| Uuid::parse_str(file.path().file_stem()?.to_str()?).ok())
        .collect()
}

pub fn forget_all(data_dir: &Path) -> Result<(), String> {
    floors().lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clear();
    match std::fs::remove_dir_all(data_dir.join(FLOOR_DIR)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn isolated_root() -> (std::sync::MutexGuard<'static, ()>, tempfile::TempDir) {
        static SERIAL: Mutex<()> = Mutex::new(());
        let guard = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        use_data_dir(dir.path());
        (guard, dir)
    }

    #[test]
    fn account_write_serial_is_persistent_and_owner_scoped() {
        let (_serial, _dir) = isolated_root();
        let owner = Uuid::new_v4();
        assert!(admit_account_serial(&owner, 0, 0).unwrap());
        assert!(!admit_account_serial(&owner, 2, 3).unwrap());
        floors().lock().unwrap().clear();
        assert!(!admit_account_serial(&owner, 0, 0).unwrap());
        assert!(admit_account_serial(&owner, 3, 3).unwrap());
        assert!(admit_account_serial(&Uuid::new_v4(), 0, 0).unwrap());
    }

    #[test]
    fn preferences_remember_the_authenticated_version_and_bytes_across_restarts() {
        let (_serial, _dir) = isolated_root();
        let owner = Uuid::new_v4();
        assert!(admit_preferences(&owner, None).unwrap());
        assert!(admit_preferences(&owner, Some((7, [1; 32]))).unwrap());
        floors().lock().unwrap().clear();
        assert!(!admit_preferences(&owner, None).unwrap());
        assert!(!admit_preferences(&owner, Some((6, [1; 32]))).unwrap());
        assert!(!admit_preferences(&owner, Some((7, [2; 32]))).unwrap());
        assert!(admit_preferences(&owner, Some((7, [1; 32]))).unwrap());
        assert!(admit_preferences(&owner, Some((8, [2; 32]))).unwrap());
        assert!(admit_preferences(&Uuid::new_v4(), None).unwrap());
    }

    fn unset_root() {
        *floor_root().lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    pub(crate) fn material(identity: &str, previous: &[&str], data_kek: Option<[u8; 32]>) -> VaultKeyMaterial {
        VaultKeyMaterial {
            identity_key: identity.to_string(),
            data_kek: data_kek.map(|key| Zeroizing::new(STANDARD.encode(key))),
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            previous_keys: Zeroizing::new(previous.iter().map(|k| k.to_string()).collect()),
            ratchet_recovery: Default::default(),
            mail_legacy_retired: false,
            vault_bound: false,
            vault_digest: String::new(),
            recovered_write_count: None,
            opened_iterations: 0,
        }
    }

    fn bound_material(identity: &str, data_kek: Option<[u8; 32]>) -> VaultKeyMaterial {
        let mut bound = material(identity, &[], data_kek);
        bound.vault_bound = true;
        bound
    }

    #[test]
    fn with_the_binding_switch_an_unbound_vault_is_refused_once_a_bound_one_was_seen() {
        let (_serial, dir) = isolated_root();
        let user = Uuid::new_v4();
        let unbound = material("id", &[], Some([3u8; 32]));
        assert!(check_vault_with(&user, &unbound, true).unwrap());
        record_vault_with(&user, &unbound, true, false).unwrap();
        assert!(check_vault_with(&user, &unbound, true).unwrap());

        let bound = bound_material("id", Some([3u8; 32]));
        assert!(check_vault_with(&user, &bound, true).unwrap());
        record_vault_with(&user, &bound, true, false).unwrap();

        assert!(!check_vault_with(&user, &unbound, true).unwrap());
        assert!(check_vault_with(&user, &unbound, false).unwrap());
        assert!(check_vault_with(&user, &bound, true).unwrap());

        floors()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        use_data_dir(dir.path());
        assert!(!check_vault_with(&user, &unbound, true).unwrap());
        assert!(record_vault_with(&user, &unbound, true, false).is_err());
        assert!(!check_vault_with(&user, &unbound, true).unwrap());
    }

    #[test]
    fn with_the_binding_switch_unbound_vault_contents_are_refused_once_a_bound_one_was_seen() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        let mut contents: VaultContents = serde_json::from_str(r#"{"identity_key":"id"}"#).unwrap();
        assert!(check_vault_contents_with(&user, &contents, true, None).unwrap());
        record_vault_with(&user, &bound_material("id", None), true, false).unwrap();
        assert!(!check_vault_contents_with(&user, &contents, true, None).unwrap());
        assert!(check_vault_contents_with(&user, &contents, false, None).unwrap());
        contents.vault_bound = true;
        assert!(check_vault_contents_with(&user, &contents, true, None).unwrap());
    }

    #[test]
    fn a_reported_reset_does_not_unbind_vault_contents() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        let contents: VaultContents = serde_json::from_str(r#"{"identity_key":"id"}"#).unwrap();
        let mut bound = bound_material("id", None);
        bound.recovered_write_count = Some(2);
        record_vault_with(&user, &bound, true, false).unwrap();
        assert!(!check_vault_contents_with(&user, &contents, true, Some(2)).unwrap());
        assert!(!check_vault_contents_with(&user, &contents, true, None).unwrap());
        assert!(!check_vault_contents_with(&user, &contents, true, Some(3)).unwrap());
    }

    fn unbound_from(identity: &str, vault_digest: &str) -> VaultKeyMaterial {
        let mut unbound = material(identity, &[], Some([3u8; 32]));
        unbound.vault_digest = vault_digest.to_string();
        unbound
    }

    #[test]
    fn without_the_binding_switch_a_bound_vault_is_not_remembered() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        record_vault_with(&user, &bound_material("id", Some([3u8; 32])), false, false).unwrap();
        let unbound = unbound_from("id", "written-elsewhere");
        assert!(check_vault_with(&user, &unbound, true).unwrap());
        record_vault_with(&user, &unbound, false, true).unwrap();
        assert!(load_floor(&user).unwrap_or_default().admitted_unbound.is_empty());
    }

    fn reset_vault(identity: &str, vault_digest: &str, recovered: i64) -> VaultKeyMaterial {
        let mut reset = unbound_from(identity, vault_digest);
        reset.recovered_write_count = Some(recovered);
        reset
    }

    #[test]
    fn a_reported_reset_does_not_erase_the_binding_floor() {
        let (_serial, dir) = isolated_root();
        let user = Uuid::new_v4();
        let mut bound = bound_material("id", Some([3u8; 32]));
        bound.recovered_write_count = Some(0);
        record_vault_with(&user, &bound, true, false).unwrap();

        let reset = reset_vault("id", "reset-vault", 5);
        assert!(!check_vault_with(&user, &reset, true).unwrap());
        assert!(record_vault_with(&user, &reset, true, true).is_err());

        floors()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        use_data_dir(dir.path());
        assert!(!check_vault_with(&user, &reset, true).unwrap());
        assert!(check_vault_with(&user, &bound, true).unwrap());
    }

    #[test]
    fn an_authenticated_vault_cannot_lower_the_iteration_floor() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        let mut strong = bound_material("id", None);
        strong.opened_iterations = 600_000;
        record_vault_with(&user, &strong, true, false).unwrap();
        let mut older = bound_material("id", None);
        older.opened_iterations = 310_000;
        older.recovered_write_count = Some(100);
        assert!(!check_vault_with(&user, &older, true).unwrap());
        assert!(record_vault_with(&user, &older, true, true).is_err());
        assert!(check_vault_with(&user, &strong, true).unwrap());
    }

    #[test]
    fn an_unbound_vault_is_refused_when_no_new_recovery_is_reported() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        let mut bound = bound_material("id", Some([3u8; 32]));
        bound.recovered_write_count = Some(5);
        record_vault_with(&user, &bound, true, false).unwrap();
        assert!(!check_vault_with(&user, &reset_vault("id", "rolled-back", 5), true).unwrap());
        assert!(!check_vault_with(&user, &reset_vault("id", "rolled-back", 4), true).unwrap());
        assert!(!check_vault_with(&user, &unbound_from("id", "rolled-back"), true).unwrap());
    }

    #[test]
    fn a_paired_unbound_vault_is_refused_once_a_bound_one_was_seen() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        record_vault_with(&user, &bound_material("id", Some([3u8; 32])), true, false).unwrap();
        let unbound = unbound_from("other", "unbound-vault");
        assert!(!check_paired_vault_with(&user, &unbound, true).unwrap());
        assert!(record_vault_with(&user, &unbound, true, true).is_err());
        assert!(load_floor(&user).unwrap().admitted_unbound.is_empty());
        assert!(!check_vault_with(&user, &unbound, true).unwrap());
        assert!(!check_paired_vault_with(&user, &unbound, true).unwrap());
        assert!(check_paired_vault_with(&user, &unbound, false).unwrap());
    }

    #[test]
    fn a_paired_unbound_vault_is_kept_when_no_bound_one_was_seen() {
        let (_serial, dir) = isolated_root();
        let user = Uuid::new_v4();
        let reset = unbound_from("after-reset", "reset-vault");
        assert!(check_paired_vault_with(&user, &reset, true).unwrap());
        record_vault_with(&user, &reset, true, true).unwrap();
        record_vault_with(&user, &bound_material("after-reset", Some([3u8; 32])), true, false).unwrap();
        assert!(check_vault_with(&user, &reset, true).unwrap());
        assert!(!check_vault_with(&user, &unbound_from("after-reset", "other-vault"), true).unwrap());

        floors().lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clear();
        use_data_dir(dir.path());
        assert!(check_vault_with(&user, &reset, true).unwrap());
        let mut contents: VaultContents =
            serde_json::from_str(r#"{"identity_key":"after-reset"}"#).unwrap();
        contents.vault_digest = "reset-vault".to_string();
        assert!(check_vault_contents_with(&user, &contents, true, None).unwrap());
    }

    #[test]
    fn only_the_latest_paired_unbound_vaults_are_kept() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        let first = unbound_from("id", "first-vault");
        record_vault_with(&user, &first, true, true).unwrap();
        for n in 0..MAX_ADMITTED_UNBOUND {
            record_vault_with(&user, &unbound_from("id", &format!("later-{n}")), true, true).unwrap();
        }
        record_vault_with(&user, &bound_material("id", Some([3u8; 32])), true, false).unwrap();
        assert!(!check_vault_with(&user, &first, true).unwrap());
        assert!(check_vault_with(&user, &unbound_from("id", "later-0"), true).unwrap());
    }

    #[test]
    fn a_paired_vault_still_refuses_a_retired_key() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        record_vault_with(&user, &material("first", &[], None), true, false).unwrap();
        record_vault_with(&user, &material("second", &["first"], None), true, false).unwrap();
        assert!(!check_paired_vault(&user, &unbound_from("first", "old")).unwrap());
    }

    #[test]
    fn an_older_key_record_without_the_bound_marker_still_loads() {
        let read: VaultFloor = serde_json::from_str(r#"{"retired":[],"pq_seen":true}"#).unwrap();
        assert!(!read.bound_seen);
        assert!(read.admits_binding(false, true, "digest", None));
    }

    #[test]
    fn a_vault_that_lists_the_old_identity_as_previous_retires_it() {
        let mut floor = VaultFloor::default();
        let old = material("old-key", &[], Some([1u8; 32]));
        assert!(floor.admits(&old));
        floor.advance(&old, true);
        let rotated = material("new-key", &["old-key"], Some([2u8; 32]));
        assert!(floor.admits(&rotated));
        floor.advance(&rotated, true);
        assert!(!floor.admits(&old));
        assert!(!floor.admits(&material("new-key", &["old-key"], Some([1u8; 32]))));
        assert!(floor.admits(&rotated));
    }

    #[test]
    fn a_seen_pq_vault_is_remembered_on_disk() {
        let (_serial, dir) = isolated_root();
        let user = Uuid::from_u128(77);
        assert!(!pq_seen(&user).unwrap());
        record_pq(&user).unwrap();
        assert!(pq_seen(&user).unwrap());
        floors().lock().unwrap().clear();
        use_data_dir(dir.path());
        assert!(pq_seen(&user).unwrap());
        record_vault(&user, &material("id", &[], None)).unwrap();
        floors().lock().unwrap().clear();
        assert!(pq_seen(&user).unwrap());
    }

    #[test]
    fn a_storage_key_is_retired_only_after_it_was_current() {
        let mut floor = VaultFloor::default();
        floor.advance(&material("id", &[], None), true);
        assert!(floor.admits(&material("id", &[], Some([9u8; 32]))));
        floor.advance(&material("id", &[], Some([9u8; 32])), true);
        floor.advance(&material("id", &[], Some([8u8; 32])), true);
        assert!(!floor.admits(&material("id", &[], Some([9u8; 32]))));
        assert!(floor.admits(&material("id", &[], Some([8u8; 32]))));
    }

    #[test]
    fn a_recorded_rotation_is_read_back_from_the_data_dir() {
        let (_serial, dir) = isolated_root();
        let user = Uuid::new_v4();
        let _ = record_vault(&user, &material("first", &[], Some([5u8; 32])));
        let _ = record_vault(&user, &material("second", &["first"], Some([6u8; 32])));
        assert!(floor_file(&dir.path().join(FLOOR_DIR), &user).exists());
        floors().lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&user);
        assert!(!admit_vault(&user, &material("first", &[], Some([5u8; 32]))));
        assert!(!admit_vault(&user, &material("second", &["first"], Some([5u8; 32]))));
        assert!(admit_vault(&user, &material("second", &["first"], Some([6u8; 32]))));
    }

    #[test]
    fn a_damaged_key_record_refuses_the_vault() {
        let (_serial, dir) = isolated_root();
        let user = Uuid::new_v4();
        let floor_path = dir.path().join(FLOOR_DIR);
        std::fs::create_dir_all(&floor_path).unwrap();
        std::fs::write(floor_file(&floor_path, &user), b"{\"retired\": [").unwrap();
        floors().lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&user);
        assert!(!admit_vault(&user, &material("any", &[], Some([7u8; 32]))));
        let saved = format!("{:?}", record_vault(&user, &material("any", &[], Some([7u8; 32]))));
        assert!(saved.starts_with("Err"), "{saved}");
        assert_eq!(std::fs::read(floor_file(&floor_path, &user)).unwrap(), b"{\"retired\": [");
    }

    #[test]
    fn without_a_data_dir_nothing_is_admitted_or_reported_as_saved() {
        let (_serial, _dir) = isolated_root();
        unset_root();
        let user = Uuid::new_v4();
        assert!(!admit_vault(&user, &material("any", &[], Some([4u8; 32]))));
        let saved = format!("{:?}", record_vault(&user, &material("any", &[], Some([4u8; 32]))));
        assert!(saved.starts_with("Err"), "{saved}");
    }

    #[test]
    fn changing_the_data_dir_drops_the_cached_records() {
        let (_serial, _dir) = isolated_root();
        let user = Uuid::new_v4();
        let _ = record_vault(&user, &material("first", &[], Some([1u8; 32])));
        let _ = record_vault(&user, &material("second", &["first"], Some([2u8; 32])));
        assert!(!admit_vault(&user, &material("first", &[], Some([1u8; 32]))));
        let other = tempfile::tempdir().unwrap();
        use_data_dir(other.path());
        assert!(admit_vault(&user, &material("first", &[], Some([1u8; 32]))));
    }

    #[test]
    fn forgetting_the_records_admits_an_earlier_vault_again() {
        let (_serial, dir) = isolated_root();
        let user = Uuid::new_v4();
        let _ = record_vault(&user, &material("first", &[], Some([1u8; 32])));
        let _ = record_vault(&user, &material("second", &["first"], Some([2u8; 32])));
        assert!(!admit_vault(&user, &material("first", &[], Some([1u8; 32]))));
        forget_all(dir.path()).unwrap();
        assert!(!dir.path().join(FLOOR_DIR).exists());
        assert!(admit_vault(&user, &material("first", &[], Some([1u8; 32]))));
    }

    #[test]
    fn the_floor_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let user = Uuid::new_v4();
        let floor_path = dir.path().join(FLOOR_DIR);
        let mut floor = VaultFloor::default();
        floor.advance(&material("a", &[], Some([3u8; 32])), true);
        floor.advance(&material("b", &["a"], Some([4u8; 32])), true);
        std::fs::create_dir_all(&floor_path).unwrap();
        crate::auth::device_identity::write_private_file(
            &floor_file(&floor_path, &user),
            &serde_json::to_vec(&floor).unwrap(),
        )
        .unwrap();
        let read: VaultFloor =
            serde_json::from_slice(&std::fs::read(floor_file(&floor_path, &user)).unwrap()).unwrap();
        assert_eq!(read, floor);
        assert!(!read.admits(&material("a", &[], Some([3u8; 32]))));
    }
}
