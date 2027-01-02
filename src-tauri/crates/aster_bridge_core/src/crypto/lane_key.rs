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

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::api_client::{ApiClient, OwnLaneKey};
use crate::crypto::lane_storage::{derive_seal_key, hash_part, LaneStorageSecrets};
use crate::crypto::ratchet::hkdf_sha256;
use crate::crypto::ratchet_recovery::{LaneCandidate, RecoveryMaterial};

const RECORD_LABEL: &[u8] = b"aster.ratchet.lane-key.v2\0";
const STORAGE_LABEL: &[u8] = b"aster.ratchet.lane-key.storage.v2";
const VAULT_KEYED_STORAGE_LABEL: &[u8] = b"aster.ratchet.lane-key.storage.v3";
pub const VAULT_KEYED_VERSION: u8 = 3;
pub const IDENTITY_KEYED_VERSION: u8 = 2;
const VAULT_KEY_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;
const VAULT_KEYED_LEN: usize = 1 + GCM_NONCE_LEN + P256_SCALAR_LEN + ML_KEM_SECRET_LEN + GCM_TAG_LEN;
const VAULT_REREAD_AFTER: Duration = Duration::from_secs(5 * 60);
const VAULT_RETRY_AFTER: Duration = Duration::from_secs(30);
const VERSION_RECHECK_AFTER: Duration = Duration::from_secs(60 * 60);
const P256_POINT_LEN: usize = 65;
const P256_SCALAR_LEN: usize = 32;
const ML_KEM_PUBLIC_LEN: usize = 1184;
const ML_KEM_SECRET_LEN: usize = 2400;
const ML_KEM_PUBLIC_OFFSET: usize = 1152;
const SIGNATURE_LEN: usize = 64;
const GCM_NONCE_LEN: usize = 12;
const RETAIN_SECS: u64 = 30 * 24 * 60 * 60;
const REFETCH_AFTER: Duration = Duration::from_secs(60);
const UNOPENED_LIMIT: usize = 512;

pub struct LaneKeySecret {
    pub lane_key_id: u32,
    pub identity_public: String,
    pub ec_public: String,
    pub pq_public: String,
    pub ec_private: Zeroizing<Vec<u8>>,
    pub pq_secret: Zeroizing<Vec<u8>>,
    not_after: u64,
}

impl LaneKeySecret {
    fn is_retained_at(&self, now: u64) -> bool {
        now < self.not_after.saturating_add(RETAIN_SECS)
    }
}

#[derive(Default)]
struct CacheState {
    secrets: Vec<Arc<LaneKeySecret>>,
    listed: HashMap<String, (Instant, Arc<Vec<OwnLaneKey>>)>,
    unopened: HashSet<[u8; 32]>,
    checked: Option<(Instant, i16)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VaultAnswer {
    Read,
    Unreadable,
    Unknown,
}

#[derive(Clone)]
struct VaultReread {
    due: Instant,
    digest: Option<[u8; 32]>,
    answer: VaultAnswer,
    secrets: Option<LaneStorageSecrets>,
}

impl VaultReread {
    fn read(digest: Option<[u8; 32]>, secrets: LaneStorageSecrets) -> Self {
        Self {
            due: Instant::now() + VAULT_REREAD_AFTER,
            digest,
            answer: VaultAnswer::Read,
            secrets: Some(secrets),
        }
    }

    fn unreadable(digest: Option<[u8; 32]>) -> Self {
        Self {
            due: Instant::now() + VAULT_RETRY_AFTER,
            digest,
            answer: VaultAnswer::Unreadable,
            secrets: None,
        }
    }

    fn unknown(last: Option<&Self>) -> Self {
        let held = last.filter(|last| last.secrets.is_some());
        Self {
            due: Instant::now() + VAULT_RETRY_AFTER,
            digest: held.and_then(|last| last.digest),
            answer: VaultAnswer::Unknown,
            secrets: held.and_then(|last| last.secrets.clone()),
        }
    }

    fn decrypted(
        digest: [u8; 32],
        outcome: Result<Option<LaneStorageSecrets>, tokio::task::JoinError>,
        last: Option<&Self>,
    ) -> Self {
        match outcome {
            Ok(Some(secrets)) => Self::read(Some(digest), secrets),
            Ok(None) => Self::unreadable(Some(digest)),
            Err(e) => {
                tracing::debug!("the vault decrypt task stopped: {}", e);
                Self::unknown(last)
            }
        }
    }

    fn is_current(&self) -> bool {
        Instant::now() < self.due
    }
}

#[derive(Default)]
pub struct LaneKeyCache {
    state: Mutex<CacheState>,
    reread: tokio::sync::Mutex<Option<VaultReread>>,
}

impl LaneKeyCache {
    fn find(&self, identity_public: &str, lane_key_id: u32) -> Option<Arc<LaneKeySecret>> {
        let now = unix_now();
        let mut state = self.state.lock().ok()?;
        state.secrets.retain(|secret| secret.is_retained_at(now));
        state
            .secrets
            .iter()
            .find(|secret| secret.lane_key_id == lane_key_id && secret.identity_public == identity_public)
            .cloned()
    }

    fn recently_listed(&self, identity_public: &str) -> Option<Arc<Vec<OwnLaneKey>>> {
        let state = self.state.lock().ok()?;
        let (at, rows) = state.listed.get(identity_public)?;
        (at.elapsed() < REFETCH_AFTER).then(|| rows.clone())
    }

    fn remember_listed(&self, identity_public: &str, rows: Arc<Vec<OwnLaneKey>>) {
        if let Ok(mut state) = self.state.lock() {
            state.listed.insert(identity_public.to_string(), (Instant::now(), rows));
        }
    }

    fn insert(&self, secret: LaneKeySecret) -> Arc<LaneKeySecret> {
        let secret = Arc::new(secret);
        if let Ok(mut state) = self.state.lock() {
            state.secrets.push(secret.clone());
        }
        secret
    }

    fn has_failed(&self, attempt: &[u8; 32]) -> bool {
        self.state.lock().is_ok_and(|state| state.unopened.contains(attempt))
    }

    fn remember_failed(&self, attempt: [u8; 32]) {
        if let Ok(mut state) = self.state.lock() {
            if state.unopened.len() >= UNOPENED_LIMIT {
                state.unopened.clear();
            }
            state.unopened.insert(attempt);
        }
    }

    fn open_sealed(
        &self,
        candidate: &LaneCandidate,
        secrets: &LaneStorageSecrets,
        row: &OwnLaneKey,
    ) -> Option<LaneKeySecret> {
        let attempt = attempt_id(candidate, secrets, row);
        if self.has_failed(&attempt) {
            return None;
        }
        let opened = open_sealed_lane_key(candidate, secrets, row);
        if opened.is_none() {
            self.remember_failed(attempt);
        }
        opened
    }

    async fn reread_vault(&self, client: &ApiClient, access_token: &str, passphrase: &[u8]) -> VaultReread {
        let mut reread = self.reread.lock().await;
        if let Some(last) = reread.as_ref().filter(|last| last.is_current()) {
            return last.clone();
        }
        let next = fetch_vault(client, access_token, passphrase, reread.as_ref()).await;
        *reread = Some(next.clone());
        next
    }

    pub async fn note_vault(&self, secrets: &LaneStorageSecrets) {
        let mut reread = self.reread.lock().await;
        let held = reread.as_ref().and_then(|last| last.secrets.as_ref());
        if held.map(LaneStorageSecrets::digest) != Some(secrets.digest()) {
            self.forget_checked_version();
        }
        *reread = Some(VaultReread::read(None, secrets.clone()));
    }

    fn checked_version(&self) -> Option<i16> {
        let (due, version) = self.state.lock().ok()?.checked?;
        (Instant::now() < due).then_some(version)
    }

    fn remember_checked_version(&self, version: i16) {
        if let Ok(mut state) = self.state.lock() {
            state.checked = Some((Instant::now() + VERSION_RECHECK_AFTER, version));
        }
    }

    fn forget_checked_version(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.checked = None;
        }
    }
}

async fn fetch_vault(
    client: &ApiClient,
    access_token: &str,
    passphrase: &[u8],
    last: Option<&VaultReread>,
) -> VaultReread {
    let vault = match client.get_vault(access_token).await {
        Ok(Some(vault)) => vault,
        Ok(None) => return VaultReread::unreadable(None),
        Err(e) => {
            tracing::debug!("rereading the vault failed: {}", e);
            return VaultReread::unknown(last);
        }
    };
    let mut hasher = Sha256::new();
    hash_part(&mut hasher, vault.encrypted_vault.as_bytes());
    hash_part(&mut hasher, vault.vault_nonce.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    if let Some(last) = last.filter(|last| last.digest == Some(digest)) {
        return match &last.secrets {
            Some(secrets) => VaultReread::read(Some(digest), secrets.clone()),
            None => VaultReread::unreadable(Some(digest)),
        };
    }
    let passphrase = Zeroizing::new(passphrase.to_vec());
    let outcome = tokio::task::spawn_blocking(move || {
        crate::crypto::vault::decrypt_vault_with_iterations(
            &vault.encrypted_vault,
            &vault.vault_nonce,
            &passphrase,
            vault.vault_kdf_iterations,
        )
        .ok()
        .map(|contents| LaneStorageSecrets::from_vault(&contents))
    })
    .await;
    VaultReread::decrypted(digest, outcome, last)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

pub async fn own_lane_key(
    recovery: &RecoveryMaterial,
    client: &ApiClient,
    access_token: &str,
    passphrase: &[u8],
    candidate: &LaneCandidate,
    lane_key_id: u32,
) -> Option<Arc<LaneKeySecret>> {
    let cache: &LaneKeyCache = &recovery.lane_keys;
    let identity_public = candidate.identity_public.as_str();
    if let Some(secret) = cache.find(identity_public, lane_key_id) {
        return Some(secret);
    }
    let rows = list_rows(cache, client, access_token, identity_public).await?;
    let row = rows.iter().find(|row| listed_lane_key_id(row) == Some(lane_key_id))?;
    let secret = if is_vault_keyed(row) {
        open_sealed_row(recovery, client, access_token, passphrase, candidate, row).await
    } else {
        open_lane_key(identity_public, &candidate.identity_secret_d, None, row)
    };
    let secret = secret.filter(|secret| secret.is_retained_at(unix_now()))?;
    Some(cache.insert(secret))
}

async fn list_rows(
    cache: &LaneKeyCache,
    client: &ApiClient,
    access_token: &str,
    identity_public: &str,
) -> Option<Arc<Vec<OwnLaneKey>>> {
    if let Some(rows) = cache.recently_listed(identity_public) {
        return Some(rows);
    }
    match client.list_own_lane_keys(access_token, identity_public).await {
        Ok(rows) => {
            let rows = Arc::new(rows);
            cache.remember_listed(identity_public, rows.clone());
            Some(rows)
        }
        Err(e) => {
            tracing::debug!("listing own lane keys failed: {}", e);
            None
        }
    }
}

async fn open_sealed_row(
    recovery: &RecoveryMaterial,
    client: &ApiClient,
    access_token: &str,
    passphrase: &[u8],
    candidate: &LaneCandidate,
    row: &OwnLaneKey,
) -> Option<LaneKeySecret> {
    let cache: &LaneKeyCache = &recovery.lane_keys;
    if let Some(secret) = cache.open_sealed(candidate, recovery.address_keys.lane_storage(), row) {
        return Some(secret);
    }
    let secrets = cache.reread_vault(client, access_token, passphrase).await.secrets?;
    cache.open_sealed(candidate, &secrets, row)
}

pub async fn readable_lane_version(
    recovery: &RecoveryMaterial,
    client: &ApiClient,
    access_token: &str,
    passphrase: &[u8],
) -> Option<i16> {
    let cache: &LaneKeyCache = &recovery.lane_keys;
    if let Some(version) = cache.checked_version() {
        return Some(version);
    }
    let version = check_lane_version(recovery, client, access_token, passphrase).await?;
    cache.remember_checked_version(version);
    Some(version)
}

async fn check_lane_version(
    recovery: &RecoveryMaterial,
    client: &ApiClient,
    access_token: &str,
    passphrase: &[u8],
) -> Option<i16> {
    let lower = Some(i16::from(IDENTITY_KEYED_VERSION));
    let Some(candidate) = recovery.address_keys.lane_storage().sealed_row_reader() else {
        return lower;
    };
    let current = recovery.lane_keys.reread_vault(client, access_token, passphrase).await;
    if current.answer == VaultAnswer::Unknown {
        return None;
    }
    if !current.secrets.is_some_and(|secrets| secrets.holds_identity_of(&candidate)) {
        return lower;
    }
    let rows = list_rows(&recovery.lane_keys, client, access_token, &candidate.identity_public).await?;
    for row in rows.iter().filter(|row| is_vault_keyed(row)) {
        if open_sealed_row(recovery, client, access_token, passphrase, &candidate, row).await.is_none() {
            return lower;
        }
    }
    Some(i16::from(VAULT_KEYED_VERSION))
}

fn attempt_id(candidate: &LaneCandidate, secrets: &LaneStorageSecrets, row: &OwnLaneKey) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in [
        candidate.identity_secret_d.as_slice(),
        candidate.identity_public.as_bytes(),
        candidate.address_form.as_deref().unwrap_or_default().as_bytes(),
        row.record.as_bytes(),
        row.sealed_private.as_bytes(),
    ] {
        hash_part(&mut hasher, part);
    }
    secrets.digest_into(&mut hasher);
    hasher.finalize().into()
}

pub fn open_sealed_lane_key(
    candidate: &LaneCandidate,
    secrets: &LaneStorageSecrets,
    row: &OwnLaneKey,
) -> Option<LaneKeySecret> {
    let record = STANDARD.decode(&row.record).ok()?;
    let message = record.get(..record.len().checked_sub(SIGNATURE_LEN)?)?;
    secrets
        .pq_secrets(&candidate.identity_public, candidate.address_form.as_deref())
        .filter_map(|secret| derive_seal_key(&secret, message))
        .find_map(|seal_key| {
            open_lane_key(
                &candidate.identity_public,
                &candidate.identity_secret_d,
                Some(&seal_key),
                row,
            )
        })
}

fn listed_lane_key_id(row: &OwnLaneKey) -> Option<u32> {
    let record = STANDARD.decode(&row.record).ok()?;
    let id = record.get(RECORD_LABEL.len()..RECORD_LABEL.len() + 4)?;
    Some(u32::from_be_bytes(id.try_into().ok()?))
}

fn has_vault_keyed_shape(sealed: &[u8]) -> bool {
    sealed.len() == VAULT_KEYED_LEN && sealed[0] == VAULT_KEYED_VERSION
}

fn is_vault_keyed(row: &OwnLaneKey) -> bool {
    STANDARD.decode(&row.sealed_private).is_ok_and(|sealed| has_vault_keyed_shape(&sealed))
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if bytes.len() < len {
        return None;
    }
    let (head, tail) = bytes.split_at(len);
    *bytes = tail;
    Some(head)
}

fn take_field<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let declared = u16::from_be_bytes(take(bytes, 2)?.try_into().ok()?);
    if usize::from(declared) != len {
        return None;
    }
    take(bytes, len)
}

pub fn open_lane_key(
    identity_public: &str,
    identity_secret_d: &[u8],
    seal_key: Option<&[u8]>,
    row: &OwnLaneKey,
) -> Option<LaneKeySecret> {
    let record = STANDARD.decode(&row.record).ok()?;
    let message = record.get(..record.len().checked_sub(SIGNATURE_LEN)?)?;
    let mut rest = message;
    if take(&mut rest, RECORD_LABEL.len())? != RECORD_LABEL {
        return None;
    }
    let lane_key_id = u32::from_be_bytes(take(&mut rest, 4)?.try_into().ok()?);
    let not_after = u64::from_be_bytes(take(&mut rest, 8)?.try_into().ok()?);
    let identity = take_field(&mut rest, P256_POINT_LEN)?;
    let ec_public = take_field(&mut rest, P256_POINT_LEN)?;
    let pq_public = take_field(&mut rest, ML_KEM_PUBLIC_LEN)?;
    if !rest.is_empty() || lane_key_id == 0 || STANDARD.encode(identity) != identity_public {
        return None;
    }

    let digest = Sha256::digest(message);
    let sealed = STANDARD.decode(&row.sealed_private).ok()?;
    let mut material = Zeroizing::new(identity_secret_d.to_vec());
    let mut aad = Vec::new();
    let (label, body) = if has_vault_keyed_shape(&sealed) {
        material.extend_from_slice(seal_key.filter(|key| key.len() == VAULT_KEY_LEN)?);
        aad.push(VAULT_KEYED_VERSION);
        (VAULT_KEYED_STORAGE_LABEL, &sealed[1..])
    } else {
        (STORAGE_LABEL, sealed.as_slice())
    };
    aad.extend_from_slice(&digest);
    let salt = Sha256::digest(label);
    let key = Zeroizing::new(hkdf_sha256(&material, &salt, &digest, 32).ok()?);
    if body.len() <= GCM_NONCE_LEN {
        return None;
    }
    let (nonce, ciphertext) = body.split_at(GCM_NONCE_LEN);
    let private = Zeroizing::new(
        Aes256Gcm::new_from_slice(&key)
            .ok()?
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: &aad })
            .ok()?,
    );
    if private.len() != P256_SCALAR_LEN + ML_KEM_SECRET_LEN {
        return None;
    }
    let (ec_private, pq_secret) = private.split_at(P256_SCALAR_LEN);
    let derived = p256::SecretKey::from_slice(ec_private).ok()?.public_key().to_sec1_point(false);
    if derived.as_bytes() != ec_public
        || &pq_secret[ML_KEM_PUBLIC_OFFSET..ML_KEM_PUBLIC_OFFSET + ML_KEM_PUBLIC_LEN] != pq_public
    {
        return None;
    }

    Some(LaneKeySecret {
        lane_key_id,
        identity_public: identity_public.to_string(),
        ec_public: STANDARD.encode(ec_public),
        pq_public: STANDARD.encode(pq_public),
        ec_private: Zeroizing::new(ec_private.to_vec()),
        pq_secret: Zeroizing::new(pq_secret.to_vec()),
        not_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::vault_freshness::tests::{seal_vault, session_with, spawn, vault_json, PASSPHRASE};
    use crate::crypto::ratchet::jwk_d_bytes;
    use serde_json::{json, Value};

    const VECTORS: &str = include_str!("testdata/lane_key_storage_vectors.json");
    const SEAL_VECTORS: &str = include_str!("testdata/lane_storage_seal_vectors.json");
    const IDENTITY_ONLY_VECTORS: &str = include_str!("testdata/recovery_lane_keyed_vectors.json");

    struct Fixture {
        identity_public: String,
        identity_d: Vec<u8>,
        seal_key: Vec<u8>,
        lane_key_id: u32,
        record: String,
        sealed_private: String,
        ec_private: Vec<u8>,
        pq_secret: Vec<u8>,
    }

    impl Fixture {
        fn load() -> Self {
            let vectors: Value = serde_json::from_str(VECTORS).unwrap();
            let (inputs, expected) = (&vectors["inputs"], &vectors["expected"]);
            let text = |value: &Value| value.as_str().unwrap().to_string();
            let raw = |value: &Value| STANDARD.decode(value.as_str().unwrap()).unwrap();
            Self {
                identity_public: text(&inputs["identity_public"]),
                identity_d: jwk_d_bytes(inputs["identity_jwk"].as_str().unwrap()).unwrap(),
                seal_key: raw(&inputs["prekey_seal_key"]),
                lane_key_id: inputs["lane_key_id"].as_u64().unwrap() as u32,
                record: text(&inputs["record"]),
                sealed_private: text(&expected["sealed_private"]),
                ec_private: raw(&inputs["lane_ec_private"]),
                pq_secret: raw(&inputs["lane_pq_secret"]),
            }
        }

        fn row(&self) -> OwnLaneKey {
            OwnLaneKey {
                record: self.record.clone(),
                sealed_private: self.sealed_private.clone(),
            }
        }
    }

    fn open(fixture: &Fixture, seal_key: Option<&[u8]>, row: &OwnLaneKey) -> Option<LaneKeySecret> {
        open_lane_key(&fixture.identity_public, &fixture.identity_d, seal_key, row)
    }

    #[test]
    fn shared_vector_opens_with_the_vault_seal_key() {
        let fixture = Fixture::load();

        let secret = open(&fixture, Some(&fixture.seal_key), &fixture.row()).expect("opens");

        assert_eq!(secret.lane_key_id, fixture.lane_key_id);
        assert_eq!(secret.ec_private.as_slice(), fixture.ec_private.as_slice());
        assert_eq!(secret.pq_secret.as_slice(), fixture.pq_secret.as_slice());
    }

    #[test]
    fn a_sealed_row_needs_the_right_seal_key_and_version() {
        let fixture = Fixture::load();
        let mut wrong = fixture.seal_key.clone();
        wrong[0] ^= 1;
        let mut sealed = STANDARD.decode(&fixture.sealed_private).unwrap();
        sealed[0] = 4;
        let changed = OwnLaneKey {
            record: fixture.record.clone(),
            sealed_private: STANDARD.encode(sealed),
        };

        assert!(open(&fixture, None, &fixture.row()).is_none());
        assert!(open(&fixture, Some(&wrong), &fixture.row()).is_none());
        assert!(open(&fixture, Some(&fixture.seal_key), &changed).is_none());
    }

    #[test]
    fn an_identity_only_row_still_opens_when_a_seal_key_is_held() {
        let fixture = Fixture::load();
        let vectors: Value = serde_json::from_str(IDENTITY_ONLY_VECTORS).unwrap();
        let (inputs, expected) = (&vectors["inputs"], &vectors["expected"]);
        let public = inputs["recipient_identity_public"].as_str().unwrap();
        let secret = jwk_d_bytes(inputs["recipient_identity_jwk"].as_str().unwrap()).unwrap();
        let row = OwnLaneKey {
            record: expected["record"].as_str().unwrap().to_string(),
            sealed_private: expected["sealed_private"].as_str().unwrap().to_string(),
        };

        assert!(open_lane_key(public, &secret, Some(&fixture.seal_key), &row).is_some());
    }

    struct SealCase {
        vault: Value,
        candidate: LaneCandidate,
        seal_key: Vec<u8>,
        lane_key_id: u32,
        row: OwnLaneKey,
        ec_private: Vec<u8>,
        pq_secret: Vec<u8>,
    }

    fn seal_cases() -> Vec<SealCase> {
        let vectors: Value = serde_json::from_str(SEAL_VECTORS).unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_string();
        let raw = |value: &Value| STANDARD.decode(value.as_str().unwrap()).unwrap();
        let cases: Vec<SealCase> = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| SealCase {
                vault: case["vault"].clone(),
                candidate: LaneCandidate {
                    identity_secret_d: jwk_d_bytes(case["identity_jwk"].as_str().unwrap()).unwrap(),
                    identity_public: text(&case["identity_public"]),
                    pq_decap_key: None,
                    pq_identity_public: String::new(),
                    address_form: case["address_form"].as_str().map(str::to_string),
                },
                seal_key: raw(&case["seal_key"]),
                lane_key_id: case["lane_key_id"].as_u64().unwrap() as u32,
                row: OwnLaneKey {
                    record: text(&case["record"]),
                    sealed_private: text(&case["sealed_private"]),
                },
                ec_private: raw(&case["lane_ec_private"]),
                pq_secret: raw(&case["lane_pq_secret"]),
            })
            .collect();
        assert!(cases.iter().any(|case| case.candidate.address_form.is_none()));
        assert!(cases.iter().any(|case| case.candidate.address_form.is_some()));
        cases
    }

    fn contents(extra: &Value) -> crate::crypto::vault::VaultContents {
        serde_json::from_value(full_vault(extra)).unwrap()
    }

    fn full_vault(extra: &Value) -> Value {
        let mut vault = vault_json("ik", [3u8; 32], &[]);
        vault.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        vault
    }

    fn secrets_of(extra: &Value) -> LaneStorageSecrets {
        LaneStorageSecrets::from_vault(&contents(extra))
    }

    fn material(extra: &Value) -> RecoveryMaterial {
        RecoveryMaterial::from_vault_with_iterations(&contents(extra), PASSPHRASE, 1)
    }

    fn expanded_key(vault: &Value) -> String {
        let seed = vault["ratchet_pq_identity_seed"].as_str();
        STANDARD.encode(crate::crypto::inbound::decode_pq_decap_key(None, seed).unwrap())
    }

    fn with_other_pair(vault: &Value, previous: Vec<Value>) -> Value {
        let mut changed = vault.clone();
        changed["ratchet_pq_identity_seed"] = json!(STANDARD.encode([9u8; 64]));
        changed["ratchet_previous_keys"] = json!(previous);
        changed
    }

    fn history_entry(vault: &Value) -> Value {
        let mut entry = vault.clone();
        entry.as_object_mut().unwrap().remove("ratchet_previous_keys");
        entry
    }

    fn expanded_only(vault: &Value) -> Value {
        let mut changed = vault.clone();
        changed["ratchet_pq_identity_key"] = json!(expanded_key(vault));
        changed["ratchet_pq_identity_seed"] = Value::Null;
        changed
    }

    fn vaults_holding_the_secret(vault: &Value) -> Vec<(&'static str, Value)> {
        let seed = &vault["ratchet_pq_identity_seed"];
        let mut unreadable = with_other_pair(
            vault,
            vec![
                json!({ "ratchet_pq_identity_key": "%", "ratchet_pq_identity_seed": "%" }),
                json!({ "ratchet_pq_identity_key": "AAAA", "ratchet_pq_identity_seed": seed }),
            ],
        );
        unreadable["ratchet_pq_identity_key"] = json!("%");
        vec![
            ("seed", vault.clone()),
            ("expanded", expanded_only(vault)),
            ("replaced pair", with_other_pair(vault, vec![history_entry(vault)])),
            ("replaced expanded pair", with_other_pair(vault, vec![history_entry(&expanded_only(vault))])),
            ("seed-only entry", with_other_pair(vault, vec![json!({ "ratchet_pq_identity_seed": seed })])),
            ("unreadable values", unreadable),
        ]
    }

    #[test]
    fn the_reported_version_opens_every_shared_row() {
        let reported = i16::from(VAULT_KEYED_VERSION);
        for case in seal_cases() {
            let sealed = STANDARD.decode(&case.row.sealed_private).unwrap();
            assert_eq!(i16::from(sealed[0]), reported);
            assert!(is_vault_keyed(&case.row));
            for (name, vault) in vaults_holding_the_secret(&case.vault) {
                let secret = open_sealed_lane_key(&case.candidate, &secrets_of(&vault), &case.row)
                    .unwrap_or_else(|| panic!("{name}"));
                assert_eq!(secret.ec_private.as_slice(), case.ec_private.as_slice());
                assert_eq!(secret.pq_secret.as_slice(), case.pq_secret.as_slice());
            }
        }
    }

    #[test]
    fn the_shared_seal_keys_are_derived() {
        for case in seal_cases() {
            let record = STANDARD.decode(&case.row.record).unwrap();
            let message = &record[..record.len() - SIGNATURE_LEN];
            let secrets = secrets_of(&case.vault);
            let secret = secrets
                .pq_secrets(&case.candidate.identity_public, case.candidate.address_form.as_deref())
                .next()
                .unwrap();

            assert_eq!(derive_seal_key(&secret, message).unwrap().as_slice(), case.seal_key.as_slice());
            assert!(derive_seal_key(&secret[1..], message).is_none());
        }
    }

    #[test]
    fn a_derived_address_candidate_carries_its_form() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_some()).unwrap();
        let address = case.candidate.address_form.clone().unwrap();
        let recovery = material(&case.vault);

        let candidate = recovery
            .address_keys
            .lane_candidates(&address)
            .into_iter()
            .find(|candidate| candidate.identity_public == case.candidate.identity_public)
            .unwrap();

        assert!(open_sealed_lane_key(&candidate, recovery.address_keys.lane_storage(), &case.row).is_some());
    }

    #[test]
    fn a_failed_row_is_tried_again_when_any_input_changes() {
        for case in seal_cases() {
            let cache = LaneKeyCache::default();
            let good = secrets_of(&case.vault);
            let lacking = secrets_of(&with_other_pair(&case.vault, Vec::new()));
            let mut damaged = case.candidate.clone();
            damaged.identity_secret_d[0] ^= 1;
            let mut record = STANDARD.decode(&case.row.record).unwrap();
            let changed_at = record.len() - SIGNATURE_LEN - 1;
            record[changed_at] ^= 1;
            let changed = OwnLaneKey {
                record: STANDARD.encode(record),
                sealed_private: case.row.sealed_private.clone(),
            };

            assert!(cache.open_sealed(&case.candidate, &lacking, &case.row).is_none());
            assert!(cache.has_failed(&attempt_id(&case.candidate, &lacking, &case.row)));
            assert!(cache.open_sealed(&damaged, &good, &case.row).is_none());
            assert!(cache.open_sealed(&case.candidate, &good, &changed).is_none());
            if case.candidate.address_form.is_some() {
                let mut without_form = case.candidate.clone();
                without_form.address_form = None;
                assert!(cache.open_sealed(&without_form, &good, &case.row).is_none());
            }
            assert!(cache.open_sealed(&case.candidate, &good, &case.row).is_some());
        }
    }

    fn current_row(case: &SealCase) -> Value {
        let mut record = STANDARD.decode(&case.row.record).unwrap();
        let at = RECORD_LABEL.len() + 4;
        record[at..at + 8].copy_from_slice(&(unix_now() + 3600).to_be_bytes());
        let message = &record[..record.len() - SIGNATURE_LEN];
        let digest = Sha256::digest(message);
        let secrets = secrets_of(&case.vault);
        let secret = secrets
            .pq_secrets(&case.candidate.identity_public, case.candidate.address_form.as_deref())
            .next()
            .unwrap();
        let seal_key = derive_seal_key(&secret, message).unwrap();
        let material = [case.candidate.identity_secret_d.as_slice(), seal_key.as_slice()].concat();
        let salt = Sha256::digest(VAULT_KEYED_STORAGE_LABEL);
        let key = hkdf_sha256(&material, &salt, &digest, 32).unwrap();
        let private = [case.ec_private.as_slice(), case.pq_secret.as_slice()].concat();
        let aad = [&[3u8][..], digest.as_slice()].concat();
        let nonce = [7u8; GCM_NONCE_LEN];
        let ciphertext = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &private, aad: &aad })
            .unwrap();
        let sealed = [&[3u8][..], nonce.as_slice(), ciphertext.as_slice()].concat();
        json!({ "record": STANDARD.encode(record), "sealed_private": STANDARD.encode(sealed) })
    }

    fn vault_route(vault: Option<&Value>) -> axum::Router {
        use axum::http::StatusCode;

        let sealed_vault = vault.map(|vault| seal_vault(&full_vault(vault)));
        axum::Router::new().route(
            "/crypto/v1/keys/vault",
            axum::routing::get(move || {
                let sealed_vault = sealed_vault.clone();
                async move {
                    let (encrypted_vault, vault_nonce) = sealed_vault.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                    Ok::<_, StatusCode>(axum::Json(
                        json!({ "encrypted_vault": encrypted_vault, "vault_nonce": vault_nonce }),
                    ))
                }
            }),
        )
    }

    fn routes(case: &SealCase, vault: Option<&Value>) -> axum::Router {
        let row = current_row(case);
        vault_route(vault).route(
            "/crypto/v1/ratchet/lane-key/own",
            axum::routing::get(move || {
                let row = row.clone();
                async move { axum::Json(json!({ "keys": [row] })) }
            }),
        )
    }

    async fn server(case: &SealCase, vault: Option<&Value>) -> ApiClient {
        ApiClient::new_with_base_url(&spawn(routes(case, vault)).await)
    }

    async fn lookup(
        case: &SealCase,
        recovery: &RecoveryMaterial,
        client: &ApiClient,
    ) -> Option<Arc<LaneKeySecret>> {
        own_lane_key(recovery, client, "stub", PASSPHRASE, &case.candidate, case.lane_key_id).await
    }

    #[tokio::test]
    async fn the_held_vault_opens_an_own_row() {
        for case in seal_cases() {
            let client = server(&case, None).await;

            assert!(lookup(&case, &material(&case.vault), &client).await.is_some());
        }
    }

    #[tokio::test]
    async fn the_vault_is_reread_when_the_held_one_lacks_the_secret() {
        for case in seal_cases() {
            let client = server(&case, Some(&case.vault)).await;
            let recovery = material(&with_other_pair(&case.vault, Vec::new()));

            assert!(lookup(&case, &recovery, &client).await.is_some());
        }
    }

    #[tokio::test]
    async fn a_failed_reread_is_not_remembered_for_the_row() {
        for case in seal_cases() {
            let mut recovery = material(&with_other_pair(&case.vault, Vec::new()));
            let offline = server(&case, None).await;

            assert!(lookup(&case, &recovery, &offline).await.is_none());

            *recovery.lane_keys.reread.lock().await = None;
            let online = server(&case, Some(&case.vault)).await;
            assert!(lookup(&case, &recovery, &online).await.is_some());

            let kept = recovery.lane_keys.clone();
            recovery = material(&case.vault);
            recovery.lane_keys = kept;
            recovery.lane_keys.state.lock().unwrap().secrets.clear();
            assert!(lookup(&case, &recovery, &offline).await.is_some());
        }
    }

    fn damaged(vault: &Value) -> Value {
        let mut secret = STANDARD.decode(expanded_key(vault)).unwrap();
        secret[7] ^= 1;
        let mut changed = vault.clone();
        changed["ratchet_pq_identity_key"] = json!(STANDARD.encode(secret));
        changed["ratchet_pq_identity_seed"] = Value::Null;
        changed
    }

    async fn reported(vault: &Value, client: &ApiClient) -> Option<i16> {
        readable_lane_version(&material(vault), client, "stub", PASSPHRASE).await
    }

    #[tokio::test]
    async fn the_newer_version_is_reported_only_when_every_own_row_opens() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let other = with_other_pair(&case.vault, Vec::new());
        let client = server(&case, Some(&case.vault)).await;

        assert_eq!(reported(&case.vault, &client).await, Some(3));
        assert_eq!(reported(&expanded_only(&case.vault), &client).await, Some(3));
        assert_eq!(reported(&other, &client).await, Some(3));
        assert_eq!(reported(&other, &server(&case, Some(&other)).await).await, Some(2));
    }

    fn with_other_identity(vault: &Value) -> Value {
        let secret = p256::SecretKey::from_slice(&[11u8; 32]).unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let mut changed = vault.clone();
        changed["ratchet_identity_key"] = json!(json!({
            "kty": "EC",
            "crv": "P-256",
            "d": encode(&[11u8; 32]),
            "x": encode(&point.as_bytes()[1..33]),
            "y": encode(&point.as_bytes()[33..]),
        })
        .to_string());
        changed["ratchet_identity_public"] = json!(STANDARD.encode(point.as_bytes()));
        changed["ratchet_previous_keys"] = json!([history_entry(vault)]);
        changed
    }

    #[tokio::test]
    async fn the_lower_version_is_reported_after_the_account_identity_changes() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let rotated = server(&case, Some(&with_other_identity(&case.vault))).await;
        let recovery = material(&case.vault);

        assert_eq!(reported(&case.vault, &rotated).await, Some(2));

        let before = server(&case, Some(&case.vault)).await;
        assert_eq!(readable_lane_version(&recovery, &before, "stub", PASSPHRASE).await, Some(3));
        *recovery.lane_keys.reread.lock().await = None;
        recovery.lane_keys.forget_checked_version();
        assert_eq!(readable_lane_version(&recovery, &rotated, "stub", PASSPHRASE).await, Some(2));
    }

    fn counted(app: axum::Router) -> (axum::Router, Arc<Mutex<HashMap<String, usize>>>) {
        let counts: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let seen = counts.clone();
        let app = app.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let seen = seen.clone();
                async move {
                    let path = request.uri().path().to_string();
                    *seen.lock().unwrap().entry(path).or_default() += 1;
                    next.run(request).await
                }
            },
        ));
        (app, counts)
    }

    fn requests(counts: &Arc<Mutex<HashMap<String, usize>>>) -> (usize, usize) {
        let counts = counts.lock().unwrap();
        let of = |path: &str| counts.get(path).copied().unwrap_or(0);
        (of("/crypto/v1/keys/vault"), of("/crypto/v1/ratchet/lane-key/own"))
    }

    #[tokio::test]
    async fn the_version_is_checked_once_an_hour_or_when_the_vault_changes() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let (app, counts) = counted(routes(&case, Some(&case.vault)));
        let client = ApiClient::new_with_base_url(&spawn(app).await);
        let recovery = material(&case.vault);
        let check = || readable_lane_version(&recovery, &client, "stub", PASSPHRASE);

        for _ in 0..12 {
            assert_eq!(check().await, Some(3));
            recovery.lane_keys.state.lock().unwrap().listed.clear();
            recovery.lane_keys.reread.lock().await.as_mut().unwrap().due = Instant::now();
        }
        assert_eq!(requests(&counts), (1, 1));
        let (due, _) = recovery.lane_keys.state.lock().unwrap().checked.unwrap();
        let wait = due - Instant::now();
        assert!(wait > Duration::from_secs(59 * 60) && wait <= Duration::from_secs(60 * 60));

        recovery.lane_keys.note_vault(&secrets_of(&case.vault)).await;
        assert_eq!(check().await, Some(3));
        assert_eq!(requests(&counts), (1, 1));

        recovery.lane_keys.note_vault(&secrets_of(&with_other_identity(&case.vault))).await;
        assert_eq!(check().await, Some(2));
        assert_eq!(check().await, Some(2));
        assert_eq!(requests(&counts), (1, 1));

        recovery.lane_keys.state.lock().unwrap().checked = Some((Instant::now(), 2));
        recovery.lane_keys.reread.lock().await.as_mut().unwrap().due = Instant::now();
        assert_eq!(check().await, Some(3));
        assert_eq!(requests(&counts).0, 2);
    }

    #[tokio::test]
    async fn a_vault_read_by_the_periodic_check_is_used_for_the_version() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let (app, counts) = counted(routes(&case, Some(&with_other_identity(&case.vault))));
        let client = ApiClient::new_with_base_url(&spawn(app).await);
        let mut session = session_with(None, None);
        session.ratchet_recovery = material(&case.vault);
        let recovery = session.ratchet_recovery.clone();
        recovery.lane_keys.remember_checked_version(3);
        let session = tokio::sync::RwLock::new(session);

        crate::auth::vault_freshness::VaultFreshness::new().ensure_fresh(&client, &session).await;

        assert_eq!(readable_lane_version(&recovery, &client, "stub", PASSPHRASE).await, Some(2));
        assert_eq!(requests(&counts).0, 1);
    }

    #[tokio::test]
    async fn a_failed_request_keeps_the_last_good_vault_secrets() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let recovery = material(&with_other_pair(&case.vault, Vec::new()));
        let online = server(&case, Some(&case.vault)).await;
        let offline = server(&case, None).await;
        let digest = recovery.lane_keys.reread_vault(&online, "stub", PASSPHRASE).await.digest;
        recovery.lane_keys.reread.lock().await.as_mut().unwrap().due = Instant::now();

        assert!(lookup(&case, &recovery, &offline).await.is_some());

        let kept = recovery.lane_keys.reread.lock().await.clone().unwrap();
        assert!(kept.answer == VaultAnswer::Unknown);
        assert!(digest.is_some() && kept.digest == digest);
        assert_eq!(readable_lane_version(&recovery, &offline, "stub", PASSPHRASE).await, None);
    }

    #[tokio::test]
    async fn a_stopped_decrypt_task_says_nothing_about_the_vault() {
        let case = seal_cases().into_iter().next().unwrap();
        let stopped = || async {
            let task = tokio::spawn(std::future::pending::<Option<LaneStorageSecrets>>());
            task.abort();
            task.await
        };
        let held = VaultReread::read(Some([1; 32]), secrets_of(&case.vault));

        let first = VaultReread::decrypted([2; 32], stopped().await, None);
        assert!(first.answer == VaultAnswer::Unknown && first.secrets.is_none() && first.digest.is_none());

        let later = VaultReread::decrypted([2; 32], stopped().await, Some(&held));
        assert!(later.answer == VaultAnswer::Unknown && later.secrets.is_some());
        assert_eq!(later.digest, Some([1; 32]));
    }

    #[tokio::test]
    async fn no_version_is_given_while_the_server_does_not_answer() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let without_vault = server(&case, None).await;
        let without_rows = ApiClient::new_with_base_url(
            &spawn(vault_route(Some(&case.vault)).route(
                "/crypto/v1/ratchet/lane-key/own",
                axum::routing::get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
            ))
            .await,
        );
        let offline = ApiClient::new_with_base_url("http://127.0.0.1:1");

        assert_eq!(reported(&case.vault, &without_vault).await, None);
        assert_eq!(reported(&case.vault, &without_rows).await, None);
        assert_eq!(reported(&case.vault, &offline).await, None);
    }

    #[tokio::test]
    async fn the_lower_version_is_reported_when_the_vault_does_not_open() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let client = server(&case, Some(&case.vault)).await;
        let recovery = material(&case.vault);

        assert_eq!(readable_lane_version(&recovery, &client, "stub", b"another passphrase").await, Some(2));
    }

    #[tokio::test]
    async fn the_newer_version_is_reported_only_with_a_valid_secret() {
        let case = seal_cases().into_iter().find(|case| case.candidate.address_form.is_none()).unwrap();
        let empty = ApiClient::new_with_base_url(
            &spawn(vault_route(Some(&case.vault)).route(
                "/crypto/v1/ratchet/lane-key/own",
                axum::routing::get(|| async { axum::Json(json!({ "keys": [] })) }),
            ))
            .await,
        );
        let mut without = case.vault.clone();
        without["ratchet_pq_identity_key"] = Value::Null;
        without["ratchet_pq_identity_seed"] = Value::Null;

        assert_eq!(reported(&case.vault, &empty).await, Some(3));
        assert_eq!(reported(&damaged(&case.vault), &empty).await, Some(2));
        assert_eq!(reported(&without, &empty).await, Some(2));
    }
}
