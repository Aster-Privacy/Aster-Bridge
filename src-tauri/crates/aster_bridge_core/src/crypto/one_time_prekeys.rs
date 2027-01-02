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
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use p256::SecretKey;
use zeroize::Zeroizing;

use crate::api_client::{ApiClient, PrekeyRemoval};
use crate::crypto::ratchet::{b64_decode, hkdf_sha256, is_valid_one_time_prekey_id};
use crate::crypto::vault::VaultContents;

const MISSING_MEMO: Duration = Duration::from_secs(600);
const WRAPPED_SECRET_LEN: usize = 48;
const WRAP_NONCE_LEN: usize = 12;
const SECRET_LEN: usize = 32;
const MAX_CACHED_SECRETS: usize = 256;
const MAX_MISSING_MEMOS: usize = 1024;
const LOGIN_PROOF_ITERATIONS: u32 = 310_000;
const LOGIN_V2_INFO: &[u8] = b"aster-login-v2";
const MAX_PASSWORD_UNITS: usize = 128;
const MIN_V1_SALT_LEN: usize = 32;
const MIN_V2_SALT_LEN: usize = 16;
const PREKEY_SEAL_LABEL: &str = "aster-opk-seal-v1";
const PREKEY_SEAL_KEY_LEN: usize = 32;
const PREKEY_SECRET_BINDING_LABEL: &str = "aster-prekey-secret";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrekeySealKind {
    Ec,
    Pq,
}

impl PrekeySealKind {
    fn label(self) -> &'static str {
        match self {
            PrekeySealKind::Ec => "ec",
            PrekeySealKind::Pq => "pq",
        }
    }
}

#[derive(Clone, Default)]
pub struct PrekeySeal {
    key: Option<Zeroizing<Vec<u8>>>,
}

impl PrekeySeal {
    pub fn from_vault(vault: &VaultContents) -> Self {
        let vault_key = vault
            .prekey_seal_key
            .as_deref()
            .and_then(|encoded| b64_decode(encoded).ok())
            .map(Zeroizing::new)
            .filter(|raw| raw.len() == PREKEY_SEAL_KEY_LEN);
        let key = vault_key
            .as_ref()
            .and_then(|raw| {
                hkdf_sha256(raw.as_slice(), &[0u8; 32], PREKEY_SEAL_LABEL.as_bytes(), 32)
                    .ok()
                    .map(Zeroizing::new)
            });
        Self { key }
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    pub fn open(
        &self,
        kind: PrekeySealKind,
        key_id: u32,
        encrypted_secret_b64: &str,
        secret_nonce_b64: &str,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let key = self.key.as_ref()?;
        let ciphertext = b64_decode(encrypted_secret_b64).ok()?;
        let nonce = b64_decode(secret_nonce_b64).ok()?;
        if nonce.len() != WRAP_NONCE_LEN {
            return None;
        }
        let aad = format!("{}:{}:{}", PREKEY_SEAL_LABEL, kind.label(), key_id);
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).ok()?;
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .ok()
            .map(Zeroizing::new)
    }
}

type StoreKey = (String, u32);

#[derive(Default)]
struct OneTimeStore {
    secrets: HashMap<StoreKey, Zeroizing<Vec<u8>>>,
    missing: HashMap<StoreKey, Instant>,
    proof_blocked: HashSet<String>,
}

fn store_key(account: &str, key_id: u32) -> StoreKey {
    (account.trim().to_lowercase(), key_id)
}

impl OneTimeStore {
    fn secret(&self, account: &str, key_id: u32) -> Option<Zeroizing<Vec<u8>>> {
        self.secrets.get(&store_key(account, key_id)).cloned()
    }

    fn remember_secret(&mut self, account: &str, key_id: u32, secret: Zeroizing<Vec<u8>>) {
        if self.secrets.len() >= MAX_CACHED_SECRETS {
            self.secrets.clear();
        }
        let key = store_key(account, key_id);
        self.missing.remove(&key);
        self.secrets.insert(key, secret);
    }

    fn forget_secret(&mut self, account: &str, key_id: u32) -> bool {
        self.secrets.remove(&store_key(account, key_id)).is_some()
    }

    fn remember_missing(&mut self, account: &str, key_id: u32, now: Instant) {
        if self.missing.len() >= MAX_MISSING_MEMOS {
            self.missing.clear();
        }
        self.missing.insert(store_key(account, key_id), now);
    }

    fn is_known_missing(&mut self, account: &str, key_id: u32, now: Instant) -> bool {
        let key = store_key(account, key_id);
        let Some(noted_at) = self.missing.get(&key).copied() else {
            return false;
        };
        if now.saturating_duration_since(noted_at) < MISSING_MEMO {
            return true;
        }
        self.missing.remove(&key);
        false
    }
}

fn shared_store() -> &'static Mutex<OneTimeStore> {
    static STORE: OnceLock<Mutex<OneTimeStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(OneTimeStore::default()))
}

fn with_store<T>(action: impl FnOnce(&mut OneTimeStore) -> T) -> T {
    let mut guard = match shared_store().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    action(&mut guard)
}

fn checked_one_time_scalar(secret: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, String> {
    if secret.len() != SECRET_LEN {
        return Err("one-time prekey scalar has the wrong length".to_string());
    }
    SecretKey::from_slice(&secret)
        .map_err(|_| "one-time prekey scalar is not a valid key".to_string())?;
    Ok(secret)
}

fn prekey_secret_binding(kind: PrekeySealKind, key_id: u32) -> String {
    format!("{}:{}:v1:{}", PREKEY_SECRET_BINDING_LABEL, kind.label(), key_id)
}

pub fn unwrap_one_time_secret(
    key_id: u32,
    sync_key: &[u8],
    encrypted_secret_b64: &str,
    secret_nonce_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let wrapped = b64_decode(encrypted_secret_b64)?;
    if wrapped.len() != WRAPPED_SECRET_LEN {
        return Err("one-time prekey secret has the wrong length".to_string());
    }
    let nonce = b64_decode(secret_nonce_b64)?;
    if nonce.len() != WRAP_NONCE_LEN {
        return Err("one-time prekey nonce has the wrong length".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(sync_key)
        .map_err(|_| "one-time prekey wrapping key has the wrong length".to_string())?;
    let binding = prekey_secret_binding(PrekeySealKind::Ec, key_id);
    let bound = cipher.decrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: wrapped.as_slice(),
            aad: binding.as_bytes(),
        },
    );
    let secret = Zeroizing::new(
        bound
            .map_err(|_| "one-time prekey secret did not authenticate".to_string())?,
    );
    checked_one_time_scalar(secret)
}

pub fn open_one_time_secret(
    seal: &PrekeySeal,
    sync_keys: &[Zeroizing<[u8; 32]>],
    key_id: u32,
    encrypted_secret_b64: &str,
    secret_nonce_b64: &str,
) -> Option<Zeroizing<Vec<u8>>> {
    if let Some(secret) = seal.open(
        PrekeySealKind::Ec,
        key_id,
        encrypted_secret_b64,
        secret_nonce_b64,
    ) {
        return checked_one_time_scalar(secret).ok();
    }
    sync_keys.iter().find_map(|sync_key| {
        unwrap_one_time_secret(key_id, sync_key.as_slice(), encrypted_secret_b64, secret_nonce_b64)
            .ok()
    })
}

pub fn held_one_time_secret(account: &str, key_id: u32) -> Option<Zeroizing<Vec<u8>>> {
    with_store(|store| store.secret(account, key_id))
}

#[cfg(test)]
pub(crate) fn forget_held_secrets_for_tests(account: &str) {
    let (account, _) = store_key(account, 0);
    with_store(|store| {
        store.secrets.retain(|(owner, _), _| *owner != account);
        store.missing.retain(|(owner, _), _| *owner != account);
    });
}

pub async fn load_one_time_secret(
    client: &ApiClient,
    access_token: &str,
    account: &str,
    seal: &PrekeySeal,
    sync_keys: &[Zeroizing<[u8; 32]>],
    key_id: u32,
) -> Option<Zeroizing<Vec<u8>>> {
    if !is_valid_one_time_prekey_id(key_id) {
        return None;
    }
    if let Some(secret) = with_store(|store| store.secret(account, key_id)) {
        return Some(secret);
    }
    if !seal.has_key() && sync_keys.is_empty() {
        return None;
    }
    if with_store(|store| store.is_known_missing(account, key_id, Instant::now())) {
        return None;
    }
    let wrapped = match client.get_ec_prekey_secret(access_token, key_id).await {
        Ok(Some(wrapped)) => wrapped,
        Ok(None) => {
            with_store(|store| store.remember_missing(account, key_id, Instant::now()));
            return None;
        }
        Err(_) => {
            tracing::debug!("one-time prekey secret could not be fetched");
            return None;
        }
    };
    let secret = open_one_time_secret(
        seal,
        sync_keys,
        key_id,
        &wrapped.encrypted_secret,
        &wrapped.secret_nonce,
    );
    match secret {
        Some(secret) => {
            with_store(|store| store.remember_secret(account, key_id, secret.clone()));
            Some(secret)
        }
        None => {
            tracing::warn!("one-time prekey secret {} did not open with any storage key", key_id);
            with_store(|store| store.remember_missing(account, key_id, Instant::now()));
            None
        }
    }
}

pub async fn consume_one_time_secret(
    client: &ApiClient,
    access_token: &str,
    account: &str,
    passphrase: &[u8],
    key_id: u32,
) {
    with_store(|store| store.forget_secret(account, key_id));
    match client.delete_ec_prekey(access_token, key_id, None).await {
        Ok(PrekeyRemoval::Removed) => {}
        Ok(PrekeyRemoval::ProofRequired) => {
            remove_with_proof(client, access_token, account, passphrase, key_id).await;
        }
        Err(_) => tracing::debug!("one-time prekey could not be removed from the server"),
    }
}

async fn remove_with_proof(
    client: &ApiClient,
    access_token: &str,
    account: &str,
    passphrase: &[u8],
    key_id: u32,
) {
    if with_store(|store| store.proof_blocked.contains(account)) {
        return;
    }
    let Ok(salt) = client.get_encryption_salt(access_token).await else {
        tracing::debug!("one-time prekey could not be removed from the server");
        return;
    };
    let proof = if salt.totp_required {
        None
    } else {
        password_proof(passphrase, &salt.salt, salt.kdf_version).await
    };
    let removed = match proof {
        Some(proof) => matches!(
            client.delete_ec_prekey(access_token, key_id, Some(proof.as_str())).await,
            Ok(PrekeyRemoval::Removed)
        ),
        None => false,
    };
    if !removed {
        with_store(|store| store.proof_blocked.insert(account.to_string()));
        tracing::info!("one-time prekey stays on the server until the password is confirmed");
    }
}

async fn password_proof(
    passphrase: &[u8],
    salt_b64: &str,
    kdf_version: u8,
) -> Option<Zeroizing<String>> {
    let salt = b64_decode(salt_b64).ok()?;
    let minimum = if kdf_version == 2 { MIN_V2_SALT_LEN } else { MIN_V1_SALT_LEN };
    if passphrase.is_empty() || salt.len() < minimum {
        return None;
    }
    let text = std::str::from_utf8(passphrase).ok()?;
    let units: Zeroizing<Vec<u16>> =
        Zeroizing::new(text.encode_utf16().take(MAX_PASSWORD_UNITS).collect());
    let password = Zeroizing::new(String::from_utf16_lossy(&units));
    tokio::task::spawn_blocking(move || {
        let mut derived = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
            password.as_bytes(),
            &salt,
            LOGIN_PROOF_ITERATIONS,
            derived.as_mut_slice(),
        );
        if kdf_version != 2 {
            return Some(Zeroizing::new(STANDARD.encode(derived.as_slice())));
        }
        let expanded = Zeroizing::new(
            hkdf_sha256(derived.as_slice(), &[0u8; 32], LOGIN_V2_INFO, 32).ok()?,
        );
        Some(Zeroizing::new(STANDARD.encode(expanded.as_slice())))
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNC_KEY: [u8; 32] = [7u8; 32];

    fn wrap_nonce() -> [u8; WRAP_NONCE_LEN] {
        rand::random()
    }

    fn scalar() -> Vec<u8> {
        let mut scalar = vec![0u8; 32];
        scalar[31] = 5;
        scalar
    }

    fn wrap(sync_key: &[u8; 32], nonce: &[u8], plaintext: &[u8]) -> (String, String) {
        let cipher = Aes256Gcm::new_from_slice(sync_key).unwrap();
        let wrapped = cipher.encrypt(Nonce::from_slice(nonce), plaintext).unwrap();
        (STANDARD.encode(wrapped), STANDARD.encode(nonce))
    }

    #[test]
    fn an_unbound_one_time_secret_is_refused() {
        let (wrapped, nonce) = wrap(&SYNC_KEY, &wrap_nonce(), &scalar());
        assert_eq!(STANDARD.decode(&wrapped).unwrap().len(), 48);
        assert_eq!(STANDARD.decode(&nonce).unwrap().len(), 12);

        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &wrapped, &nonce).is_err());
    }

    #[test]
    fn a_wrapped_one_time_secret_is_refused_unless_it_matches_the_format() {
        let (wrapped, nonce) = wrap(&SYNC_KEY, &wrap_nonce(), &scalar());

        assert!(unwrap_one_time_secret(41, &[8u8; 32], &wrapped, &nonce).is_err());
        assert!(unwrap_one_time_secret(41, &SYNC_KEY[..16], &wrapped, &nonce).is_err());
        assert!(unwrap_one_time_secret(41, &[], &wrapped, &nonce).is_err());

        let other_nonce = STANDARD.encode([1u8; 12]);
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &wrapped, &other_nonce).is_err());
        let short_nonce = STANDARD.encode([9u8; 11]);
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &wrapped, &short_nonce).is_err());
        let long_nonce = STANDARD.encode([9u8; 16]);
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &wrapped, &long_nonce).is_err());

        let mut tampered = STANDARD.decode(&wrapped).unwrap();
        tampered[0] ^= 0x01;
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &STANDARD.encode(&tampered), &nonce).is_err());

        let (short, short_wrap_nonce) = wrap(&SYNC_KEY, &wrap_nonce(), &scalar()[..31]);
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &short, &short_wrap_nonce).is_err());
        let (long, long_wrap_nonce) = wrap(&SYNC_KEY, &wrap_nonce(), &[5u8; 33]);
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &long, &long_wrap_nonce).is_err());

        let (zero, zero_nonce) = wrap(&SYNC_KEY, &wrap_nonce(), &[0u8; 32]);
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &zero, &zero_nonce).is_err());
        let (above_order, above_order_nonce) = wrap(&SYNC_KEY, &wrap_nonce(), &[0xffu8; 32]);
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &above_order, &above_order_nonce).is_err());

        assert!(unwrap_one_time_secret(41, &SYNC_KEY, "not base64", &nonce).is_err());
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, &wrapped, "not base64").is_err());
        assert!(unwrap_one_time_secret(41, &SYNC_KEY, "", "").is_err());
    }

    fn bound_wrap(sync_key: &[u8; 32], key_id: u32, plaintext: &[u8]) -> (String, String) {
        let nonce = wrap_nonce();
        let cipher = Aes256Gcm::new_from_slice(sync_key).unwrap();
        let aad = format!("aster-prekey-secret:ec:v1:{}", key_id);
        let wrapped = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        (STANDARD.encode(wrapped), STANDARD.encode(nonce))
    }

    #[test]
    fn a_one_time_secret_sealed_to_its_key_id_opens_only_under_that_id() {
        let (wrapped, nonce) = bound_wrap(&SYNC_KEY, 41, &scalar());

        let opened = unwrap_one_time_secret(41, &SYNC_KEY, &wrapped, &nonce).expect("opened");
        assert_eq!(opened.as_slice(), scalar().as_slice());
        assert!(unwrap_one_time_secret(42, &SYNC_KEY, &wrapped, &nonce).is_err());

        let sync_keys = vec![Zeroizing::new(SYNC_KEY)];
        let seal = PrekeySeal::default();
        assert!(open_one_time_secret(&seal, &sync_keys, 41, &wrapped, &nonce).is_some());
        assert!(open_one_time_secret(&seal, &sync_keys, 42, &wrapped, &nonce).is_none());
    }

    #[test]
    fn a_missing_one_time_secret_is_remembered_for_ten_minutes() {
        let mut store = OneTimeStore::default();
        let start = Instant::now();
        assert!(!store.is_known_missing("user@astermail.org", 41, start));

        store.remember_missing("user@astermail.org", 41, start);
        assert!(store.is_known_missing("user@astermail.org", 41, start));
        assert!(store.is_known_missing(
            "user@astermail.org",
            41,
            start + Duration::from_secs(599)
        ));
        assert!(!store.is_known_missing("user@astermail.org", 42, start));
        assert!(!store.is_known_missing("other@astermail.org", 41, start));

        assert!(!store.is_known_missing(
            "user@astermail.org",
            41,
            start + Duration::from_secs(600)
        ));
        assert!(!store.is_known_missing("user@astermail.org", 41, start));
    }

    #[test]
    fn a_cached_one_time_secret_is_scoped_to_its_account_and_removed_once() {
        let mut store = OneTimeStore::default();
        let start = Instant::now();
        store.remember_missing("user@astermail.org", 41, start);
        store.remember_secret("User@AsterMail.org ", 41, Zeroizing::new(scalar()));

        assert!(!store.is_known_missing("user@astermail.org", 41, start));
        assert_eq!(
            store.secret("user@astermail.org", 41).expect("cached").as_slice(),
            scalar().as_slice()
        );
        assert!(store.secret("user@astermail.org", 42).is_none());
        assert!(store.secret("other@astermail.org", 41).is_none());

        assert!(!store.forget_secret("other@astermail.org", 41));
        assert!(store.forget_secret("USER@astermail.org", 41));
        assert!(!store.forget_secret("user@astermail.org", 41));
        assert!(store.secret("user@astermail.org", 41).is_none());
    }

    #[test]
    fn the_one_time_secret_cache_stays_bounded() {
        let mut store = OneTimeStore::default();
        for key_id in 1..=(MAX_CACHED_SECRETS as u32 + 1) {
            store.remember_secret("user@astermail.org", key_id, Zeroizing::new(scalar()));
        }
        assert!(store.secrets.len() <= MAX_CACHED_SECRETS);
        assert!(store
            .secret("user@astermail.org", MAX_CACHED_SECRETS as u32 + 1)
            .is_some());
    }

    type Seen = std::sync::Arc<Mutex<Vec<Option<serde_json::Value>>>>;

    async fn step_up_server(salt: [u8; 32], kdf_version: u8, expected: String) -> (ApiClient, Seen) {
        use axum::http::StatusCode;
        use axum::routing::{delete, get};
        use axum::{Json, Router};

        let seen: Seen = Default::default();
        let recorded = seen.clone();
        let app = Router::new()
            .route(
                "/crypto/v1/encryption/salt",
                get(move || async move {
                    Json(serde_json::json!({
                        "salt": STANDARD.encode(salt),
                        "totp_required": false,
                        "kdf_version": kdf_version,
                    }))
                }),
            )
            .route(
                "/crypto/v1/keys/ec-prekeys/:key_id",
                delete(move |body: String| {
                    let recorded = recorded.clone();
                    let expected = expected.clone();
                    async move {
                        let body: Option<serde_json::Value> = serde_json::from_str(&body).ok();
                        let proven = body.as_ref().is_some_and(|b| b["password_hash"] == expected);
                        recorded.lock().unwrap().push(body);
                        if proven {
                            (StatusCode::OK, Json(serde_json::json!({ "success": true })))
                        } else {
                            (StatusCode::FORBIDDEN, Json(serde_json::json!({ "code": "STEP_UP_REQUIRED" })))
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)), seen)
    }

    fn expected_proof(salt: &[u8], kdf_version: u8) -> String {
        let mut derived = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(b"correct horse", salt, 310_000, &mut derived);
        if kdf_version != 2 {
            return STANDARD.encode(derived);
        }
        let mut expanded = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(None, &derived)
            .expand(b"aster-login-v2", &mut expanded)
            .unwrap();
        STANDARD.encode(expanded)
    }

    #[tokio::test]
    async fn step_up_removal_is_retried_with_the_password_proof() {
        for version in [1u8, 2u8] {
            let salt: [u8; 32] = rand::random();
            let proof = expected_proof(&salt, version);
            let (client, seen) = step_up_server(salt, version, proof.clone()).await;
            let account = format!("step-up-{version}@astermail.org");

            consume_one_time_secret(&client, "tok", &account, b"correct horse", 41).await;

            let seen = seen.lock().unwrap().clone();
            assert_eq!(seen, vec![None, Some(serde_json::json!({ "password_hash": proof }))]);
        }
    }

    #[tokio::test]
    async fn step_up_rejected_proof_is_not_sent_again() {
        let salt: [u8; 32] = rand::random();
        let (client, seen) = step_up_server(salt, 2, expected_proof(&salt, 2)).await;
        let account = "step-up-stale@astermail.org";

        consume_one_time_secret(&client, "tok", account, b"old password", 41).await;
        consume_one_time_secret(&client, "tok", account, b"old password", 42).await;

        let proofs = seen.lock().unwrap().iter().filter(|body| body.is_some()).count();
        assert_eq!(proofs, 1);
    }

    #[tokio::test]
    async fn step_up_without_a_password_sends_no_proof() {
        let salt: [u8; 32] = rand::random();
        let (client, seen) = step_up_server(salt, 2, expected_proof(&salt, 2)).await;

        consume_one_time_secret(&client, "tok", "step-up-empty@astermail.org", b"", 41).await;

        assert_eq!(seen.lock().unwrap().clone(), vec![None]);
    }
}
