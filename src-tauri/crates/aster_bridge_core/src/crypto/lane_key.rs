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

use std::collections::HashMap;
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
use crate::crypto::one_time_prekeys::PrekeySeal;
use crate::crypto::ratchet::hkdf_sha256;
use crate::crypto::ratchet_recovery::RecoveryMaterial;

const RECORD_LABEL: &[u8] = b"aster.ratchet.lane-key.v2\0";
const STORAGE_LABEL: &[u8] = b"aster.ratchet.lane-key.storage.v2";
const VAULT_KEYED_STORAGE_LABEL: &[u8] = b"aster.ratchet.lane-key.storage.v3";
const VAULT_KEYED_VERSION: u8 = 3;
const VAULT_KEY_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;
const VAULT_KEYED_LEN: usize = 1 + GCM_NONCE_LEN + P256_SCALAR_LEN + ML_KEM_SECRET_LEN + GCM_TAG_LEN;
const VAULT_REREAD_AFTER: Duration = Duration::from_secs(5 * 60);
const VAULT_RETRY_AFTER: Duration = Duration::from_secs(30);
const P256_POINT_LEN: usize = 65;
const P256_SCALAR_LEN: usize = 32;
const ML_KEM_PUBLIC_LEN: usize = 1184;
const ML_KEM_SECRET_LEN: usize = 2400;
const ML_KEM_PUBLIC_OFFSET: usize = 1152;
const SIGNATURE_LEN: usize = 64;
const GCM_NONCE_LEN: usize = 12;
const RETAIN_SECS: u64 = 30 * 24 * 60 * 60;
const REFETCH_AFTER: Duration = Duration::from_secs(60);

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
}

struct VaultReread {
    at: Instant,
    seal: Option<PrekeySeal>,
}

impl VaultReread {
    fn is_current(&self) -> bool {
        let keep = if self.seal.is_some() { VAULT_REREAD_AFTER } else { VAULT_RETRY_AFTER };
        self.at.elapsed() < keep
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

    async fn reread_seal(&self, client: &ApiClient, access_token: &str, passphrase: &[u8]) -> Option<PrekeySeal> {
        let mut reread = self.reread.lock().await;
        if let Some(last) = reread.as_ref().filter(|last| last.is_current()) {
            return last.seal.clone();
        }
        let seal = fetch_seal(client, access_token, passphrase).await;
        *reread = Some(VaultReread { at: Instant::now(), seal: seal.clone() });
        seal
    }
}

async fn fetch_seal(client: &ApiClient, access_token: &str, passphrase: &[u8]) -> Option<PrekeySeal> {
    let vault = client.get_vault(access_token).await.ok()??;
    let passphrase = Zeroizing::new(passphrase.to_vec());
    tokio::task::spawn_blocking(move || {
        crate::crypto::vault::decrypt_vault_with_iterations(
            &vault.encrypted_vault,
            &vault.vault_nonce,
            &passphrase,
            vault.vault_kdf_iterations,
        )
        .ok()
        .map(|contents| PrekeySeal::from_vault(&contents))
    })
    .await
    .ok()?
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
    identity_public: &str,
    identity_secret_d: &[u8],
    lane_key_id: u32,
) -> Option<Arc<LaneKeySecret>> {
    let cache: &LaneKeyCache = &recovery.lane_keys;
    if let Some(secret) = cache.find(identity_public, lane_key_id) {
        return Some(secret);
    }
    let rows = match cache.recently_listed(identity_public) {
        Some(rows) => rows,
        None => {
            let rows = match client.list_own_lane_keys(access_token, identity_public).await {
                Ok(rows) => Arc::new(rows),
                Err(e) => {
                    tracing::debug!("listing own lane keys failed: {}", e);
                    return None;
                }
            };
            cache.remember_listed(identity_public, rows.clone());
            rows
        }
    };
    let row = rows.iter().find(|row| listed_lane_key_id(row) == Some(lane_key_id))?;
    let mut secret = open_lane_key(identity_public, identity_secret_d, recovery.prekey_seal.vault_key(), row);
    if secret.is_none() && is_vault_keyed(row) {
        let seal = cache.reread_seal(client, access_token, passphrase).await?;
        secret = open_lane_key(identity_public, identity_secret_d, seal.vault_key(), row);
    }
    let secret = secret.filter(|secret| secret.is_retained_at(unix_now()))?;
    Some(cache.insert(secret))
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
    use crate::auth::vault_freshness::tests::{seal_vault, spawn, vault_json, PASSPHRASE};
    use crate::crypto::ratchet::jwk_d_bytes;
    use serde_json::{json, Value};

    const VECTORS: &str = include_str!("testdata/lane_key_storage_vectors.json");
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

        fn current_row(&self) -> Value {
            let mut record = STANDARD.decode(&self.record).unwrap();
            let at = RECORD_LABEL.len() + 4;
            record[at..at + 8].copy_from_slice(&(unix_now() + 3600).to_be_bytes());
            let digest = Sha256::digest(&record[..record.len() - SIGNATURE_LEN]);
            let material = [self.identity_d.as_slice(), self.seal_key.as_slice()].concat();
            let salt = Sha256::digest(b"aster.ratchet.lane-key.storage.v3");
            let key = hkdf_sha256(&material, &salt, &digest, 32).unwrap();
            let private = [self.ec_private.as_slice(), self.pq_secret.as_slice()].concat();
            let aad = [&[3u8][..], digest.as_slice()].concat();
            let nonce = [7u8; GCM_NONCE_LEN];
            let ciphertext = Aes256Gcm::new_from_slice(&key)
                .unwrap()
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: &private, aad: &aad })
                .unwrap();
            let sealed = [&[3u8][..], nonce.as_slice(), ciphertext.as_slice()].concat();
            json!({ "record": STANDARD.encode(record), "sealed_private": STANDARD.encode(sealed) })
        }

        fn vault(&self, with_seal_key: bool) -> Value {
            let mut vault = vault_json("ik", [3u8; 32], &[]);
            if with_seal_key {
                vault["prekey_seal_key"] = json!(STANDARD.encode(&self.seal_key));
            }
            vault
        }

        fn material(&self, with_seal_key: bool) -> RecoveryMaterial {
            let vault: crate::crypto::vault::VaultContents =
                serde_json::from_value(self.vault(with_seal_key)).unwrap();
            RecoveryMaterial::from_vault_with_iterations(&vault, PASSPHRASE, 1)
        }

        async fn server(&self, vault_has_seal_key: bool) -> ApiClient {
            use axum::routing::get;
            use axum::{Json, Router};

            let row = self.current_row();
            let (encrypted_vault, vault_nonce) = seal_vault(&self.vault(vault_has_seal_key));
            let app = Router::new()
                .route(
                    "/crypto/v1/ratchet/lane-key/own",
                    get(move || {
                        let row = row.clone();
                        async move { Json(json!({ "keys": [row] })) }
                    }),
                )
                .route(
                    "/crypto/v1/keys/vault",
                    get(move || {
                        let body = json!({ "encrypted_vault": encrypted_vault, "vault_nonce": vault_nonce });
                        async move { Json(body) }
                    }),
                );
            ApiClient::new_with_base_url(&spawn(app).await)
        }

        async fn lookup(&self, recovery: &RecoveryMaterial, client: &ApiClient) -> Option<Arc<LaneKeySecret>> {
            own_lane_key(
                recovery,
                client,
                "stub",
                PASSPHRASE,
                &self.identity_public,
                &self.identity_d,
                self.lane_key_id,
            )
            .await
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

    #[tokio::test]
    async fn the_held_vault_seal_key_opens_an_own_row() {
        let fixture = Fixture::load();
        let client = fixture.server(false).await;

        assert!(fixture.lookup(&fixture.material(true), &client).await.is_some());
    }

    #[tokio::test]
    async fn the_vault_is_reread_when_the_held_one_has_no_seal_key() {
        let fixture = Fixture::load();
        let client = fixture.server(true).await;

        assert!(fixture.lookup(&fixture.material(false), &client).await.is_some());
    }

    #[tokio::test]
    async fn a_row_that_did_not_open_is_not_remembered() {
        let fixture = Fixture::load();
        let client = fixture.server(false).await;
        let mut recovery = fixture.material(false);

        assert!(fixture.lookup(&recovery, &client).await.is_none());
        recovery.prekey_seal = fixture.material(true).prekey_seal.clone();

        assert!(fixture.lookup(&recovery, &client).await.is_some());
    }
}
