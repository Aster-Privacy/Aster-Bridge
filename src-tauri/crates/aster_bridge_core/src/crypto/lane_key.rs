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
use crate::crypto::ratchet::hkdf_sha256;

const RECORD_LABEL: &[u8] = b"aster.ratchet.lane-key.v2\0";
const STORAGE_LABEL: &[u8] = b"aster.ratchet.lane-key.storage.v2";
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
    listed: HashMap<String, Instant>,
}

#[derive(Default)]
pub struct LaneKeyCache(Mutex<CacheState>);

impl LaneKeyCache {
    fn find(&self, identity_public: &str, lane_key_id: u32) -> Option<Arc<LaneKeySecret>> {
        let now = unix_now();
        let mut state = self.0.lock().ok()?;
        state.secrets.retain(|secret| secret.is_retained_at(now));
        state
            .secrets
            .iter()
            .find(|secret| secret.lane_key_id == lane_key_id && secret.identity_public == identity_public)
            .cloned()
    }

    fn was_just_listed(&self, identity_public: &str) -> bool {
        self.0.lock().is_ok_and(|state| {
            state.listed.get(identity_public).is_some_and(|at| at.elapsed() < REFETCH_AFTER)
        })
    }

    fn insert(&self, identity_public: &str, opened: Vec<LaneKeySecret>) {
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        state.listed.insert(identity_public.to_string(), Instant::now());
        state.secrets.retain(|secret| secret.identity_public != identity_public);
        state.secrets.extend(opened.into_iter().map(Arc::new));
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

pub async fn own_lane_key(
    cache: &LaneKeyCache,
    client: &ApiClient,
    access_token: &str,
    identity_public: &str,
    identity_secret_d: &[u8],
    lane_key_id: u32,
) -> Option<Arc<LaneKeySecret>> {
    if let Some(secret) = cache.find(identity_public, lane_key_id) {
        return Some(secret);
    }
    if cache.was_just_listed(identity_public) {
        return None;
    }
    let rows = match client.list_own_lane_keys(access_token, identity_public).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::debug!("listing own lane keys failed: {}", e);
            return None;
        }
    };
    let now = unix_now();
    let opened = rows
        .iter()
        .filter_map(|row| open_lane_key(identity_public, identity_secret_d, row))
        .filter(|secret| secret.is_retained_at(now))
        .collect();
    cache.insert(identity_public, opened);
    cache.find(identity_public, lane_key_id)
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
    let salt = Sha256::digest(STORAGE_LABEL);
    let key = Zeroizing::new(hkdf_sha256(identity_secret_d, &salt, &digest, 32).ok()?);
    let sealed = STANDARD.decode(&row.sealed_private).ok()?;
    if sealed.len() <= GCM_NONCE_LEN {
        return None;
    }
    let (nonce, ciphertext) = sealed.split_at(GCM_NONCE_LEN);
    let private = Zeroizing::new(
        Aes256Gcm::new_from_slice(&key)
            .ok()?
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: &digest })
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
