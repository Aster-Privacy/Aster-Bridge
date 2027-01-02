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

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::address_identity::{derive_address_pq, derive_address_sender_identity};
use crate::crypto::inbound::decode_pq_decap_key;
use crate::crypto::ratchet::{hkdf_sha256, jwk_d_bytes, ml_kem_secret_is_valid};
use crate::crypto::ratchet_recovery::LaneCandidate;
use crate::crypto::vault::VaultContents;

const SEAL_LABEL: &[u8] = b"aster.ratchet.lane-key.storage-seal.pq.v1";
const SEAL_KEY_LEN: usize = 32;
const ML_KEM_SECRET_LEN: usize = 2400;

pub fn derive_seal_key(pq_identity_secret: &[u8], record_message: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if pq_identity_secret.len() != ML_KEM_SECRET_LEN {
        return None;
    }
    hkdf_sha256(
        pq_identity_secret,
        &Sha256::digest(SEAL_LABEL),
        &Sha256::digest(record_message),
        SEAL_KEY_LEN,
    )
    .ok()
    .map(Zeroizing::new)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SecretSource {
    identity_jwk: String,
    identity_public: String,
    pq_identity_key: String,
    pq_identity_seed: String,
}

impl SecretSource {
    fn new(fields: [Option<&str>; 4]) -> Self {
        let [identity_jwk, identity_public, pq_identity_key, pq_identity_seed] =
            fields.map(|field| field.unwrap_or_default().to_string());
        Self {
            identity_jwk,
            identity_public,
            pq_identity_key,
            pq_identity_seed,
        }
    }

    fn stored(&self) -> Option<Zeroizing<Vec<u8>>> {
        let secret = Zeroizing::new(STANDARD.decode(self.pq_identity_key.trim()).ok()?);
        (secret.len() == ML_KEM_SECRET_LEN).then_some(secret)
    }

    fn expanded(&self) -> Option<Zeroizing<Vec<u8>>> {
        decode_pq_decap_key(None, Some(&self.pq_identity_seed)).map(Zeroizing::new)
    }

    fn owns(&self, identity_public: &str, address_form: Option<&str>) -> bool {
        self.identity_public == identity_public
            || address_form
                .and_then(|form| derive_address_sender_identity(&self.identity_jwk, form))
                .is_some_and(|derived| derived.public_b64 == identity_public)
    }
}

#[derive(Clone, Default)]
pub struct LaneStorageSecrets {
    sources: Vec<SecretSource>,
}

impl LaneStorageSecrets {
    pub fn from_vault(vault: &VaultContents) -> Self {
        let current = SecretSource::new([
            vault.ratchet_identity_key.as_deref(),
            vault.ratchet_identity_public.as_deref(),
            vault.ratchet_pq_identity_key.as_deref(),
            vault.ratchet_pq_identity_seed.as_deref(),
        ]);
        let previous = vault.ratchet_previous_keys.iter().flatten().map(|set| {
            SecretSource::new([
                set.ratchet_identity_key.as_deref(),
                set.ratchet_identity_public.as_deref(),
                set.ratchet_pq_identity_key.as_deref(),
                set.ratchet_pq_identity_seed.as_deref(),
            ])
        });
        Self {
            sources: std::iter::once(current).chain(previous).collect(),
        }
    }

    pub fn sealed_row_reader(&self) -> Option<LaneCandidate> {
        let current = self.sources.first()?;
        let holds_secret = [current.stored(), current.expanded()]
            .iter()
            .flatten()
            .any(|secret| ml_kem_secret_is_valid(secret));
        if !holds_secret {
            return None;
        }
        Some(LaneCandidate {
            identity_secret_d: jwk_d_bytes(&current.identity_jwk).ok()?,
            identity_public: current.identity_public.clone(),
            pq_decap_key: None,
            pq_identity_public: String::new(),
            address_form: None,
        })
    }

    pub fn holds_identity_of(&self, candidate: &LaneCandidate) -> bool {
        self.sources.first().is_some_and(|current| {
            current.identity_public == candidate.identity_public
                && jwk_d_bytes(&current.identity_jwk)
                    .is_ok_and(|secret| secret.as_slice() == candidate.identity_secret_d.as_slice())
        })
    }

    pub fn pq_secrets<'a>(
        &'a self,
        identity_public: &str,
        address_form: Option<&'a str>,
    ) -> impl Iterator<Item = Zeroizing<Vec<u8>>> + 'a {
        let (mut ordered, others): (Vec<&SecretSource>, Vec<&SecretSource>) = self
            .sources
            .iter()
            .partition(|source| source.owns(identity_public, address_form));
        ordered.extend(others);
        let mut tried: Vec<[u8; 32]> = Vec::new();
        ordered
            .clone()
            .into_iter()
            .filter_map(SecretSource::stored)
            .chain(ordered.into_iter().filter_map(SecretSource::expanded))
            .filter(move |secret| {
                let id: [u8; 32] = Sha256::digest(secret.as_slice()).into();
                let is_new = !tried.contains(&id);
                if is_new {
                    tried.push(id);
                }
                is_new
            })
            .filter_map(move |secret| match address_form {
                Some(form) => derive_address_pq(&secret, form).map(|derived| derived.secret),
                None => Some(secret),
            })
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        self.digest_into(&mut hasher);
        hasher.finalize().into()
    }

    pub fn digest_into(&self, hasher: &mut Sha256) {
        for source in &self.sources {
            for part in [
                &source.identity_jwk,
                &source.identity_public,
                &source.pq_identity_key,
                &source.pq_identity_seed,
            ] {
                hash_part(hasher, part.as_bytes());
            }
        }
    }
}

pub fn hash_part(hasher: &mut Sha256, part: &[u8]) {
    hasher.update((part.len() as u64).to_be_bytes());
    hasher.update(part);
}
