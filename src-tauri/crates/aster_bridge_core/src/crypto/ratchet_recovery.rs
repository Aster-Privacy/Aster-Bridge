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
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::address_identity::AddressKeyring;
use crate::crypto::inbound::decode_pq_decap_key;
use crate::crypto::key_commitment::key_commitment_holds;
use crate::crypto::one_time_prekeys::PrekeySeal;
use crate::crypto::ratchet::{
    b64_decode, ecdh_p256, hkdf_sha256, jwk_d_bytes, ml_kem768_decapsulate, serialize_bound_header_ad,
    serialize_header_ad, RATCHET_HEADER_VERSION_BOUND,
};
use crate::crypto::sealed_details::{
    parse_sealed_details, serialize_sealed_details, SealedMessageDetails, SEALED_DETAILS_FIELD,
};
use crate::crypto::vault::VaultContents;

pub const RECOVERY_LANE_VERSION: u64 = 1;
const LANE_LABEL: &str = "aster.ratchet.recovery.lane.v1";
const STORAGE_KEY_INFO_V1: &[u8] = b"aster-storage-encryption-key-v1";
const STORAGE_SALT_PREFIX_V1: &[u8] = b"aster-hkdf-salt-v1:";
const STORAGE_KEY_INFO_V2: &[u8] = b"aster-storage-encryption-key-v2";
const STORAGE_STRETCH_SALT_V2: &[u8] = b"aster-storage-stretch-salt-v2";
const STORAGE_EXPANSION_SALT_V2: &[u8] = b"aster-storage-expansion-salt-v2";
pub const STORAGE_STRETCH_ITERATIONS: u32 = 600_000;
const MASTER_KEY_VAULT_FORMAT: u32 = 2;
const STORAGE_KDF_VERSION_STRETCHED: u32 = 2;
const MAX_LEGACY_KEKS: usize = 64;
const MAX_STORAGE_KEYS: usize = 512;
const PREVIOUS_KEY_CONTEXTS: [&str; 12] = [
    "astermail-envelope-v1",
    "astermail-import-v1",
    "astermail-tags-v1",
    "astermail-labels-v1",
    "astermail-preferences-v1",
    "astermail-devmode-v1",
    "astermail-draft-v1",
    "astermail-draft-v2",
    "astermail-scheduled-v1",
    "astermail-onboarding-v1",
    "astermail-subscriptions-v1",
    "astermail-recovery-email-v1",
];
const PUBLIC_IDENTITY_MATERIALS: [&str; 3] = ["undefined", "null", ""];
const SYNC_KEY_SALT: &[u8] = b"Aster Mail_Ratchet_State_Encryption";
const SYNC_KEY_INFO: &[u8] = b"ratchet_state_key";
const ESCROW_KEY_SALT: &[u8] = b"Aster_Mail_Plaintext_Escrow";
const ESCROW_KEY_INFO: &[u8] = b"plaintext_escrow_key";
const ESCROW_AAD_V2_PREFIX: &[u8] = b"aster.escrow.v2\0";
const ESCROW_AAD_V3_PREFIX: &[u8] = b"aster.escrow.v3\0";
const BOUND_ESCROW_KEY_PREFIX: &str = "v3:";
const ESCROW_AAD_V4_PREFIX: &[u8] = b"aster.escrow.v4\0";
const IDENTITY_ESCROW_KEY_PREFIX: &str = "v4:";
const IDENTITY_ESCROW_KEY_SALT: &[u8] = b"aster.escrow.identity.v1";
const P256_SCALAR_LEN: usize = 32;
const MAX_BOUND_ESCROW_HEADER_BYTES: usize = 4096;
pub const MAX_ESCROW_PLAINTEXT_BYTES: usize = 100 * 1024;
const GCM_TAG_LEN: usize = 16;
const MAX_ALIAS_RECIPIENT_ATTEMPTS: usize = 8;
pub const SUBJECT_BUNDLE_MARKER: &str = "ASTER_BUNDLE_V2";
const SUBJECT_BUNDLE_DELIMITER: char = '\u{1}';
const MAX_SUBJECT_BUNDLE_DEPTH: usize = 8;

#[derive(Zeroize, Clone)]
pub struct LaneCandidate {
    pub identity_secret_d: Vec<u8>,
    pub identity_public: String,
    pub pq_decap_key: Option<Vec<u8>>,
    pub pq_identity_public: String,
    pub address_form: Option<String>,
}

#[derive(Clone, Default)]
pub struct RecoveryMaterial {
    pub storage_keys: Vec<Zeroizing<[u8; 32]>>,
    pub lane_candidates: Vec<LaneCandidate>,
    pub address_keys: AddressKeyring,
    pub prekey_seal: PrekeySeal,
    pub opening_records: crate::crypto::opening_records::OpeningRecords,
    pub lane_keys: std::sync::Arc<crate::crypto::lane_key::LaneKeyCache>,
    pub lane_replay: crate::crypto::lane_replay::VaultReplay,
}

impl Drop for RecoveryMaterial {
    fn drop(&mut self) {
        for candidate in self.lane_candidates.iter_mut() {
            candidate.zeroize();
        }
    }
}

impl RecoveryMaterial {
    pub fn from_vault(vault: &VaultContents, passphrase: &[u8]) -> Self {
        Self::from_vault_with_iterations(vault, passphrase, STORAGE_STRETCH_ITERATIONS)
    }

    pub fn from_vault_with_iterations(vault: &VaultContents, passphrase: &[u8], iterations: u32) -> Self {
        Self {
            storage_keys: derive_storage_base_keys(vault, passphrase, iterations),
            lane_candidates: build_lane_candidates(vault),
            address_keys: AddressKeyring::from_vault(vault),
            prekey_seal: PrekeySeal::from_vault(vault),
            opening_records: crate::crypto::opening_records::OpeningRecords::from_value(vault.bootstrap_replay.as_ref()),
            lane_keys: Default::default(),
            lane_replay: crate::crypto::lane_replay::VaultReplay::from_value(vault.lane_replay.as_ref()),
        }
    }

    pub fn sync_keys(&self) -> Vec<Zeroizing<[u8; 32]>> {
        derive_sub_keys(&self.storage_keys, SYNC_KEY_SALT, SYNC_KEY_INFO)
    }

    pub fn escrow_keys(&self) -> Vec<Zeroizing<[u8; 32]>> {
        derive_sub_keys(&self.storage_keys, ESCROW_KEY_SALT, ESCROW_KEY_INFO)
    }

    pub fn identity_escrow_keys(&self) -> Vec<Zeroizing<[u8; 32]>> {
        self.lane_candidates
            .iter()
            .filter_map(|candidate| identity_escrow_key(&candidate.identity_secret_d))
            .collect()
    }
}

pub fn is_public_storage_key(key: &[u8; 32]) -> bool {
    crate::crypto::mail_legacy_retirement::is_public_mail_key(key)
        || PUBLIC_IDENTITY_MATERIALS.iter().any(|material| {
            PREVIOUS_KEY_CONTEXTS.iter().any(|context| {
                let mut hasher = Sha256::new();
                hasher.update(material.as_bytes());
                hasher.update(context.as_bytes());
                let derived: [u8; 32] = hasher.finalize().into();
                derived == *key
            })
        })
}

fn derive_sub_keys(bases: &[Zeroizing<[u8; 32]>], salt: &[u8], info: &[u8]) -> Vec<Zeroizing<[u8; 32]>> {
    bases
        .iter()
        .filter(|base| !crate::crypto::ratchet_recovery::is_public_storage_key(base))
        .filter_map(|base| hkdf_sha256(base.as_slice(), salt, info, 32).ok())
        .filter_map(to_key)
        .collect()
}

fn identity_escrow_key(scalar: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    if scalar.is_empty() || scalar.len() > P256_SCALAR_LEN {
        return None;
    }
    let mut padded = Zeroizing::new([0u8; P256_SCALAR_LEN]);
    padded[P256_SCALAR_LEN - scalar.len()..].copy_from_slice(scalar);
    to_key(hkdf_sha256(padded.as_slice(), IDENTITY_ESCROW_KEY_SALT, ESCROW_KEY_INFO, 32).ok()?)
}

fn to_key(mut bytes: Vec<u8>) -> Option<Zeroizing<[u8; 32]>> {
    if bytes.len() != 32 {
        bytes.zeroize();
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Some(out)
}

pub fn derive_storage_key_v1(passphrase: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut salt_input = Zeroizing::new(STORAGE_SALT_PREFIX_V1.to_vec());
    salt_input.extend_from_slice(passphrase);
    let salt = Sha256::digest(salt_input.as_slice());
    to_key(hkdf_sha256(passphrase, &salt, STORAGE_KEY_INFO_V1, 32).ok()?)
}

pub fn derive_storage_key_v2(passphrase: &[u8], iterations: u32) -> Option<Zeroizing<[u8; 32]>> {
    let mut stretched = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase, STORAGE_STRETCH_SALT_V2, iterations, stretched.as_mut_slice());
    to_key(hkdf_sha256(stretched.as_slice(), STORAGE_EXPANSION_SALT_V2, STORAGE_KEY_INFO_V2, 32).ok()?)
}

fn push_unique(keys: &mut Vec<Zeroizing<[u8; 32]>>, key: Option<Zeroizing<[u8; 32]>>) {
    let Some(key) = key else {
        return;
    };
    if keys.len() >= MAX_STORAGE_KEYS {
        return;
    }
    if keys.iter().any(|existing| existing.as_slice() == key.as_slice()) {
        return;
    }
    keys.push(key);
}

pub fn derive_storage_base_keys(
    vault: &VaultContents,
    passphrase: &[u8],
    iterations: u32,
) -> Vec<Zeroizing<[u8; 32]>> {
    let mut keys: Vec<Zeroizing<[u8; 32]>> = Vec::new();
    let stretched = vault.kdf_version == Some(STORAGE_KDF_VERSION_STRETCHED);
    let password_derived = |stretch: bool| {
        if passphrase.is_empty() {
            None
        } else if stretch {
            derive_storage_key_v2(passphrase, iterations)
        } else {
            derive_storage_key_v1(passphrase)
        }
    };

    let data_kek = || {
        vault
            .data_kek
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|s| b64_decode(s).ok())
            .and_then(to_key)
    };
    let is_master = vault.vault_format.unwrap_or(1) >= MASTER_KEY_VAULT_FORMAT;

    if is_master {
        push_unique(&mut keys, data_kek());
    }
    push_unique(&mut keys, password_derived(stretched));
    if stretched {
        push_unique(&mut keys, password_derived(false));
    }
    if !is_master {
        push_unique(&mut keys, data_kek());
    }

    for entry in vault.legacy_keks.iter().flatten().take(MAX_LEGACY_KEKS) {
        push_unique(&mut keys, b64_decode(&entry.k).ok().and_then(to_key));
    }

    let previous = std::iter::once(&vault.identity_key)
        .filter(|k| !k.is_empty())
        .chain(vault.previous_keys.iter().flatten())
        .chain(vault.legacy_identity_keys.iter().flatten());
    for prev in previous {
        for context in PREVIOUS_KEY_CONTEXTS {
            let mut material = Zeroizing::new(Vec::with_capacity(prev.len() + context.len()));
            material.extend_from_slice(prev.as_bytes());
            material.extend_from_slice(context.as_bytes());
            push_unique(&mut keys, to_key(Sha256::digest(material.as_slice()).to_vec()));
        }
    }

    keys
}

fn push_lane_candidate(
    candidates: &mut Vec<LaneCandidate>,
    identity_jwk: Option<&str>,
    identity_public: Option<&str>,
    pq_expanded: Option<&str>,
    pq_seed: Option<&str>,
    pq_public: Option<&str>,
) {
    let (Some(jwk), Some(public)) = (identity_jwk, identity_public) else {
        return;
    };
    if jwk.is_empty() || public.is_empty() {
        return;
    }
    let Ok(identity_secret_d) = jwk_d_bytes(jwk) else {
        return;
    };
    candidates.push(LaneCandidate {
        identity_secret_d,
        identity_public: public.to_string(),
        pq_decap_key: decode_pq_decap_key(pq_expanded, pq_seed),
        pq_identity_public: pq_public.unwrap_or("").to_string(),
        address_form: None,
    });
}

pub fn build_lane_candidates(vault: &VaultContents) -> Vec<LaneCandidate> {
    let mut candidates = Vec::new();
    push_lane_candidate(
        &mut candidates,
        vault.ratchet_identity_key.as_deref(),
        vault.ratchet_identity_public.as_deref(),
        vault.ratchet_pq_identity_key.as_deref(),
        vault.ratchet_pq_identity_seed.as_deref(),
        vault.ratchet_pq_identity_public.as_deref(),
    );
    for previous in vault.ratchet_previous_keys.iter().flatten() {
        push_lane_candidate(
            &mut candidates,
            previous.ratchet_identity_key.as_deref(),
            previous.ratchet_identity_public.as_deref(),
            previous.ratchet_pq_identity_key.as_deref(),
            previous.ratchet_pq_identity_seed.as_deref(),
            previous.ratchet_pq_identity_public.as_deref(),
        );
    }
    candidates
}

pub fn conversation_id(email_a: &str, email_b: &str) -> String {
    let mut sorted = [email_a.to_lowercase(), email_b.to_lowercase()];
    sorted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    STANDARD.encode(Sha256::digest(format!("{}:{}", sorted[0], sorted[1]).as_bytes()))
}

pub(crate) fn lane_binding(
    conversation_id: &str,
    sender_identity_public: &str,
    recipient_identity_public: &str,
    recipient_pq_identity_public: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in [
        LANE_LABEL,
        conversation_id,
        sender_identity_public,
        recipient_identity_public,
        recipient_pq_identity_public,
    ] {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.finalize().into()
}

pub(crate) fn lane_key(secrets: &[&[u8]], binding: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::new());
    for secret in secrets {
        ikm.extend_from_slice(secret);
    }
    let salt = Sha256::digest(LANE_LABEL.as_bytes());
    to_key(hkdf_sha256(ikm.as_slice(), &salt, binding, 32).ok()?)
}

pub(crate) fn aes_gcm_open(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if nonce.len() != 12 {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .ok()
        .map(Zeroizing::new)
}

fn json_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

pub fn open_recovery_lane_with(
    lane: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidate: &LaneCandidate,
) -> Option<Zeroizing<String>> {
    if lane.get("v").and_then(|v| v.as_u64()) != Some(RECOVERY_LANE_VERSION) {
        return None;
    }
    let kem_ct = json_str(lane, "kem_ct").filter(|s| !s.is_empty());
    let binding = lane_binding(
        conversation_id,
        sender_identity_public,
        &candidate.identity_public,
        if kem_ct.is_some() { &candidate.pq_identity_public } else { "" },
    );
    let epk = b64_decode(json_str(lane, "epk")?).ok()?;
    let dh = Zeroizing::new(ecdh_p256(&candidate.identity_secret_d, &epk).ok()?);
    let pq = match kem_ct {
        Some(ct) => {
            let decap = candidate.pq_decap_key.as_ref()?;
            let ct = b64_decode(ct).ok()?;
            Some(Zeroizing::new(ml_kem768_decapsulate(&ct, decap).ok()?))
        }
        None => None,
    };
    let key = match &pq {
        Some(pq) => lane_key(&[dh.as_slice(), pq.as_slice()], &binding)?,
        None => lane_key(&[dh.as_slice()], &binding)?,
    };
    let nonce = b64_decode(json_str(lane, "nonce")?).ok()?;
    let ciphertext = b64_decode(json_str(lane, "ciphertext")?).ok()?;
    let plaintext = aes_gcm_open(key.as_slice(), &nonce, &ciphertext, &binding)?;
    String::from_utf8(plaintext.to_vec()).ok().map(Zeroizing::new)
}

fn named_recipient_first<'a>(
    lane: &'a Value,
    candidates: &'a [LaneCandidate],
) -> impl Iterator<Item = &'a LaneCandidate> {
    let rid = json_str(lane, "rid").unwrap_or("");
    candidates
        .iter()
        .filter(move |c| c.identity_public == rid)
        .chain(candidates.iter().filter(move |c| c.identity_public != rid))
}

pub fn open_recovery_lane_with_every(
    lane: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidates: &[LaneCandidate],
) -> Result<Option<Zeroizing<String>>, crate::crypto::ratchet::AmbiguousOpening> {
    crate::crypto::ratchet::single_opening(
        named_recipient_first(lane, candidates),
        |candidate| Ok(open_recovery_lane_with(lane, conversation_id, sender_identity_public, candidate)),
        |first, next| first.as_str() == next.as_str(),
    )
}

pub fn open_recovery_lane(
    lane: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidates: &[LaneCandidate],
) -> Option<Zeroizing<String>> {
    open_recovery_lane_with_every(lane, conversation_id, sender_identity_public, candidates)
        .ok()
        .flatten()
}

fn header_u32(header: &Value, key: &str) -> Option<u32> {
    match header.get(key) {
        None | Some(Value::Null) => Some(0),
        Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()),
    }
}

pub fn decrypt_with_message_key(recipient: &Value, message_key: &[u8]) -> Option<String> {
    let header = recipient.get("header")?;
    let version = match header.get("v") {
        None | Some(Value::Null) => 1,
        Some(v) => v.as_u64()?,
    };
    let handshake_version = match recipient.get("x3dh_v") {
        None | Some(Value::Null) => 1,
        Some(v) => v.as_u64()?,
    };
    if !(1..=u64::from(RATCHET_HEADER_VERSION_BOUND)).contains(&version)
        || !(1..=5).contains(&handshake_version)
        || (version < 2 && (handshake_version > 1 || super::mail_legacy_retirement::is_mail_legacy_retired()))
        || (handshake_version == 5 && version < u64::from(RATCHET_HEADER_VERSION_BOUND))
        || !key_commitment_holds(message_key, recipient.get("kc"))
    {
        return None;
    }
    let ciphertext = b64_decode(json_str(recipient, "ciphertext")?).ok()?;
    let nonce = b64_decode(json_str(recipient, "nonce")?).ok()?;
    let aad = if version >= u64::from(RATCHET_HEADER_VERSION_BOUND) {
        let dh_public = b64_decode(json_str(header, "dh_public")?).ok()?;
        let previous_chain_length = header_u32(header, "previous_chain_length")?;
        let message_number = header_u32(header, "message_number")?;
        let session_binding = b64_decode(json_str(header, "sb")?).ok().filter(|sb| !sb.is_empty())?;
        serialize_bound_header_ad(
            u8::try_from(version).ok()?,
            &session_binding,
            &dh_public,
            previous_chain_length,
            message_number,
        )
    } else if version >= 2 {
        let dh_public = b64_decode(json_str(header, "dh_public")?).ok()?;
        let previous_chain_length = header_u32(header, "previous_chain_length")?;
        let message_number = header_u32(header, "message_number")?;
        serialize_header_ad(u8::try_from(version).ok()?, &dh_public, previous_chain_length, message_number)
    } else {
        Vec::new()
    };
    let plaintext = aes_gcm_open(message_key, &nonce, &ciphertext, &aad)?;
    String::from_utf8(plaintext.to_vec()).ok()
}

pub fn decrypt_via_every_recovery_lane(
    recipient: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidates: &[LaneCandidate],
) -> Result<Option<String>, crate::crypto::ratchet::AmbiguousOpening> {
    let Some(lane) = recipient.get("recovery") else {
        return Ok(None);
    };
    let opened = crate::crypto::ratchet::single_opening(
        named_recipient_first(lane, candidates),
        |candidate| {
            let proven = crate::crypto::recovery_lane_bound::open_sender_proof(
                recipient,
                conversation_id,
                sender_identity_public,
                candidate,
            )?;
            let unproven = open_recovery_lane_with(lane, conversation_id, sender_identity_public, candidate);
            crate::crypto::ratchet::single_opening(
                [proven, unproven],
                Ok,
                |first, next| first.as_str() == next.as_str(),
            )
        },
        |first, next| first.as_str() == next.as_str(),
    )?;
    let message_key = opened
        .and_then(|encoded| b64_decode(encoded.as_str()).ok())
        .map(Zeroizing::new);
    Ok(message_key.and_then(|key| decrypt_with_message_key(recipient, &key)))
}

pub fn decrypt_via_recovery_lane(
    recipient: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidates: &[LaneCandidate],
) -> Option<String> {
    decrypt_via_every_recovery_lane(recipient, conversation_id, sender_identity_public, candidates)
        .ok()
        .flatten()
}

pub fn valid_escrow_message_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.contains(':') && !id.chars().any(char::is_control)
}

pub fn escrow_dedupe_key(message_id: &str, recipient: &Value) -> Option<String> {
    let header = recipient.get("header")?;
    let dh_public = json_str(header, "dh_public")?;
    if !valid_escrow_message_id(message_id)
        || dh_public.is_empty()
        || dh_public.len() > 256
        || !dh_public.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        return None;
    }
    let message_number = match header.get("message_number")? {
        Value::Number(n) => u32::try_from(n.as_u64()?).ok()?,
        Value::String(s) => {
            let n = s.parse::<u32>().ok()?;
            if n.to_string() != *s {
                return None;
            }
            n
        }
        _ => return None,
    };
    Some(format!("{}:{}:{}", message_id, dh_public, message_number))
}

pub fn escrow_aad_v2(dedupe_key: &str) -> Vec<u8> {
    let mut aad = ESCROW_AAD_V2_PREFIX.to_vec();
    aad.extend_from_slice(dedupe_key.as_bytes());
    aad
}

pub fn escrow_aad_v3(dedupe_key: &str) -> Vec<u8> {
    let mut aad = ESCROW_AAD_V3_PREFIX.to_vec();
    aad.extend_from_slice(dedupe_key.as_bytes());
    aad
}

pub fn bound_escrow_key(dedupe_key: &str) -> String {
    format!("{}{}", BOUND_ESCROW_KEY_PREFIX, dedupe_key)
}

pub fn identity_escrow_aad(dedupe_key: &str) -> Vec<u8> {
    let mut aad = ESCROW_AAD_V4_PREFIX.to_vec();
    aad.extend_from_slice(dedupe_key.as_bytes());
    aad
}

pub fn identity_escrow_row_id(dedupe_key: &str) -> String {
    format!("{}{}", IDENTITY_ESCROW_KEY_PREFIX, dedupe_key)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundEscrow {
    pub sender: String,
    pub conversation_id: String,
    pub plaintext: String,
    pub unconfirmed_sender: bool,
    pub flagged: bool,
    pub account_bound: bool,
}

fn bound_address(address: &str) -> String {
    address.trim().to_lowercase()
}

impl BoundEscrow {
    pub fn matches(&self, sender: &str, conversation_ids: &[String]) -> bool {
        !sender.trim().is_empty()
            && !self.conversation_id.trim().is_empty()
            && bound_address(&self.sender) == bound_address(sender)
            && conversation_ids.contains(&self.conversation_id)
    }

    pub fn unconfirmed(&self) -> bool {
        self.unconfirmed_sender || self.flagged
    }

    pub fn exempts_floor(&self) -> bool {
        self.account_bound && !self.unconfirmed()
    }
}

fn decode_bound_escrow(bytes: &[u8]) -> Option<BoundEscrow> {
    let text = std::str::from_utf8(bytes).ok()?;
    let (header, plaintext) = text.split_once('\n')?;
    let header: Value = serde_json::from_str(header).ok()?;
    Some(BoundEscrow {
        sender: json_str(&header, "s")?.to_string(),
        conversation_id: json_str(&header, "c")?.to_string(),
        plaintext: plaintext.to_string(),
        unconfirmed_sender: header.get("u").and_then(Value::as_i64) == Some(1),
        flagged: header.get("m").and_then(Value::as_i64) == Some(1),
        account_bound: header.get("b").and_then(Value::as_i64) == Some(1),
    })
}

pub fn open_bound_escrow_entry(
    escrow_keys: &[Zeroizing<[u8; 32]>],
    dedupe_key: &str,
    encrypted_plaintext_b64: &str,
    nonce_b64: &str,
) -> Option<BoundEscrow> {
    open_escrow_payload(escrow_keys, &escrow_aad_v3(dedupe_key), encrypted_plaintext_b64, nonce_b64)
}

pub fn open_identity_escrow_entry(
    identity_keys: &[Zeroizing<[u8; 32]>],
    dedupe_key: &str,
    encrypted_plaintext_b64: &str,
    nonce_b64: &str,
) -> Option<BoundEscrow> {
    open_escrow_payload(identity_keys, &identity_escrow_aad(dedupe_key), encrypted_plaintext_b64, nonce_b64)
}

fn open_escrow_payload(
    keys: &[Zeroizing<[u8; 32]>],
    aad: &[u8],
    encrypted_plaintext_b64: &str,
    nonce_b64: &str,
) -> Option<BoundEscrow> {
    let ciphertext = b64_decode(encrypted_plaintext_b64).ok()?;
    let nonce = b64_decode(nonce_b64).ok()?;
    if ciphertext.len() > MAX_ESCROW_PLAINTEXT_BYTES + MAX_BOUND_ESCROW_HEADER_BYTES + GCM_TAG_LEN {
        return None;
    }
    keys.iter()
        .find_map(|key| aes_gcm_open(key.as_slice(), &nonce, &ciphertext, aad))
        .and_then(|plaintext| decode_bound_escrow(&plaintext))
}

pub fn decrypt_escrow_entry(
    escrow_keys: &[Zeroizing<[u8; 32]>],
    dedupe_key: &str,
    encrypted_plaintext_b64: &str,
    nonce_b64: &str,
) -> Option<String> {
    let ciphertext = b64_decode(encrypted_plaintext_b64).ok()?;
    let nonce = b64_decode(nonce_b64).ok()?;
    if ciphertext.len() > MAX_ESCROW_PLAINTEXT_BYTES + GCM_TAG_LEN {
        return None;
    }
    let bound_aad = escrow_aad_v2(dedupe_key);
    for key in escrow_keys {
        if let Some(plaintext) = aes_gcm_open(key.as_slice(), &nonce, &ciphertext, &bound_aad) {
            return String::from_utf8(plaintext.to_vec()).ok();
        }
    }
    None
}

pub fn normalize_address_ignoring_dots(address: &str) -> String {
    let lowered = address.trim().to_lowercase();
    match lowered.rfind('@') {
        None => lowered.replace('.', ""),
        Some(at) => format!("{}{}", lowered[..at].replace('.', ""), &lowered[at..]),
    }
}

fn same_address_ignoring_dots(left: &str, right: &str) -> bool {
    left.rsplit_once('@').is_some_and(|(_, domain)| {
        ["astermail.org", "aster.cx", "aster.me"]
            .iter()
            .any(|shared| domain.eq_ignore_ascii_case(shared))
    })
        && !right.is_empty()
        && normalize_address_ignoring_dots(left) == normalize_address_ignoring_dots(right)
}

fn resolve_recipient<'a>(
    address: &str,
    recipients: &'a serde_json::Map<String, Value>,
) -> Option<(String, &'a Value)> {
    let lower = address.to_lowercase();
    if let Some(v) = recipients.get(&lower) {
        return Some((lower, v));
    }
    if let Some((k, v)) = recipients.iter().find(|(k, _)| k.to_lowercase() == lower) {
        return Some((k.clone(), v));
    }
    recipients
        .iter()
        .find(|(k, _)| same_address_ignoring_dots(k, address))
        .map(|(k, v)| (k.clone(), v))
}

pub struct RecipientAttempt<'a> {
    pub address: String,
    pub data: &'a Value,
}

pub fn recipient_attempts<'a>(ratchet: &'a Value, our_email: &str, aliases: &[&str]) -> Vec<RecipientAttempt<'a>> {
    let Some(recipients) = ratchet.get("recipients").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    if let Some((address, data)) = resolve_recipient(our_email, recipients) {
        return vec![RecipientAttempt { address, data }];
    }
    let mut attempts: Vec<RecipientAttempt<'a>> = Vec::new();
    for alias in aliases {
        if let Some((address, data)) = resolve_recipient(alias, recipients) {
            if !attempts.iter().any(|a| a.address == address) {
                attempts.push(RecipientAttempt { address, data });
                if attempts.len() == MAX_ALIAS_RECIPIENT_ATTEMPTS {
                    break;
                }
            }
        }
    }
    attempts
}

pub fn remaining_recipient_attempts<'a>(
    ratchet: &'a Value,
    primary: &str,
    aliases: &[&str],
    keys: &AddressKeyring,
    tried: &[RecipientAttempt<'_>],
    sender_email: &str,
) -> Vec<RecipientAttempt<'a>> {
    let Some(recipients) = ratchet.get("recipients").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    if recipients.len() == tried.len() {
        return Vec::new();
    }
    use crate::crypto::own_address::canonical_own_form;
    let known: std::collections::HashSet<String> = std::iter::once(primary)
        .chain(aliases.iter().copied())
        .map(canonical_own_form)
        .collect();
    let sender_lower = sender_email.to_lowercase();
    recipients
        .iter()
        .filter(|(k, _)| k.to_lowercase() != sender_lower && !tried.iter().any(|a| a.address == **k))
        .filter(|(address, _)| {
            let form = canonical_own_form(address);
            known.contains(&form) || keys.holds_address_form(&form)
        })
        .take(MAX_ALIAS_RECIPIENT_ATTEMPTS)
        .map(|(k, data)| RecipientAttempt {
            address: k.clone(),
            data,
        })
        .collect()
}

fn is_bundle_framing(c: char) -> bool {
    c.is_whitespace()
        || ('\u{0}'..='\u{1f}').contains(&c)
        || c == '\u{7f}'
        || c == '\u{feff}'
        || ('\u{200b}'..='\u{200f}').contains(&c)
}

fn bundle_attachment_manifest(payload: &str) -> Option<Vec<Value>> {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(payload) else {
        return Some(vec![Value::Null]);
    };
    if map.get("attachment_count").and_then(Value::as_f64) == Some(0.0) {
        return Some(Vec::new());
    }
    match map.get(crate::crypto::attachment::ATTACHMENT_MANIFEST_FIELD) {
        Some(Value::Array(entries)) => Some(entries.clone()),
        Some(_) => Some(vec![Value::Null]),
        None if map.contains_key("attachment_count") => Some(vec![Value::Null]),
        None => None,
    }
}

fn bundle_payload(text: &str) -> Option<&str> {
    let marker_index = text.find(SUBJECT_BUNDLE_MARKER)?;
    let prefix = &text[..marker_index];
    let framing = prefix.strip_suffix(SUBJECT_BUNDLE_DELIMITER).unwrap_or(prefix);
    if !framing.chars().all(is_bundle_framing) {
        return None;
    }
    let payload = &text[marker_index + SUBJECT_BUNDLE_MARKER.len()..];
    Some(payload.strip_prefix(SUBJECT_BUNDLE_DELIMITER).unwrap_or(payload))
}

pub fn wrap_subject_bundle(subject: &str, body: &str, attachment_manifest: &[Value]) -> String {
    wrap_subject_bundle_with_details(subject, body, Some(attachment_manifest), None)
}

pub fn wrap_subject_bundle_with_details(
    subject: &str,
    body: &str,
    attachment_manifest: Option<&[Value]>,
    details: Option<&SealedMessageDetails>,
) -> String {
    let mut fields = format!(
        "\"s\":{},\"b\":{}",
        Value::String(subject.to_string()),
        Value::String(body.to_string()),
    );
    if let Some(attachment_manifest) = attachment_manifest {
        fields.push_str(&format!(
            ",\"{}\":{}",
            crate::crypto::attachment::ATTACHMENT_MANIFEST_FIELD,
            Value::Array(attachment_manifest.to_vec()),
        ));
    }
    if let Some(details) = details {
        fields.push_str(&format!(
            ",\"{}\":{}",
            SEALED_DETAILS_FIELD,
            serialize_sealed_details(details),
        ));
    }
    format!(
        "{delimiter}{marker}{delimiter}{{{fields}}}",
        delimiter = SUBJECT_BUNDLE_DELIMITER,
        marker = SUBJECT_BUNDLE_MARKER,
    )
}

fn bundle_details(payload: &str) -> Option<SealedMessageDetails> {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(payload) else {
        return None;
    };
    parse_sealed_details(map.get(SEALED_DETAILS_FIELD))
}

fn unwrap_subject_bundle_layer(text: &str) -> Option<(Option<String>, String)> {
    let marker_index = text.find(SUBJECT_BUNDLE_MARKER)?;
    let prefix = &text[..marker_index];
    let framing = prefix.strip_suffix(SUBJECT_BUNDLE_DELIMITER).unwrap_or(prefix);
    if !framing.chars().all(is_bundle_framing) {
        return None;
    }
    let mut payload = &text[marker_index + SUBJECT_BUNDLE_MARKER.len()..];
    if let Some(rest) = payload.strip_prefix(SUBJECT_BUNDLE_DELIMITER) {
        payload = rest;
    }
    #[derive(serde::Deserialize)]
    struct Bundle {
        s: Option<String>,
        b: String,
    }
    let bundle: Bundle = serde_json::from_str(payload).ok()?;
    Some((bundle.s, bundle.b))
}

pub struct SubjectBundle {
    pub subject: Option<String>,
    pub body: String,
    pub sender_unverified: bool,
    pub sender_held: bool,
    pub sender_recheck_due: bool,
    pub attachment_manifest: Option<Vec<Value>>,
    pub details: Option<SealedMessageDetails>,
}

pub fn extract_subject_bundle(decrypted: &str) -> SubjectBundle {
    let attachment_manifest = bundle_payload(decrypted).and_then(bundle_attachment_manifest);
    let details = bundle_payload(decrypted).and_then(bundle_details);
    let mut subject: Option<String> = None;
    let mut body = decrypted.to_string();
    let mut unwrapped = false;
    for _ in 0..MAX_SUBJECT_BUNDLE_DEPTH {
        let Some((layer_subject, layer_body)) = unwrap_subject_bundle_layer(&body) else {
            break;
        };
        if subject.as_deref().is_none_or(str::is_empty) {
            subject = layer_subject;
        }
        body = layer_body;
        unwrapped = true;
    }
    if !unwrapped {
        return SubjectBundle {
            subject: None,
            body,
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: bundle_payload(decrypted).map(|_| vec![Value::Null]),
            details: None,
        };
    }
    SubjectBundle {
        subject: Some(subject.unwrap_or_default()),
        body,
        sender_unverified: false,
        sender_held: false,
        sender_recheck_due: false,
        attachment_manifest,
        details,
    }
}

#[cfg(test)]
pub(crate) fn seal_lane_recipient_for_tests(
    lane_identity_public: &str,
    conversation: &str,
    sender_identity: &str,
    plaintext: &str,
) -> Value {
    use p256::elliptic_curve::sec1::ToSec1Point;

    let message_key = [5u8; 32];
    let message_nonce = [3u8; 12];
    let sb = [9u8; 32];
    let dh_public = [4u8; 65];
    let aad = serialize_bound_header_ad(RATCHET_HEADER_VERSION_BOUND, &sb, &dh_public, 2, 5);
    let commitment = crate::crypto::key_commitment::derive_key_commitment(&message_key).unwrap();
    let ciphertext = Aes256Gcm::new_from_slice(&message_key)
        .unwrap()
        .encrypt(Nonce::from_slice(&message_nonce), Payload { msg: plaintext.as_bytes(), aad: &aad })
        .unwrap();
    let ephemeral = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
    let epk = ephemeral.public_key().to_sec1_point(false).as_bytes().to_vec();
    let recipient_public = STANDARD.decode(lane_identity_public).unwrap();
    let dh = ecdh_p256(&ephemeral.to_bytes(), &recipient_public).unwrap();
    let binding = lane_binding(conversation, sender_identity, lane_identity_public, "");
    let key = lane_key(&[dh.as_slice()], &binding).unwrap();
    let lane_nonce = [7u8; 12];
    let lane_ciphertext = Aes256Gcm::new_from_slice(key.as_slice())
        .unwrap()
        .encrypt(
            Nonce::from_slice(&lane_nonce),
            Payload { msg: STANDARD.encode(message_key).as_bytes(), aad: &binding },
        )
        .unwrap();
    serde_json::json!({
        "header": {"v": RATCHET_HEADER_VERSION_BOUND, "sb": STANDARD.encode(sb), "dh_public": STANDARD.encode(dh_public), "previous_chain_length": 2, "message_number": 5},
        "kc": STANDARD.encode(commitment.as_slice()),
        "ciphertext": STANDARD.encode(ciphertext),
        "nonce": STANDARD.encode(message_nonce),
        "recovery": {
            "v": 1,
            "epk": STANDARD.encode(epk),
            "ciphertext": STANDARD.encode(lane_ciphertext),
            "nonce": STANDARD.encode(lane_nonce),
            "rid": lane_identity_public,
        },
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn identity_copy_vector_opens_with_either_scalar_form() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("testdata/identity_copy_vector.json")).unwrap();
        let text = |name: &str| vector[name].as_str().unwrap().to_string();
        let dedupe_key = text("dedupe_key");
        assert_eq!(super::identity_escrow_row_id(&dedupe_key), text("row_id"));
        for form in ["jwk_d", "jwk_d_without_leading_zero"] {
            let jwk = serde_json::json!({ "d": text(form) }).to_string();
            let key = super::identity_escrow_key(&super::jwk_d_bytes(&jwk).unwrap()).unwrap();
            let opened = super::aes_gcm_open(
                key.as_slice(),
                &super::b64_decode(&text("nonce")).unwrap(),
                &super::b64_decode(&text("ciphertext")).unwrap(),
                &super::identity_escrow_aad(&dedupe_key),
            )
            .expect(form);
            assert_eq!(opened.as_slice(), text("payload").as_bytes(), "{form}");
        }
    }

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use super::*;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use serde_json::json;

    const LANE_VECTORS: &str = include_str!("testdata/recovery_lane_vectors.json");
    const STORAGE_VECTORS: &str = include_str!("testdata/storage_key_vectors.json");

    fn b64(bytes: &[u8]) -> String {
        STANDARD.encode(bytes)
    }

    fn vault_from(value: Value) -> VaultContents {
        let mut base = json!({ "identity_key": "unused" });
        if let (Value::Object(target), Value::Object(extra)) = (&mut base, value) {
            target.extend(extra);
        }
        serde_json::from_value(base).expect("vault parses")
    }

    fn vector_candidate(entry: &Value) -> LaneCandidate {
        let pq_secret = entry["recipient_pq_identity_secret"].as_str().filter(|s| !s.is_empty());
        let pq_seed = entry["recipient_pq_identity_seed"].as_str().filter(|s| !s.is_empty());
        LaneCandidate {
            identity_secret_d: jwk_d_bytes(entry["recipient_identity_jwk"].as_str().unwrap()).unwrap(),
            identity_public: entry["recipient_identity_public"].as_str().unwrap().to_string(),
            pq_decap_key: decode_pq_decap_key(pq_secret, pq_seed),
            pq_identity_public: entry["recipient_pq_identity_public"].as_str().unwrap_or("").to_string(),
            address_form: None,
        }
    }

    fn seal_gcm(key: &[u8], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad })
            .unwrap()
    }

    struct TestIdentity {
        secret: p256::SecretKey,
        public_b64: String,
    }

    fn identity() -> TestIdentity {
        let secret = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let public_b64 = b64(secret.public_key().to_sec1_point(false).as_bytes());
        TestIdentity { secret, public_b64 }
    }

    fn classical_candidate(id: &TestIdentity) -> LaneCandidate {
        LaneCandidate {
            identity_secret_d: id.secret.to_bytes().to_vec(),
            identity_public: id.public_b64.clone(),
            pq_decap_key: None,
            pq_identity_public: String::new(),
            address_form: None,
        }
    }

    fn seal_classical_lane(recipient: &TestIdentity, conversation: &str, sender: &str, plaintext: &str) -> Value {
        let ephemeral = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let epk = ephemeral.public_key().to_sec1_point(false).as_bytes().to_vec();
        let recipient_public = STANDARD.decode(&recipient.public_b64).unwrap();
        let dh = ecdh_p256(&ephemeral.to_bytes(), &recipient_public).unwrap();
        let binding = lane_binding(conversation, sender, &recipient.public_b64, "");
        let key = lane_key(&[dh.as_slice()], &binding).unwrap();
        let nonce = [7u8; 12];
        json!({
            "v": 1,
            "epk": b64(&epk),
            "ciphertext": b64(&seal_gcm(key.as_slice(), &nonce, plaintext.as_bytes(), &binding)),
            "nonce": b64(&nonce),
            "rid": recipient.public_b64,
        })
    }

    fn sealed_recipient(message_key: &[u8; 32], version: Option<u64>, plaintext: &str) -> Value {
        let dh_public = vec![4u8; 65];
        let nonce = [3u8; 12];
        let session_binding = [6u8; 32];
        let aad = match version {
            Some(v) if v >= 3 => serialize_bound_header_ad(v as u8, &session_binding, &dh_public, 2, 5),
            Some(v) if v >= 2 => serialize_header_ad(v as u8, &dh_public, 2, 5),
            _ => Vec::new(),
        };
        let mut header = json!({ "dh_public": b64(&dh_public), "previous_chain_length": 2, "message_number": 5 });
        if let Some(v) = version {
            header["v"] = json!(v);
        }
        if version.is_some_and(|v| v >= 3) {
            header["sb"] = json!(b64(&session_binding));
        }
        json!({
            "header": header,
            "ciphertext": b64(&seal_gcm(message_key, &nonce, plaintext.as_bytes(), &aad)),
            "nonce": b64(&nonce),
        })
    }

    fn lane_cases() -> Vec<Value> {
        let vectors: Value = serde_json::from_str(LANE_VECTORS).unwrap();
        vectors["cases"].as_array().cloned().unwrap_or_default()
    }

    #[test]
    fn a_rotated_out_ratchet_key_still_opens_the_shared_hybrid_vector() {
        let vectors: Value = serde_json::from_str(LANE_VECTORS).unwrap();
        let case = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "hybrid_post_quantum")
            .unwrap();
        let newer = identity();
        let vault = vault_from(json!({
            "ratchet_identity_key": json!({ "kty": "EC", "crv": "P-256", "d": URL_SAFE_NO_PAD.encode(newer.secret.to_bytes()) }).to_string(),
            "ratchet_identity_public": newer.public_b64,
            "ratchet_previous_keys": [{
                "ratchet_identity_key": case["recipient_identity_jwk"],
                "ratchet_identity_public": case["recipient_identity_public"],
                "ratchet_pq_identity_key": case["recipient_pq_identity_secret"],
                "ratchet_pq_identity_public": case["recipient_pq_identity_public"],
            }],
        }));
        let candidates = build_lane_candidates(&vault);

        let opened = open_recovery_lane(
            &case["lane"],
            case["conversation_id"].as_str().unwrap(),
            case["sender_identity_public"].as_str().unwrap(),
            &candidates,
        );

        assert_eq!(candidates.len(), 2);
        assert_eq!(opened.expect("opens").as_str(), case["plaintext"].as_str().unwrap());
    }

    #[test]
    fn opens_shared_web_lane_vectors() {
        let cases = lane_cases();
        assert!(cases.len() >= 2);
        for entry in &cases {
            let candidate = vector_candidate(entry);
            let opened = open_recovery_lane_with(
                &entry["lane"],
                entry["conversation_id"].as_str().unwrap(),
                entry["sender_identity_public"].as_str().unwrap(),
                &candidate,
            );
            assert_eq!(
                opened.as_ref().map(|s| s.as_str()),
                entry["plaintext"].as_str(),
                "{}",
                entry["name"]
            );
        }
    }

    #[test]
    fn shared_vectors_reject_tampering() {
        for entry in &lane_cases() {
            let candidate = vector_candidate(entry);
            let conversation = entry["conversation_id"].as_str().unwrap();
            let sender = entry["sender_identity_public"].as_str().unwrap();
            let lane = &entry["lane"];
            assert!(open_recovery_lane_with(lane, "conversation-vector-tampered", sender, &candidate).is_none());
            assert!(open_recovery_lane_with(lane, conversation, "someone-else", &candidate).is_none());
            let mut wrong_version = lane.clone();
            wrong_version["v"] = json!(2);
            assert!(open_recovery_lane_with(&wrong_version, conversation, sender, &candidate).is_none());
            let mut wrong_public = candidate.clone();
            wrong_public.identity_public = "spoofed".to_string();
            assert!(open_recovery_lane_with(lane, conversation, sender, &wrong_public).is_none());
            let mut flipped = lane.clone();
            let mut ct = STANDARD.decode(lane["ciphertext"].as_str().unwrap()).unwrap();
            ct[0] ^= 1;
            flipped["ciphertext"] = json!(b64(&ct));
            assert!(open_recovery_lane_with(&flipped, conversation, sender, &candidate).is_none());
        }
    }

    #[test]
    fn hybrid_vector_cannot_be_downgraded_to_classical() {
        let cases = lane_cases();
        let entry = cases
            .iter()
            .find(|c| c["lane"].get("kem_ct").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()))
            .expect("hybrid vector present");
        let conversation = entry["conversation_id"].as_str().unwrap();
        let sender = entry["sender_identity_public"].as_str().unwrap();
        let candidate = vector_candidate(entry);
        assert!(candidate.pq_decap_key.is_some());
        let mut stripped = entry["lane"].clone();
        stripped.as_object_mut().unwrap().remove("kem_ct");
        assert!(open_recovery_lane_with(&stripped, conversation, sender, &candidate).is_none());
        let mut no_pq = candidate.clone();
        no_pq.pq_decap_key = None;
        assert!(open_recovery_lane_with(&entry["lane"], conversation, sender, &no_pq).is_none());
        let mut other_pq_public = candidate.clone();
        other_pq_public.pq_identity_public = "different".to_string();
        assert!(open_recovery_lane_with(&entry["lane"], conversation, sender, &other_pq_public).is_none());
    }

    #[test]
    fn lane_tries_every_candidate_and_prefers_rid() {
        let current = identity();
        let previous = identity();
        let lane = seal_classical_lane(&previous, "conv", "sender-pub", "bWVzc2FnZS1rZXk=");
        let candidates = vec![classical_candidate(&current), classical_candidate(&previous)];
        let opened = open_recovery_lane(&lane, "conv", "sender-pub", &candidates).unwrap();
        assert_eq!(opened.as_str(), "bWVzc2FnZS1rZXk=");
        let mut no_rid = lane.clone();
        no_rid.as_object_mut().unwrap().remove("rid");
        assert!(open_recovery_lane(&no_rid, "conv", "sender-pub", &candidates).is_some());
        assert!(open_recovery_lane(&lane, "conv", "sender-pub", &candidates[..1]).is_none());
        assert!(open_recovery_lane(&lane, "conv", "sender-pub", &[]).is_none());
        let mut bad_epk = lane.clone();
        bad_epk["epk"] = json!("not base64 at all");
        assert!(open_recovery_lane(&bad_epk, "conv", "sender-pub", &candidates).is_none());
        let mut short_nonce = lane.clone();
        short_nonce["nonce"] = json!(b64(&[1u8; 8]));
        assert!(open_recovery_lane(&short_nonce, "conv", "sender-pub", &candidates).is_none());
    }

    #[test]
    fn message_key_decrypt_binds_header_for_v2() {
        let key = [9u8; 32];
        let v2 = sealed_recipient(&key, Some(2), "hello v2");
        assert_eq!(decrypt_with_message_key(&v2, &key).as_deref(), Some("hello v2"));
        let v1 = sealed_recipient(&key, None, "hello v1");
        assert_eq!(decrypt_with_message_key(&v1, &key).as_deref(), Some("hello v1"));

        let mut stripped = v2.clone();
        stripped["header"].as_object_mut().unwrap().remove("v");
        assert!(decrypt_with_message_key(&stripped, &key).is_none());
        let mut renumbered = v2.clone();
        renumbered["header"]["message_number"] = json!(6);
        assert!(decrypt_with_message_key(&renumbered, &key).is_none());
        let mut oversized = v2.clone();
        oversized["header"]["v"] = json!(258);
        assert!(decrypt_with_message_key(&oversized, &key).is_none());
        let mut negative = v2.clone();
        negative["header"]["message_number"] = json!(-1);
        assert!(decrypt_with_message_key(&negative, &key).is_none());
        let mut upgraded = v1.clone();
        upgraded["header"]["v"] = json!(2);
        assert!(decrypt_with_message_key(&upgraded, &key).is_none());
        assert!(decrypt_with_message_key(&v2, &[8u8; 32]).is_none());
    }

    #[test]
    fn message_key_decrypt_checks_the_key_commitment() {
        let key = [9u8; 32];
        let sealed = sealed_recipient(&key, Some(3), "committed");
        let commitment = crate::crypto::key_commitment::derive_key_commitment(&key).unwrap();

        let mut committed = sealed.clone();
        committed["kc"] = json!(b64(commitment.as_slice()));
        assert_eq!(decrypt_with_message_key(&committed, &key).as_deref(), Some("committed"));
        let mut wrong = sealed.clone();
        wrong["kc"] = json!(b64(&[3u8; 32]));
        assert!(decrypt_with_message_key(&wrong, &key).is_none());
        let mut malformed = sealed.clone();
        malformed["kc"] = json!(7);
        assert!(decrypt_with_message_key(&malformed, &key).is_none());
        let mut null = sealed.clone();
        null["kc"] = Value::Null;
        assert_eq!(decrypt_with_message_key(&null, &key).as_deref(), Some("committed"));
        assert_eq!(decrypt_with_message_key(&sealed, &key).as_deref(), Some("committed"));
    }

    #[test]
    fn message_key_decrypt_opens_version_five_messages_without_a_commitment() {
        let key = [9u8; 32];
        let mut sealed = sealed_recipient(&key, Some(3), "from a phone");
        sealed["x3dh_v"] = json!(5);
        assert_eq!(decrypt_with_message_key(&sealed, &key).as_deref(), Some("from a phone"));
        sealed["kc"] = json!(b64(&[3u8; 32]));
        assert!(decrypt_with_message_key(&sealed, &key).is_none());
    }

    #[test]
    fn message_key_decrypt_binds_the_session_for_v3() {
        let key = [9u8; 32];
        let mut v3 = sealed_recipient(&key, Some(3), "hello v3");
        let commitment = crate::crypto::key_commitment::derive_key_commitment(&key).unwrap();
        v3["kc"] = json!(b64(commitment.as_slice()));
        assert_eq!(decrypt_with_message_key(&v3, &key).as_deref(), Some("hello v3"));

        let mut unbound = v3.clone();
        unbound["header"].as_object_mut().unwrap().remove("sb");
        assert!(decrypt_with_message_key(&unbound, &key).is_none());
        let mut rebound = v3.clone();
        rebound["header"]["sb"] = json!(b64(&[7u8; 32]));
        assert!(decrypt_with_message_key(&rebound, &key).is_none());
        let mut empty = v3.clone();
        empty["header"]["sb"] = json!("");
        assert!(decrypt_with_message_key(&empty, &key).is_none());
        let mut downgraded = v3.clone();
        downgraded["header"]["v"] = json!(2);
        assert!(decrypt_with_message_key(&downgraded, &key).is_none());
    }

    #[test]
    fn recovery_lane_end_to_end_opens_message() {
        let recipient = identity();
        let message_key = [5u8; 32];
        let conversation = conversation_id("hello@astermail.org", "alice@astermail.org");
        let mut data = sealed_recipient(&message_key, Some(2), "lane body");
        data["recovery"] = seal_classical_lane(&recipient, &conversation, "alice-identity", &b64(&message_key));
        let candidates = vec![classical_candidate(&recipient)];
        assert_eq!(
            decrypt_via_recovery_lane(&data, &conversation, "alice-identity", &candidates).as_deref(),
            Some("lane body")
        );
        let other = conversation_id("hello@astermail.org", "mallory@astermail.org");
        assert!(decrypt_via_recovery_lane(&data, &other, "alice-identity", &candidates).is_none());
        assert!(decrypt_via_recovery_lane(&data, &conversation, "mallory-identity", &candidates).is_none());
        data.as_object_mut().unwrap().remove("recovery");
        assert!(decrypt_via_recovery_lane(&data, &conversation, "alice-identity", &candidates).is_none());
    }

    #[test]
    fn recovery_lane_opens_with_a_repeated_candidate() {
        let recipient = identity();
        let other = identity();
        let message_key = [6u8; 32];
        let conversation = conversation_id("hello@astermail.org", "alice@astermail.org");
        let mut data = sealed_recipient(&message_key, Some(2), "lane body");
        data["recovery"] = seal_classical_lane(&recipient, &conversation, "alice-identity", &b64(&message_key));
        let candidates = vec![
            classical_candidate(&recipient),
            classical_candidate(&other),
            classical_candidate(&recipient),
        ];
        assert_eq!(
            decrypt_via_every_recovery_lane(&data, &conversation, "alice-identity", &candidates),
            Ok(Some("lane body".to_string()))
        );
        assert_eq!(
            decrypt_via_every_recovery_lane(&data, &conversation, "alice-identity", &candidates[1..2]),
            Ok(None)
        );
    }

    #[test]
    fn storage_keys_match_webcrypto_vectors() {
        let v: Value = serde_json::from_str(STORAGE_VECTORS).unwrap();
        let pass = v["passphrase"].as_str().unwrap().as_bytes();
        let iterations = v["v2_iterations"].as_u64().unwrap() as u32;
        let v1 = derive_storage_key_v1(pass).unwrap();
        let v2 = derive_storage_key_v2(pass, iterations).unwrap();
        assert_eq!(b64(v1.as_slice()), v["storage_v1"].as_str().unwrap());
        assert_eq!(b64(v2.as_slice()), v["storage_v2"].as_str().unwrap());
        let sync = derive_sub_keys(std::slice::from_ref(&v1), SYNC_KEY_SALT, SYNC_KEY_INFO);
        assert_eq!(b64(sync[0].as_slice()), v["sync_from_v1"].as_str().unwrap());
        let escrow = derive_sub_keys(std::slice::from_ref(&v2), ESCROW_KEY_SALT, ESCROW_KEY_INFO);
        assert_eq!(b64(escrow[0].as_slice()), v["escrow_from_v2"].as_str().unwrap());
        let expected_conversation = v["conversation_id_hello_alice"].as_str().unwrap();
        assert_eq!(conversation_id("Hello@AsterMail.org", "alice@astermail.org"), expected_conversation);
        assert_eq!(conversation_id("alice@astermail.org", "hello@astermail.org"), expected_conversation);
    }

    #[test]
    fn sync_and_escrow_keys_never_derive_from_a_public_storage_key() {
        let public: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(b"undefinedastermail-envelope-v1").into());
        let private = Zeroizing::new([5u8; 32]);
        let bases = [public.clone(), private.clone()];
        for (salt, info) in [(SYNC_KEY_SALT, SYNC_KEY_INFO), (ESCROW_KEY_SALT, ESCROW_KEY_INFO)] {
            let derived = derive_sub_keys(&bases, salt, info);
            let only_private = derive_sub_keys(std::slice::from_ref(&private), salt, info);
            assert_eq!(derived.len(), 1, "a public storage key produced a sync or escrow key");
            assert_eq!(*derived[0], *only_private[0]);
        }
        let vault = vault_from(json!({
            "identity_key": "undefined",
            "previous_keys": ["null", ""],
            "kdf_version": 2,
            "data_kek": b64(public.as_slice())
        }));
        let material = RecoveryMaterial::from_vault_with_iterations(&vault, b"", 1);
        assert!(!material.storage_keys.is_empty());
        assert!(material.storage_keys.iter().all(|key| is_public_storage_key(key)));
        assert!(material.escrow_keys().is_empty(), "public identity material produced an escrow key");
        assert!(material.sync_keys().is_empty(), "public identity material produced a sync key");
        assert!(!is_public_storage_key(&private));
    }

    #[test]
    fn recovery_copies_keep_their_format_across_storage_key_changes() {
        let keys = [Zeroizing::new([11u8; 32]), Zeroizing::new([12u8; 32])];
        let id = "message-one:BAaa==:3";
        let older_iv: [u8; 12] = rand::random();
        let plain_iv: [u8; 12] = rand::random();
        let current_iv: [u8; 12] = rand::random();
        let old = b64(&seal_gcm(&keys[1][..], &older_iv, b"older body", &escrow_aad_v2(id)));
        let plain = b64(&seal_gcm(&keys[1][..], &plain_iv, b"older body", &[]));
        let sender = "alice@astermail.org";
        let conversation = conversation_id("bob@astermail.org", sender);
        let body = format!("{}\ncurrent body", json!({"s": sender, "c": conversation}));
        let current = b64(&seal_gcm(&keys[0][..], &current_iv, body.as_bytes(), &escrow_aad_v3(id)));

        assert_eq!(decrypt_escrow_entry(&keys, id, &old, &b64(&older_iv)).as_deref(), Some("older body"));
        assert!(decrypt_escrow_entry(&keys, id, &plain, &b64(&plain_iv)).is_none());
        assert!(open_bound_escrow_entry(&keys, id, &old, &b64(&older_iv)).is_none());
        let entry = open_bound_escrow_entry(&keys, id, &current, &b64(&current_iv)).unwrap();
        assert!(entry.matches(sender, &[conversation]));
        assert_eq!(entry.plaintext, "current body");
        assert!(decrypt_escrow_entry(&keys, id, &current, &b64(&current_iv)).is_none());
    }

    #[test]
    fn escrow_requires_the_row_binding() {
        let v: Value = serde_json::from_str(STORAGE_VECTORS).unwrap();
        let pass = v["passphrase"].as_str().unwrap().as_bytes();
        let iterations = v["v2_iterations"].as_u64().unwrap() as u32;
        let vault = vault_from(json!({ "kdf_version": 2 }));
        let material = RecoveryMaterial::from_vault_with_iterations(&vault, pass, iterations);
        let keys = material.escrow_keys();
        let dedupe = v["escrow_dedupe_key"].as_str().unwrap();
        let nonce = v["escrow_nonce"].as_str().unwrap();
        let unbound = v["escrow_no_aad"].as_str().unwrap();
        let bound = v["escrow_v2_aad"].as_str().unwrap();
        assert!(decrypt_escrow_entry(&keys, dedupe, unbound, nonce).is_none());
        assert_eq!(
            decrypt_escrow_entry(&keys, dedupe, bound, nonce).as_deref(),
            Some("escrowed body with aad")
        );
        assert!(decrypt_escrow_entry(&keys, "mail-999:BAbc==:4", bound, nonce).is_none());
        let wrong_pass = RecoveryMaterial::from_vault_with_iterations(&vault, b"wrong", iterations).escrow_keys();
        assert!(decrypt_escrow_entry(&wrong_pass, dedupe, unbound, nonce).is_none());
        let oversized = b64(&vec![0u8; MAX_ESCROW_PLAINTEXT_BYTES + GCM_TAG_LEN + 1]);
        assert!(decrypt_escrow_entry(&keys, dedupe, &oversized, nonce).is_none());
        assert!(decrypt_escrow_entry(&keys, dedupe, "%%%", nonce).is_none());
        assert!(decrypt_escrow_entry(&[], dedupe, unbound, nonce).is_none());
    }

    #[test]
    fn escrow_opens_sender_bound_entries_only_for_their_sender() {
        let key = Zeroizing::new([7u8; 32]);
        let keys = vec![key.clone()];
        let dedupe = "mail-1:BAbc==:2";
        let nonce = [9u8; 12];
        let conversation = conversation_id("bob@astermail.org", "alice@astermail.org");
        let body = format!("{{\"s\":\"alice@astermail.org\",\"c\":\"{}\"}}\nbound body\nsecond line", conversation);
        let sealed = b64(&seal_gcm(key.as_slice(), &nonce, body.as_bytes(), &escrow_aad_v3(dedupe)));
        let nonce_b64 = b64(&nonce);
        let conversations = vec![conversation.clone()];
        let open_for = |dedupe: &str, sealed: &str, sender: &str, conversations: &[String]| {
            open_bound_escrow_entry(&keys, dedupe, sealed, &nonce_b64)
                .filter(|bound| bound.matches(sender, conversations))
                .map(|bound| bound.plaintext)
        };
        assert_eq!(bound_escrow_key(dedupe), "v3:mail-1:BAbc==:2");
        assert_eq!(
            open_for(dedupe, &sealed, " Alice@AsterMail.org ", &conversations)
                .as_deref(),
            Some("bound body\nsecond line")
        );
        assert!(open_for(dedupe, &sealed, "mallory@astermail.org", &conversations)
            .is_none());
        let other_conversation = vec![conversation_id("bob@astermail.org", "mallory@astermail.org")];
        assert!(
            open_for(dedupe, &sealed, "alice@astermail.org", &other_conversation)
                .is_none()
        );
        assert!(
            open_for("mail-2:BAbc==:2", &sealed, "alice@astermail.org", &conversations)
                .is_none()
        );
        assert!(decrypt_escrow_entry(&keys, dedupe, &sealed, &nonce_b64).is_none());
        let unbound = b64(&seal_gcm(key.as_slice(), &nonce, b"bound body", &escrow_aad_v3(dedupe)));
        assert!(open_for(dedupe, &unbound, "alice@astermail.org", &conversations)
            .is_none());
    }

    #[test]
    fn storage_base_keys_cover_every_vault_source() {
        let pass = b"pass";
        let master = [1u8; 32];
        let legacy = [2u8; 32];
        let vault = vault_from(json!({
            "vault_format": 2,
            "kdf_version": 2,
            "data_kek": b64(&master),
            "legacy_keks": [{ "k": b64(&legacy) }, { "k": "not base64" }, { "k": b64(&[3u8; 16]) }, "junk"],
            "previous_keys": ["old-identity"],
            "legacy_identity_keys": ["older-identity", 7],
        }));
        let keys = derive_storage_base_keys(&vault, pass, 1000);
        let has = |k: &[u8]| keys.iter().any(|x| x.as_slice() == k);
        assert_eq!(keys[0].as_slice(), &master);
        assert!(has(derive_storage_key_v2(pass, 1000).unwrap().as_slice()));
        assert!(has(derive_storage_key_v1(pass).unwrap().as_slice()));
        assert!(has(&legacy));
        assert!(has(Sha256::digest(b"old-identityastermail-tags-v1").as_slice()));
        assert!(has(Sha256::digest(b"older-identityastermail-recovery-email-v1").as_slice()));
        assert!(has(Sha256::digest(b"old-identityastermail-envelope-v1").as_slice()));
        assert_eq!(keys.len(), 1 + 2 + 1 + 3 * PREVIOUS_KEY_CONTEXTS.len());

        let v1_vault = vault_from(json!({ "data_kek": b64(&master), "identity_key": "current-identity" }));
        let v1_keys = derive_storage_base_keys(&v1_vault, pass, 1000);
        assert_eq!(v1_keys[0].as_slice(), derive_storage_key_v1(pass).unwrap().as_slice());
        assert_eq!(v1_keys[1].as_slice(), &master);
        assert!(v1_keys.iter().any(|k| k.as_slice() == Sha256::digest(b"current-identityastermail-import-v1").as_slice()));
        assert_eq!(v1_keys.len(), 2 + PREVIOUS_KEY_CONTEXTS.len());

        assert!(derive_storage_base_keys(&vault_from(json!({ "identity_key": "" })), b"", 1000).is_empty());
    }

    fn seal_alias(key: &[u8], local_part: &str) -> (String, String) {
        use aes_gcm::aead::{Aead, KeyInit};
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
        let nonce = [9u8; 12];
        let sealed = cipher.encrypt(aes_gcm::Nonce::from_slice(&nonce), local_part.as_bytes()).unwrap();
        (b64(&sealed), b64(&nonce))
    }

    #[test]
    fn aliases_sealed_by_the_phone_apps_decrypt_on_the_bridge() {
        use crate::crypto::alias::{decrypt_alias_local_part, storage_key_candidates};
        let pass = b"pass";
        let master = [5u8; 32];
        let vault = vault_from(json!({ "data_kek": b64(&master), "identity_key": "current-identity" }));
        let candidates = storage_key_candidates(pass, &derive_storage_base_keys(&vault, pass, 1000));
        let envelope = Sha256::digest(b"current-identityastermail-envelope-v1");
        let import = Sha256::digest(b"current-identityastermail-import-v1");
        for key in [&master[..], envelope.as_slice(), import.as_slice()] {
            let (sealed, nonce) = seal_alias(key, "sales");
            assert_eq!(decrypt_alias_local_part(&candidates, &sealed, &nonce, false).unwrap(), "sales");
        }
        let (sealed, nonce) = seal_alias(&[6u8; 32], "sales");
        assert!(decrypt_alias_local_part(&candidates, &sealed, &nonce, false).is_err());
    }

    #[test]
    fn master_key_vaults_still_open_fields_from_every_older_key() {
        use crate::crypto::alias::{decrypt_display_name, storage_key_candidates};
        let pass = b"pass";
        let master = [5u8; 32];
        let legacy = [6u8; 32];
        let vault = vault_from(json!({
            "vault_format": 2,
            "kdf_version": 2,
            "data_kek": b64(&master),
            "legacy_keks": [{ "k": b64(&legacy) }],
        }));
        let base = derive_storage_base_keys(&vault, pass, 1000);
        assert_eq!(base[0].as_slice(), &master);
        let candidates = storage_key_candidates(pass, &base);
        let v1 = derive_storage_key_v1(pass).unwrap();
        let v2 = derive_storage_key_v2(pass, 1000).unwrap();
        for (key, name) in [
            (&master[..], "Current"),
            (v2.as_slice(), "Stretched"),
            (v1.as_slice(), "Older"),
            (&legacy[..], "Rotated"),
        ] {
            let (field, nonce) = seal_alias(key, name);
            assert_eq!(decrypt_display_name(&candidates, &field, &nonce).unwrap(), name);
        }
    }

    #[test]
    fn stretched_storage_key_matches_web_at_production_iterations() {
        let v: Value = serde_json::from_str(STORAGE_VECTORS).unwrap();
        let pass = v["passphrase"].as_str().unwrap().as_bytes();
        assert_eq!(STORAGE_STRETCH_ITERATIONS, 600_000);
        let v2 = derive_storage_key_v2(pass, STORAGE_STRETCH_ITERATIONS).unwrap();
        assert_eq!(b64(v2.as_slice()), v["storage_v2_production_iterations"].as_str().unwrap());
        let v1 = derive_storage_key_v1(pass).unwrap();
        assert_eq!(b64(v1.as_slice()), v["storage_v1"].as_str().unwrap());
        assert_eq!(v1.as_slice(), &crate::crypto::alias::derive_storage_key(pass));
    }

    #[test]
    fn stretched_vaults_read_stretched_and_older_fields() {
        use crate::crypto::alias::{decrypt_display_name, storage_key_candidates};
        let pass = b"pass";
        let v1 = derive_storage_key_v1(pass).unwrap();
        let v2 = derive_storage_key_v2(pass, 1000).unwrap();
        let (stretched_field, stretched_nonce) = seal_alias(v2.as_slice(), "Stretched Name");
        let (older_field, older_nonce) = seal_alias(v1.as_slice(), "Older Name");

        let vault = vault_from(json!({ "kdf_version": 2 }));
        let candidates = storage_key_candidates(pass, &derive_storage_base_keys(&vault, pass, 1000));
        assert_eq!(candidates[0].as_slice(), v2.as_slice());
        assert_eq!(
            decrypt_display_name(&candidates, &stretched_field, &stretched_nonce).unwrap(),
            "Stretched Name"
        );
        assert_eq!(
            decrypt_display_name(&candidates, &older_field, &older_nonce).unwrap(),
            "Older Name"
        );
    }

    #[test]
    fn other_kdf_versions_never_use_the_stretched_key() {
        use crate::crypto::alias::{decrypt_display_name, storage_key_candidates};
        let pass = b"pass";
        let v1 = derive_storage_key_v1(pass).unwrap();
        let v2 = derive_storage_key_v2(pass, 1000).unwrap();
        let (stretched_field, stretched_nonce) = seal_alias(v2.as_slice(), "Stretched Name");
        let (older_field, older_nonce) = seal_alias(v1.as_slice(), "Older Name");

        let versions = [
            json!({}),
            json!({ "kdf_version": null }),
            json!({ "kdf_version": 1 }),
            json!({ "kdf_version": 3 }),
            json!({ "kdf_version": "2" }),
        ];
        for extra in versions {
            let vault = vault_from(extra);
            let keys = derive_storage_base_keys(&vault, pass, 1000);
            assert!(keys.iter().all(|k| k.as_slice() != v2.as_slice()));
            let candidates = storage_key_candidates(pass, &keys);
            assert_eq!(
                decrypt_display_name(&candidates, &older_field, &older_nonce).unwrap(),
                "Older Name"
            );
            assert!(decrypt_display_name(&candidates, &stretched_field, &stretched_nonce).is_err());
        }
    }

    #[test]
    fn without_vault_keys_only_the_older_key_is_tried() {
        use crate::crypto::alias::{decrypt_display_name, storage_key_candidates};
        let pass = b"pass";
        let v1 = derive_storage_key_v1(pass).unwrap();
        let v2 = derive_storage_key_v2(pass, 1000).unwrap();
        let (stretched_field, stretched_nonce) = seal_alias(v2.as_slice(), "Stretched Name");
        let (older_field, older_nonce) = seal_alias(v1.as_slice(), "Older Name");

        let candidates = storage_key_candidates(pass, &[]);
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            decrypt_display_name(&candidates, &older_field, &older_nonce).unwrap(),
            "Older Name"
        );
        assert!(decrypt_display_name(&candidates, &stretched_field, &stretched_nonce).is_err());
    }

    #[test]
    fn storage_base_keys_are_capped_and_deduplicated() {
        let many: Vec<Value> = (0..200).map(|i| json!({ "k": b64(&[i as u8; 32]) })).collect();
        let dupes: Vec<String> = (0..100).map(|_| "same".to_string()).collect();
        let vault = vault_from(json!({ "legacy_keks": many, "previous_keys": dupes }));
        let keys = derive_storage_base_keys(&vault, b"pass", 1000);
        assert_eq!(keys.len(), 1 + MAX_LEGACY_KEKS + 2 * PREVIOUS_KEY_CONTEXTS.len());
        assert!(keys.len() <= MAX_STORAGE_KEYS);
    }

    #[test]
    fn lenient_vault_fields_never_fail_the_vault() {
        let vault = vault_from(json!({
            "vault_format": "abc",
            "kdf_version": -4,
            "legacy_keks": "nope",
            "legacy_identity_keys": { "a": 1 },
            "ratchet_pq_identity_public": 12,
        }));
        assert_eq!(vault.vault_format, None);
        assert_eq!(vault.kdf_version, None);
        assert!(vault.legacy_keks.is_none());
        assert!(vault.legacy_identity_keys.is_none());
        assert!(vault.ratchet_pq_identity_public.is_none());
    }

    #[test]
    fn lane_candidates_come_from_current_and_previous_keys() {
        let current = identity();
        let previous = identity();
        let jwk = |id: &TestIdentity| {
            let point = id.secret.public_key().to_sec1_point(false);
            let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            json!({
                "kty": "EC",
                "crv": "P-256",
                "x": url.encode(point.x().unwrap()),
                "y": url.encode(point.y().unwrap()),
                "d": url.encode(id.secret.to_bytes()),
            })
            .to_string()
        };
        let vault = vault_from(json!({
            "ratchet_identity_key": jwk(&current),
            "ratchet_identity_public": current.public_b64,
            "ratchet_previous_keys": [
                { "ratchet_identity_key": jwk(&previous), "ratchet_identity_public": previous.public_b64 },
                { "ratchet_identity_public": "missing-secret" }
            ],
        }));
        let candidates = build_lane_candidates(&vault);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].identity_public, current.public_b64);
        assert_eq!(candidates[0].identity_secret_d, current.secret.to_bytes().to_vec());
        assert_eq!(candidates[1].identity_secret_d, previous.secret.to_bytes().to_vec());
        assert!(candidates.iter().all(|c| c.pq_decap_key.is_none() && c.pq_identity_public.is_empty()));
    }

    #[test]
    fn additional_entries_use_current_and_held_addresses_only() {
        let ratchet = json!({ "recipients": {
            "me@astermail.org": {},
            "alias@astermail.org": {},
            "old+tag@astermail.org": {},
            "unknown@astermail.org": {},
            "sender@astermail.org": {},
            "stale@astermail.org": {}
        }});
        let aliases = ["alias@astermail.org"];
        let direct = recipient_attempts(&ratchet, "me@astermail.org", &aliases);
        let check = |fields: Value| {
            let keys = AddressKeyring::from_vault(&vault_from(fields));
            let mut addresses = remaining_recipient_attempts(
                &ratchet, "me@astermail.org", &aliases, &keys, &direct, "sender@astermail.org",
            ).into_iter().map(|entry| entry.address).collect::<Vec<_>>();
            addresses.sort();
            addresses
        };
        let expected = vec!["alias@astermail.org", "old+tag@astermail.org"];
        assert_eq!(check(json!({"proven_own_addresses": ["old@astermail.org"]})), expected);
        assert_eq!(check(json!({
            "confirmed_own_addresses": ["old@astermail.org", "sender@astermail.org"],
            "proven_own_addresses": ["stale@astermail.org"]
        })), expected);
        assert_eq!(check(json!({
            "confirmed_own_addresses": [],
            "proven_own_addresses": ["stale@astermail.org"]
        })), vec!["alias@astermail.org"]);
    }

    #[test]
    fn recipient_attempts_only_use_our_primary_or_known_aliases() {
        let ratchet = json!({ "recipients": {
            "Jo.Hn@astermail.org": { "id": "dotted" },
            "alias@astermail.org": { "id": "alias" },
            "sender@astermail.org": { "id": "self" },
        }});
        let direct = recipient_attempts(&ratchet, "john@astermail.org", &[]);
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].address, "Jo.Hn@astermail.org");

        let short_domain = json!({ "recipients": { "Jo.Hn@aster.me": { "id": "dotted" } } });
        let dotted = recipient_attempts(&short_domain, "john@aster.me", &[]);
        assert_eq!(dotted.len(), 1);
        assert_eq!(dotted[0].address, "Jo.Hn@aster.me");

        let exact = recipient_attempts(&ratchet, "ALIAS@astermail.org", &[]);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].data["id"], "alias");

        assert!(recipient_attempts(&ratchet, "other@astermail.org", &[]).is_empty());
        let fallback = recipient_attempts(&ratchet, "other@astermail.org", &["alias@astermail.org"]);
        let ids: Vec<&str> = fallback.iter().map(|a| a.data["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec!["alias"]);

        let mut many = serde_json::Map::new();
        for i in 0..20 {
            many.insert(format!("a{}@x.org", i), json!({}));
        }
        let many_ratchet = json!({ "recipients": many });
        let aliases = many_ratchet["recipients"].as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>();
        let capped = recipient_attempts(&many_ratchet, "me@x.org", &aliases);
        assert_eq!(capped.len(), MAX_ALIAS_RECIPIENT_ATTEMPTS);
        assert!(recipient_attempts(&json!({}), "me@x.org", &[]).is_empty());
        assert_eq!(normalize_address_ignoring_dots(" J.O.E@Ex.Ample.org "), "joe@ex.ample.org");
    }

    #[test]
    fn a_bound_escrow_entry_opens_only_under_its_own_key_and_reports_its_binding() {
        let keys = vec![Zeroizing::new([5u8; 32])];
        let dedupe = "mail-1:BAbc==:2";
        let nonce = [3u8; 12];
        let seal = |payload: &[u8], aad: &[u8]| {
            let cipher = Aes256Gcm::new_from_slice(keys[0].as_slice()).unwrap();
            STANDARD.encode(cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: payload, aad }).unwrap())
        };
        let nonce_b64 = STANDARD.encode(nonce);
        let conversation = conversation_id("me@astermail.org", "Alice@astermail.org");
        let header = json!({ "s": "alice@astermail.org", "c": conversation, "u": 1 });
        let payload = format!("{}\nhello", header);
        let sealed = seal(payload.as_bytes(), &escrow_aad_v3(dedupe));

        let opened = open_bound_escrow_entry(&keys, dedupe, &sealed, &nonce_b64).unwrap();
        assert_eq!(opened.plaintext, "hello");
        assert!(opened.unconfirmed_sender);
        let conversations = vec![conversation.clone()];
        assert!(opened.matches(" Alice@astermail.org", &conversations));
        assert!(!opened.matches("mallory@astermail.org", &conversations));
        assert!(!opened.matches("alice@astermail.org", &["other".to_string()]));
        assert!(opened.matches("alice@astermail.org", &["other".to_string(), conversation.clone()]));
        let mixed_case = BoundEscrow {
            sender: " Alice@AsterMail.org ".to_string(),
            ..opened.clone()
        };
        assert!(mixed_case.matches("alice@astermail.org", &conversations));

        assert!(!opened.flagged);
        let marked_header = json!({ "s": "alice@astermail.org", "c": conversation, "u": 1, "m": 1 });
        let marked = seal(format!("{}
hello", marked_header).as_bytes(), &escrow_aad_v3(dedupe));
        let marked = open_bound_escrow_entry(&keys, dedupe, &marked, &nonce_b64).unwrap();
        assert!(marked.flagged);
        assert!(marked.unconfirmed_sender);
        assert!(!opened.account_bound);
        assert!(!marked.account_bound);

        let bound_header = json!({ "s": "alice@astermail.org", "c": conversation, "b": 1 });
        let bound_payload = format!("{}\nhello", bound_header);
        let bound = seal(bound_payload.as_bytes(), &escrow_aad_v3(dedupe));
        let bound_opened = open_bound_escrow_entry(&keys, dedupe, &bound, &nonce_b64).unwrap();
        assert!(bound_opened.account_bound);
        assert!(!bound_opened.unconfirmed_sender);
        for loose in [json!("1"), json!(true), json!(0), json!(2)] {
            let header = json!({ "s": "alice@astermail.org", "c": conversation, "b": loose });
            let sealed = seal(format!("{}\nhello", header).as_bytes(), &escrow_aad_v3(dedupe));
            assert!(!open_bound_escrow_entry(&keys, dedupe, &sealed, &nonce_b64).unwrap().account_bound);
        }
        let mut flipped = STANDARD.decode(&sealed).unwrap();
        let position = payload.find("\"u\"").unwrap() + 1;
        flipped[position] ^= b'u' ^ b'b';
        assert!(open_bound_escrow_entry(&keys, dedupe, &STANDARD.encode(&flipped), &nonce_b64).is_none());
        let mut grown = STANDARD.decode(&bound).unwrap();
        grown[0] ^= 1;
        assert!(open_bound_escrow_entry(&keys, dedupe, &STANDARD.encode(&grown), &nonce_b64).is_none());

        assert!(open_bound_escrow_entry(&keys, "mail-2:BAbc==:2", &sealed, &nonce_b64).is_none());
        let v2_sealed = seal(payload.as_bytes(), &escrow_aad_v2(dedupe));
        assert!(open_bound_escrow_entry(&keys, dedupe, &v2_sealed, &nonce_b64).is_none());
        let unbound = seal(payload.as_bytes(), &[]);
        assert!(open_bound_escrow_entry(&keys, dedupe, &unbound, &nonce_b64).is_none());
        let headerless = seal(b"hello", &escrow_aad_v3(dedupe));
        assert!(open_bound_escrow_entry(&keys, dedupe, &headerless, &nonce_b64).is_none());
        assert_eq!(bound_escrow_key(dedupe), "v3:mail-1:BAbc==:2");
        assert_eq!(escrow_aad_v3("k"), b"aster.escrow.v3\0k".to_vec());
    }

    fn sealed_bound_header(header: &str, dedupe: &str) -> (Vec<Zeroizing<[u8; 32]>>, String, String) {
        let keys = vec![Zeroizing::new([6u8; 32])];
        let nonce = [4u8; 12];
        let cipher = Aes256Gcm::new_from_slice(keys[0].as_slice()).unwrap();
        let payload = format!("{}\nhello", header);
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: payload.as_bytes(), aad: &escrow_aad_v3(dedupe) })
            .unwrap();
        (keys, STANDARD.encode(sealed), STANDARD.encode(nonce))
    }

    fn open_header(header: &str) -> BoundEscrow {
        let dedupe = "mail-1:BAbc==:2";
        let (keys, sealed, nonce) = sealed_bound_header(header, dedupe);
        open_bound_escrow_entry(&keys, dedupe, &sealed, &nonce).unwrap()
    }

    const BOUND_BASE: &str = r#""s":"alice@astermail.org","c":"conv""#;

    #[test]
    fn only_the_integer_one_marks_a_bound_escrow_entry_as_account_bound() {
        assert!(open_header(&format!("{{{},\"b\":1}}", BOUND_BASE)).account_bound);
        for loose in ["1.0", "1e0", "\"1\"", "true", "0", "-1", "null", "[1]", "{\"v\":1}"] {
            let opened = open_header(&format!("{{{},\"b\":{}}}", BOUND_BASE, loose));
            assert!(!opened.account_bound, "b {} read as account bound", loose);
            assert!(!opened.exempts_floor());
        }
    }

    #[test]
    fn a_repeated_bound_bit_decodes_as_its_last_value() {
        let zero_then_one = open_header(&format!("{{{},\"b\":0,\"b\":1}}", BOUND_BASE));
        assert!(zero_then_one.account_bound);
        assert!(zero_then_one.exempts_floor());
        let one_then_zero = open_header(&format!("{{{},\"b\":1,\"b\":0}}", BOUND_BASE));
        assert!(!one_then_zero.account_bound);
        assert!(!one_then_zero.exempts_floor());
    }

    #[test]
    fn a_bound_entry_with_an_unconfirmed_or_flagged_sender_is_not_exempt_from_the_floor() {
        let bound = open_header(&format!("{{{},\"b\":1}}", BOUND_BASE));
        assert!(bound.exempts_floor() && !bound.unconfirmed());
        let unconfirmed = open_header(&format!("{{{},\"b\":1,\"u\":1}}", BOUND_BASE));
        assert!(unconfirmed.account_bound && unconfirmed.unconfirmed());
        assert!(!unconfirmed.exempts_floor());
        let flagged = open_header(&format!("{{{},\"b\":1,\"m\":1}}", BOUND_BASE));
        assert!(flagged.account_bound && flagged.unconfirmed());
        assert!(!flagged.exempts_floor());
        let both = open_header(&format!("{{{},\"b\":1,\"u\":1,\"m\":1}}", BOUND_BASE));
        assert!(!both.exempts_floor());
    }

    #[test]
    fn a_bound_entry_sealed_for_one_message_does_not_open_for_another() {
        let header = r#"{"s":"alice@astermail.org","c":"conv","b":1}"#;
        let (keys, sealed, nonce) = sealed_bound_header(header, "mail-1:BAbc==:2");
        assert!(open_bound_escrow_entry(&keys, "mail-1:BAbc==:2", &sealed, &nonce).unwrap().exempts_floor());
        for other in ["mail-2:BAbc==:2", "mail-1:BAbd==:2", "mail-1:BAbc==:3", "mail-1:BAbc==:2 ", ""] {
            assert!(open_bound_escrow_entry(&keys, other, &sealed, &nonce).is_none(), "opened under {:?}", other);
        }
        let wrong_keys = vec![Zeroizing::new([7u8; 32])];
        assert!(open_bound_escrow_entry(&wrong_keys, "mail-1:BAbc==:2", &sealed, &nonce).is_none());
    }

    #[test]
    fn escrow_dedupe_key_matches_web_format() {
        let data = json!({ "header": { "dh_public": "BAbc==", "message_number": 4 } });
        assert_eq!(escrow_dedupe_key("mail-123", &data).as_deref(), Some("mail-123:BAbc==:4"));
        assert!(escrow_dedupe_key("mail-123", &json!({ "header": {} })).is_none());
        assert!(escrow_dedupe_key("mail-123", &json!({})).is_none());
        assert!(escrow_dedupe_key("mail:123", &data).is_none());
        assert!(escrow_dedupe_key("", &data).is_none());
        assert_eq!(escrow_aad_v2("k"), b"aster.escrow.v2\0k".to_vec());
    }

    #[test]
    fn a_wrapped_bundle_carries_the_attachment_manifest_after_subject_and_body() {
        let manifest = vec![serde_json::json!({"seq": 0, "key": "a2V5", "sha256": "ab", "size": 3})];
        let wrapped = wrap_subject_bundle("Q3 \"plan\"", "<p>s and b</p>", &manifest);
        assert!(wrapped.starts_with("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":"));
        let subject_at = wrapped.find("\"s\":").unwrap();
        let body_at = wrapped.find("\"b\":").unwrap();
        let manifest_at = wrapped.find("\"attachment_manifest\":").unwrap();
        assert!(subject_at < body_at && body_at < manifest_at);

        let opened = extract_subject_bundle(&wrapped);
        assert_eq!(opened.subject.as_deref(), Some("Q3 \"plan\""));
        assert_eq!(opened.body, "<p>s and b</p>");
        assert_eq!(opened.attachment_manifest, Some(manifest));

        let plain = extract_subject_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"x\",\"b\":\"y\"}");
        assert_eq!(plain.attachment_manifest, None);
        let inner = wrap_subject_bundle("in", "body", &[serde_json::json!({"seq": 9})]);
        let nested = format!(
            "\u{1}ASTER_BUNDLE_V2\u{1}{{\"s\":\"out\",\"b\":{}}}",
            Value::String(inner)
        );
        assert_eq!(extract_subject_bundle(&nested).attachment_manifest, None);
    }

    #[test]
    fn an_empty_sealed_attachment_list_means_no_attachments() {
        let empty = extract_subject_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"x\",\"b\":\"y\",\"attachment_manifest\":[]}");
        assert_eq!(empty.attachment_manifest, Some(Vec::new()));
        let wrapped = wrap_subject_bundle("x", "y", &[]);
        assert_eq!(extract_subject_bundle(&wrapped).attachment_manifest, Some(Vec::new()));
        let not_a_list = extract_subject_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"x\",\"b\":\"y\",\"attachment_manifest\":{}}");
        assert_eq!(not_a_list.attachment_manifest, Some(vec![Value::Null]));
        let counted = extract_subject_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"x\",\"b\":\"y\",\"attachment_count\":0}");
        assert_eq!(counted.attachment_manifest, Some(Vec::new()));
        let unlisted = extract_subject_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"x\",\"b\":\"y\",\"attachment_count\":2}");
        assert_eq!(unlisted.attachment_manifest, Some(vec![Value::Null]));
        for incomplete in ["{\"s\":\"x\"}", "{\"s\":\"x\",\"b\":"] {
            let opened = extract_subject_bundle(&format!("\u{1}ASTER_BUNDLE_V2\u{1}{incomplete}"));
            assert_eq!(opened.attachment_manifest, Some(vec![Value::Null]));
        }
        assert_eq!(extract_subject_bundle("plain body").attachment_manifest, None);
    }

    const DETAILS_FIXTURE: &str = "{\"v\":1,\"from_name\":\"Ana Real\",\"to\":[{\"name\":\"\",\"email\":\"bo@astermail.org\"},{\"name\":\"Cy Real\",\"email\":\"cy@astermail.org\"}],\"cc\":[{\"name\":\"Di Real\",\"email\":\"di@astermail.org\"}],\"sent_at\":\"2026-11-12T10:15:00.000Z\"}";

    #[test]
    fn a_bundle_in_the_shared_shape_yields_its_details() {
        let text = format!(
            "\u{1}ASTER_BUNDLE_V2\u{1}{{\"s\":\"Plan\",\"b\":\"<p>Hi</p>\",\"attachment_manifest\":[],\"details\":{}}}",
            DETAILS_FIXTURE
        );
        let opened = extract_subject_bundle(&text);
        assert_eq!(opened.subject.as_deref(), Some("Plan"));
        assert_eq!(opened.body, "<p>Hi</p>");
        assert_eq!(opened.attachment_manifest, Some(Vec::new()));
        let details = opened.details.expect("details");
        assert_eq!(details.from_name, "Ana Real");
        assert_eq!(details.to.len(), 2);
        assert_eq!(details.to[1].name, "Cy Real");
        assert_eq!(details.cc[0].email, "di@astermail.org");
        assert_eq!(details.sent_at, "2026-11-12T10:15:00.000Z");

        let rewrapped = wrap_subject_bundle_with_details("Plan", "<p>Hi</p>", Some(&[]), Some(&details));
        assert_eq!(rewrapped, text);

        let manifest = vec![serde_json::json!({"seq": 0})];
        let with_manifest = wrap_subject_bundle_with_details("Plan", "b", Some(&manifest), Some(&details));
        assert!(!wrap_subject_bundle_with_details("Plan", "b", None, Some(&details)).contains("attachment_manifest"));
        let manifest_at = with_manifest.find("\"attachment_manifest\":").unwrap();
        let details_at = with_manifest.find("\"details\":").unwrap();
        assert!(manifest_at < details_at);
        assert_eq!(extract_subject_bundle(&with_manifest).details, Some(details));
    }

    #[test]
    fn a_bundle_without_details_or_with_malformed_details_keeps_its_content() {
        let absent = extract_subject_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"x\",\"b\":\"y\"}");
        assert_eq!(absent.details, None);
        assert_eq!(extract_subject_bundle("just a body").details, None);

        for malformed in [
            "{\"v\":1}",
            "{\"v\":2,\"from_name\":\"A\",\"to\":[],\"cc\":[],\"sent_at\":\"2026-11-12T10:15:00.000Z\"}",
            "{\"v\":1,\"from_name\":7,\"to\":[],\"cc\":[],\"sent_at\":\"2026-11-12T10:15:00.000Z\"}",
            "{\"v\":1,\"from_name\":\"A\",\"to\":\"bo\",\"cc\":[],\"sent_at\":\"2026-11-12T10:15:00.000Z\"}",
            "{\"v\":1,\"from_name\":\"A\",\"to\":[],\"cc\":[],\"sent_at\":\"not a date\"}",
            "[1,2]",
            "\"text\"",
            "null",
        ] {
            let text = format!(
                "\u{1}ASTER_BUNDLE_V2\u{1}{{\"s\":\"Plan\",\"b\":\"body\",\"details\":{}}}",
                malformed
            );
            let opened = extract_subject_bundle(&text);
            assert_eq!(opened.details, None, "{malformed}");
            assert_eq!(opened.subject.as_deref(), Some("Plan"), "{malformed}");
            assert_eq!(opened.body, "body", "{malformed}");
        }
    }

    #[test]
    fn details_quoted_inside_the_body_are_ignored() {
        let inner = format!(
            "\u{1}ASTER_BUNDLE_V2\u{1}{{\"s\":\"in\",\"b\":\"body\",\"details\":{}}}",
            DETAILS_FIXTURE
        );
        let nested = format!(
            "\u{1}ASTER_BUNDLE_V2\u{1}{{\"s\":\"out\",\"b\":{}}}",
            Value::String(inner)
        );
        let opened = extract_subject_bundle(&nested);
        assert_eq!(opened.body, "body");
        assert_eq!(opened.details, None);
    }

    #[test]
    fn subject_bundle_extracts_subject_and_body() {
        let plain = extract_subject_bundle("just a body");
        assert_eq!(plain.subject, None);
        assert_eq!(plain.body, "just a body");

        let bundled = extract_subject_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"Refund\",\"b\":\"<p>Hi</p>\"}");
        assert_eq!(bundled.subject.as_deref(), Some("Refund"));
        assert_eq!(bundled.body, "<p>Hi</p>");

        let nested_inner = "ASTER_BUNDLE_V2{\"s\":\"\",\"b\":\"inner\"}";
        let nested = format!("ASTER_BUNDLE_V2{}", json!({ "s": "Outer", "b": nested_inner }));
        let opened = extract_subject_bundle(&nested);
        assert_eq!(opened.subject.as_deref(), Some("Outer"));
        assert_eq!(opened.body, "inner");

        let lenient = extract_subject_bundle(
            "ASTER_BUNDLE_V2{\"s\":\"Caf\\u00e9 \\\"q\\\"\",\"x\":1,\"b\":\"line\\nnext\" trailing",
        );
        assert_eq!(lenient.subject, None);
        assert!(lenient.body.starts_with("ASTER_BUNDLE_V2"));

        let quoted = "Please look: ASTER_BUNDLE_V2{\"s\":\"spoof\",\"b\":\"x\"}";
        let untouched = extract_subject_bundle(quoted);
        assert_eq!(untouched.subject, None);
        assert_eq!(untouched.body, quoted);

        let no_body = extract_subject_bundle("ASTER_BUNDLE_V2{\"s\":\"only\"}");
        assert_eq!(no_body.subject, None);

        let mut deep = "core".to_string();
        for i in 0..12 {
            deep = format!("ASTER_BUNDLE_V2{}", json!({ "s": format!("s{}", i), "b": deep }));
        }
        let capped = extract_subject_bundle(&deep);
        assert!(capped.body.starts_with("ASTER_BUNDLE_V2"));
        assert_eq!(capped.subject.as_deref(), Some("s11"));
    }
}
