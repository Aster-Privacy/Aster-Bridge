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
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine as _;
use hkdf::Hkdf;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::api_client::ApiClient;
use crate::auth::session::Session;
use crate::crypto::account_key::{
    derive_context_key, load_account_keyring, AccountKey, AccountKeyring, ACCOUNT_KEY_LEN,
};
use crate::crypto::vault::{decrypt_vault_with_iterations, VaultContents};
use crate::error::{BridgeError, Result};

pub const CALENDAR_CONTEXT: &str = "astermail-calendar-v2";
pub const PQ_SECRET_BYTES: usize = 2400;
pub const KEY_ID_BYTES: usize = 16;
const PQ_SEED_BYTES: usize = 64;
const SALT_PREFIX: &[u8] = b"astermail-calendar-v3-pq";
const KEY_INFO: &[u8] = b"astermail-calendar-v3";
const KEY_ID_PREFIX: &[u8] = b"astermail-calendar-v3-id";

pub type KeyId = [u8; KEY_ID_BYTES];
pub type PqSecret = Zeroizing<Vec<u8>>;
pub type PqSalt = Zeroizing<[u8; 32]>;

const FORGIVING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

pub(crate) fn decode_forgiving(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut cleaned: Zeroizing<Vec<u8>> = Zeroizing::new(
        value
            .bytes()
            .filter(|c| !c.is_ascii_whitespace())
            .collect(),
    );
    if cleaned.len().is_multiple_of(4) {
        for _ in 0..2 {
            if cleaned.last() == Some(&b'=') {
                cleaned.pop();
            }
        }
    }
    if cleaned.len() % 4 == 1 {
        return None;
    }
    if !cleaned
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
    {
        return None;
    }
    FORGIVING.decode(cleaned.as_slice()).ok().map(Zeroizing::new)
}

pub fn calendar_pq_secret(key_b64: Option<&str>, seed_b64: Option<&str>) -> Option<PqSecret> {
    if let Some(key) = key_b64.filter(|k| !k.is_empty()) {
        let bytes = decode_forgiving(key)?;
        return (bytes.len() == PQ_SECRET_BYTES).then_some(bytes);
    }
    let seed = decode_forgiving(seed_b64.filter(|s| !s.is_empty())?)?;
    if seed.len() != PQ_SEED_BYTES {
        return None;
    }
    let mut d = ml_kem::array::Array::try_from(&seed[..32]).ok()?;
    let mut z = ml_kem::array::Array::try_from(&seed[32..]).ok()?;
    let (dk, _ek) = MlKem768::generate_deterministic(&d, &z);
    d.as_mut_slice().zeroize();
    z.as_mut_slice().zeroize();
    let mut encoded = dk.as_bytes();
    let out = Zeroizing::new(encoded.as_slice().to_vec());
    encoded.as_mut_slice().zeroize();
    (out.len() == PQ_SECRET_BYTES).then_some(out)
}

fn contains_secret_ct(secrets: &[PqSecret], candidate: &[u8]) -> bool {
    let mut found = subtle::Choice::from(0u8);
    for existing in secrets {
        if existing.len() == candidate.len() {
            found |= existing[..].ct_eq(candidate);
        }
    }
    bool::from(found)
}

pub fn vault_pq_secrets(vault: &VaultContents) -> Vec<PqSecret> {
    let top = calendar_pq_secret(
        vault.ratchet_pq_identity_key.as_deref(),
        vault.ratchet_pq_identity_seed.as_deref(),
    );
    let previous = vault.ratchet_previous_keys.iter().flatten().map(|set| {
        calendar_pq_secret(
            set.ratchet_pq_identity_key.as_deref(),
            set.ratchet_pq_identity_seed.as_deref(),
        )
    });
    let mut all: Vec<PqSecret> = Vec::new();
    for secret in std::iter::once(top).chain(previous).flatten() {
        if !contains_secret_ct(&all, &secret) {
            all.push(secret);
        }
    }
    all
}

pub fn calendar_pq_salt(pq_secret: &[u8]) -> Option<PqSalt> {
    if pq_secret.len() != PQ_SECRET_BYTES {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(SALT_PREFIX);
    hasher.update(pq_secret);
    let mut digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    Some(out)
}

pub fn calendar_base_key(account_key: &[u8; ACCOUNT_KEY_LEN]) -> AccountKey {
    derive_context_key(account_key, CALENDAR_CONTEXT)
}

pub struct V3Key {
    id: KeyId,
    key: Zeroizing<[u8; 32]>,
}

impl V3Key {
    pub fn derive(base_raw: &[u8; 32], salt: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(salt), base_raw);
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(KEY_INFO, key.as_mut())
            .expect("hkdf output of 32 bytes is always valid");
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_PREFIX);
        hasher.update(&key[..]);
        let mut digest = hasher.finalize();
        let mut id = [0u8; KEY_ID_BYTES];
        id.copy_from_slice(&digest[..KEY_ID_BYTES]);
        digest.as_mut_slice().zeroize();
        Self { id, key }
    }

    pub fn id(&self) -> &KeyId {
        &self.id
    }

    pub(crate) fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    fn duplicate(&self) -> Self {
        Self {
            id: self.id,
            key: Zeroizing::new(*self.key),
        }
    }
}

pub struct CalendarKeyring {
    v2_read: Vec<AccountKey>,
    v2_write: Option<AccountKey>,
    has_pq: bool,
    v3_write: Option<V3Key>,
    v3_read: Vec<V3Key>,
}

impl CalendarKeyring {
    pub fn empty() -> Self {
        Self {
            v2_read: Vec::new(),
            v2_write: None,
            has_pq: false,
            v3_write: None,
            v3_read: Vec::new(),
        }
    }

    pub fn build(accounts: &AccountKeyring, vault: &VaultContents) -> Self {
        Self::from_parts(accounts, &vault_pq_secrets(vault))
    }

    pub fn from_parts(accounts: &AccountKeyring, pq_secrets: &[PqSecret]) -> Self {
        Self::from_secrets(accounts, pq_secrets, &[])
    }

    pub fn from_secrets(
        accounts: &AccountKeyring,
        pq_secrets: &[PqSecret],
        read_only_secrets: &[PqSecret],
    ) -> Self {
        let v2_read: Vec<AccountKey> = accounts.all.iter().map(|k| calendar_base_key(k)).collect();
        let v2_write = accounts.current.as_ref().map(|k| calendar_base_key(k));
        let salts: Vec<PqSalt> = pq_secrets
            .iter()
            .filter_map(|secret| calendar_pq_salt(secret))
            .collect();
        let read_salts: Vec<PqSalt> = read_only_secrets
            .iter()
            .filter(|secret| !contains_secret_ct(pq_secrets, secret))
            .filter_map(|secret| calendar_pq_salt(secret))
            .collect();
        let has_pq = !salts.is_empty();
        let v3_write = match (v2_write.as_ref(), salts.first()) {
            (Some(base), Some(salt)) => Some(V3Key::derive(base, salt)),
            _ => None,
        };
        let mut v3_read: Vec<V3Key> = Vec::new();
        if let Some(write) = v3_write.as_ref() {
            v3_read.push(write.duplicate());
        }
        for base in &v2_read {
            for salt in salts.iter().chain(read_salts.iter()) {
                let derived = V3Key::derive(base, salt);
                if !v3_read.iter().any(|k| k.id == derived.id) {
                    v3_read.push(derived);
                }
            }
        }
        Self {
            v2_read,
            v2_write,
            has_pq,
            v3_write,
            v3_read,
        }
    }

    pub fn has_pq(&self) -> bool {
        self.has_pq
    }

    pub fn v2_read_keys(&self) -> &[AccountKey] {
        &self.v2_read
    }

    pub fn v2_write_key(&self) -> Option<&AccountKey> {
        self.v2_write.as_ref()
    }

    pub fn v3_write_key(&self) -> Option<&V3Key> {
        self.v3_write.as_ref()
    }

    pub fn v3_key(&self, id: &KeyId) -> Option<&V3Key> {
        self.v3_read.iter().find(|k| k.id == *id)
    }

    pub fn v3_key_ids(&self) -> Vec<KeyId> {
        self.v3_read.iter().map(|k| k.id).collect()
    }

    pub fn is_write_id(&self, id: &KeyId) -> bool {
        self.v3_write.as_ref().is_some_and(|k| k.id == *id)
    }

    pub fn can_read(&self) -> bool {
        !self.v2_read.is_empty()
    }

    pub fn can_write(&self) -> bool {
        if self.has_pq {
            self.v3_write.is_some()
        } else {
            self.v2_write.is_some()
        }
    }

    pub fn keeping(mut self, older: &CalendarKeyring) -> Self {
        for old in &older.v2_read {
            if !self.v2_read.iter().any(|key| bool::from(key.as_slice().ct_eq(old.as_slice()))) {
                self.v2_read.push(Zeroizing::new(**old));
            }
        }
        for old in &older.v3_read {
            if !self.v3_read.iter().any(|key| key.id == old.id) {
                self.v3_read.push(old.duplicate());
            }
        }
        if older.has_pq && !self.has_pq {
            let same_base = match (self.v2_write.as_ref(), older.v2_write.as_ref()) {
                (Some(new), Some(old)) => bool::from(new.as_slice().ct_eq(old.as_slice())),
                _ => false,
            };
            self.has_pq = true;
            self.v3_write = if same_base {
                older.v3_write.as_ref().map(V3Key::duplicate)
            } else {
                None
            };
        }
        self
    }

    pub fn refusing_classical_writes(&self) -> Self {
        Self {
            v2_read: self.v2_read.clone(),
            v2_write: self.v2_write.clone(),
            has_pq: true,
            v3_write: if self.has_pq {
                self.v3_write.as_ref().map(V3Key::duplicate)
            } else {
                None
            },
            v3_read: self.v3_read.iter().map(V3Key::duplicate).collect(),
        }
    }

    pub fn without_pq_writes(mut self) -> Self {
        if !self.has_pq {
            self.has_pq = true;
            self.v3_write = None;
        }
        self
    }

    pub fn covers(&self, older: &CalendarKeyring) -> bool {
        let v2_kept = older.v2_read.iter().all(|old| {
            self.v2_read
                .iter()
                .any(|key| bool::from(key.as_slice().ct_eq(old.as_slice())))
        });
        let v3_kept = older
            .v3_read
            .iter()
            .all(|old| self.v3_read.iter().any(|key| key.id == old.id));
        v2_kept && v3_kept && (self.has_pq || !older.has_pq)
    }
}

fn session_pq_secrets(session: &Session) -> Vec<PqSecret> {
    let mut all: Vec<PqSecret> = Vec::new();
    for candidate in &session.inbound_keys {
        let Some(key) = candidate.pq_decap_key.as_deref() else {
            continue;
        };
        if key.len() == PQ_SECRET_BYTES && !contains_secret_ct(&all, key) {
            all.push(Zeroizing::new(key.to_vec()));
        }
    }
    all
}

fn identity_keys(
    session_identity: Option<&str>,
    session_previous: &[String],
    vault: &VaultContents,
) -> (Zeroizing<String>, Zeroizing<Vec<String>>) {
    let identity = session_identity
        .filter(|k| !k.is_empty())
        .unwrap_or(vault.identity_key.as_str())
        .to_string();
    let mut previous: Vec<String> = Vec::new();
    for key in std::iter::once(&vault.identity_key)
        .chain(session_previous.iter())
        .chain(vault.previous_keys.iter().flatten())
        .chain(vault.legacy_identity_keys.iter().flatten())
    {
        if !key.is_empty() && *key != identity && !previous.contains(key) {
            previous.push(key.clone());
        }
    }
    (Zeroizing::new(identity), Zeroizing::new(previous))
}

async fn synced_pq_floor(
    client: &ApiClient,
    token: &str,
    user_id: &uuid::Uuid,
    identity_key: &str,
    account_keys: &[AccountKey],
) -> Result<bool> {
    let response = client.get_preferences(token).await?;
    let (Some(encrypted), Some(nonce)) = (response.encrypted_preferences, response.preferences_nonce) else {
        return Ok(false);
    };
    Ok(preferences_floor(
        crate::crypto::preferences::decrypt_preferences_with_account_keys(
            identity_key,
            account_keys,
            &encrypted,
            &nonce,
        )
        .ok()
        .map(|preferences| preferences.calendar_v3_only == Some(true)),
        user_id,
    ))
}

fn preferences_floor(required: Option<bool>, user_id: &uuid::Uuid) -> bool {
    match required {
        Some(true) => {
            if let Err(e) = crate::auth::vault_floor::record_pq(user_id) {
                tracing::warn!("the saved record of this account's keys could not be updated: {}", e);
            }
            true
        }
        Some(false) => false,
        None => {
            tracing::warn!("calendar settings could not be opened, so new events stay on the stronger format");
            true
        }
    }
}

pub async fn load_calendar_keyring(
    client: &ApiClient,
    session: &tokio::sync::RwLock<Session>,
) -> Result<CalendarKeyring> {
    let (user_id, token, passphrase, session_identity, session_previous, session_pq) = {
        let guard = session.read().await;
        (
            guard.user_id,
            Zeroizing::new(guard.access_token.to_string()),
            Zeroizing::new(guard.vault_passphrase.clone()),
            guard.identity_key.clone().map(Zeroizing::new),
            guard.previous_keys.clone(),
            session_pq_secrets(&guard),
        )
    };
    let Some(record) = client.get_vault(&token).await? else {
        return Ok(CalendarKeyring::empty());
    };
    let vault_passphrase = passphrase.clone();
    let vault = tokio::task::spawn_blocking(move || {
        decrypt_vault_with_iterations(
            &record.encrypted_vault,
            &record.vault_nonce,
            &vault_passphrase,
            record.vault_kdf_iterations,
        )
    })
    .await
    .map_err(|_| BridgeError::Crypto("vault task failed".to_string()))??;
    match crate::auth::vault_floor::check_vault_contents(&user_id, &vault) {
        Ok(true) => {}
        Ok(false) => {
            return Err(BridgeError::Crypto(
                crate::auth::session::EARLIER_VAULT.to_string(),
            ))
        }
        Err(e) => return Err(BridgeError::Crypto(e)),
    }
    let (identity_key, previous_keys) = identity_keys(
        session_identity.as_deref().map(String::as_str),
        &session_previous,
        &vault,
    );
    let accounts =
        load_account_keyring(client, &token, &identity_key, &previous_keys, &passphrase).await;
    let vault_pq = vault_pq_secrets(&vault);
    let pq_floor = if vault_pq.is_empty() {
        crate::auth::vault_floor::pq_seen(&user_id).map_err(BridgeError::Crypto)?
            || synced_pq_floor(client, &token, &user_id, &identity_key, &accounts.all).await?
    } else {
        if let Err(e) = crate::auth::vault_floor::record_pq(&user_id) {
            tracing::warn!("the saved record of this account's keys could not be updated: {}", e);
        }
        false
    };
    let ring = tokio::task::spawn_blocking(move || {
        CalendarKeyring::from_secrets(&accounts, &vault_pq, &session_pq)
    })
    .await
    .map_err(|_| BridgeError::Crypto("keyring task failed".to_string()))?;
    Ok(if pq_floor { ring.without_pq_writes() } else { ring })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn seed(fill: u8) -> String {
        STANDARD.encode([fill; 64])
    }

    fn expanded(fill: u8) -> String {
        STANDARD.encode(calendar_pq_secret(None, Some(&seed(fill))).unwrap().as_slice())
    }

    fn vault_json(value: serde_json::Value) -> VaultContents {
        let mut base = serde_json::json!({ "identity_key": "" });
        for (k, v) in value.as_object().unwrap() {
            base[k] = v.clone();
        }
        serde_json::from_value(base).unwrap()
    }

    fn ring(current: Option<[u8; 32]>, others: &[[u8; 32]]) -> AccountKeyring {
        let mut all: Vec<AccountKey> = Vec::new();
        if let Some(c) = current {
            all.push(Zeroizing::new(c));
        }
        for o in others {
            all.push(Zeroizing::new(*o));
        }
        AccountKeyring {
            current: current.map(Zeroizing::new),
            all,
        }
    }

    #[test]
    fn unreadable_settings_keep_the_stronger_format() {
        let user = uuid::Uuid::new_v4();
        assert!(preferences_floor(None, &user));
        assert!(!preferences_floor(Some(false), &user));
    }

    #[test]
    fn seed_expands_to_decapsulation_key() {
        let secret = calendar_pq_secret(None, Some(&seed(7))).unwrap();
        assert_eq!(secret.len(), PQ_SECRET_BYTES);
        let again = calendar_pq_secret(None, Some(&seed(7))).unwrap();
        assert_eq!(secret[..], again[..]);
        let inbound =
            crate::crypto::inbound::decode_pq_decap_key(None, Some(&seed(7))).unwrap();
        assert_eq!(secret[..], inbound[..]);
    }

    #[test]
    fn expanded_key_wins_over_seed() {
        let key = expanded(1);
        let secret = calendar_pq_secret(Some(&key), Some(&seed(2))).unwrap();
        assert_eq!(STANDARD.encode(secret.as_slice()), key);
    }

    #[test]
    fn wrong_length_key_never_falls_back_to_seed() {
        let short = STANDARD.encode([3u8; 2399]);
        assert!(calendar_pq_secret(Some(&short), Some(&seed(2))).is_none());
        let long = STANDARD.encode([3u8; 2401]);
        assert!(calendar_pq_secret(Some(&long), Some(&seed(2))).is_none());
        assert!(calendar_pq_secret(Some("%%%not base64%%%"), Some(&seed(2))).is_none());
        assert!(calendar_pq_secret(Some("   "), Some(&seed(2))).is_none());
    }

    #[test]
    fn empty_key_string_uses_seed_like_web() {
        assert!(calendar_pq_secret(Some(""), Some(&seed(2))).is_some());
        assert!(calendar_pq_secret(Some(""), Some("")).is_none());
        assert!(calendar_pq_secret(None, None).is_none());
    }

    #[test]
    fn seed_of_wrong_length_gives_nothing() {
        assert!(calendar_pq_secret(None, Some(&STANDARD.encode([1u8; 63]))).is_none());
        assert!(calendar_pq_secret(None, Some(&STANDARD.encode([1u8; 65]))).is_none());
        assert!(calendar_pq_secret(None, Some("@@@@")).is_none());
    }

    #[test]
    fn forgiving_decoder_matches_atob_rules() {
        assert_eq!(decode_forgiving("AQID").unwrap().as_slice(), &[1, 2, 3]);
        assert_eq!(decode_forgiving("AQ").unwrap().as_slice(), &[1]);
        assert_eq!(decode_forgiving("AQ==").unwrap().as_slice(), &[1]);
        assert_eq!(decode_forgiving(" A Q\nI D\t").unwrap().as_slice(), &[1, 2, 3]);
        assert_eq!(decode_forgiving("").unwrap().len(), 0);
        assert!(decode_forgiving("A").is_none());
        assert!(decode_forgiving("AQ-_").is_none());
        assert!(decode_forgiving("AQ=").is_none());
        assert!(decode_forgiving("AQ===").is_none());
        assert!(decode_forgiving("A=Q=").is_none());
        assert_eq!(decode_forgiving("AR==").unwrap().as_slice(), &[1]);
    }

    #[test]
    fn vault_secrets_keep_order_and_dedupe() {
        let vault = vault_json(serde_json::json!({
            "ratchet_pq_identity_seed": seed(1),
            "ratchet_previous_keys": [
                { "ratchet_pq_identity_key": expanded(2) },
                { "ratchet_pq_identity_seed": seed(1) },
                { "ratchet_pq_identity_key": STANDARD.encode([9u8; 10]), "ratchet_pq_identity_seed": seed(4) },
                { "ratchet_pq_identity_seed": seed(3) },
                {}
            ]
        }));
        let secrets = vault_pq_secrets(&vault);
        assert_eq!(secrets.len(), 3);
        assert_eq!(STANDARD.encode(secrets[0].as_slice()), expanded(1));
        assert_eq!(STANDARD.encode(secrets[1].as_slice()), expanded(2));
        assert_eq!(STANDARD.encode(secrets[2].as_slice()), expanded(3));
    }

    #[test]
    fn salt_requires_exact_secret_length() {
        assert!(calendar_pq_salt(&[0u8; 2399]).is_none());
        assert!(calendar_pq_salt(&[0u8; 2400]).is_some());
        assert!(calendar_pq_salt(&[]).is_none());
    }

    #[test]
    fn keyring_without_pq_writes_v2_from_current() {
        let ring = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[[2u8; 32]]), &[]);
        assert!(!ring.has_pq());
        assert!(ring.can_write());
        assert!(ring.v3_write_key().is_none());
        assert_eq!(ring.v2_read_keys().len(), 2);
        assert_eq!(
            ring.v2_write_key().unwrap()[..],
            calendar_base_key(&[1u8; 32])[..]
        );
    }

    #[test]
    fn keyring_without_current_cannot_write() {
        let secrets = vec![calendar_pq_secret(None, Some(&seed(1))).unwrap()];
        let pq = CalendarKeyring::from_parts(&ring(None, &[[2u8; 32]]), &secrets);
        assert!(pq.has_pq());
        assert!(!pq.can_write());
        assert!(pq.v3_write_key().is_none());
        assert_eq!(pq.v3_key_ids().len(), 1);
        let plain = CalendarKeyring::from_parts(&ring(None, &[[2u8; 32]]), &[]);
        assert!(!plain.can_write());
        assert!(plain.can_read());
        let empty = CalendarKeyring::empty();
        assert!(!empty.can_read());
        assert!(!empty.can_write());
    }

    #[test]
    fn keyring_crosses_every_base_with_every_salt() {
        let secrets = vec![
            calendar_pq_secret(None, Some(&seed(1))).unwrap(),
            calendar_pq_secret(None, Some(&seed(2))).unwrap(),
        ];
        let accounts = ring(Some([1u8; 32]), &[[2u8; 32], [3u8; 32]]);
        let ring = CalendarKeyring::from_parts(&accounts, &secrets);
        assert_eq!(ring.v3_key_ids().len(), 6);
        let write = ring.v3_write_key().unwrap();
        let expected = V3Key::derive(
            &calendar_base_key(&[1u8; 32]),
            &calendar_pq_salt(&secrets[0]).unwrap(),
        );
        assert_eq!(write.id(), expected.id());
        assert!(ring.is_write_id(expected.id()));
        assert_eq!(ring.v3_key_ids()[0], *expected.id());
        let other = V3Key::derive(
            &calendar_base_key(&[3u8; 32]),
            &calendar_pq_salt(&secrets[1]).unwrap(),
        );
        assert!(ring.v3_key(other.id()).is_some());
        assert!(!ring.is_write_id(other.id()));
        assert!(ring.v3_key(&[0u8; 16]).is_none());
    }

    #[test]
    fn session_secrets_only_add_read_keys() {
        let vault_secret = calendar_pq_secret(None, Some(&seed(1))).unwrap();
        let session_secret = calendar_pq_secret(None, Some(&seed(2))).unwrap();
        let accounts = ring(Some([1u8; 32]), &[]);
        let session_only =
            CalendarKeyring::from_secrets(&accounts, &[], std::slice::from_ref(&session_secret));
        assert!(!session_only.has_pq());
        assert!(session_only.v3_write_key().is_none());
        assert!(session_only.v2_write_key().is_some());
        let session_key = V3Key::derive(
            &calendar_base_key(&[1u8; 32]),
            &calendar_pq_salt(&session_secret).unwrap(),
        );
        assert!(session_only.v3_key(session_key.id()).is_some());
        let both = CalendarKeyring::from_secrets(
            &accounts,
            std::slice::from_ref(&vault_secret),
            &[session_secret, vault_secret.clone()],
        );
        let vault_key = V3Key::derive(
            &calendar_base_key(&[1u8; 32]),
            &calendar_pq_salt(&vault_secret).unwrap(),
        );
        assert!(both.has_pq());
        assert_eq!(both.v3_write_key().unwrap().id(), vault_key.id());
        assert!(both.v3_key(session_key.id()).is_some());
        assert_eq!(both.v3_key_ids().len(), 2);
    }

    #[test]
    fn write_key_uses_first_previous_secret_when_top_level_lacks_one() {
        let vault = vault_json(serde_json::json!({
            "ratchet_pq_identity_key": STANDARD.encode([1u8; 12]),
            "ratchet_pq_identity_seed": seed(5),
            "ratchet_previous_keys": [ { "ratchet_pq_identity_seed": seed(6) } ]
        }));
        let ring = CalendarKeyring::build(&ring(Some([1u8; 32]), &[]), &vault);
        let expected = V3Key::derive(
            &calendar_base_key(&[1u8; 32]),
            &calendar_pq_salt(&calendar_pq_secret(None, Some(&seed(6))).unwrap()).unwrap(),
        );
        assert_eq!(ring.v3_write_key().unwrap().id(), expected.id());
        assert_eq!(ring.v3_key_ids().len(), 1);
    }

    #[test]
    fn a_ring_covers_only_rings_whose_keys_it_still_holds() {
        let secrets = vec![calendar_pq_secret(None, Some(&seed(1))).unwrap()];
        let full = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[[2u8; 32]]), &secrets);
        let same = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[[2u8; 32]]), &secrets);
        let grown = CalendarKeyring::from_parts(&ring(Some([9u8; 32]), &[[1u8; 32], [2u8; 32]]), &secrets);
        let dropped_old = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[]), &secrets);
        let dropped_pq = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[[2u8; 32]]), &[]);
        let empty = CalendarKeyring::empty();
        assert!(same.covers(&full));
        assert!(grown.covers(&full));
        assert!(!dropped_old.covers(&full));
        assert!(!dropped_pq.covers(&full));
        assert!(!empty.covers(&full));
        assert!(full.covers(&empty));
        assert!(empty.covers(&empty));
        assert!(full.covers(&dropped_pq));
    }

    #[test]
    fn a_reloaded_ring_adopts_new_keys_and_keeps_old_ones() {
        let secrets = vec![calendar_pq_secret(None, Some(&seed(1))).unwrap()];
        let older = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[[2u8; 32]]), &secrets);
        let rotated = CalendarKeyring::from_parts(&ring(Some([9u8; 32]), &[[1u8; 32]]), &secrets);
        let merged = rotated.keeping(&older);
        assert!(merged.covers(&older));
        assert_eq!(merged.v2_write_key().map(|k| **k), Some(*calendar_base_key(&[9u8; 32])));
        assert_eq!(merged.v2_read_keys().len(), 3);
        let fresh_write = CalendarKeyring::from_parts(&ring(Some([9u8; 32]), &[]), &secrets);
        assert_eq!(merged.v3_write_key().unwrap().id(), fresh_write.v3_write_key().unwrap().id());

        let lost_pq = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[[2u8; 32]]), &[]).keeping(&older);
        assert!(lost_pq.has_pq());
        assert!(lost_pq.can_write());
        assert_eq!(lost_pq.v3_write_key().unwrap().id(), older.v3_write_key().unwrap().id());

        let rotated_without_pq = CalendarKeyring::from_parts(&ring(Some([9u8; 32]), &[[1u8; 32]]), &[]).keeping(&older);
        assert!(rotated_without_pq.has_pq());
        assert!(rotated_without_pq.v3_write_key().is_none());
        assert!(rotated_without_pq.covers(&older));
    }

    #[test]
    fn refusing_classical_writes_keeps_reads_and_blocks_v2() {
        let plain = CalendarKeyring::from_secrets(&ring(Some([4u8; 32]), &[]), &[], &[]);
        assert!(plain.can_write());
        let guarded = plain.refusing_classical_writes();
        assert!(guarded.has_pq());
        assert!(!guarded.can_write());
        assert_eq!(guarded.v2_read_keys().len(), plain.v2_read_keys().len());
        let secret = calendar_pq_secret(None, Some(&seed(3))).unwrap();
        let pq = CalendarKeyring::from_secrets(&ring(Some([4u8; 32]), &[]), &[secret], &[]);
        let kept = pq.refusing_classical_writes();
        assert!(kept.can_write());
    }

    #[test]
    fn a_ring_without_pq_writes_refuses_to_write_v2() {
        let plain = CalendarKeyring::from_parts(&ring(Some([1u8; 32]), &[]), &[]);
        assert!(!plain.has_pq());
        let guarded = plain.without_pq_writes();
        assert!(guarded.has_pq());
        assert!(guarded.v3_write_key().is_none());
        assert!(guarded.v2_write_key().is_some());
        assert!(crate::calendar::crypto::write_format(&guarded, None).is_err());
    }

    #[test]
    fn derived_key_id_is_prefix_hash_of_key() {
        let key = V3Key::derive(&[4u8; 32], &[5u8; 32]);
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_PREFIX);
        hasher.update(key.key_bytes());
        assert_eq!(hex(key.id()), hex(&hasher.finalize()[..16]));
        let other = V3Key::derive(&[4u8; 32], &[6u8; 32]);
        assert_ne!(key.id(), other.id());
    }
}
