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
use std::collections::HashMap;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::account_key::{context_keys, AccountKey, PREFERENCES_CONTEXT};
use crate::crypto::ratchet_recovery::is_public_storage_key;
use crate::error::{BridgeError, Result};

const PREFERENCES_KEY_SUFFIX: &str = "astermail-preferences-v1";
const PREVIOUS_KEY_CONTEXTS: [&str; 11] = [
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
    "astermail-calendar-v1",
];
const ACCOUNT_DATA_CONTEXTS: [&str; 11] = [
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
    "astermail-calendar-v2",
];
const RETIRED_PREFERENCES_MATERIAL: &str = "undefined";
const UNUSABLE_IDENTITY_KEYS: [&str; 5] = ["", "undefined", "null", "nan", "[object object]"];

pub struct PreferencesKeys<'a> {
    pub identity_key: Option<&'a str>,
    pub previous_keys: &'a [String],
    pub storage_keys: &'a [Zeroizing<[u8; 32]>],
    pub account_keys: &'a [AccountKey],
}

pub struct PreferencesOpenFailure {
    pub candidates_tried: usize,
    pub error: BridgeError,
}

#[derive(Deserialize, Default, Clone)]
pub struct UserPreferences {
    pub theme: Option<String>,
    pub color_theme: Option<String>,
    pub accent_color: Option<String>,
    pub accent_color_hover: Option<String>,
    pub custom_theme_seed: Option<String>,
    #[serde(default)]
    pub custom_theme_overrides: HashMap<String, String>,
    pub font_choice: Option<String>,
    pub font_size_scale: Option<serde_json::Value>,
    pub reduce_motion: Option<bool>,
    pub compact_mode: Option<bool>,
    pub high_contrast: Option<bool>,
    pub reduce_transparency: Option<bool>,
    pub link_underlines: Option<bool>,
    pub dyslexia_font: Option<bool>,
    pub text_spacing: Option<bool>,
    pub color_vision_mode: Option<String>,
    pub toast_position: Option<String>,
    pub show_aster_branding: Option<bool>,
    pub calendar_v3_only: Option<bool>,
}

fn derive_preferences_key(identity_key: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(identity_key.as_bytes());
    hasher.update(PREFERENCES_KEY_SUFFIX.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

pub fn decrypt_preferences(
    identity_key: &str,
    encrypted_b64: &str,
    nonce_b64: &str,
) -> Result<UserPreferences> {
    let mut key = derive_preferences_key(identity_key);
    let result = decrypt_preferences_with_key(&key, encrypted_b64, nonce_b64);
    key.zeroize();
    result
}

pub fn decrypt_preferences_with_account_keys(
    identity_key: &str,
    account_keys: &[AccountKey],
    encrypted_b64: &str,
    nonce_b64: &str,
) -> Result<UserPreferences> {
    let first = decrypt_preferences(identity_key, encrypted_b64, nonce_b64);
    if first.is_ok() {
        return first;
    }
    for key in context_keys(account_keys, PREFERENCES_CONTEXT) {
        if let Ok(prefs) = decrypt_preferences_with_key(&key, encrypted_b64, nonce_b64) {
            return Ok(prefs);
        }
    }
    first
}

pub fn is_usable_identity_key(identity_key: &str) -> bool {
    let normalized = identity_key.trim().to_lowercase();
    !UNUSABLE_IDENTITY_KEYS.contains(&normalized.as_str())
}

fn hash_with_context(material: &str, context: &str) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(material.len() + context.len()));
    input.extend_from_slice(material.as_bytes());
    input.extend_from_slice(context.as_bytes());
    Zeroizing::new(Sha256::digest(input.as_slice()).into())
}

fn push_candidate(candidates: &mut Vec<Zeroizing<[u8; 32]>>, key: Zeroizing<[u8; 32]>) {
    if !candidates
        .iter()
        .any(|held| held.as_slice() == key.as_slice())
    {
        candidates.push(key);
    }
}

fn retired_preferences_key() -> Zeroizing<[u8; 32]> {
    hash_with_context(RETIRED_PREFERENCES_MATERIAL, PREFERENCES_KEY_SUFFIX)
}

pub fn preferences_candidate_keys(keys: &PreferencesKeys) -> Vec<Zeroizing<[u8; 32]>> {
    let mut candidates: Vec<Zeroizing<[u8; 32]>> = Vec::new();
    if let Some(identity_key) = keys.identity_key.filter(|k| is_usable_identity_key(k)) {
        push_candidate(
            &mut candidates,
            Zeroizing::new(derive_preferences_key(identity_key)),
        );
    }
    for key in keys
        .storage_keys
        .iter()
        .filter(|key| !is_public_storage_key(key))
    {
        push_candidate(&mut candidates, key.clone());
    }
    for previous in keys
        .previous_keys
        .iter()
        .filter(|k| is_usable_identity_key(k))
    {
        for context in PREVIOUS_KEY_CONTEXTS {
            push_candidate(&mut candidates, hash_with_context(previous, context));
        }
    }
    for context in ACCOUNT_DATA_CONTEXTS {
        for key in context_keys(keys.account_keys, context) {
            push_candidate(&mut candidates, key);
        }
    }
    let retired = retired_preferences_key();
    if keys
        .storage_keys
        .iter()
        .any(|key| key.as_slice() == retired.as_slice())
    {
        push_candidate(&mut candidates, retired);
    }
    candidates
}

pub fn decrypt_preferences_with_candidates(
    keys: &PreferencesKeys,
    encrypted_b64: &str,
    nonce_b64: &str,
) -> std::result::Result<UserPreferences, PreferencesOpenFailure> {
    let fail = |candidates_tried: usize, error: BridgeError| PreferencesOpenFailure {
        candidates_tried,
        error,
    };
    let (ciphertext, nonce_bytes) =
        decode_sealed(encrypted_b64, nonce_b64).map_err(|e| fail(0, e))?;
    let candidates = preferences_candidate_keys(keys);
    for key in candidates.iter() {
        if let Some(plaintext) = open_sealed(key, &ciphertext, &nonce_bytes) {
            return parse_preferences(plaintext).map_err(|e| fail(candidates.len(), e));
        }
    }
    Err(fail(
        candidates.len(),
        BridgeError::Crypto("preferences decrypt failed".to_string()),
    ))
}

fn decode_sealed(encrypted_b64: &str, nonce_b64: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let ciphertext = STANDARD
        .decode(encrypted_b64)
        .map_err(|e| BridgeError::Crypto(format!("preferences data decode: {}", e)))?;

    let nonce_bytes = STANDARD
        .decode(nonce_b64)
        .map_err(|e| BridgeError::Crypto(format!("preferences nonce decode: {}", e)))?;

    if nonce_bytes.len() != 12 {
        return Err(BridgeError::Crypto(
            "preferences nonce must be 12 bytes".to_string(),
        ));
    }

    Ok((ciphertext, nonce_bytes))
}

fn open_sealed(key: &[u8; 32], ciphertext: &[u8], nonce_bytes: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .ok()
}

fn decrypt_preferences_with_key(
    key: &[u8; 32],
    encrypted_b64: &str,
    nonce_b64: &str,
) -> Result<UserPreferences> {
    let (ciphertext, nonce_bytes) = decode_sealed(encrypted_b64, nonce_b64)?;
    let plaintext = open_sealed(key, &ciphertext, &nonce_bytes)
        .ok_or_else(|| BridgeError::Crypto("preferences decrypt failed".to_string()))?;
    parse_preferences(plaintext)
}

fn parse_preferences(plaintext: Vec<u8>) -> Result<UserPreferences> {
    let plaintext = Zeroizing::new(plaintext);
    let prefs_json = std::str::from_utf8(&plaintext)
        .map_err(|e| BridgeError::Crypto(format!("preferences utf8 decode: {}", e)))?;
    serde_json::from_str(prefs_json)
        .map_err(|e| BridgeError::Crypto(format!("preferences json parse: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt_for_test(
        identity_key: &str,
        plaintext: &[u8],
        nonce_bytes: &[u8; 12],
    ) -> (String, String) {
        let key = derive_preferences_key(identity_key);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = Nonce::from_slice(nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();
        (STANDARD.encode(&ciphertext), STANDARD.encode(nonce_bytes))
    }

    #[test]
    fn derive_key_matches_webcrypto_reference_vector() {
        let key = derive_preferences_key("identity-key-abc");
        assert_eq!(
            STANDARD.encode(key),
            "I9pIAqwb7ZiOm1W2BjFFZ+I08eCf7U3ebtocJ+bAgHU="
        );
    }

    #[test]
    fn decrypt_preferences_round_trips_theme_fields() {
        let json = r##"{"theme":"dark","color_theme":"emerald","accent_color":"#31d926","accent_color_hover":"#5ee050","custom_theme_seed":"#3b82f6","custom_theme_overrides":{"--bg-primary":"#010203"},"unrelated":42}"##;
        let (enc, nonce) = encrypt_for_test("ik-1", json.as_bytes(), &[7u8; 12]);
        let prefs = decrypt_preferences("ik-1", &enc, &nonce).unwrap();
        assert_eq!(prefs.theme.as_deref(), Some("dark"));
        assert_eq!(prefs.color_theme.as_deref(), Some("emerald"));
        assert_eq!(prefs.accent_color.as_deref(), Some("#31d926"));
        assert_eq!(
            prefs
                .custom_theme_overrides
                .get("--bg-primary")
                .map(String::as_str),
            Some("#010203")
        );
    }

    #[test]
    fn decrypt_preferences_matches_real_webcrypto_ciphertext() {
        let identity_key = "test-identity-key-xyz";
        let enc = "YYPh5PxAWsh+DuDY8n7Fitk6rtzG1HAQWwhebe7gJx768wVeJMdmiremCVIebBCFhY/WXuSNnBAiNgocmQUTF1uSIieuWr/5huuchtgqQVJQf1WqjBeGQYNfOxzIN3qg2BEcIi2SptyNueNvjrYRy7G7KklNxmSuPPi0eCy/LJPcgV1A8Yq/j8B7nxa5BX8phFLaBUEBsiktVmiV+Tc6CyFi2rmup+zaKrgIV5aTNbEykyRfOzTD+nJ5qAsfNC/ooQ==";
        let nonce = "AAcOFRwjKjE4P0ZN";
        let prefs = decrypt_preferences(identity_key, enc, nonce).unwrap();
        assert_eq!(prefs.theme.as_deref(), Some("dark"));
        assert_eq!(prefs.color_theme.as_deref(), Some("custom"));
        assert_eq!(prefs.accent_color.as_deref(), Some("#a855f7"));
        assert_eq!(prefs.accent_color_hover.as_deref(), Some("#c084fc"));
        assert_eq!(prefs.custom_theme_seed.as_deref(), Some("#a855f7"));
        assert_eq!(
            prefs
                .custom_theme_overrides
                .get("--bg-primary")
                .map(String::as_str),
            Some("#101014")
        );
    }

    #[test]
    fn decrypt_preferences_wrong_identity_key_fails() {
        let (enc, nonce) = encrypt_for_test("right", br#"{"theme":"dark"}"#, &[1u8; 12]);
        assert!(decrypt_preferences("wrong", &enc, &nonce).is_err());
    }

    #[test]
    fn decrypt_preferences_tampered_ciphertext_fails_authentication() {
        let (enc, nonce) = encrypt_for_test("ik", br#"{"theme":"light"}"#, &[2u8; 12]);
        let mut raw = STANDARD.decode(&enc).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        let tampered = STANDARD.encode(&raw);
        assert!(decrypt_preferences("ik", &tampered, &nonce).is_err());
    }

    #[test]
    fn decrypt_preferences_non_twelve_byte_nonce_rejected() {
        let (enc, _) = encrypt_for_test("ik", br#"{"theme":"dark"}"#, &[3u8; 12]);
        let bad_nonce = STANDARD.encode([0u8; 8]);
        assert!(decrypt_preferences("ik", &enc, &bad_nonce).is_err());
    }

    #[test]
    fn decrypt_preferences_invalid_base64_errors_not_panic() {
        let nonce = STANDARD.encode([0u8; 12]);
        assert!(decrypt_preferences("ik", "!!!not-base64", &nonce).is_err());
    }

    #[test]
    fn decrypt_preferences_missing_fields_default_to_none() {
        let (enc, nonce) = encrypt_for_test("ik", br#"{}"#, &[4u8; 12]);
        let prefs = decrypt_preferences("ik", &enc, &nonce).unwrap();
        assert!(prefs.theme.is_none());
        assert!(prefs.color_theme.is_none());
        assert!(prefs.custom_theme_overrides.is_empty());
    }

    const ROTATED_IDENTITY_KEY: &str = "old-identity-key-before-rotation";
    const ROTATED_PREFERENCES_KEK: &str = "JQdwNsWQHG/trHcZfQ+IZiMl0s1aI60vRf4UH7LwIDM=";
    const ROTATED_CIPHERTEXT: &str =
        "bGXYDj7PVX8sFQOc7BdCH8weI58W82Ruew+sKRY4bImxOu843JhTUbWR6feHisUtMTQq4WHWieL5FBEY";
    const RETIRED_CIPHERTEXT: &str = "1dor4rYpT5qRPTif9eMSjAUFfjqnYbJZjBpdlB57UqzyVWNy9oshJC2AcEkl";
    const KNOWN_NONCE: &str = "AAMGCQwPEhUYGx4h";

    fn keys<'a>(
        identity_key: Option<&'a str>,
        previous_keys: &'a [String],
        storage_keys: &'a [Zeroizing<[u8; 32]>],
        account_keys: &'a [AccountKey],
    ) -> PreferencesKeys<'a> {
        PreferencesKeys {
            identity_key,
            previous_keys,
            storage_keys,
            account_keys,
        }
    }

    fn raw_key(b64: &str) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&STANDARD.decode(b64).unwrap());
        key
    }

    #[test]
    fn rotated_preferences_key_matches_the_webcrypto_vector() {
        assert_eq!(
            STANDARD.encode(derive_preferences_key(ROTATED_IDENTITY_KEY)),
            ROTATED_PREFERENCES_KEK
        );
    }

    #[test]
    fn a_blob_sealed_before_rotation_is_unreadable_with_only_the_current_key() {
        assert!(decrypt_preferences_with_account_keys(
            "new-identity-key",
            &[],
            ROTATED_CIPHERTEXT,
            KNOWN_NONCE
        )
        .is_err());
        let failure = decrypt_preferences_with_candidates(
            &keys(Some("new-identity-key"), &[], &[], &[]),
            ROTATED_CIPHERTEXT,
            KNOWN_NONCE,
        )
        .err()
        .unwrap();
        assert_eq!(failure.candidates_tried, 1);
    }

    #[test]
    fn a_blob_sealed_before_rotation_opens_with_a_previous_identity_key() {
        let previous = vec![ROTATED_IDENTITY_KEY.to_string()];
        let prefs = decrypt_preferences_with_candidates(
            &keys(Some("new-identity-key"), &previous, &[], &[]),
            ROTATED_CIPHERTEXT,
            KNOWN_NONCE,
        )
        .ok()
        .unwrap();
        assert_eq!(prefs.show_aster_branding, Some(false));
        assert_eq!(prefs.theme.as_deref(), Some("dark"));
    }

    #[test]
    fn a_blob_sealed_before_rotation_opens_with_the_vault_legacy_kek() {
        let vault: crate::crypto::vault::VaultContents =
            serde_json::from_value(serde_json::json!({
                "identity_key": "new-identity-key",
                "legacy_keks": [{ "k": ROTATED_PREFERENCES_KEK }],
            }))
            .unwrap();
        let storage = crate::crypto::ratchet_recovery::derive_storage_base_keys(&vault, &[], 1);
        let prefs = decrypt_preferences_with_candidates(
            &keys(Some("new-identity-key"), &[], &storage, &[]),
            ROTATED_CIPHERTEXT,
            KNOWN_NONCE,
        )
        .ok()
        .unwrap();
        assert_eq!(prefs.show_aster_branding, Some(false));
    }

    #[test]
    fn a_blob_sealed_under_another_account_data_context_opens() {
        let account_key = Zeroizing::new([3u8; 32]);
        let context_key =
            crate::crypto::account_key::derive_context_key(&account_key, "astermail-calendar-v2");
        let cipher = Aes256Gcm::new_from_slice(&context_key[..]).unwrap();
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&[5u8; 12]),
                br#"{"show_aster_branding":false}"#.as_ref(),
            )
            .unwrap();
        let account_keys = vec![account_key];
        let prefs = decrypt_preferences_with_candidates(
            &keys(None, &[], &[], &account_keys),
            &STANDARD.encode(sealed),
            &STANDARD.encode([5u8; 12]),
        )
        .ok()
        .unwrap();
        assert_eq!(prefs.show_aster_branding, Some(false));
    }

    #[test]
    fn the_retired_key_opens_only_when_the_vault_holds_it() {
        assert!(decrypt_preferences_with_candidates(
            &keys(Some("undefined"), &[], &[], &[]),
            RETIRED_CIPHERTEXT,
            KNOWN_NONCE,
        )
        .is_err());
        let storage = vec![raw_key("4sDP//h1X8SaDfMlfF3ZpA1aonHUNtIXpI5RXIdKGBw=")];
        let prefs = decrypt_preferences_with_candidates(
            &keys(None, &[], &storage, &[]),
            RETIRED_CIPHERTEXT,
            KNOWN_NONCE,
        )
        .ok()
        .unwrap();
        assert_eq!(prefs.show_aster_branding, Some(false));
    }

    #[test]
    fn placeholder_identity_keys_are_not_used() {
        for placeholder in ["", "undefined", " NULL ", "NaN", "[object Object]"] {
            assert!(!is_usable_identity_key(placeholder));
        }
        assert!(is_usable_identity_key("real-key"));
        let previous = vec!["undefined".to_string()];
        assert!(preferences_candidate_keys(&keys(Some("null"), &previous, &[], &[])).is_empty());
    }
}
