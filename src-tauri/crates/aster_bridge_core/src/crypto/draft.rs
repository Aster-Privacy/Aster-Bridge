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
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::account_key::{context_keys, AccountKey, DRAFT_CONTEXT};
use crate::error::{BridgeError, Result};

const DRAFT_KEY_VERSION: &str = "astermail-draft-v2";
const LEGACY_DRAFT_KEY_VERSION: &str = "astermail-draft-v1";
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftAttachment {
    pub id: String,
    pub name: String,
    pub size: String,
    pub size_bytes: i64,
    pub mime_type: String,
    pub data_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DraftContent {
    #[serde(default)]
    pub to_recipients: Vec<String>,
    #[serde(default)]
    pub cc_recipients: Vec<String>,
    #[serde(default)]
    pub bcc_recipients: Vec<String>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<DraftAttachment>>,
}

pub struct DraftKeys<'a> {
    pub identity_key: &'a str,
    pub previous_keys: &'a [String],
    pub account_keys: &'a [AccountKey],
    pub passphrase: &'a [u8],
}

const UNCONFIRMED_FIELD: &str = "legacy_unverified";

fn is_owner_draft_key(identity_key: &str) -> bool {
    !crate::crypto::mail_legacy_retirement::is_public_identity_material(identity_key)
}

fn derive_draft_key(identity_key: &str) -> [u8; 32] {
    derive_versioned_draft_key(identity_key, DRAFT_KEY_VERSION)
}

fn derive_versioned_draft_key(identity_key: &str, version: &str) -> [u8; 32] {
    let mut material = Vec::with_capacity(identity_key.len() + version.len());
    material.extend_from_slice(identity_key.as_bytes());
    material.extend_from_slice(version.as_bytes());
    let digest = Sha256::digest(&material);
    material.zeroize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

pub fn encrypt_draft_content(content: &DraftContent, identity_key: &str) -> Result<(String, String)> {
    use rand_core::{OsRng, RngCore};

    if !is_owner_draft_key(identity_key) {
        return Err(BridgeError::Crypto(
            "refusing to seal a draft without a private identity key".to_string(),
        ));
    }
    let plaintext = serde_json::to_string(content)
        .map_err(|e| BridgeError::Crypto(format!("draft serialize: {}", e)))?;

    let mut key = derive_draft_key(identity_key);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| BridgeError::Crypto(format!("cipher init: {}", e)))?;
    key.zeroize();

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| BridgeError::Crypto("draft encrypt failed".to_string()))?;

    Ok((STANDARD.encode(&ciphertext), STANDARD.encode(nonce_bytes)))
}

pub fn decrypt_draft_content(
    encrypted_b64: &str,
    nonce_b64: &str,
    identity_key: &str,
) -> Result<DraftContent> {
    if !is_owner_draft_key(identity_key) {
        return Err(BridgeError::Crypto("draft key is not private".to_string()));
    }
    let mut key = derive_draft_key(identity_key);
    let result = decrypt_draft_content_with_key(encrypted_b64, nonce_b64, &key);
    key.zeroize();
    result
}

pub fn decrypt_draft_content_with_keys(
    encrypted_b64: &str,
    nonce_b64: &str,
    keys: &DraftKeys<'_>,
) -> Result<DraftContent> {
    let first = decrypt_draft_content(encrypted_b64, nonce_b64, keys.identity_key);
    if opened(&first) {
        return first;
    }
    for previous_key in keys.previous_keys.iter().filter(|k| is_owner_draft_key(k)) {
        for version in [DRAFT_KEY_VERSION, LEGACY_DRAFT_KEY_VERSION] {
            let mut key = derive_versioned_draft_key(previous_key, version);
            let result = decrypt_draft_content_with_key(encrypted_b64, nonce_b64, &key);
            key.zeroize();
            if opened(&result) {
                return result;
            }
        }
    }
    for key in context_keys(keys.account_keys, DRAFT_CONTEXT) {
        let result = decrypt_draft_content_with_key(encrypted_b64, nonce_b64, &key);
        if opened(&result) {
            return result;
        }
    }
    let result = decrypt_draft_envelope(encrypted_b64, nonce_b64, keys);
    if opened(&result) {
        return result;
    }
    first
}

fn opened(result: &Result<DraftContent>) -> bool {
    matches!(result, Ok(_) | Err(BridgeError::DraftUnconfirmed))
}

fn decrypt_draft_envelope(
    encrypted_b64: &str,
    nonce_b64: &str,
    keys: &DraftKeys<'_>,
) -> Result<DraftContent> {
    if nonce_b64.is_empty() && !is_armored_pgp_b64(encrypted_b64) {
        return Err(BridgeError::Crypto("draft envelope is not encrypted".to_string()));
    }
    if crate::crypto::envelope::is_storage_key_envelope_nonce(nonce_b64) {
        let storage_keys = crate::crypto::envelope::remembered_storage_envelope_keys();
        return open_storage_key_draft(encrypted_b64, &storage_keys);
    }
    let identity_key = Some(keys.identity_key).filter(|k| is_owner_draft_key(k));
    let previous_keys: Vec<String> = keys
        .previous_keys
        .iter()
        .filter(|k| is_owner_draft_key(k))
        .cloned()
        .collect();
    let previous_keys = Zeroizing::new(previous_keys);
    let (plaintext, origin) = crate::crypto::envelope::decrypt_envelope_noting_origin(
        encrypted_b64,
        Some(nonce_b64),
        keys.passphrase,
        identity_key,
        &previous_keys,
        &[],
    )?;
    let plaintext = Zeroizing::new(plaintext);
    if !origin.authenticated() {
        return Err(BridgeError::Crypto("draft envelope is not signed by the owner".to_string()));
    }
    draft_content_from_json(&plaintext)
}

fn open_storage_key_draft(
    encrypted_b64: &str,
    storage_keys: &[Zeroizing<[u8; 32]>],
) -> Result<DraftContent> {
    let own_keys: Vec<Zeroizing<[u8; 32]>> = storage_keys
        .iter()
        .filter(|key| !crate::crypto::ratchet_recovery::is_public_storage_key(key))
        .cloned()
        .collect();
    let plaintext = Zeroizing::new(crate::crypto::envelope::decrypt_storage_key_envelope(
        encrypted_b64,
        &own_keys,
    )?);
    draft_content_from_json(&plaintext)
}

fn draft_content_from_json(plaintext: &str) -> Result<DraftContent> {
    let value: serde_json::Value = serde_json::from_str(plaintext)
        .map_err(|e| BridgeError::Crypto(format!("draft json parse: {}", e)))?;
    if !value.is_object() {
        return Err(BridgeError::Crypto("draft envelope is not an object".to_string()));
    }
    refuse_unconfirmed(&value)?;
    Ok(draft_content_from_value(&value))
}

fn is_armored_pgp_b64(encrypted_b64: &str) -> bool {
    STANDARD
        .decode(encrypted_b64)
        .map(|bytes| bytes.starts_with(b"-----BEGIN PGP MESSAGE-----"))
        .unwrap_or(false)
}

fn address_list(value: Option<&serde_json::Value>) -> Vec<String> {
    let Some(entries) = value.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| match entry {
            serde_json::Value::String(s) => Some(s.trim().to_string()),
            serde_json::Value::Object(o) => o
                .get("email")
                .and_then(|e| e.as_str())
                .map(|e| e.trim().to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn first_string(value: &serde_json::Value, keys: &[&str]) -> String {
    keys.iter()
        .filter_map(|key| value.get(*key).and_then(|v| v.as_str()))
        .find(|s| !s.is_empty())
        .unwrap_or_default()
        .to_string()
}

fn draft_content_from_value(value: &serde_json::Value) -> DraftContent {
    let pick = |primary: &str, alias: &str| value.get(primary).or_else(|| value.get(alias));
    DraftContent {
        to_recipients: address_list(pick("to_recipients", "to")),
        cc_recipients: address_list(pick("cc_recipients", "cc")),
        bcc_recipients: address_list(pick("bcc_recipients", "bcc")),
        subject: first_string(value, &["subject"]),
        message: first_string(
            value,
            &["message", "body_html", "html_body", "body_text", "text_body"],
        ),
        attachments: value
            .get("attachments")
            .and_then(|a| serde_json::from_value(a.clone()).ok()),
    }
}

fn decrypt_draft_content_with_key(
    encrypted_b64: &str,
    nonce_b64: &str,
    key: &[u8; 32],
) -> Result<DraftContent> {
    let ciphertext = STANDARD
        .decode(encrypted_b64)
        .map_err(|e| BridgeError::Crypto(format!("draft data decode: {}", e)))?;
    let nonce_bytes = STANDARD
        .decode(nonce_b64)
        .map_err(|e| BridgeError::Crypto(format!("draft nonce decode: {}", e)))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(BridgeError::Crypto("invalid draft nonce length".to_string()));
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| BridgeError::Crypto(format!("cipher init: {}", e)))?;

    let plaintext = super::field_binding::open_generic(&cipher, &nonce_bytes, &ciphertext)
        .ok_or_else(|| BridgeError::Crypto("draft decrypt failed".to_string()))?;

    let value: serde_json::Value = serde_json::from_slice(&plaintext)
        .map_err(|e| BridgeError::Crypto(format!("draft json parse: {}", e)))?;
    refuse_unconfirmed(&value)?;
    serde_json::from_value(value)
        .map_err(|e| BridgeError::Crypto(format!("draft json parse: {}", e)))
}

fn refuse_unconfirmed(value: &serde_json::Value) -> Result<()> {
    if value.get(UNCONFIRMED_FIELD).is_some() {
        return Err(BridgeError::DraftUnconfirmed);
    }
    Ok(())
}

pub fn draft_content_hash(encrypted_b64: &str) -> String {
    STANDARD.encode(Sha256::digest(encrypted_b64.as_bytes()))
}

#[cfg(test)]
pub(crate) fn encrypt_unconfirmed_draft_for_tests(identity_key: &str) -> (String, String) {
    let cipher = Aes256Gcm::new_from_slice(&derive_draft_key(identity_key)).unwrap();
    let nonce = [7u8; NONCE_LEN];
    let plaintext = br#"{"subject":"planted","message":"x","legacy_unverified":true}"#;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
        .unwrap();
    (STANDARD.encode(ciphertext), STANDARD.encode(nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_content() -> DraftContent {
        DraftContent {
            to_recipients: vec!["a@example.com".to_string()],
            cc_recipients: vec!["b@example.com".to_string()],
            bcc_recipients: vec![],
            subject: "Hello".to_string(),
            message: "<p>Body</p>".to_string(),
            attachments: None,
        }
    }

    #[test]
    fn draft_content_round_trips() {
        let content = sample_content();
        let (enc, nonce) = encrypt_draft_content(&content, "test-identity-key").unwrap();
        let out = decrypt_draft_content(&enc, &nonce, "test-identity-key").unwrap();
        assert_eq!(out.subject, "Hello");
        assert_eq!(out.to_recipients, vec!["a@example.com"]);
        assert_eq!(out.cc_recipients, vec!["b@example.com"]);
        assert_eq!(out.message, "<p>Body</p>");
    }

    #[test]
    fn draft_decrypt_wrong_key_fails() {
        let content = sample_content();
        let (enc, nonce) = encrypt_draft_content(&content, "key-one").unwrap();
        assert!(decrypt_draft_content(&enc, &nonce, "key-two").is_err());
    }

    #[test]
    fn draft_key_matches_web_derivation() {
        let key = derive_draft_key("ik");
        let expected = Sha256::digest("ikastermail-draft-v2".as_bytes());
        assert_eq!(key.as_slice(), expected.as_slice());
    }

    #[test]
    fn draft_json_field_names_match_web() {
        let content = sample_content();
        let json = serde_json::to_value(&content).unwrap();
        assert!(json.get("to_recipients").is_some());
        assert!(json.get("cc_recipients").is_some());
        assert!(json.get("bcc_recipients").is_some());
        assert!(json.get("subject").is_some());
        assert!(json.get("message").is_some());
        assert!(json.get("attachments").is_none());
    }

    const PASS: &str = "vault passphrase 7";

    fn keys<'a>(identity_key: &'a str, previous_keys: &'a [String]) -> DraftKeys<'a> {
        DraftKeys {
            identity_key,
            previous_keys,
            account_keys: &[],
            passphrase: PASS.as_bytes(),
        }
    }

    fn encrypt_with(key: &[u8; 32], plaintext: &[u8]) -> (String, String) {
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let nonce = [9u8; NONCE_LEN];
        let ct = cipher.encrypt(Nonce::from_slice(&nonce), plaintext).unwrap();
        (STANDARD.encode(ct), STANDARD.encode(nonce))
    }

    #[test]
    fn drafts_open_with_previous_identity_keys_in_both_versions() {
        let previous = vec!["old-ik".to_string()];
        let (enc, nonce) = encrypt_draft_content(&sample_content(), "old-ik").unwrap();
        assert!(decrypt_draft_content(&enc, &nonce, "new-ik").is_err());
        let out = decrypt_draft_content_with_keys(&enc, &nonce, &keys("new-ik", &previous)).unwrap();
        assert_eq!(out.subject, "Hello");

        let v1_key = derive_versioned_draft_key("old-ik", LEGACY_DRAFT_KEY_VERSION);
        let (enc, nonce) = encrypt_with(&v1_key, br#"{"subject":"v1 draft"}"#);
        let out = decrypt_draft_content_with_keys(&enc, &nonce, &keys("new-ik", &previous)).unwrap();
        assert_eq!(out.subject, "v1 draft");
        assert!(decrypt_draft_content_with_keys(&enc, &nonce, &keys("new-ik", &[])).is_err());
    }

    #[test]
    fn current_identity_key_wins_over_previous_keys() {
        let previous = vec!["old-ik".to_string()];
        let (enc, nonce) = encrypt_draft_content(&sample_content(), "new-ik").unwrap();
        let out = decrypt_draft_content_with_keys(&enc, &nonce, &keys("new-ik", &previous)).unwrap();
        assert_eq!(out.message, "<p>Body</p>");
    }

    #[test]
    fn pgp_sealed_draft_opens_with_a_protected_key() {
        let owner = crate::crypto::account_key::tests::protected_keypair(PASS);
        let owner_armored = owner.to_armored().unwrap();
        let payload = serde_json::json!({
            "to": [{"email": " a@example.com ", "name": "A"}, "b@example.com", 5],
            "cc_recipients": ["c@example.com"],
            "subject": "sealed",
            "body_html": "<p>hi</p>",
        })
        .to_string();
        let armored = aster_crypto::encrypt_and_sign_with_passphrase(
            payload.as_bytes(),
            &[&owner.public_key()],
            &owner,
            PASS,
        )
        .unwrap();
        let enc = STANDARD.encode(armored);

        let out = decrypt_draft_content_with_keys(&enc, "", &keys(&owner_armored, &[])).unwrap();
        assert_eq!(out.to_recipients, vec!["a@example.com", "b@example.com"]);
        assert_eq!(out.cc_recipients, vec!["c@example.com"]);
        assert_eq!(out.subject, "sealed");
        assert_eq!(out.message, "<p>hi</p>");

        let wrong = DraftKeys {
            passphrase: b"wrong",
            ..keys(&owner_armored, &[])
        };
        assert!(decrypt_draft_content_with_keys(&enc, "", &wrong).is_err());
    }

    #[test]
    fn unsigned_pgp_draft_is_rejected() {
        let owner = crate::crypto::account_key::tests::protected_keypair(PASS);
        let owner_armored = owner.to_armored().unwrap();
        let payload = br#"{"to_recipients":["victim@example.com"],"bcc_recipients":["planted@example.com"],"subject":"planted"}"#;
        let armored = aster_crypto::encrypt_message(payload, &[&owner.public_key()]).unwrap();
        let enc = STANDARD.encode(armored);
        assert!(decrypt_draft_content_with_keys(&enc, "", &keys(&owner_armored, &[])).is_err());
    }

    #[test]
    fn pgp_draft_signed_by_another_key_is_rejected() {
        let owner = crate::crypto::account_key::tests::protected_keypair(PASS);
        let owner_armored = owner.to_armored().unwrap();
        let stranger = aster_crypto::generate_keypair("Bob", "bob@astermail.org").unwrap();
        let armored = aster_crypto::encrypt_and_sign_with_passphrase(
            br#"{"bcc_recipients":["planted@example.com"],"subject":"planted"}"#,
            &[&owner.public_key()],
            &stranger,
            "",
        )
        .unwrap();
        let enc = STANDARD.encode(armored);
        assert!(decrypt_draft_content_with_keys(&enc, "", &keys(&owner_armored, &[])).is_err());
    }

    #[test]
    fn pgp_draft_signed_by_a_previous_owner_key_opens() {
        let old = crate::crypto::account_key::tests::protected_keypair(PASS);
        let current = crate::crypto::account_key::tests::protected_keypair(PASS);
        let previous = vec![old.to_armored().unwrap()];
        let armored = aster_crypto::encrypt_and_sign_with_passphrase(
            br#"{"subject":"older draft"}"#,
            &[&old.public_key()],
            &old,
            PASS,
        )
        .unwrap();
        let enc = STANDARD.encode(armored);
        let current_armored = current.to_armored().unwrap();
        let out =
            decrypt_draft_content_with_keys(&enc, "", &keys(&current_armored, &previous)).unwrap();
        assert_eq!(out.subject, "older draft");
    }

    #[test]
    fn drafts_sealed_under_public_key_material_are_rejected() {
        let previous = vec!["undefined".to_string(), "null".to_string(), String::new()];
        for public in ["undefined", "null", "", " "] {
            for version in [DRAFT_KEY_VERSION, LEGACY_DRAFT_KEY_VERSION] {
                let key = derive_versioned_draft_key(public, version);
                let payload = serde_json::to_vec(&sample_content()).unwrap();
                let (enc, nonce) = encrypt_with(&key, &payload);
                assert!(decrypt_draft_content_with_keys(&enc, &nonce, &keys(public, &[])).is_err());
                assert!(decrypt_draft_content_with_keys(&enc, &nonce, &keys("real-ik", &previous)).is_err());
            }
            let json = serde_json::to_string(&sample_content()).unwrap();
            let mut ekey = crate::crypto::envelope::derive_envelope_key(
                public.as_bytes(),
                crate::crypto::envelope::ENVELOPE_VERSION_DEFAULT.as_bytes(),
            )
            .unwrap();
            let (enc, nonce) = encrypt_with(&ekey, json.as_bytes());
            ekey.zeroize();
            assert!(decrypt_draft_content_with_keys(&enc, &nonce, &keys(public, &[])).is_err());
            assert!(decrypt_draft_content_with_keys(&enc, &nonce, &keys("real-ik", &previous)).is_err());
        }
    }

    #[test]
    fn storage_key_drafts_open_only_under_private_storage_keys() {
        let json = serde_json::to_string(&sample_content()).unwrap();
        let salt = [7u8; 16];
        let iv = [9u8; 12];
        for (material, context) in [
            ("undefined", "astermail-envelope-v1"),
            ("undefined", "astermail-import-v1"),
            ("undefined", "astermail-draft-v2"),
            ("null", "astermail-draft-v2"),
            ("", "astermail-draft-v1"),
        ] {
            let mut hasher = Sha256::new();
            hasher.update(material.as_bytes());
            hasher.update(context.as_bytes());
            let public: [u8; 32] = hasher.finalize().into();
            let enc = crate::crypto::envelope::seal_storage_key_envelope(&json, &public, &salt, &iv)
                .unwrap();
            assert!(open_storage_key_draft(&enc, &[Zeroizing::new(public)]).is_err());
        }
        let private = [42u8; 32];
        let enc = crate::crypto::envelope::encrypt_storage_key_envelope(&json, &private).unwrap();
        let opened = open_storage_key_draft(&enc, &[Zeroizing::new(private)]).unwrap();
        assert_eq!(opened.subject, sample_content().subject);
    }

    #[test]
    fn drafts_are_never_sealed_under_public_key_material() {
        for public in ["undefined", "null", ""] {
            assert!(encrypt_draft_content(&sample_content(), public).is_err());
        }
    }

    #[test]
    fn unencrypted_draft_payload_is_rejected() {
        let enc = STANDARD.encode(br#"{"subject":"planted"}"#);
        assert!(decrypt_draft_content_with_keys(&enc, "", &keys("ik", &[])).is_err());
        let enc = STANDARD.encode(br#""just a string""#);
        assert!(decrypt_draft_content_with_keys(&enc, "", &keys("ik", &[])).is_err());
    }

    #[test]
    fn drafts_marked_as_unconfirmed_are_refused() {
        let key = derive_draft_key("test-identity-key");
        let (enc, nonce) = encrypt_with(
            &key,
            serde_json::to_string(&sample_content())
                .unwrap()
                .replacen('{', r#"{"legacy_unverified":true,"#, 1)
                .as_bytes(),
        );
        assert!(matches!(
            decrypt_draft_content(&enc, &nonce, "test-identity-key"),
            Err(BridgeError::DraftUnconfirmed)
        ));
        let previous = vec!["test-identity-key".to_string()];
        assert!(matches!(
            decrypt_draft_content_with_keys(&enc, &nonce, &keys("newer-key", &previous)),
            Err(BridgeError::DraftUnconfirmed)
        ));

        let sealed = crate::crypto::envelope::encrypt_pbkdf2_envelope(
            r#"{"subject":"marked","legacy_unverified":true}"#,
            PASS.as_bytes(),
        )
        .unwrap();
        let marker = crate::crypto::envelope::pbkdf2_envelope_nonce_marker();
        assert!(decrypt_draft_content_with_keys(&sealed, &marker, &keys("ik", &[])).is_err());
    }

    #[test]
    fn password_sealed_draft_opens_through_the_envelope_path() {
        let sealed = crate::crypto::envelope::encrypt_pbkdf2_envelope(
            r#"{"subject":"sealed with pass"}"#,
            PASS.as_bytes(),
        )
        .unwrap();
        let marker = crate::crypto::envelope::pbkdf2_envelope_nonce_marker();
        let out = decrypt_draft_content_with_keys(&sealed, &marker, &keys("ik", &[])).unwrap();
        assert_eq!(out.subject, "sealed with pass");
        let wrong = DraftKeys {
            passphrase: b"wrong",
            ..keys("ik", &[])
        };
        assert!(decrypt_draft_content_with_keys(&sealed, &marker, &wrong).is_err());
    }

    #[test]
    fn draft_content_missing_fields_default() {
        let parsed: DraftContent = serde_json::from_str(r#"{"subject":"x"}"#).unwrap();
        assert_eq!(parsed.subject, "x");
        assert!(parsed.to_recipients.is_empty());
        assert!(parsed.attachments.is_none());
    }
}
