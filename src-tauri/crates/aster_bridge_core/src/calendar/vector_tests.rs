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
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::crypto::{decrypt_blob, encrypt_blob_with_nonce, Binding, CalendarCryptoError};
use super::keys::{calendar_base_key, calendar_pq_salt, vault_pq_secrets, CalendarKeyring};
use crate::crypto::account_key::{AccountKey, AccountKeyring};
use crate::crypto::vault::VaultContents;

const KEYS: &str = include_str!("vectors/keys.json");
const BLOBS: &str = include_str!("vectors/blobs.json");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn key32(text: &str) -> [u8; 32] {
    <[u8; 32]>::try_from(unhex(text).as_slice()).unwrap()
}

fn vault(value: &Value) -> VaultContents {
    let mut base = serde_json::json!({ "identity_key": "" });
    for (k, v) in value.as_object().unwrap() {
        base[k] = v.clone();
    }
    serde_json::from_value(base).unwrap()
}

fn accounts(current: &Value, all: &Value) -> AccountKeyring {
    let all: Vec<AccountKey> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|k| Zeroizing::new(key32(k.as_str().unwrap())))
        .collect();
    AccountKeyring {
        current: current.as_str().map(|k| Zeroizing::new(key32(k))),
        all,
    }
}

fn keyring_for(fixture: &Value) -> CalendarKeyring {
    CalendarKeyring::build(
        &accounts(&fixture["current_account_key"], &fixture["account_keys"]),
        &vault(&fixture["vault"]),
    )
}

fn binding(case: &Value) -> Binding {
    let calendar_id = Uuid::parse_str(case["calendar_id"].as_str().unwrap()).unwrap();
    match case["event_id"].as_str() {
        Some(event) => Binding::event(calendar_id, Uuid::parse_str(event).unwrap()),
        None => Binding::calendar(calendar_id),
    }
}

fn error_name(error: CalendarCryptoError) -> &'static str {
    match error {
        CalendarCryptoError::Malformed => "Malformed",
        CalendarCryptoError::UnsupportedFormat => "UnsupportedFormat",
        CalendarCryptoError::KeyMissing => "KeyMissing",
        CalendarCryptoError::Rejected => "Rejected",
        CalendarCryptoError::NoWriteKey => "NoWriteKey",
        CalendarCryptoError::Downgrade => "Downgrade",
        CalendarCryptoError::TooLarge => "TooLarge",
    }
}

fn cases<'a>(doc: &'a Value, name: &str) -> &'a Vec<Value> {
    let list = doc[name].as_array().unwrap();
    assert!(!list.is_empty());
    list
}

#[test]
fn account_data_keys_match_the_web_client() {
    let doc: Value = serde_json::from_str(KEYS).unwrap();
    for case in cases(&doc, "accounts") {
        let account = key32(case["account_key"].as_str().unwrap());
        assert_eq!(
            hex(calendar_base_key(&account).as_slice()),
            case["base_raw"].as_str().unwrap()
        );
    }
}

#[test]
fn vault_secrets_and_key_ids_match_the_web_client() {
    let doc: Value = serde_json::from_str(KEYS).unwrap();
    for fixture in cases(&doc, "vaults") {
        let name = fixture["name"].as_str().unwrap();
        let secrets = vault_pq_secrets(&vault(&fixture["vault"]));
        let salts: Vec<String> = secrets
            .iter()
            .map(|s| hex(calendar_pq_salt(s).unwrap().as_slice()))
            .collect();
        let expected_salts: Vec<String> = fixture["pq_salts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        assert_eq!(salts, expected_salts, "{name}");
        let ring = keyring_for(fixture);
        assert_eq!(ring.has_pq(), fixture["has_pq"].as_bool().unwrap(), "{name}");
        let mut ids: Vec<String> = ring.v3_key_ids().iter().map(|id| hex(id)).collect();
        ids.sort();
        let expected_ids: Vec<String> = fixture["key_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids, expected_ids, "{name}");
        assert_eq!(
            ring.v3_write_key().map(|k| hex(k.id())),
            fixture["write_key_id"].as_str().map(str::to_string),
            "{name}"
        );
    }
}

#[test]
fn web_client_blobs_open() {
    let doc: Value = serde_json::from_str(BLOBS).unwrap();
    for case in cases(&doc, "valid") {
        let name = case["name"].as_str().unwrap();
        let ring = keyring_for(&doc["rings"][case["ring"].as_str().unwrap()]);
        let opened = decrypt_blob(
            &ring,
            case["encrypted_blob"].as_str().unwrap(),
            case["blob_nonce"].as_str().unwrap(),
            &binding(case),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            opened.plaintext.as_slice(),
            case["plaintext"].as_str().unwrap().as_bytes(),
            "{name}"
        );
        assert_eq!(u64::from(opened.format), case["format"].as_u64().unwrap(), "{name}");
        assert_eq!(opened.current, case["current"].as_bool().unwrap(), "{name}");
    }
}

#[test]
fn rust_blobs_match_the_web_client_bytes() {
    let doc: Value = serde_json::from_str(BLOBS).unwrap();
    let mut written = 0;
    for case in cases(&doc, "valid") {
        if !case["rust_writes"].as_bool().unwrap() {
            continue;
        }
        let name = case["name"].as_str().unwrap();
        let ring = keyring_for(&doc["rings"][case["ring"].as_str().unwrap()]);
        let nonce = <[u8; 12]>::try_from(
            STANDARD
                .decode(case["blob_nonce"].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let sealed = encrypt_blob_with_nonce(
            &ring,
            case["plaintext"].as_str().unwrap().as_bytes(),
            &binding(case),
            None,
            nonce,
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(sealed.encrypted_blob, case["encrypted_blob"].as_str().unwrap(), "{name}");
        assert_eq!(sealed.blob_nonce, case["blob_nonce"].as_str().unwrap(), "{name}");
        assert_eq!(u64::from(sealed.format), case["format"].as_u64().unwrap(), "{name}");
        written += 1;
    }
    assert!(written >= 4);
}

#[test]
fn blobs_the_web_client_refuses_are_refused() {
    let doc: Value = serde_json::from_str(BLOBS).unwrap();
    for case in cases(&doc, "invalid") {
        let name = case["name"].as_str().unwrap();
        let ring = keyring_for(&doc["rings"][case["ring"].as_str().unwrap()]);
        let result = decrypt_blob(
            &ring,
            case["encrypted_blob"].as_str().unwrap(),
            case["blob_nonce"].as_str().unwrap(),
            &binding(case),
        );
        match result {
            Ok(_) => panic!("{name}: opened"),
            Err(error) => assert_eq!(error_name(error), case["rust_error"].as_str().unwrap(), "{name}"),
        }
    }
}
