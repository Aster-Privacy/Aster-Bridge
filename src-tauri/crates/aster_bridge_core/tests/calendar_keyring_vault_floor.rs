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
#![cfg(feature = "test-support")]

use std::sync::OnceLock;

use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroizing;

use aster_bridge_core::api_client::ApiClient;
use aster_bridge_core::auth::session::{decrypt_vault_key_material, Session};
use aster_bridge_core::auth::vault_floor;
use aster_bridge_core::calendar::crypto::{write_format, FORMAT_V2, FORMAT_V3};
use aster_bridge_core::calendar::keys::{calendar_pq_secret, load_calendar_keyring, CalendarKeyring};
use aster_bridge_core::crypto::inbound::InboundKeyCandidate;
use aster_bridge_core::crypto::ratchet_recovery::RecoveryMaterial;
use aster_bridge_core::crypto::vault::encrypt_vault_for_test;

const VAULT_PASSPHRASE: &str = "calendar-floor-passphrase";

fn floor_dir() -> &'static tempfile::TempDir {
    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        vault_floor::use_data_dir(dir.path());
        dir
    })
}

fn identity(name: &str) -> aster_crypto::KeyPair {
    aster_crypto::generate_keypair_with_password(
        name,
        &format!("{}@example.invalid", name),
        Zeroizing::new(VAULT_PASSPHRASE.to_string()),
    )
    .unwrap()
}

fn account_token(owner: &aster_crypto::KeyPair) -> String {
    let payload = format!(
        r#"{{"type":"aster-account-key","version":1,"key":"{}"}}"#,
        STANDARD.encode([0x5au8; 32])
    );
    let owner_pub = owner.public_key();
    let armored = aster_crypto::encrypt_and_sign_with_passphrase(
        payload.as_bytes(),
        &[&owner_pub],
        owner,
        VAULT_PASSPHRASE,
    )
    .unwrap();
    String::from_utf8(armored).unwrap()
}

fn sealed_vault(contents: serde_json::Value) -> (String, String) {
    encrypt_vault_for_test(
        serde_json::to_vec(&contents).unwrap().as_slice(),
        VAULT_PASSPHRASE.as_bytes(),
    )
}

async fn key_server(vault: (String, String), token: String) -> String {
    let (encrypted_vault, vault_nonce) = vault;
    let app = Router::new()
        .route(
            "/crypto/v1/keys/vault",
            get(move || {
                let encrypted_vault = encrypted_vault.clone();
                let vault_nonce = vault_nonce.clone();
                async move {
                    Json(json!({
                        "encrypted_vault": encrypted_vault,
                        "vault_nonce": vault_nonce,
                        "vault_format": 2
                    }))
                }
            }),
        )
        .route(
            "/crypto/v1/keys/account-key",
            get(move || {
                let token = token.clone();
                async move { Json(json!({ "token": token })) }
            }),
        )
        .route(
            "/settings/v1/preferences",
            get(|| async { Json(json!({ "encrypted_preferences": null, "preferences_nonce": null })) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{}", port)
}

fn session(user_id: Uuid) -> Session {
    Session {
        user_id,
        username: "floor".to_string(),
        email: "floor@example.invalid".to_string(),
        access_token: Zeroizing::new("floor-token".to_string()),
        refresh_token: None,
        vault_passphrase: VAULT_PASSPHRASE.as_bytes().to_vec(),
        identity_key: None,
        data_kek: None,
        ratchet_identity_public: None,
        ratchet_keys: Vec::new(),
        inbound_keys: Vec::new(),
        send_identities: Vec::new(),
        default_sender_id: None,
        account_keys: Vec::new(),
        previous_keys: Zeroizing::new(Vec::new()),
        ratchet_recovery: RecoveryMaterial::default(),
        external_pgp_key: None,
    }
}

struct Account {
    user_id: Uuid,
    old: aster_crypto::KeyPair,
    new: aster_crypto::KeyPair,
    old_armored: String,
    new_armored: String,
    pq_seed: String,
}

fn rotated_account() -> Account {
    floor_dir();
    let user_id = Uuid::new_v4();
    let old = identity("old");
    let new = identity("new");
    let old_armored = old.to_armored().unwrap();
    let new_armored = new.to_armored().unwrap();
    let pq_seed = STANDARD.encode([0x11u8; 64]);
    let current = sealed_vault(json!({
        "identity_key": new_armored,
        "previous_keys": [old_armored],
        "ratchet_pq_identity_seed": pq_seed,
    }));
    let material =
        decrypt_vault_key_material(&current.0, &current.1, None, VAULT_PASSPHRASE.as_bytes()).unwrap();
    vault_floor::record_vault(&user_id, &material).unwrap();
    Account {
        user_id,
        old,
        new,
        old_armored,
        new_armored,
        pq_seed,
    }
}

async fn load(vault: serde_json::Value, token: String, session: Session) -> Result<CalendarKeyring, String> {
    let base = key_server(sealed_vault(vault), token).await;
    let client = ApiClient::new_with_base_url(&base);
    let session = RwLock::new(session);
    load_calendar_keyring(&client, &session).await.map_err(|e| e.to_string())
}

fn write_id(ring: &CalendarKeyring) -> Option<[u8; 16]> {
    ring.v3_write_key().map(|k| *k.id())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_earlier_vault_is_refused() {
    let account = rotated_account();
    let replayed = json!({ "identity_key": account.old_armored });
    let refused = load(replayed, account_token(&account.old), session(account.user_id)).await;
    let err = refused.err().expect("the calendar keyring loaded a vault the sign-in floor refuses");
    assert!(err.contains("earlier copy"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_earlier_vault_is_refused_even_when_the_session_holds_the_current_identity() {
    let account = rotated_account();
    let mut current = session(account.user_id);
    current.identity_key = Some(account.new_armored.clone());
    let replayed = json!({
        "identity_key": account.old_armored,
        "previous_keys": [account.new_armored],
    });
    assert!(load(replayed, account_token(&account.new), current).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_current_vault_loads_a_writable_pq_ring() {
    let account = rotated_account();
    let vault = json!({
        "identity_key": account.new_armored,
        "previous_keys": [account.old_armored],
        "ratchet_pq_identity_seed": account.pq_seed,
    });
    let ring = load(vault, account_token(&account.new), session(account.user_id))
        .await
        .expect("current vault");
    assert!(ring.can_read());
    assert!(ring.can_write());
    assert!(ring.has_pq());
    assert_eq!(write_format(&ring, None), Ok(FORMAT_V3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_missing_its_pq_seed_reads_with_the_session_pq_key_but_never_writes_v2() {
    let account = rotated_account();
    let full = json!({
        "identity_key": account.new_armored,
        "previous_keys": [account.old_armored],
        "ratchet_pq_identity_seed": account.pq_seed,
    });
    let expected = load(full, account_token(&account.new), session(account.user_id))
        .await
        .expect("current vault");

    let secret = calendar_pq_secret(None, Some(&account.pq_seed)).unwrap();
    let mut signed_in = session(account.user_id);
    signed_in.inbound_keys = vec![InboundKeyCandidate {
        ecdh_secret_d: vec![7u8; 32],
        pq_decap_key: Some(secret.to_vec()),
        owner: None,
    }];
    let stripped = json!({
        "identity_key": account.new_armored,
        "previous_keys": [account.old_armored],
    });
    let ring = load(stripped, account_token(&account.new), signed_in)
        .await
        .expect("stripped vault");
    assert!(ring.has_pq());
    assert!(write_id(&ring).is_none());
    assert!(write_format(&ring, None).is_err());
    assert!(write_format(&ring, Some(FORMAT_V3)).is_err());
    let vault_write = write_id(&expected).expect("vault write key");
    assert!(ring.v3_key(&vault_write).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_pq_keys_accepts_a_vault_without_them() {
    let account = rotated_account();
    let mut signed_in = session(account.user_id);
    signed_in.inbound_keys = vec![InboundKeyCandidate {
        ecdh_secret_d: vec![7u8; 32],
        pq_decap_key: Some(vec![1u8; 12]),
        owner: None,
    }];
    let vault = json!({
        "identity_key": account.new_armored,
        "previous_keys": [account.old_armored],
    });
    let ring = load(vault, account_token(&account.new), signed_in).await.expect("vault");
    assert!(!ring.has_pq());
    assert!(ring.can_write());
    assert_eq!(write_format(&ring, None), Ok(FORMAT_V2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_signed_in_identity_opens_the_account_key() {
    let account = rotated_account();
    let other = identity("other").to_armored().unwrap();
    let mut signed_in = session(account.user_id);
    signed_in.identity_key = Some(account.new_armored.clone());
    let vault = json!({
        "identity_key": other,
        "ratchet_pq_identity_seed": account.pq_seed,
    });
    let ring = load(vault, account_token(&account.new), signed_in).await.expect("vault");
    assert!(ring.can_write());
    assert_eq!(write_format(&ring, None), Ok(FORMAT_V3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrelated_token_gives_no_write_key() {
    let account = rotated_account();
    let stranger = identity("stranger");
    let vault = json!({
        "identity_key": account.new_armored,
        "previous_keys": [account.old_armored],
        "ratchet_pq_identity_seed": account.pq_seed,
    });
    let ring = load(vault, account_token(&stranger), session(account.user_id))
        .await
        .expect("vault");
    assert!(!ring.can_write());
    assert!(write_format(&ring, None).is_err());
}
