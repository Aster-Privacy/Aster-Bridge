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
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api_client::ApiClient;
use crate::auth::session::Session;
use crate::crypto::account_key::{load_account_keys, merge_account_keys, AccountKey};
use crate::crypto::preferences::{
    read_account_preferences, is_usable_identity_key, PreferencesKeys, UserPreferences,
};

const BRANDING_SHOWN_WHEN_UNSET: bool = true;
const BRANDING_SHOWN_WHEN_UNREADABLE: bool = false;

fn last_known_choices() -> &'static Mutex<HashMap<Uuid, bool>> {
    static CHOICES: OnceLock<Mutex<HashMap<Uuid, bool>>> = OnceLock::new();
    CHOICES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn remember_choice(user_id: Uuid, shows_branding: bool) {
    if let Ok(mut choices) = last_known_choices().lock() {
        choices.insert(user_id, shows_branding);
    }
}

fn recall_choice(user_id: Uuid) -> Option<bool> {
    last_known_choices()
        .lock()
        .ok()
        .and_then(|choices| choices.get(&user_id).copied())
}

struct PreferenceKeyMaterial {
    owner: Uuid,
    identity_key: Option<Zeroizing<String>>,
    previous_keys: Zeroizing<Vec<String>>,
    account_keys: Vec<AccountKey>,
    passphrase: Zeroizing<Vec<u8>>,
}

impl PreferenceKeyMaterial {
    async fn capture(session: &Arc<RwLock<Session>>) -> Self {
        let s = session.read().await;
        Self {
            owner: s.user_id,
            identity_key: s.identity_key.clone().map(Zeroizing::new),
            previous_keys: s.previous_keys.clone(),
            account_keys: s.account_keys.clone(),
            passphrase: Zeroizing::new(s.vault_passphrase.clone()),
        }
    }

    fn usable_identity_key(&self) -> Option<&str> {
        self.identity_key
            .as_deref()
            .map(String::as_str)
            .filter(|k| is_usable_identity_key(k))
    }

    fn open(&self, response: &crate::api_client::PreferencesResponse) -> Result<Option<UserPreferences>, crate::error::BridgeError> {
        let keys = PreferencesKeys {
            identity_key: self.usable_identity_key(),
            previous_keys: &self.previous_keys,
            account_keys: &self.account_keys,
        };
        read_account_preferences(&self.owner, &keys, response)
    }

    async fn reload_account_keys(
        &mut self,
        session: &Arc<RwLock<Session>>,
        client: &ApiClient,
        access_token: &str,
    ) -> bool {
        let Some(identity_key) = self.usable_identity_key() else {
            return false;
        };
        let loaded = load_account_keys(
            client,
            access_token,
            identity_key,
            &self.previous_keys,
            &self.passphrase,
        )
        .await;
        let before = self.account_keys.len();
        merge_account_keys(&mut self.account_keys, loaded.clone());
        merge_account_keys(&mut session.write().await.account_keys, loaded);
        self.account_keys.len() > before
    }
}

async fn read_branding_choice(
    session: &Arc<RwLock<Session>>,
    client: &ApiClient,
    access_token: &str,
) -> Option<bool> {
    let mut material = PreferenceKeyMaterial::capture(session).await;
    if material.usable_identity_key().is_none() {
        tracing::warn!("the session has no identity key; reading the watermark setting with fallback keys only");
    }
    let response = match client.get_preferences(access_token).await {
        Ok(response) => response,
        Err(e) => {
            tracing::warn!("could not read the watermark setting: {}", e);
            return None;
        }
    };
    let preferences = match material.open(&response) {
        Ok(preferences) => preferences,
        Err(_) => {
            if !material
                .reload_account_keys(session, client, access_token)
                .await
            {
                return None;
            }
            material.open(&response).ok()?
        }
    };
    Some(
        preferences
            .and_then(|prefs| prefs.show_aster_branding)
            .unwrap_or(BRANDING_SHOWN_WHEN_UNSET),
    )
}

pub async fn apply_branding_preference(
    payload: &mut Value,
    session: &Arc<RwLock<Session>>,
    client: &ApiClient,
    access_token: &str,
) {
    let user_id = session.read().await.user_id;
    let shows_branding = match read_branding_choice(session, client, access_token).await {
        Some(choice) => {
            remember_choice(user_id, choice);
            choice
        }
        None => recall_choice(user_id).unwrap_or_else(|| {
            tracing::warn!("the watermark setting could not be read; sending without the footer");
            BRANDING_SHOWN_WHEN_UNREADABLE
        }),
    };
    if !shows_branding {
        payload["suppress_branding"] = json!(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::{Json, Router};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, Ordering};

    const IDENTITY_KEY: &str = "identity-key";
    const WATERMARK_OFF: &str = r#"{"show_aster_branding":false}"#;
    const WATERMARK_ON: &str = r#"{"show_aster_branding":true}"#;

    fn seal_preferences(identity_key: &str, plaintext: &str) -> Value {
        let mut hasher = Sha256::new();
        hasher.update(identity_key.as_bytes());
        hasher.update(b"astermail-preferences-v1");
        let key = hasher.finalize();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = [9u8; 12];
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
            .unwrap();
        json!({
            "encrypted_preferences": STANDARD.encode(sealed),
            "preferences_nonce": STANDARD.encode(nonce),
        })
    }

    fn session_with(identity_key: Option<&str>) -> Arc<RwLock<Session>> {
        Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: Zeroizing::new("stub".to_string()),
            refresh_token: None,
            vault_passphrase: Vec::new(),
            identity_key: identity_key.map(|k| k.to_string()),
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            send_identities: Vec::new(),
            default_sender_id: None,
            account_keys: Vec::new(),
            previous_keys: Default::default(),
            ratchet_recovery: Default::default(),
            external_pgp_key: None,
        }))
    }

    async fn client_for(app: Router) -> ApiClient {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))
    }

    async fn serve_preferences(body: Value) -> ApiClient {
        let app = Router::new().route(
            "/settings/v1/preferences",
            get(move || {
                let body = body.clone();
                async move { Json(body) }
            }),
        );
        client_for(app).await
    }

    fn outgoing() -> Value {
        json!({ "to": ["someone@example.test"], "client_source": "bridge" })
    }

    #[tokio::test]
    async fn a_turned_off_watermark_suppresses_the_footer() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let client = serve_preferences(seal_preferences(IDENTITY_KEY, WATERMARK_OFF)).await;
        let session = session_with(Some(IDENTITY_KEY));
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert_eq!(payload["suppress_branding"], true);
    }

    #[tokio::test]
    async fn a_turned_on_watermark_keeps_the_footer() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let client = serve_preferences(seal_preferences(IDENTITY_KEY, WATERMARK_ON)).await;
        let session = session_with(Some(IDENTITY_KEY));
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert!(payload.get("suppress_branding").is_none());
    }

    #[tokio::test]
    async fn an_unset_watermark_keeps_the_footer() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let client = serve_preferences(seal_preferences(IDENTITY_KEY, r#"{"theme":"dark"}"#)).await;
        let session = session_with(Some(IDENTITY_KEY));
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert!(payload.get("suppress_branding").is_none());

        let client =
            serve_preferences(json!({ "encrypted_preferences": null, "preferences_nonce": null }))
                .await;
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert!(payload.get("suppress_branding").is_none());
    }

    #[tokio::test]
    async fn the_setting_is_read_again_for_every_message() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let turned_off = Arc::new(AtomicBool::new(true));
        let flag = turned_off.clone();
        let app = Router::new().route(
            "/settings/v1/preferences",
            get(move || {
                let flag = flag.clone();
                async move {
                    let plaintext = if flag.load(Ordering::SeqCst) {
                        WATERMARK_OFF
                    } else {
                        WATERMARK_ON
                    };
                    Json(seal_preferences(IDENTITY_KEY, plaintext))
                }
            }),
        );
        let client = client_for(app).await;
        let session = session_with(Some(IDENTITY_KEY));

        let mut first = outgoing();
        apply_branding_preference(&mut first, &session, &client, "tok").await;
        assert_eq!(first["suppress_branding"], true);

        turned_off.store(false, Ordering::SeqCst);
        let mut second = outgoing();
        apply_branding_preference(&mut second, &session, &client, "tok").await;
        assert!(second.get("suppress_branding").is_none());
    }

    #[tokio::test]
    async fn a_failed_read_keeps_the_last_known_choice() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let failing = Arc::new(AtomicBool::new(false));
        let flag = failing.clone();
        let app = Router::new().route(
            "/settings/v1/preferences",
            get(move || {
                let flag = flag.clone();
                async move {
                    if flag.load(Ordering::SeqCst) {
                        (StatusCode::SERVICE_UNAVAILABLE, "down").into_response()
                    } else {
                        Json(seal_preferences(IDENTITY_KEY, WATERMARK_OFF)).into_response()
                    }
                }
            }),
        );
        let client = client_for(app).await;
        let session = session_with(Some(IDENTITY_KEY));

        let mut first = outgoing();
        apply_branding_preference(&mut first, &session, &client, "tok").await;
        assert_eq!(first["suppress_branding"], true);

        failing.store(true, Ordering::SeqCst);
        let mut second = outgoing();
        apply_branding_preference(&mut second, &session, &client, "tok").await;
        assert_eq!(second["suppress_branding"], true);
    }

    #[tokio::test]
    async fn an_unreadable_setting_with_no_history_leaves_the_footer_off() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let client = serve_preferences(seal_preferences("another-key", WATERMARK_ON)).await;
        let session = session_with(Some(IDENTITY_KEY));
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert_eq!(payload["suppress_branding"], true);

        let keyless = session_with(None);
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &keyless, &client, "tok").await;
        assert_eq!(payload["suppress_branding"], true);
    }

    #[tokio::test]
    async fn an_unreachable_setting_with_no_history_leaves_the_footer_off() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let app = Router::new().route(
            "/settings/v1/preferences",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "down").into_response() }),
        );
        let client = client_for(app).await;
        let session = session_with(Some(IDENTITY_KEY));
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert_eq!(payload["suppress_branding"], true);
    }

    #[tokio::test]
    async fn a_setting_saved_before_rotation_is_read_with_the_previous_key() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let client =
            serve_preferences(seal_preferences("key-before-rotation", WATERMARK_OFF)).await;
        let session = session_with(Some(IDENTITY_KEY));
        session.write().await.previous_keys =
            Zeroizing::new(vec!["key-before-rotation".to_string()]);
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert_eq!(payload["suppress_branding"], true);

        let client = serve_preferences(seal_preferences("key-before-rotation", WATERMARK_ON)).await;
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert!(payload.get("suppress_branding").is_none());
    }

    #[tokio::test]
    async fn an_unscoped_storage_key_cannot_restore_preferences() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let client = serve_preferences(seal_preferences("key-before-rotation", WATERMARK_ON)).await;
        let session = session_with(Some(IDENTITY_KEY));
        let mut hasher = Sha256::new();
        hasher.update(b"key-before-rotation");
        hasher.update(b"astermail-preferences-v1");
        session
            .write()
            .await
            .ratchet_recovery
            .storage_keys
            .push(Zeroizing::new(hasher.finalize().into()));
        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert_eq!(payload["suppress_branding"], true);
    }

    #[tokio::test]
    async fn account_keys_are_reloaded_once_when_the_setting_is_unreadable() {
        let (_guard, _dir) = crate::auth::vault_floor::tests::isolated_root();
        use crate::crypto::account_key::tests::{
            keypair, payload as token_payload, seal, PASSPHRASE,
        };
        use crate::crypto::account_key::{derive_context_key, PREFERENCES_CONTEXT};

        let owner = keypair("owner");
        let account_key = [4u8; 32];
        let token = seal(&token_payload(&account_key), &owner, &owner, "");
        let context_key = derive_context_key(&account_key, PREFERENCES_CONTEXT);
        let cipher = Aes256Gcm::new_from_slice(&context_key[..]).unwrap();
        let nonce = [6u8; 12];
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), WATERMARK_ON.as_bytes())
            .unwrap();
        let blob = json!({
            "encrypted_preferences": STANDARD.encode(sealed),
            "preferences_nonce": STANDARD.encode(nonce),
        });
        let token_fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = token_fetches.clone();
        let app = Router::new()
            .route(
                "/settings/v1/preferences",
                get(move || {
                    let blob = blob.clone();
                    async move { Json(blob) }
                }),
            )
            .route(
                "/crypto/v1/keys/account-key",
                get(move || {
                    let token = token.clone();
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "token": token }))
                    }
                }),
            )
            .route(
                "/crypto/v1/keys/account-key/history",
                get(|| async { Json(json!({ "entries": [] })) }),
            );
        let client = client_for(app).await;
        let armored = owner.to_armored().unwrap();
        let session = session_with(Some(&armored));
        session.write().await.vault_passphrase = PASSPHRASE.as_bytes().to_vec();

        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert!(payload.get("suppress_branding").is_none());
        assert_eq!(token_fetches.load(Ordering::SeqCst), 1);
        assert_eq!(session.read().await.account_keys.len(), 1);

        let mut payload = outgoing();
        apply_branding_preference(&mut payload, &session, &client, "tok").await;
        assert!(payload.get("suppress_branding").is_none());
        assert_eq!(token_fetches.load(Ordering::SeqCst), 1);
    }
}
