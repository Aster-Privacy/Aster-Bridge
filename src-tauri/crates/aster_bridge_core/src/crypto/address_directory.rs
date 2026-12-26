//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the AGPLv3 as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// AGPLv3 for more details.
//
// You should have received a copy of the AGPLv3
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pgp::composed::cleartext::CleartextSignedMessage;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::api_client::{AddressBundleUpload, ApiClient};
use crate::crypto::account_key::own_key_pairs;
use crate::crypto::address_identity::{
    address_entry_forms, address_owner_binding_text, AddressKeyring, SignedAddressEntry,
};
use crate::crypto::recipient_trust::fetch_recipient_account_key;

const ACTIVE_REFRESH: Duration = Duration::from_secs(6 * 60 * 60);
const LOOKUP_RETRY: Duration = Duration::from_secs(10 * 60);
const ACCOUNT_KEY_LOOKUP_LIMIT: Duration = Duration::from_secs(5);
const ACCOUNT_KEY_LOOKUP_PAUSE: Duration = Duration::from_secs(60);
const INACTIVE_RETRY: Duration = Duration::from_secs(10 * 60);
const REFUSAL_HOLD: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressEntryState {
    Active,
    Inactive,
    Unconfirmed,
}

#[derive(Default)]
pub struct EntryOwner {
    pub email: String,
    pub identity_key: Option<Zeroizing<String>>,
    pub previous_keys: Zeroizing<Vec<String>>,
    pub passphrase: Zeroizing<Vec<u8>>,
}

struct AccountKeyLookupFailed;

impl EntryOwner {
    fn key_fingerprint(&self) -> String {
        self.identity_key
            .as_ref()
            .and_then(|armored| aster_crypto::import_secret_key(armored).ok())
            .map(|key_pair| key_pair.fingerprint())
            .unwrap_or_default()
    }

    async fn published_signer(
        &self,
        client: &ApiClient,
        access_token: &str,
    ) -> Result<Option<OwnerSigner>, AccountKeyLookupFailed> {
        if self.identity_key.is_none() {
            return Ok(None);
        }
        let lookup = fetch_recipient_account_key(client, access_token, &self.email);
        match tokio::time::timeout(ACCOUNT_KEY_LOOKUP_LIMIT, lookup).await {
            Ok(Ok(published)) => Ok(published.and_then(|published| self.signer_for(published))),
            Ok(Err(_)) | Err(_) => Err(AccountKeyLookupFailed),
        }
    }

    fn signer_for(&self, published_key: String) -> Option<OwnerSigner> {
        let identity_key = self.identity_key.as_ref()?;
        let passphrase = Zeroizing::new(std::str::from_utf8(&self.passphrase).ok()?.to_string());
        let fingerprint = aster_crypto::import_public_key(&published_key).ok()?.fingerprint();
        let key_pair = own_key_pairs(identity_key, &self.previous_keys)
            .into_iter()
            .find(|key_pair| key_pair.fingerprint() == fingerprint)?;
        Some(OwnerSigner { published_key, key_pair, passphrase })
    }
}

struct OwnerSigner {
    published_key: String,
    key_pair: aster_crypto::KeyPair,
    passphrase: Zeroizing<String>,
}

impl OwnerSigner {
    fn sign(&self, entry: &SignedAddressEntry) -> Option<String> {
        let text = address_owner_binding_text(entry)?;
        let armored = CleartextSignedMessage::sign(rand::rngs::OsRng, &text, self.key_pair.secret_key(), || {
            self.passphrase.to_string()
        })
        .ok()?
        .to_armored_string(Default::default())
        .ok()?;
        aster_crypto::verify_cleartext_signature(&self.published_key, &armored).ok()??;
        Some(STANDARD.encode(armored))
    }
}

#[derive(Serialize)]
struct AddressEntryUpload {
    #[serde(flatten)]
    entry: SignedAddressEntry,
    owner_signature: Option<String>,
}

fn published_keys(keyring: &AddressKeyring, owner: &EntryOwner) -> String {
    format!("{}:{}", keyring.fingerprint(), owner.key_fingerprint())
}

struct PublishedState {
    address: String,
    keys: String,
    state: AddressEntryState,
    retry_at: Instant,
}

struct DirectoryState {
    published: Vec<PublishedState>,
    unsupported_until: Option<Instant>,
    lookup_paused_until: Option<Instant>,
}

pub struct AddressEntryDirectory {
    inner: Mutex<DirectoryState>,
}

pub static ADDRESS_ENTRIES: AddressEntryDirectory = AddressEntryDirectory::new();

impl Default for AddressEntryDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressEntryDirectory {
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(DirectoryState {
                published: Vec::new(),
                unsupported_until: None,
                lookup_paused_until: None,
            }),
        }
    }

    fn with_state<R>(&self, f: impl FnOnce(&mut DirectoryState) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard)
    }

    fn cached(&self, address: &str, keys: &str, now: Instant) -> Option<AddressEntryState> {
        self.with_state(|state| {
            state
                .published
                .iter()
                .find(|known| known.address == address && known.keys == keys && now < known.retry_at)
                .map(|known| known.state)
        })
    }

    pub fn known_state(
        &self,
        keyring: &AddressKeyring,
        owner: &EntryOwner,
        address: &str,
    ) -> Option<AddressEntryState> {
        let exact = address_entry_forms(address).into_iter().next()?;
        keyring.current_identity_public()?;
        self.cached(&exact, &published_keys(keyring, owner), Instant::now())
    }

    fn is_unsupported(&self, now: Instant) -> bool {
        self.with_state(|state| state.unsupported_until.is_some_and(|until| now < until))
    }

    fn mark_unsupported(&self) {
        self.with_state(|state| state.unsupported_until = Some(Instant::now() + INACTIVE_RETRY));
    }

    async fn find_signer(
        &self,
        client: &ApiClient,
        access_token: &str,
        owner: &EntryOwner,
    ) -> Result<Option<OwnerSigner>, AccountKeyLookupFailed> {
        let now = Instant::now();
        if self.with_state(|state| state.lookup_paused_until.is_some_and(|until| now < until)) {
            return Err(AccountKeyLookupFailed);
        }
        let signer = owner.published_signer(client, access_token).await;
        if signer.is_err() {
            self.with_state(|state| state.lookup_paused_until = Some(Instant::now() + ACCOUNT_KEY_LOOKUP_PAUSE));
        }
        signer
    }

    fn record(&self, address: &str, keys: &str, outcome: AddressEntryState, retry: Duration) {
        self.with_state(|state| {
            state.published.retain(|known| known.address != address);
            state.published.push(PublishedState {
                address: address.to_string(),
                keys: keys.to_string(),
                state: outcome,
                retry_at: Instant::now() + retry,
            });
        });
    }

    pub async fn entry_state(
        &self,
        client: &ApiClient,
        access_token: &str,
        keyring: &AddressKeyring,
        owner: &EntryOwner,
        address: &str,
    ) -> AddressEntryState {
        let forms = address_entry_forms(address);
        let Some(exact) = forms.first().cloned() else {
            return AddressEntryState::Unconfirmed;
        };
        if keyring.current_identity_public().is_none() {
            return AddressEntryState::Unconfirmed;
        }
        let keys = published_keys(keyring, owner);
        let now = Instant::now();
        if let Some(known) = self.cached(&exact, &keys, now) {
            return known;
        }
        if self.is_unsupported(now) {
            return AddressEntryState::Inactive;
        }
        let lookup = self.find_signer(client, access_token, owner).await;
        let lookup_failed = lookup.is_err();
        let signer = lookup.ok().flatten();
        let Some((outcome, retry)) = self.upload(client, access_token, keyring, signer.as_ref(), &exact).await else {
            return AddressEntryState::Unconfirmed;
        };
        for form in forms.iter().skip(1) {
            if self.is_unsupported(Instant::now()) {
                break;
            }
            let _ = self.upload(client, access_token, keyring, signer.as_ref(), form).await;
        }
        let sign_later = lookup_failed && outcome == AddressEntryState::Active;
        let retry = if sign_later { LOOKUP_RETRY } else { retry };
        self.record(&exact, &keys, outcome, retry);
        outcome
    }

    async fn upload(
        &self,
        client: &ApiClient,
        access_token: &str,
        keyring: &AddressKeyring,
        signer: Option<&OwnerSigner>,
        form: &str,
    ) -> Option<(AddressEntryState, Duration)> {
        let entry = keyring.sign_entry(form)?;
        let owner_signature = signer.and_then(|signer| signer.sign(&entry));
        let upload = AddressEntryUpload { entry, owner_signature };
        match client.put_address_bundle(access_token, &upload).await {
            Ok(AddressBundleUpload::Active) => Some((AddressEntryState::Active, ACTIVE_REFRESH)),
            Ok(AddressBundleUpload::Inactive) => Some((AddressEntryState::Inactive, INACTIVE_RETRY)),
            Ok(AddressBundleUpload::Rejected) => Some((AddressEntryState::Inactive, REFUSAL_HOLD)),
            Ok(AddressBundleUpload::Unsupported) => {
                self.mark_unsupported();
                Some((AddressEntryState::Inactive, INACTIVE_RETRY))
            }
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::account_key::tests::{certify_only_keypair, keypair, protected_keypair, PASSPHRASE};
    use crate::crypto::address_identity::tests::fixed_keyring;
    use crate::crypto::address_identity::verify_signed_entry;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Arc;

    const OWNER: &str = "owner@astermail.org";

    #[derive(Clone, Copy)]
    enum KeyLookup {
        Answers,
        Fails,
        Stalls,
    }

    struct FakeServer {
        status: AtomicU16,
        active: std::sync::atomic::AtomicBool,
        key_lookup: Mutex<KeyLookup>,
        account_keys: Mutex<HashMap<String, String>>,
        uploads: Mutex<Vec<serde_json::Value>>,
    }

    async fn start_server(status: u16, active: bool) -> (ApiClient, Arc<FakeServer>) {
        use axum::extract::Query;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        let server = Arc::new(FakeServer {
            status: AtomicU16::new(status),
            active: std::sync::atomic::AtomicBool::new(active),
            key_lookup: Mutex::new(KeyLookup::Answers),
            account_keys: Mutex::new(HashMap::new()),
            uploads: Mutex::new(Vec::new()),
        });
        let shared = server.clone();
        let account = server.clone();
        let app = axum::Router::new().route(
            "/crypto/v1/keys/public/:username",
            axum::routing::get(move |Query(query): Query<HashMap<String, String>>| {
                let account = account.clone();
                async move {
                    let key_lookup = *account.key_lookup.lock().unwrap();
                    match key_lookup {
                        KeyLookup::Answers => {}
                        KeyLookup::Fails => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        KeyLookup::Stalls => std::future::pending::<()>().await,
                    }
                    let key = account.account_keys.lock().unwrap().get(&query["email"]).cloned();
                    match key {
                        Some(key) => axum::Json(serde_json::json!({"public_key": key})).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        ).route(
            "/crypto/v1/ratchet/address-bundle",
            axum::routing::put(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let shared = shared.clone();
                async move {
                    shared.uploads.lock().unwrap().push(body);
                    let status = shared.status.load(Ordering::SeqCst);
                    if status == 200 {
                        let active = shared.active.load(Ordering::SeqCst);
                        axum::Json(serde_json::json!({"success": true, "active": active})).into_response()
                    } else {
                        StatusCode::from_u16(status).unwrap().into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)), server)
    }

    fn uploaded(server: &FakeServer) -> Vec<String> {
        server
            .uploads
            .lock()
            .unwrap()
            .iter()
            .map(|entry| entry["address"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    #[tokio::test]
    async fn an_active_entry_is_signed_for_every_form_and_cached() {
        let (client, server) = start_server(200, true).await;
        let directory = AddressEntryDirectory::new();
        let keyring = fixed_keyring();
        let state = directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "J.o+News@Example.org").await;
        assert_eq!(state, AddressEntryState::Active);
        assert_eq!(uploaded(&server), vec!["j.o+news@example.org".to_string(), "jo@example.org".to_string()]);
        for entry in server.uploads.lock().unwrap().iter() {
            let entry: crate::crypto::address_identity::SignedAddressEntry =
                serde_json::from_value(entry.clone()).unwrap();
            assert!(verify_signed_entry(&entry.address, &entry).valid);
        }
        let again = directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "j.o+news@example.org").await;
        assert_eq!(again, AddressEntryState::Active);
        assert_eq!(server.uploads.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn an_entry_the_server_keeps_inactive_uses_the_account_key() {
        let (client, _server) = start_server(200, false).await;
        let directory = AddressEntryDirectory::new();
        let state = directory.entry_state(&client, "token", &fixed_keyring(), &EntryOwner::default(), "alias@example.org").await;
        assert_eq!(state, AddressEntryState::Inactive);
    }

    #[tokio::test]
    async fn a_server_without_address_entries_is_left_alone_for_a_while() {
        for status in [404u16, 405] {
            let (client, server) = start_server(status, true).await;
            let directory = AddressEntryDirectory::new();
            let keyring = fixed_keyring();
            assert_eq!(
                directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "a.b@example.org").await,
                AddressEntryState::Inactive
            );
            assert_eq!(uploaded(&server).len(), 1);
            assert_eq!(
                directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "other@example.org").await,
                AddressEntryState::Inactive
            );
            assert_eq!(uploaded(&server).len(), 1);
        }
    }

    #[tokio::test]
    async fn a_rejected_entry_is_inactive_and_a_server_error_is_retried_on_the_next_send() {
        let (client, _server) = start_server(400, true).await;
        let directory = AddressEntryDirectory::new();
        assert_eq!(
            directory.entry_state(&client, "token", &fixed_keyring(), &EntryOwner::default(), "alias@example.org").await,
            AddressEntryState::Inactive
        );

        let (client, server) = start_server(500, true).await;
        let directory = AddressEntryDirectory::new();
        let keyring = fixed_keyring();
        assert_eq!(
            directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "alias@example.org").await,
            AddressEntryState::Unconfirmed
        );
        assert_eq!(directory.known_state(&keyring, &EntryOwner::default(), "alias@example.org"), None);
        assert_eq!(
            directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "alias@example.org").await,
            AddressEntryState::Unconfirmed
        );
        assert_eq!(uploaded(&server).len(), 2);
        server.status.store(200, Ordering::SeqCst);
        assert_eq!(
            directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "alias@example.org").await,
            AddressEntryState::Active
        );
        assert_eq!(
            directory.known_state(&keyring, &EntryOwner::default(), "alias@example.org"),
            Some(AddressEntryState::Active)
        );

        let offline = ApiClient::new_with_base_url("http://127.0.0.1:9");
        let directory = AddressEntryDirectory::new();
        assert_eq!(
            directory.entry_state(&offline, "token", &keyring, &EntryOwner::default(), "alias@example.org").await,
            AddressEntryState::Unconfirmed
        );
    }

    fn held_for(directory: &AddressEntryDirectory, address: &str) -> Duration {
        directory.with_state(|state| {
            state
                .published
                .iter()
                .find(|known| known.address == address)
                .map(|known| known.retry_at.saturating_duration_since(Instant::now()))
                .unwrap_or_default()
        })
    }

    #[tokio::test]
    async fn a_refused_entry_is_held_for_hours_before_the_next_upload() {
        for status in [400u16, 403, 409] {
            let (client, server) = start_server(status, true).await;
            let directory = AddressEntryDirectory::new();
            let keyring = fixed_keyring();
            assert_eq!(
                directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "alias@example.org").await,
                AddressEntryState::Inactive
            );
            assert!(held_for(&directory, "alias@example.org") > Duration::from_secs(5 * 60 * 60));
            assert_eq!(
                directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "alias@example.org").await,
                AddressEntryState::Inactive
            );
            assert_eq!(uploaded(&server).len(), 1);
        }
    }

    #[tokio::test]
    async fn a_rate_limited_upload_is_retried_on_the_next_send() {
        for status in [401u16, 408, 429] {
            let (client, server) = start_server(status, true).await;
            let directory = AddressEntryDirectory::new();
            let keyring = fixed_keyring();
            assert_eq!(
                directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "alias@example.org").await,
                AddressEntryState::Unconfirmed
            );
            assert_eq!(directory.known_state(&keyring, &EntryOwner::default(), "alias@example.org"), None);
            directory.entry_state(&client, "token", &keyring, &EntryOwner::default(), "alias@example.org").await;
            assert_eq!(uploaded(&server).len(), 2);
        }
    }

    #[tokio::test]
    async fn an_inactive_entry_is_checked_again_after_minutes() {
        let (client, _server) = start_server(200, false).await;
        let directory = AddressEntryDirectory::new();
        assert_eq!(
            directory.entry_state(&client, "token", &fixed_keyring(), &EntryOwner::default(), "alias@example.org").await,
            AddressEntryState::Inactive
        );
        assert!(held_for(&directory, "alias@example.org") <= INACTIVE_RETRY);
    }

    #[tokio::test]
    async fn a_keyring_without_keys_or_a_bad_address_is_unconfirmed() {
        let (client, server) = start_server(200, true).await;
        let directory = AddressEntryDirectory::new();
        assert_eq!(
            directory.entry_state(&client, "token", &AddressKeyring::default(), &EntryOwner::default(), "alias@example.org").await,
            AddressEntryState::Unconfirmed
        );
        assert_eq!(
            directory.entry_state(&client, "token", &fixed_keyring(), &EntryOwner::default(), "+tag@example.org").await,
            AddressEntryState::Unconfirmed
        );
        assert!(uploaded(&server).is_empty());
    }

    fn is_held_for_hours(directory: &AddressEntryDirectory, address: &str) -> bool {
        held_for(directory, address) > Duration::from_secs(5 * 60 * 60)
    }

    fn entry_owner(identity: &aster_crypto::KeyPair, previous: &[&aster_crypto::KeyPair]) -> EntryOwner {
        EntryOwner {
            email: OWNER.to_string(),
            identity_key: Some(Zeroizing::new(identity.to_armored().unwrap())),
            previous_keys: Zeroizing::new(previous.iter().map(|key| key.to_armored().unwrap()).collect()),
            passphrase: Zeroizing::new(PASSPHRASE.as_bytes().to_vec()),
        }
    }

    fn publish_account_key(server: &FakeServer, email: &str, key: &aster_crypto::KeyPair) {
        let armored = key.public_key_armored().unwrap();
        server.account_keys.lock().unwrap().insert(email.to_string(), armored);
    }

    fn assert_unsigned(upload: &serde_json::Value) {
        assert_eq!(upload.get("owner_signature"), Some(&serde_json::Value::Null));
    }

    fn passes_owner_check(entry: &SignedAddressEntry, owner_signature: &str, owner_public_key: &str) -> bool {
        let armored = String::from_utf8(STANDARD.decode(owner_signature).unwrap()).unwrap();
        let signed_text = aster_crypto::verify_cleartext_signature(owner_public_key, &armored).unwrap();
        signed_text == address_owner_binding_text(entry).map(|text| text.replace('\n', "\r\n"))
    }

    fn assert_signed_by(upload: &serde_json::Value, key: &aster_crypto::KeyPair) {
        let entry: SignedAddressEntry = serde_json::from_value(upload.clone()).unwrap();
        let owner_signature = upload["owner_signature"].as_str().expect("the upload carries an owner signature");
        assert!(passes_owner_check(&entry, owner_signature, &key.public_key_armored().unwrap()));
    }

    #[test]
    fn the_owner_signature_vector_shared_with_other_clients_verifies() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("testdata/address_entry_owner_vector.json")).unwrap();
        let entry: SignedAddressEntry = serde_json::from_value(vector["entry"].clone()).unwrap();
        let owner_signature = vector["owner_signature"].as_str().unwrap();
        let owner_public_key = vector["owner_public_key"].as_str().unwrap();
        assert!(passes_owner_check(&entry, owner_signature, owner_public_key));
        let changed = SignedAddressEntry { signed_prekey: entry.kem_identity_key.clone(), ..entry };
        assert!(!passes_owner_check(&changed, owner_signature, owner_public_key));
    }

    #[tokio::test]
    async fn every_form_is_signed_with_the_published_account_key() {
        let (client, server) = start_server(200, true).await;
        let account = protected_keypair(PASSPHRASE);
        publish_account_key(&server, OWNER, &account);
        let directory = AddressEntryDirectory::new();
        let owner = entry_owner(&account, &[]);
        directory.entry_state(&client, "token", &fixed_keyring(), &owner, "j.o+news@example.org").await;
        let uploads = server.uploads.lock().unwrap().clone();
        assert_eq!(uploads.len(), 2);
        for upload in &uploads {
            assert_signed_by(upload, &account);
        }
        assert!(is_held_for_hours(&directory, "j.o+news@example.org"));
    }

    #[tokio::test]
    async fn a_previous_key_signs_while_it_is_still_the_published_one() {
        let (client, server) = start_server(200, true).await;
        let published = protected_keypair(PASSPHRASE);
        publish_account_key(&server, OWNER, &published);
        let owner = entry_owner(&keypair("current"), &[&published]);
        AddressEntryDirectory::new()
            .entry_state(&client, "token", &fixed_keyring(), &owner, "alias@example.org")
            .await;
        assert_signed_by(&server.uploads.lock().unwrap()[0], &published);
    }

    #[tokio::test]
    async fn each_account_signs_with_its_own_key() {
        let (client, server) = start_server(200, true).await;
        let directory = AddressEntryDirectory::new();
        let keyring = fixed_keyring();
        let accounts = [
            ("first@astermail.org", "sales@example.org", protected_keypair(PASSPHRASE)),
            ("second@astermail.org", "help@example.org", protected_keypair(PASSPHRASE)),
        ];
        for (email, _, account) in &accounts {
            publish_account_key(&server, email, account);
        }
        for (email, address, account) in &accounts {
            let owner = EntryOwner { email: email.to_string(), ..entry_owner(account, &[]) };
            directory.entry_state(&client, "token", &keyring, &owner, address).await;
            assert_signed_by(&server.uploads.lock().unwrap().pop().unwrap(), account);
        }
    }

    #[tokio::test]
    async fn an_entry_without_a_usable_key_is_uploaded_unsigned_and_held_for_hours() {
        let (client, server) = start_server(200, true).await;
        let account = protected_keypair(PASSPHRASE);
        publish_account_key(&server, OWNER, &account);
        let wrong_passphrase = EntryOwner {
            passphrase: Zeroizing::new(b"another passphrase".to_vec()),
            ..entry_owner(&account, &[])
        };
        let other_key = entry_owner(&keypair("other"), &[]);
        let no_published_key = EntryOwner {
            email: "unpublished@astermail.org".to_string(),
            ..entry_owner(&account, &[])
        };
        for owner in [EntryOwner::default(), wrong_passphrase, other_key, no_published_key] {
            let directory = AddressEntryDirectory::new();
            assert_eq!(
                directory.entry_state(&client, "token", &fixed_keyring(), &owner, "alias@example.org").await,
                AddressEntryState::Active
            );
            assert_unsigned(&server.uploads.lock().unwrap().pop().unwrap());
            assert!(is_held_for_hours(&directory, "alias@example.org"));
        }
    }

    #[tokio::test]
    async fn a_primary_key_that_may_only_certify_does_not_sign() {
        let (client, server) = start_server(200, true).await;
        let account = certify_only_keypair(PASSPHRASE);
        publish_account_key(&server, OWNER, &account);
        let directory = AddressEntryDirectory::new();
        let owner = entry_owner(&account, &[]);
        directory.entry_state(&client, "token", &fixed_keyring(), &owner, "alias@example.org").await;
        assert_unsigned(&server.uploads.lock().unwrap()[0]);
        assert!(is_held_for_hours(&directory, "alias@example.org"));
    }

    #[tokio::test]
    async fn a_failed_key_lookup_uploads_unsigned_and_a_later_send_signs() {
        let (client, server) = start_server(200, true).await;
        let account = protected_keypair(PASSPHRASE);
        publish_account_key(&server, OWNER, &account);
        *server.key_lookup.lock().unwrap() = KeyLookup::Fails;
        let directory = AddressEntryDirectory::new();
        let keyring = fixed_keyring();
        let owner = entry_owner(&account, &[]);
        assert_eq!(
            directory.entry_state(&client, "token", &keyring, &owner, "alias@example.org").await,
            AddressEntryState::Active
        );
        assert_unsigned(&server.uploads.lock().unwrap().pop().unwrap());
        assert!(held_for(&directory, "alias@example.org") <= LOOKUP_RETRY);

        *server.key_lookup.lock().unwrap() = KeyLookup::Answers;
        directory.with_state(|state| {
            state.published[0].retry_at = Instant::now();
            state.lookup_paused_until = None;
        });
        directory.entry_state(&client, "token", &keyring, &owner, "alias@example.org").await;
        assert_signed_by(&server.uploads.lock().unwrap()[0], &account);
        assert!(is_held_for_hours(&directory, "alias@example.org"));
    }

    #[tokio::test]
    async fn a_stalled_key_lookup_does_not_hold_up_the_upload() {
        let (client, server) = start_server(200, true).await;
        *server.key_lookup.lock().unwrap() = KeyLookup::Stalls;
        let directory = AddressEntryDirectory::new();
        let owner = entry_owner(&protected_keypair(PASSPHRASE), &[]);
        let started = Instant::now();
        assert_eq!(
            directory.entry_state(&client, "token", &fixed_keyring(), &owner, "alias@example.org").await,
            AddressEntryState::Active
        );
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_unsigned(&server.uploads.lock().unwrap()[0]);
        assert!(held_for(&directory, "alias@example.org") <= LOOKUP_RETRY);
    }

    #[tokio::test]
    async fn a_failed_upload_does_not_repeat_a_stalled_key_lookup() {
        let (client, server) = start_server(500, true).await;
        *server.key_lookup.lock().unwrap() = KeyLookup::Stalls;
        let directory = AddressEntryDirectory::new();
        let keyring = fixed_keyring();
        let owner = entry_owner(&protected_keypair(PASSPHRASE), &[]);
        directory.entry_state(&client, "token", &keyring, &owner, "alias@example.org").await;
        let started = Instant::now();
        directory.entry_state(&client, "token", &keyring, &owner, "alias@example.org").await;
        assert!(started.elapsed() < ACCOUNT_KEY_LOOKUP_LIMIT);
        assert_eq!(uploaded(&server).len(), 2);
    }

    #[tokio::test]
    async fn an_entry_is_published_again_after_the_account_key_changes() {
        let (client, server) = start_server(200, true).await;
        let old_key = protected_keypair(PASSPHRASE);
        let new_key = protected_keypair(PASSPHRASE);
        let directory = AddressEntryDirectory::new();
        let keyring = fixed_keyring();
        for key in [&old_key, &new_key] {
            publish_account_key(&server, OWNER, key);
            let owner = entry_owner(key, &[]);
            directory.entry_state(&client, "token", &keyring, &owner, "alias@example.org").await;
            assert_signed_by(&server.uploads.lock().unwrap().pop().unwrap(), key);
        }
    }
}
