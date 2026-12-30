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
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::api_client::{ApiClient, ContactRecord, CreateContactRequest, UpdateContactRequest};
use crate::auth::session::Session;
use crate::auth::vault_freshness::VaultFreshness;
use crate::crypto::contacts::{ContactsKeys, CONTACT_DATA_VERSION};
use crate::error::{BridgeError, Result};

const PAGE_SIZE: u32 = 200;
const MAX_PAGES: usize = 200;
const CACHE_TTL: Duration = Duration::from_secs(5);
const DAV_UID_FIELD: &str = "dav_uid";
const MAX_VCARD_BYTES: usize = 512 * 1024;

#[derive(Clone)]
pub struct ContactEntry {
    pub(crate) binding: Vec<u8>,
    pub uid: String,
    pub contact_id: String,
    pub etag: String,
    pub vcard: String,
    pub(crate) payload: Value,
    pub(crate) revision: Option<i64>,
}

struct CachedListing {
    entries: Vec<ContactEntry>,
    fetched_at: Instant,
}

pub struct ContactsStore {
    client: Arc<ApiClient>,
    session: Arc<RwLock<Session>>,
    cache: RwLock<Option<CachedListing>>,
    write_lock: Mutex<()>,
    vault: VaultFreshness,
}

#[derive(Default)]
pub struct Preconditions {
    pub if_match: Option<Vec<String>>,
    pub if_none_match: Option<Vec<String>>,
}

impl Preconditions {
    fn is_empty(&self) -> bool {
        self.if_match.is_none() && self.if_none_match.is_none()
    }

    fn hold_for(&self, current: Option<&ContactEntry>) -> bool {
        let matches = |tags: &[String]| {
            current.is_some_and(|e| tags.iter().any(|t| t == "*" || t == &e.etag))
        };
        if self.if_match.as_deref().is_some_and(|tags| !matches(tags)) {
            return false;
        }
        !self.if_none_match.as_deref().is_some_and(matches)
    }
}

pub enum PutOutcome {
    Stored(ContactEntry, bool),
    PreconditionFailed,
}

pub enum DeleteOutcome {
    Deleted,
    NotFound,
    PreconditionFailed,
}

enum DecodeError {
    Integrity,
    Decrypt(BridgeError),
}

struct ContactsKeyring {
    owner: Option<uuid::Uuid>,
    current: ContactsKeys,
    previous: Vec<ContactsKeys>,
}

impl ContactsKeyring {
    fn new(current: ContactsKeys, previous: &[zeroize::Zeroizing<[u8; 32]>]) -> Self {
        let mut ring: Vec<ContactsKeys> = Vec::new();
        for key in previous {
            if crate::crypto::ratchet_recovery::is_public_storage_key(key)
                || current.same_key(key)
                || ring.iter().any(|k| k.same_key(key))
            {
                continue;
            }
            ring.push(ContactsKeys::from_raw(key));
        }
        Self {
            current,
            owner: None,
            previous: ring,
        }
    }
}

fn decode_with_keyring(
    keyring: &ContactsKeyring,
    record: &ContactRecord,
) -> std::result::Result<ContactEntry, DecodeError> {
    let first = match decode_record_for(&keyring.current, record, keyring.owner) {
        Ok(entry) => return Ok(entry),
        Err(e) => e,
    };
    for keys in &keyring.previous {
        if let Ok(entry) = decode_record_for(keys, record, keyring.owner) {
            return Ok(entry);
        }
    }
    Err(first)
}

#[cfg(test)]
fn decode_record(
    keys: &ContactsKeys,
    record: &ContactRecord,
) -> std::result::Result<ContactEntry, DecodeError> {
    decode_record_for(keys, record, None)
}

fn decode_record_for(
    keys: &ContactsKeys,
    record: &ContactRecord,
    owner: Option<uuid::Uuid>,
) -> std::result::Result<ContactEntry, DecodeError> {
    let intact = match (record.integrity_hash.as_deref(), record.data_version) {
        (None, None) => true,
        (Some(hash), Some(CONTACT_DATA_VERSION)) => keys.verify_integrity_hash(
            &record.encrypted_data,
            &record.data_nonce,
            CONTACT_DATA_VERSION,
            hash,
        ),
        _ => false,
    };
    if !intact {
        return Err(DecodeError::Integrity);
    }

    let row = owner
        .and_then(|id| crate::crypto::field_binding::row_aad(&id, &record.id, "contact", "data"));
    let (payload, binding) = row
        .as_deref()
        .map(str::as_bytes)
        .into_iter()
        .chain([crate::crypto::field_binding::RESEALED, &[][..]])
        .find_map(|aad| {
            keys.decrypt_bound(&record.encrypted_data, &record.data_nonce, aad)
                .ok()
                .map(|payload| (payload, aad.to_vec()))
        })
        .ok_or_else(|| {
            DecodeError::Decrypt(BridgeError::Crypto("contact decrypt failed".to_string()))
        })?;

    let uid = payload
        .get(DAV_UID_FIELD)
        .and_then(|v| v.as_str())
        .map(|v| v.trim())
        .filter(|v| !v.is_empty() && is_safe_uid(v))
        .unwrap_or(record.id.as_str())
        .to_string();

    let vcard = super::vcard::contact_to_vcard(&uid, &payload, &record.updated_at);
    Ok(ContactEntry {
        revision: record.revision,
        binding,
        uid,
        contact_id: record.id.clone(),
        etag: entry_etag(&vcard),
        vcard,
        payload,
    })
}

pub fn entry_etag(vcard: &str) -> String {
    let digest = Sha256::digest(vcard.as_bytes());
    format!("\"{}\"", hex_prefix(&digest, 16))
}

fn hex_prefix(bytes: &[u8], len: usize) -> String {
    bytes
        .iter()
        .take(len)
        .map(|b| format!("{:02x}", b))
        .collect()
}

pub fn collection_ctag(entries: &[ContactEntry]) -> String {
    let mut hasher = Sha256::new();
    let mut sorted: Vec<&ContactEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.uid.cmp(&b.uid));
    for entry in sorted {
        hasher.update(entry.uid.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.etag.as_bytes());
        hasher.update(b"\0");
    }
    format!("\"{}\"", hex_prefix(&hasher.finalize(), 16))
}

impl ContactsStore {
    pub fn new(client: Arc<ApiClient>, session: Arc<RwLock<Session>>) -> Self {
        Self {
            client,
            session,
            cache: RwLock::new(None),
            write_lock: Mutex::new(()),
            vault: VaultFreshness::new(),
        }
    }

    async fn keys(&self) -> Result<ContactsKeys> {
        let session = self.session.read().await;
        let Some(data_kek) = session.data_kek.as_ref() else {
            return Err(BridgeError::Crypto(
                "contacts key unavailable - sign in again".to_string(),
            ));
        };
        ContactsKeys::from_data_kek_b64(data_kek)
    }

    async fn keyring(&self) -> Result<ContactsKeyring> {
        let current = self.keys().await?;
        let session = self.session.read().await;
        let mut ring = ContactsKeyring::new(current, &session.ratchet_recovery.storage_keys);
        ring.owner = Some(session.user_id);
        Ok(ring)
    }

    async fn access_token(&self) -> String {
        self.session.read().await.access_token.to_string()
    }

    async fn fetch_entries(&self) -> Result<Vec<ContactEntry>> {
        let keys = self.keyring().await?;
        let token = self.access_token().await;

        let mut entries = Vec::new();
        let mut cursor: Option<String> = None;
        let mut skipped_integrity = 0usize;
        let mut skipped_decrypt = 0usize;

        for _ in 0..MAX_PAGES {
            let page = self
                .client
                .list_contacts(&token, PAGE_SIZE, cursor.as_deref())
                .await?;

            for record in &page.items {
                match decode_with_keyring(&keys, record) {
                    Ok(entry) => entries.push(entry),
                    Err(DecodeError::Integrity) => {
                        skipped_integrity += 1;
                        tracing::debug!(
                            "contact {} failed its integrity check and was skipped",
                            record.id
                        );
                    }
                    Err(DecodeError::Decrypt(e)) => {
                        skipped_decrypt += 1;
                        tracing::debug!("contact {} could not be decrypted: {}", record.id, e);
                    }
                }
            }

            match page.next_cursor {
                Some(next) if page.has_more => cursor = Some(next),
                _ => break,
            }
        }

        if skipped_integrity > 0 || skipped_decrypt > 0 {
            self.vault.mark_stale().await;
            tracing::warn!(
                "skipped {} contacts this sync, {} failed an integrity check and {} could not be decrypted",
                skipped_integrity + skipped_decrypt,
                skipped_integrity,
                skipped_decrypt
            );
        }

        let mut seen = HashMap::new();
        entries.retain(|entry| seen.insert(entry.uid.clone(), ()).is_none());

        Ok(entries)
    }

    pub async fn invalidate(&self) {
        *self.cache.write().await = None;
    }

    pub async fn list(&self) -> Result<Vec<ContactEntry>> {
        if let Some(cached) = self.cache.read().await.as_ref() {
            if cached.fetched_at.elapsed() < CACHE_TTL {
                return Ok(cached.entries.clone());
            }
        }

        let entries = self.fetch_entries().await?;
        *self.cache.write().await = Some(CachedListing {
            entries: entries.clone(),
            fetched_at: Instant::now(),
        });

        Ok(entries)
    }

    pub async fn get(&self, uid: &str) -> Result<Option<ContactEntry>> {
        Ok(self.list().await?.into_iter().find(|e| e.uid == uid))
    }

    async fn fetch_entry(&self, contact_id: &str) -> Result<Option<ContactEntry>> {
        let keys = self.keyring().await?;
        let token = self.access_token().await;
        let Some(record) = self.client.get_contact(&token, contact_id).await? else {
            return Ok(None);
        };
        match decode_with_keyring(&keys, &record) {
            Ok(entry) => Ok(Some(entry)),
            Err(DecodeError::Integrity) => Err(BridgeError::Crypto(format!(
                "contact {} failed its integrity check",
                contact_id
            ))),
            Err(DecodeError::Decrypt(e)) => Err(e),
        }
    }

    async fn remember(&self, entry: ContactEntry) {
        if let Some(cached) = self.cache.write().await.as_mut() {
            cached
                .entries
                .retain(|e| e.uid != entry.uid && e.contact_id != entry.contact_id);
            cached.entries.push(entry);
        }
    }

    async fn forget(&self, uid: &str) {
        if let Some(cached) = self.cache.write().await.as_mut() {
            cached.entries.retain(|e| e.uid != uid);
        }
    }

    async fn current(
        &self,
        uid: &str,
        preconditions: &Preconditions,
    ) -> Result<Option<ContactEntry>> {
        let cached = self.get(uid).await?;
        if preconditions.is_empty() {
            return Ok(cached);
        }
        let Some(cached) = cached else {
            return Ok(None);
        };
        let fresh = self.fetch_entry(&cached.contact_id).await?;
        match &fresh {
            Some(entry) => self.remember(entry.clone()).await,
            None => self.forget(uid).await,
        }
        Ok(fresh.filter(|e| e.uid == uid))
    }

    pub async fn put(
        &self,
        uid: &str,
        vcard: &str,
        preconditions: &Preconditions,
    ) -> Result<PutOutcome> {
        if vcard.len() > MAX_VCARD_BYTES {
            return Err(BridgeError::Api("vcard too large".to_string()));
        }
        if !is_safe_uid(uid) {
            return Err(BridgeError::Api("unsupported contact name".to_string()));
        }

        let build = |existing: Option<&ContactEntry>| match existing {
            Some(entry) => {
                super::vcard::vcard_to_contact_overlay(vcard, &entry.vcard, &entry.payload)
            }
            None => super::vcard::vcard_to_contact_update(vcard, None),
        };
        self.store(uid, build, preconditions, None).await
    }

    pub(crate) async fn put_contact(
        &self,
        uid: &str,
        payload: Map<String, Value>,
        replaces: Option<(&str, &Value)>,
    ) -> Result<PutOutcome> {
        if serde_json::to_string(&payload).map_or(usize::MAX, |text| text.len()) > MAX_VCARD_BYTES {
            return Err(BridgeError::Api("contact too large".to_string()));
        }
        if !is_safe_uid(uid) {
            return Err(BridgeError::Api("unsupported contact name".to_string()));
        }
        let preconditions = match replaces {
            Some((etag, _)) => Preconditions {
                if_match: Some(vec![etag.to_string()]),
                ..Default::default()
            },
            None => Preconditions {
                if_none_match: Some(vec!["*".to_string()]),
                ..Default::default()
            },
        };
        self.store(
            uid,
            |_| payload,
            &preconditions,
            replaces.map(|(_, expected)| expected),
        )
        .await
    }

    async fn store(
        &self,
        uid: &str,
        build: impl FnOnce(Option<&ContactEntry>) -> Map<String, Value>,
        preconditions: &Preconditions,
        replaces: Option<&Value>,
    ) -> Result<PutOutcome> {
        let _guard = self.write_lock.lock().await;

        self.vault.ensure_fresh(&self.client, &self.session).await;

        let existing = self.current(uid, preconditions).await?;
        if !preconditions.hold_for(existing.as_ref())
            || replaces.is_some_and(|expected| {
                existing.as_ref().map(|entry| &entry.payload) != Some(expected)
            })
        {
            return Ok(PutOutcome::PreconditionFailed);
        }

        let mut payload = build(existing.as_ref());
        payload.insert(DAV_UID_FIELD.to_string(), Value::from(uid));

        let keys = self.keys().await?;
        let token = self.access_token().await;

        let data = Value::Object(payload.clone());
        let sealed = match existing.as_ref() {
            Some(entry) => keys.encrypt_bound(&data, &entry.binding)?,
            None => keys.encrypt_data(&data)?,
        };
        let tokens = search_tokens(&keys, &payload);

        let stored = match &existing {
            Some(entry) => self
                .client
                .update_contact(
                    &token,
                    &entry.contact_id,
                    &UpdateContactRequest {
                        expected_revision: entry.revision,
                        encrypted_data: sealed.encrypted_data,
                        data_nonce: sealed.data_nonce,
                        integrity_hash: sealed.integrity_hash,
                        name_search_token: tokens.name,
                        email_search_token: tokens.email,
                        company_search_token: tokens.company,
                    },
                )
                .await
                .map(|_| (entry.contact_id.clone(), false)),
            None => self
                .client
                .create_contact(
                    &token,
                    &CreateContactRequest {
                        contact_token: tokens.contact,
                        name_search_token: tokens.name,
                        email_search_token: tokens.email,
                        company_search_token: tokens.company,
                        encrypted_data: sealed.encrypted_data,
                        data_nonce: sealed.data_nonce,
                        integrity_hash: sealed.integrity_hash,
                        data_version: CONTACT_DATA_VERSION,
                    },
                )
                .await
                .map(|response| (response.id, true)),
        };
        let (contact_id, created) = match stored {
            Ok(stored) => stored,
            Err(e) => {
                if matches!(&e, BridgeError::Api(message) if message.starts_with("409")) {
                    self.vault.mark_stale().await;
                    if existing.is_some()
                        && matches!(&e, BridgeError::Api(message) if message.contains("CONTACT_REVISION_CONFLICT"))
                    {
                        self.invalidate().await;
                        return Ok(PutOutcome::PreconditionFailed);
                    }
                }
                return Err(e);
            }
        };

        let Some(entry) = self.fetch_entry(&contact_id).await? else {
            self.invalidate().await;
            return Err(BridgeError::Api("contact was not stored".to_string()));
        };
        self.remember(entry.clone()).await;

        Ok(PutOutcome::Stored(entry, created))
    }

    pub async fn delete(&self, uid: &str, preconditions: &Preconditions) -> Result<DeleteOutcome> {
        let _guard = self.write_lock.lock().await;

        let Some(entry) = self.current(uid, preconditions).await? else {
            return Ok(DeleteOutcome::NotFound);
        };
        if !preconditions.hold_for(Some(&entry)) {
            return Ok(DeleteOutcome::PreconditionFailed);
        }

        let token = self.access_token().await;
        self.client
            .delete_contact(&token, &entry.contact_id)
            .await?;
        self.forget(uid).await;

        Ok(DeleteOutcome::Deleted)
    }
}

struct SearchTokens {
    contact: String,
    name: Option<String>,
    email: Option<String>,
    company: Option<String>,
}

fn search_tokens(keys: &ContactsKeys, payload: &Map<String, Value>) -> SearchTokens {
    let text = |key: &str| {
        payload
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };

    let first_name = text("first_name");
    let last_name = text("last_name");
    let company = text("company");
    let emails: Vec<String> = payload
        .get("emails")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_str())
                .map(|v| v.to_string())
                .collect()
        })
        .unwrap_or_default();

    let full_name = format!("{} {}", first_name, last_name).trim().to_string();

    SearchTokens {
        contact: keys.contact_token(&first_name, &last_name, &emails),
        name: (!full_name.is_empty()).then(|| keys.search_token(&full_name)),
        email: emails
            .first()
            .filter(|v| !v.is_empty())
            .map(|v| keys.search_token(v)),
        company: (!company.is_empty()).then(|| keys.search_token(&company)),
    }
}

pub fn is_safe_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= 255
        && uid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '+' | '~'))
        && !uid.starts_with('.')
        && uid != ".."
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn entry(uid: &str, vcard: &str) -> ContactEntry {
        ContactEntry {
            revision: None,
            binding: Vec::new(),
            uid: uid.to_string(),
            contact_id: uid.to_string(),
            etag: entry_etag(vcard),
            vcard: vcard.to_string(),
            payload: Value::Null,
        }
    }

    #[test]
    fn etags_are_quoted_and_content_bound() {
        let a = entry_etag("BEGIN:VCARD\r\nEND:VCARD\r\n");
        let b = entry_etag("BEGIN:VCARD\r\nFN:A\r\nEND:VCARD\r\n");

        assert!(a.starts_with('"') && a.ends_with('"'));
        assert_eq!(a.len(), 34);
        assert_ne!(a, b);
    }

    #[test]
    fn ctag_is_order_independent_but_content_sensitive() {
        let first = entry("a", "one");
        let second = entry("b", "two");

        assert_eq!(
            collection_ctag(&[first.clone(), second.clone()]),
            collection_ctag(&[second.clone(), first.clone()])
        );
        assert_ne!(
            collection_ctag(std::slice::from_ref(&first)),
            collection_ctag(&[first, second])
        );
    }

    #[test]
    fn rejects_path_traversal_and_control_characters_in_uids() {
        assert!(is_safe_uid("3f8a-1234"));
        assert!(is_safe_uid("ada@example.com"));
        assert!(!is_safe_uid(".."));
        assert!(!is_safe_uid("../../etc/passwd"));
        assert!(!is_safe_uid("a/b"));
        assert!(!is_safe_uid("a\\b"));
        assert!(!is_safe_uid(""));
        assert!(!is_safe_uid(".hidden"));
        assert!(!is_safe_uid(&"x".repeat(256)));
    }

    #[test]
    fn search_tokens_cover_name_email_and_company() {
        let keys = ContactsKeys::from_data_kek_b64(
            &base64::engine::general_purpose::STANDARD.encode([3u8; 32]),
        )
        .unwrap();
        let payload = serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "company": "Engines",
            "emails": ["ada@example.com"],
        });
        let tokens = search_tokens(&keys, payload.as_object().unwrap());

        assert_eq!(tokens.name.unwrap(), keys.search_token("Ada Lovelace"));
        assert_eq!(tokens.email.unwrap(), keys.search_token("ada@example.com"));
        assert_eq!(tokens.company.unwrap(), keys.search_token("Engines"));
        assert_eq!(
            tokens.contact,
            keys.contact_token("Ada", "Lovelace", &["ada@example.com".to_string()])
        );
    }

    fn record_sealed_with(keys: &ContactsKeys, payload: &Value) -> ContactRecord {
        let sealed = keys.encrypt_data(payload).unwrap();
        ContactRecord {
            id: "contact-1".to_string(),
            contact_token: "token".to_string(),
            encrypted_data: sealed.encrypted_data,
            data_nonce: sealed.data_nonce,
            integrity_hash: Some(sealed.integrity_hash),
            data_version: Some(CONTACT_DATA_VERSION),
            revision: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn contacts_require_the_authenticated_format_and_hash() {
        let keys = ContactsKeys::from_raw(&[8u8; 32]);
        let mut record = record_sealed_with(&keys, &serde_json::json!({"first_name": "Ada"}));
        record.data_version = None;
        assert!(matches!(
            decode_record(&keys, &record),
            Err(DecodeError::Integrity)
        ));
        record.data_version = Some(1);
        record.integrity_hash =
            Some(keys.integrity_hash(&record.encrypted_data, &record.data_nonce, 1));
        assert!(matches!(
            decode_record(&keys, &record),
            Err(DecodeError::Integrity)
        ));
        record.data_version = Some(CONTACT_DATA_VERSION);
        record.integrity_hash = None;
        assert!(matches!(
            decode_record(&keys, &record),
            Err(DecodeError::Integrity)
        ));
    }

    #[test]
    fn contacts_open_when_the_server_sends_no_hash_or_version() {
        let keys = ContactsKeys::from_raw(&[8u8; 32]);
        let sealed = record_sealed_with(&keys, &serde_json::json!({"first_name": "Ada"}));
        let mut reply = serde_json::json!({
            "id": sealed.id,
            "contact_token": sealed.contact_token,
            "encrypted_data": sealed.encrypted_data,
            "data_nonce": sealed.data_nonce,
            "created_at": sealed.created_at,
            "updated_at": sealed.updated_at,
            "revision": 1,
        });
        let record: ContactRecord = serde_json::from_value(reply.clone()).unwrap();
        let entry = decode_record(&keys, &record)
            .ok()
            .expect("opens without a hash");
        assert!(entry.vcard.contains("Ada"));

        let first = if sealed.encrypted_data.starts_with('A') {
            "B"
        } else {
            "A"
        };
        reply["encrypted_data"] = format!("{first}{}", &sealed.encrypted_data[1..]).into();
        let changed: ContactRecord = serde_json::from_value(reply).unwrap();
        assert!(matches!(
            decode_record(&keys, &changed),
            Err(DecodeError::Decrypt(_))
        ));
    }

    #[test]
    fn contacts_written_under_a_previous_key_still_open() {
        let previous = zeroize::Zeroizing::new([9u8; 32]);
        let record = record_sealed_with(
            &ContactsKeys::from_raw(&previous),
            &serde_json::json!({ "first_name": "Ada", "emails": ["ada@example.com"] }),
        );
        let current = ContactsKeys::from_raw(&[3u8; 32]);
        assert!(matches!(
            decode_record(&current, &record),
            Err(DecodeError::Integrity)
        ));

        let keyring = ContactsKeyring::new(current, std::slice::from_ref(&previous));
        let entry = decode_with_keyring(&keyring, &record)
            .ok()
            .expect("opens under the previous key");
        assert!(entry.vcard.contains("ada@example.com"));
    }

    #[test]
    fn contacts_never_open_under_a_public_storage_key() {
        let public: zeroize::Zeroizing<[u8; 32]> =
            zeroize::Zeroizing::new(Sha256::digest(b"undefinedastermail-envelope-v1").into());
        let record = record_sealed_with(
            &ContactsKeys::from_raw(&public),
            &serde_json::json!({ "first_name": "Forged", "emails": ["forged@example.com"] }),
        );
        let keyring = ContactsKeyring::new(
            ContactsKeys::from_raw(&[3u8; 32]),
            std::slice::from_ref(&public),
        );
        assert!(
            keyring.previous.is_empty(),
            "a public storage key joined the contacts keyring"
        );
        assert!(decode_with_keyring(&keyring, &record).is_err());

        let derived: zeroize::Zeroizing<[u8; 32]> =
            zeroize::Zeroizing::new(Sha256::digest(b"nullastermail-tags-v1").into());
        let keyring = ContactsKeyring::new(
            ContactsKeys::from_raw(&[3u8; 32]),
            std::slice::from_ref(&derived),
        );
        assert!(
            keyring.previous.is_empty(),
            "a key derived from public identity material joined the contacts keyring"
        );
    }

    #[test]
    fn contacts_keyring_prefers_the_current_key_and_skips_duplicates() {
        let current_raw = zeroize::Zeroizing::new([3u8; 32]);
        let other = zeroize::Zeroizing::new([4u8; 32]);
        let keyring = ContactsKeyring::new(
            ContactsKeys::from_raw(&current_raw),
            &[current_raw.clone(), other.clone(), other.clone()],
        );
        assert_eq!(keyring.previous.len(), 1);

        let record = record_sealed_with(
            &ContactsKeys::from_raw(&current_raw),
            &serde_json::json!({ "first_name": "Grace" }),
        );
        assert!(decode_with_keyring(&keyring, &record).is_ok());
    }

    #[test]
    fn contacts_unreadable_under_every_key_report_the_current_key_error() {
        let record = record_sealed_with(
            &ContactsKeys::from_raw(&[7u8; 32]),
            &serde_json::json!({ "first_name": "Nobody" }),
        );
        let keyring = ContactsKeyring::new(
            ContactsKeys::from_raw(&[3u8; 32]),
            &[zeroize::Zeroizing::new([4u8; 32])],
        );
        assert!(matches!(
            decode_with_keyring(&keyring, &record),
            Err(DecodeError::Integrity)
        ));
    }

    fn store_with(data_kek: Option<[u8; 32]>, storage_keys: Vec<[u8; 32]>) -> ContactsStore {
        let session = Session {
            data_kek: data_kek.map(|k| {
                zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(k))
            }),
            user_id: uuid::Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: zeroize::Zeroizing::new("stub".to_string()),
            refresh_token: None,
            vault_passphrase: b"vault-pass".to_vec(),
            identity_key: None,
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            send_identities: Vec::new(),
            default_sender_id: None,
            account_keys: Vec::new(),
            previous_keys: Default::default(),
            ratchet_recovery: crate::crypto::ratchet_recovery::RecoveryMaterial {
                storage_keys: storage_keys
                    .into_iter()
                    .map(zeroize::Zeroizing::new)
                    .collect(),
                lane_candidates: Vec::new(),
                address_keys: Default::default(),
                prekey_seal: Default::default(),
                opening_records: Default::default(),
            },
            external_pgp_key: None,
        };
        ContactsStore::new(
            Arc::new(ApiClient::new_with_base_url("http://127.0.0.1:9")),
            Arc::new(RwLock::new(session)),
        )
    }

    #[tokio::test]
    async fn contact_writes_use_the_data_kek_and_never_an_older_key() {
        let store = store_with(Some([3u8; 32]), vec![[9u8; 32], [3u8; 32]]);
        let keys = store.keys().await.unwrap();
        assert!(keys.same_key(&[3u8; 32]));

        let keyring = store.keyring().await.unwrap();
        assert!(keyring.current.same_key(&[3u8; 32]));
        assert_eq!(keyring.previous.len(), 1);
        assert!(keyring.previous[0].same_key(&[9u8; 32]));
    }

    #[tokio::test]
    async fn contact_writes_refuse_to_fall_back_to_a_password_key() {
        let store = store_with(None, vec![[9u8; 32]]);
        assert!(store.keys().await.is_err());
        assert!(store.keyring().await.is_err());
    }

    #[tokio::test]
    async fn contact_writes_follow_a_storage_key_rotated_on_another_device() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        use crate::auth::vault_freshness::tests::{
            seal_vault, session_with, spawn, vault_json, FakeServer,
        };
        use axum::routing::get;

        let a = [3u8; 32];
        let b = [4u8; 32];
        let server = FakeServer::new(seal_vault(&vault_json("", b, &[a])), None);
        let created: Arc<std::sync::Mutex<Option<Value>>> = Arc::new(std::sync::Mutex::new(None));
        let create_rows = created.clone();
        let get_rows = created.clone();
        let app = server
            .router()
            .route(
                "/contacts/v1",
                get(|| async { axum::Json(serde_json::json!({ "items": [], "has_more": false })) })
                    .post(move |axum::Json(body): axum::Json<Value>| {
                        let rows = create_rows.clone();
                        async move {
                            let mut record = body.clone();
                            let object = record.as_object_mut().unwrap();
                            object.insert("id".to_string(), Value::from("c1"));
                            object.insert(
                                "created_at".to_string(),
                                Value::from("2026-11-06T00:00:00Z"),
                            );
                            object.insert(
                                "updated_at".to_string(),
                                Value::from("2026-11-06T00:00:00Z"),
                            );
                            *rows.lock().unwrap() = Some(record);
                            axum::Json(serde_json::json!({ "id": "c1" }))
                        }
                    }),
            )
            .route(
                "/contacts/v1/c1",
                get(move || {
                    let rows = get_rows.clone();
                    async move { axum::Json(rows.lock().unwrap().clone().unwrap()) }
                }),
            );
        let base = spawn(app).await;
        let store = ContactsStore::new(
            Arc::new(ApiClient::new_with_base_url(&base)),
            Arc::new(RwLock::new(session_with(Some(a), None))),
        );

        let vcard = "BEGIN:VCARD
VERSION:3.0
UID:ada
FN:Ada
EMAIL:ada@example.com
END:VCARD
";
        let outcome = store
            .put("ada", vcard, &Preconditions::default())
            .await
            .unwrap();
        assert!(matches!(outcome, PutOutcome::Stored(_, true)));

        let row = created.lock().unwrap().clone().unwrap();
        let encrypted = row["encrypted_data"].as_str().unwrap();
        let nonce = row["data_nonce"].as_str().unwrap();
        assert!(ContactsKeys::from_raw(&b)
            .decrypt_data(encrypted, nonce)
            .is_ok());
        assert!(ContactsKeys::from_raw(&a)
            .decrypt_data(encrypted, nonce)
            .is_err());
        assert_eq!(
            server.vault_reads.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let keyring = store.keyring().await.unwrap();
        assert!(keyring.current.same_key(&b));
        assert!(keyring.previous.iter().any(|k| k.same_key(&a)));
    }

    async fn saved_after_put(pronouns: &str, line: &str) -> Value {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        use crate::auth::vault_freshness::tests::{
            seal_vault, session_with, spawn, vault_json, FakeServer,
        };
        use axum::routing::get;

        let raw_key = [3u8; 32];
        let keys = ContactsKeys::from_raw(&raw_key);
        let sealed = keys
            .encrypt_data(&serde_json::json!({
                "first_name": "Ada",
                "last_name": "",
                "emails": ["ada@example.com"],
                "pronouns": pronouns,
            }))
            .unwrap();
        let row = Arc::new(std::sync::Mutex::new(serde_json::json!({
            "id": "c1",
            "contact_token": "token",
            "encrypted_data": sealed.encrypted_data,
            "data_nonce": sealed.data_nonce,
            "integrity_hash": sealed.integrity_hash,
            "data_version": CONTACT_DATA_VERSION,
            "created_at": "2026-11-06T00:00:00Z",
            "updated_at": "2026-11-06T00:00:00Z",
        })));
        let (list_row, get_row, put_row) = (row.clone(), row.clone(), row.clone());
        let app = FakeServer::new(seal_vault(&vault_json("", raw_key, &[])), None)
            .router()
            .route(
                "/contacts/v1",
                get(move || {
                    let row = list_row.clone();
                    async move {
                        let item = row.lock().unwrap().clone();
                        axum::Json(serde_json::json!({ "items": [item], "has_more": false }))
                    }
                }),
            )
            .route(
                "/contacts/v1/c1",
                get(move || {
                    let row = get_row.clone();
                    async move { axum::Json(row.lock().unwrap().clone()) }
                })
                .put(move |axum::Json(body): axum::Json<Value>| {
                    let row = put_row.clone();
                    async move {
                        let mut row = row.lock().unwrap();
                        for field in ["encrypted_data", "data_nonce", "integrity_hash"] {
                            row[field] = body[field].clone();
                        }
                        axum::Json(serde_json::json!({ "success": true }))
                    }
                }),
            );
        let base = spawn(app).await;
        let store = ContactsStore::new(
            Arc::new(ApiClient::new_with_base_url(&base)),
            Arc::new(RwLock::new(session_with(Some(raw_key), None))),
        );

        let vcard = format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Ada\r\nORG:Acme\r\n{line}END:VCARD\r\n"
        );
        let outcome = store
            .put("c1", &vcard, &Preconditions::default())
            .await
            .unwrap();
        assert!(matches!(outcome, PutOutcome::Stored(_, false)));

        let row = row.lock().unwrap().clone();
        let saved = keys
            .decrypt_data(
                row["encrypted_data"].as_str().unwrap(),
                row["data_nonce"].as_str().unwrap(),
            )
            .unwrap();
        assert_eq!(saved["company"], Value::from("Acme"));
        saved
    }

    #[tokio::test]
    async fn longer_saved_pronouns_survive_an_edit_to_another_field() {
        let pronouns = "a".repeat(260);
        let saved = saved_after_put(&pronouns, &format!("X-ASTER-PRONOUNS:{pronouns}\r\n")).await;
        assert_eq!(saved["pronouns"], Value::from(pronouns));
    }

    #[tokio::test]
    async fn saved_pronouns_survive_a_card_without_the_field() {
        let saved = saved_after_put("they/them", "").await;
        assert_eq!(saved["pronouns"], Value::from("they/them"));
    }

    #[tokio::test]
    async fn an_edited_or_blank_pronouns_field_replaces_the_saved_value() {
        let edited = "X-ASTER-PRONOUNS:they/them\r\nPRONOUNS:she/her\r\n";
        let saved = saved_after_put("they/them", edited).await;
        assert_eq!(saved["pronouns"], Value::from("she/her"));

        let saved = saved_after_put("they/them", "X-ASTER-PRONOUNS:\r\n").await;
        assert!(saved.get("pronouns").is_none());
    }

    type Row = Arc<std::sync::Mutex<Value>>;

    async fn revisioned_server(payload: Value) -> (ContactsStore, Row, ContactsKeys) {
        use crate::auth::vault_freshness::tests::{
            seal_vault, session_with, spawn, vault_json, FakeServer,
        };
        use axum::routing::get;

        let raw_key = [3u8; 32];
        let keys = ContactsKeys::from_raw(&raw_key);
        let sealed = keys.encrypt_data(&payload).unwrap();
        let row: Row = Arc::new(std::sync::Mutex::new(serde_json::json!({
            "id": "c1",
            "contact_token": "token",
            "encrypted_data": sealed.encrypted_data,
            "data_nonce": sealed.data_nonce,
            "integrity_hash": sealed.integrity_hash,
            "data_version": CONTACT_DATA_VERSION,
            "revision": 1,
            "created_at": "2026-11-06T00:00:00Z",
            "updated_at": "2026-11-06T00:00:00Z",
        })));
        let (list_row, get_row, put_row) = (row.clone(), row.clone(), row.clone());
        let app = FakeServer::new(seal_vault(&vault_json("", raw_key, &[])), None)
            .router()
            .route(
                "/contacts/v1",
                get(move || {
                    let row = list_row.clone();
                    async move {
                        let item = row.lock().unwrap().clone();
                        axum::Json(serde_json::json!({ "items": [item], "has_more": false }))
                    }
                }),
            )
            .route(
                "/contacts/v1/c1",
                get(move || {
                    let row = get_row.clone();
                    async move { axum::Json(row.lock().unwrap().clone()) }
                })
                .put(move |axum::Json(body): axum::Json<Value>| {
                    let row = put_row.clone();
                    async move {
                        let mut row = row.lock().unwrap();
                        let revision = row["revision"].as_i64().unwrap();
                        if body["expected_revision"]
                            .as_i64()
                            .is_some_and(|expected| expected != revision)
                        {
                            let conflict = serde_json::json!({
                                "error": "This contact changed on another device.",
                                "code": "CONTACT_REVISION_CONFLICT",
                            });
                            return (axum::http::StatusCode::CONFLICT, axum::Json(conflict));
                        }
                        for field in ["encrypted_data", "data_nonce", "integrity_hash"] {
                            row[field] = body[field].clone();
                        }
                        row["revision"] = Value::from(revision + 1);
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "success": true })),
                        )
                    }
                }),
            );
        let base = spawn(app).await;
        let store = ContactsStore::new(
            Arc::new(ApiClient::new_with_base_url(&base)),
            Arc::new(RwLock::new(session_with(Some(raw_key), None))),
        );
        (store, row, keys)
    }

    fn opened(keys: &ContactsKeys, row: &Row) -> Value {
        let row = row.lock().unwrap().clone();
        keys.decrypt_data(
            row["encrypted_data"].as_str().unwrap(),
            row["data_nonce"].as_str().unwrap(),
        )
        .unwrap()
    }

    async fn edited_after(payload: Value, edit: impl Fn(String) -> String) -> Value {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let (store, row, keys) = revisioned_server(payload).await;

        let card = store.get("c1").await.unwrap().unwrap().vcard;
        let outcome = store
            .put("c1", &edit(card), &Preconditions::default())
            .await
            .unwrap();
        assert!(matches!(outcome, PutOutcome::Stored(_, false)));

        opened(&keys, &row)
    }

    #[tokio::test]
    async fn a_save_over_a_newer_server_copy_is_refused_then_merges() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let (store, row, keys) = revisioned_server(full_contact()).await;
        let card = store.get("c1").await.unwrap().unwrap().vcard;

        let mut newer = full_contact();
        newer["relationship"] = Value::from("friend");
        let sealed = keys.encrypt_data(&newer).unwrap();
        {
            let mut row = row.lock().unwrap();
            row["encrypted_data"] = Value::from(sealed.encrypted_data);
            row["data_nonce"] = Value::from(sealed.data_nonce);
            row["integrity_hash"] = Value::from(sealed.integrity_hash);
            row["revision"] = Value::from(2);
        }

        let edited = card.replace("ORG:Acme", "ORG:Initech");
        let outcome = store
            .put("c1", &edited, &Preconditions::default())
            .await
            .unwrap();
        assert!(matches!(outcome, PutOutcome::PreconditionFailed));
        assert_eq!(opened(&keys, &row), newer);

        let outcome = store
            .put("c1", &edited, &Preconditions::default())
            .await
            .unwrap();
        assert!(matches!(outcome, PutOutcome::Stored(_, false)));
        let saved = opened(&keys, &row);
        assert_eq!(saved["relationship"], Value::from("friend"));
        assert_eq!(saved["company"], Value::from("Initech"));
    }

    fn labelled_contact() -> Value {
        serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "emails": ["ada@example.com", "ada@home.example"],
            "email_entries": [
                { "value": "ada@example.com", "type": "work", "label": "desk" },
                { "value": "ada@home.example", "type": "home", "label": "family" },
            ],
            "phone_entries": [{ "value": "+15550000", "type": "mobile", "label": "personal" }],
            "address_entries": [{ "type": "home", "street": "1 Old Road", "city": "London", "state": "", "postal_code": "", "country": "", "label": "studio" }],
            "address": { "type": "home", "street": "1 Old Road", "city": "London", "state": "", "postal_code": "", "country": "", "label": "studio" },
        })
    }

    #[tokio::test]
    async fn an_edited_entry_keeps_its_label() {
        let street = edited_after(labelled_contact(), |card| {
            card.replace("1 Old Road", "2 New Road")
        })
        .await;
        assert_eq!(
            street["address_entries"][0]["street"],
            Value::from("2 New Road")
        );
        assert_eq!(street["address_entries"][0]["label"], Value::from("studio"));
        assert_eq!(street["address"], street["address_entries"][0]);

        let phone = edited_after(labelled_contact(), |card| {
            card.replace("+15550000", "+15550001")
        })
        .await;
        assert_eq!(phone["phone_entries"][0]["value"], Value::from("+15550001"));
        assert_eq!(phone["phone_entries"][0]["label"], Value::from("personal"));

        let email = edited_after(labelled_contact(), |card| {
            card.replace("ada@home.example", "ada@house.example")
        })
        .await;
        assert_eq!(
            email["email_entries"][1]["value"],
            Value::from("ada@house.example")
        );
        assert_eq!(email["email_entries"][1]["label"], Value::from("family"));
        assert_eq!(
            email["email_entries"][0],
            labelled_contact()["email_entries"][0]
        );
    }

    #[tokio::test]
    async fn a_new_entry_does_not_take_the_label_of_a_removed_one() {
        let saved = edited_after(labelled_contact(), |card| {
            card.split("\r\n")
                .filter(|line| !line.contains("ada@example.com"))
                .collect::<Vec<_>>()
                .join("\r\n")
                .replace("END:VCARD", "EMAIL;TYPE=OTHER:new@example.com\r\nEND:VCARD")
        })
        .await;

        assert_eq!(
            saved["emails"],
            serde_json::json!(["ada@home.example", "new@example.com"])
        );
        assert_eq!(
            saved["email_entries"][0],
            labelled_contact()["email_entries"][1]
        );
        assert!(saved["email_entries"][1].get("label").is_none());
    }

    #[tokio::test]
    async fn optional_properties_the_card_leaves_out_are_kept() {
        let mut payload = full_contact();
        payload["social_networks"] = serde_json::json!([{ "value": "ada", "type": "mastodon" }]);
        payload["instant_messengers"] = serde_json::json!([{ "value": "ada", "type": "signal" }]);
        payload["related_people"] = serde_json::json!(["spouse:Charles"]);
        payload["groups"] = serde_json::json!(["Pioneers"]);
        payload["phonetic_first_name"] = Value::from("Ay-da");
        payload["phonetic_last_name"] = Value::from("Love-lace");
        let kept = payload.clone();

        let saved = edited_after(payload, |card| {
            let names = [
                "X-SOCIALPROFILE",
                "IMPP",
                "RELATED",
                "CATEGORIES",
                "X-PHONETIC",
                "X-ABLabel",
            ];
            let card = card
                .split("\r\n")
                .filter(|line| !names.iter().any(|name| line.contains(name)))
                .collect::<Vec<_>>()
                .join("\r\n");
            card.replace("ORG:Acme", "ORG:Initech")
        })
        .await;

        for field in [
            "social_networks",
            "instant_messengers",
            "related_people",
            "groups",
            "phonetic_first_name",
            "phonetic_last_name",
        ] {
            assert_eq!(saved[field], kept[field], "{field}");
        }
    }

    fn mirrored_contact() -> Value {
        let home = serde_json::json!({ "type": "home", "street": "1 Old Road", "city": "London", "state": "Greater London", "postal_code": "NW1", "country": "UK" });
        serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "emails": ["ada@example.com", "ada@work.example"],
            "email_entries": [
                { "value": "ada@example.com", "type": "home" },
                { "value": "ada@work.example", "type": "work" },
            ],
            "work_email": "ada@work.example",
            "phone": "+15550000",
            "phone_entries": [
                { "value": "+15550000", "type": "mobile" },
                { "value": "+15559999", "type": "work" },
            ],
            "work_phone": "+15559999",
            "address_entries": [home],
            "address": home,
            "city": "London",
            "region": "Greater London",
            "postal_code": "NW1",
            "country": "UK",
        })
    }

    fn lines_without(card: String, part: &str) -> String {
        card.split("\r\n")
            .filter(|line| !line.contains(part))
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    #[tokio::test]
    async fn removed_work_details_do_not_stay_in_their_copies() {
        let saved = edited_after(mirrored_contact(), |card| {
            lines_without(lines_without(card, "ada@work.example"), "+15559999")
        })
        .await;

        assert!(saved.get("work_email").is_none());
        assert!(saved.get("work_phone").is_none());
    }

    #[tokio::test]
    async fn changed_work_details_reach_their_copies() {
        let saved = edited_after(mirrored_contact(), |card| {
            card.replace("ada@work.example", "ada@office.example")
                .replace("+15559999", "+15558888")
        })
        .await;

        assert_eq!(saved["work_email"], Value::from("ada@office.example"));
        assert_eq!(saved["work_phone"], Value::from("+15558888"));
    }

    #[tokio::test]
    async fn work_details_the_card_never_showed_are_kept() {
        let payload = serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "emails": ["ada@example.com"],
            "phone": "+15550000",
            "work_phone": "+15559999",
            "work_email": "ada@work.example",
        });
        let saved = edited_after(payload, |card| {
            card.replace("+15550000", "+15550001")
                .replace("ada@example.com", "ada@home.example")
        })
        .await;

        assert_eq!(saved["work_phone"], Value::from("+15559999"));
        assert_eq!(saved["work_email"], Value::from("ada@work.example"));
    }

    #[tokio::test]
    async fn a_removed_address_does_not_stay_in_its_copies() {
        let saved =
            edited_after(mirrored_contact(), |card| lines_without(card, "1 Old Road")).await;

        for field in [
            "address",
            "address_entries",
            "city",
            "region",
            "postal_code",
            "country",
        ] {
            assert!(saved.get(field).is_none(), "{field}");
        }
    }

    #[tokio::test]
    async fn a_changed_address_reaches_its_copies() {
        let saved = edited_after(mirrored_contact(), |card| {
            card.replace("London", "Leeds").replace("NW1", "")
        })
        .await;

        assert_eq!(saved["city"], Value::from("Leeds"));
        assert_eq!(saved["region"], Value::from("Greater Leeds"));
        assert!(saved.get("postal_code").is_none());
        assert_eq!(saved["address"]["city"], Value::from("Leeds"));
    }

    #[tokio::test]
    async fn the_main_address_stays_the_home_one() {
        let work = serde_json::json!({ "type": "work", "street": "9 Mill Lane", "city": "York", "state": "", "postal_code": "", "country": "" });
        let mut payload = mirrored_contact();
        let home = payload["address_entries"][0].clone();
        payload["address_entries"] = serde_json::json!([work, home]);

        let saved = edited_after(payload, |card| card.replace("9 Mill Lane", "10 Mill Lane")).await;

        assert_eq!(saved["address"]["street"], Value::from("1 Old Road"));
        assert_eq!(saved["city"], Value::from("London"));
    }

    #[tokio::test]
    async fn entries_sharing_a_value_keep_their_own_labels() {
        let payload = serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "emails": ["ada@example.com", "ada@example.com"],
            "email_entries": [
                { "value": "", "type": "other" },
                { "value": "ada@example.com", "type": "home", "label": "family" },
                { "value": "ada@example.com", "type": "work", "label": "desk" },
            ],
        });
        let saved = edited_after(payload, |card| {
            card.replace("END:VCARD", "EMAIL;TYPE=OTHER:new@example.com\r\nEND:VCARD")
        })
        .await;

        assert_eq!(saved["email_entries"][0]["label"], Value::from("family"));
        assert_eq!(saved["email_entries"][1]["label"], Value::from("desk"));
    }

    fn full_contact() -> Value {
        serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "emails": ["ada@example.com"],
            "email_entries": [{ "value": "ada@example.com", "type": "work", "label": "desk" }],
            "company": "Acme",
            "is_favorite": true,
            "avatar_url": "data:image/png;base64,AAAA",
            "profile_color": "#112233",
            "relationship": "colleague",
            "future_field": { "a": 1 },
            "date_entries": [{ "value": "2020-01-01", "type": "graduation" }],
            "social_links": { "website": "https://ada.example", "github": "ada" },
        })
    }

    fn without_lines(card: String, names: &[&str]) -> String {
        card.split("\r\n")
            .filter(|line| !names.iter().any(|name| line.starts_with(name)))
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    #[tokio::test]
    async fn an_edit_keeps_fields_the_card_cannot_express() {
        let saved = edited_after(full_contact(), |card| {
            card.replace("ORG:Acme", "ORG:Initech")
        })
        .await;

        assert_eq!(saved["company"], Value::from("Initech"));
        for field in [
            "avatar_url",
            "profile_color",
            "relationship",
            "future_field",
            "social_links",
            "email_entries",
            "date_entries",
        ] {
            assert_eq!(saved[field], full_contact()[field], "{field}");
        }
        assert_eq!(saved["is_favorite"], Value::from(true));
    }

    #[tokio::test]
    async fn stripped_private_lines_do_not_clear_anything() {
        let saved = edited_after(full_contact(), |card| without_lines(card, &["X-ASTER"])).await;

        assert_eq!(saved["is_favorite"], Value::from(true));
        assert_eq!(saved["date_entries"], full_contact()["date_entries"]);
    }

    #[tokio::test]
    async fn fields_cleared_in_the_card_stay_cleared() {
        let saved = edited_after(full_contact(), |card| {
            without_lines(card, &["ORG", "EMAIL", "URL"])
        })
        .await;

        assert!(saved.get("company").is_none());
        assert_eq!(saved["emails"], serde_json::json!([]));
        assert!(saved.get("email_entries").is_none());
        assert_eq!(
            saved["social_links"],
            serde_json::json!({ "github": "ada" })
        );
        assert_eq!(saved["relationship"], Value::from("colleague"));
    }

    #[tokio::test]
    async fn an_added_email_keeps_the_details_of_the_others() {
        let saved = edited_after(full_contact(), |card| {
            card.replace("END:VCARD", "EMAIL;TYPE=HOME:ada@home.example\r\nEND:VCARD")
        })
        .await;

        assert_eq!(
            saved["email_entries"][0],
            full_contact()["email_entries"][0]
        );
        assert_eq!(
            saved["email_entries"][1]["value"],
            Value::from("ada@home.example")
        );
    }

    #[test]
    fn search_tokens_are_absent_for_empty_fields() {
        let keys = ContactsKeys::from_data_kek_b64(
            &base64::engine::general_purpose::STANDARD.encode([3u8; 32]),
        )
        .unwrap();
        let payload = serde_json::json!({
            "first_name": "",
            "last_name": "",
            "emails": [],
        });
        let tokens = search_tokens(&keys, payload.as_object().unwrap());

        assert!(tokens.name.is_none());
        assert!(tokens.email.is_none());
        assert!(tokens.company.is_none());
    }
}
