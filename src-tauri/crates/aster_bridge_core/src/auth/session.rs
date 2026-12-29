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
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::api_client::ApiClient;
use crate::auth::device_identity::{self, DeviceIdentity};
use crate::config::BridgeConfig;
use crate::crypto::alias;
use crate::error::{BridgeError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendIdentityKind {
    Primary,
    Alias,
    CustomDomain,
}

impl SendIdentityKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SendIdentityKind::Primary => "primary",
            SendIdentityKind::Alias => "alias",
            SendIdentityKind::CustomDomain => "custom_domain",
        }
    }
}

// One send-as identity surfaced to mail clients. auth_hash_b64 is the value the
// send path attaches as `sender_alias_hash` (None for the primary address,
// which omits the hash). For aliases this is the HMAC alias_address_hash; for
// custom-domain addresses it is the HMAC local_part_hash. Both mirror the web
// client's `selected_sender.address_hash`.
#[derive(Debug, Clone)]
pub struct SendIdentity {
    pub address: String,
    pub auth_hash_b64: Option<String>,
    pub display_name: Option<String>,
    pub kind: SendIdentityKind,
    pub enabled: bool,
    pub sending_disabled: bool,
    // Stable id used by the backend default-sender preference: "primary" for the
    // account address, the raw alias uuid for aliases, "domain-<uuid>" for
    // custom-domain addresses. Mirrors use_sender_aliases.ts.
    pub sender_id: String,
}

#[allow(dead_code)]
pub struct Session {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub vault_passphrase: Vec<u8>,
    pub identity_key: Option<String>,
    pub data_kek: Option<Zeroizing<String>>,
    pub ratchet_identity_public: Option<String>,
    pub ratchet_keys: Vec<crate::crypto::ratchet::RatchetReceiverKeys>,
    pub inbound_keys: Vec<crate::crypto::inbound::InboundKeyCandidate>,
    pub send_identities: Vec<SendIdentity>,
    pub default_sender_id: Option<String>,
    pub account_keys: Vec<crate::crypto::account_key::AccountKey>,
    pub previous_keys: Zeroizing<Vec<String>>,
    pub ratchet_recovery: crate::crypto::ratchet_recovery::RecoveryMaterial,
    pub external_pgp_key: Option<crate::crypto::external_pgp_key::ExternalPgpKey>,
}

impl Session {
    pub fn addresses(&self) -> Vec<String> {
        std::iter::once(self.email.clone())
            .chain(self.send_identities.iter().map(|identity| identity.address.clone()))
            .collect()
    }

    pub fn use_only_its_storage_keys(&self) {
        let data_kek = self.data_kek.as_deref().map(|key| key.as_str());
        crate::crypto::envelope::forget_storage_envelope_keys();
        crate::crypto::envelope::remember_storage_envelope_keys(data_kek, &self.ratchet_recovery.storage_keys);
        crate::crypto::envelope_v2::begin_envelope_v2_unlock(data_kek);
        crate::crypto::derived_key_cache::open(&self.vault_passphrase);
    }

    // Returns the identity whose address matches `address` (case-insensitive),
    // if any. Primary is included.
    pub fn find_send_identity(&self, address: &str) -> Option<&SendIdentity> {
        self.send_identities
            .iter()
            .find(|i| i.address.eq_ignore_ascii_case(address))
    }

    // The identity the account sends as by default. Mirrors the web client, which
    // applies users.default_sender_id on top of the primary address. Falls back to
    // the primary whenever no default is set or the stored id no longer resolves.
    pub fn default_identity(&self) -> Option<&SendIdentity> {
        let id = self.default_sender_id.as_deref()?;
        self.send_identities
            .iter()
            .find(|i| i.enabled && i.sender_id == id)
    }

    // The address this account presents as. Used for the status panel and as the
    // MAIL FROM a client gets when it sends an empty one. `email` stays the account
    // address everywhere the server keys on it.
    pub fn default_sender_address(&self) -> String {
        self.default_identity()
            .map(|i| i.address.clone())
            .unwrap_or_else(|| self.email.clone())
    }

    pub fn is_sending_disabled(&self, address: &str) -> bool {
        self.find_send_identity(address).is_some_and(|i| i.sending_disabled)
    }

    pub fn accepts_login_name(&self, name: &str) -> bool {
        if self.email.is_empty() || name.is_empty() {
            return false;
        }
        name.eq_ignore_ascii_case(&self.email)
            || self.find_send_identity(name).is_some_and(|i| i.enabled)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        crate::crypto::derived_key_cache::close_for(&self.vault_passphrase);
        self.vault_passphrase.zeroize();
        if let Some(ref mut k) = self.identity_key {
            k.zeroize();
        }
        for keys in self.ratchet_keys.iter_mut() {
            keys.zeroize();
        }
        for keys in self.inbound_keys.iter_mut() {
            keys.zeroize();
        }
    }
}

pub fn display_sender_is_unknown(display_sender_id: Option<&str>, identities: &[SendIdentity]) -> bool {
    let Some(wanted) = display_sender_id.map(str::trim).filter(|id| !id.is_empty()) else {
        return false;
    };
    if wanted.eq_ignore_ascii_case("primary") {
        return false;
    }
    !identities
        .iter()
        .any(|identity| identity.sender_id.eq_ignore_ascii_case(wanted))
}

const IDENTITY_REFRESH_ATTEMPTS: usize = 3;
const IDENTITY_REFRESH_DEADLINE: Duration = Duration::from_secs(45);
const UNSETTLED_REFRESH_GAP: Duration = Duration::from_secs(60);
const ALIAS_DOUBT: Duration = Duration::from_secs(120);

#[derive(Default)]
struct IdentityRefresh {
    refreshed_at: Option<Instant>,
    settled: bool,
    doubted: HashMap<String, Instant>,
    forgotten: u64,
    blocks_applied: u64,
    turn: std::sync::Arc<tokio::sync::Mutex<()>>,
}

static IDENTITY_REFRESHES: OnceLock<Mutex<HashMap<Uuid, IdentityRefresh>>> = OnceLock::new();

fn identity_refreshes() -> std::sync::MutexGuard<'static, HashMap<Uuid, IdentityRefresh>> {
    IDENTITY_REFRESHES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn note_identity_refresh(owner: Uuid, now: Instant) {
    let mut refreshes = identity_refreshes();
    let refresh = refreshes.entry(owner).or_default();
    refresh.refreshed_at = Some(now);
    refresh.settled = false;
}

fn settle_identity_refresh(owner: Uuid) {
    identity_refreshes().entry(owner).or_default().settled = true;
}

fn was_refreshed_since(owner: Uuid, arrival: Instant) -> bool {
    identity_refreshes()
        .get(&owner)
        .is_some_and(|refresh| refresh.settled && refresh.refreshed_at.is_some_and(|at| at > arrival))
}

fn clear_identity_refresh(owner: Uuid) {
    identity_refreshes().entry(owner).or_default().refreshed_at = None;
}

fn identity_changes(owner: Uuid) -> (u64, u64) {
    let mut refreshes = identity_refreshes();
    let refresh = refreshes.entry(owner).or_default();
    (refresh.forgotten, refresh.blocks_applied)
}

async fn identity_refresh_turn(owner: Uuid) -> tokio::sync::OwnedMutexGuard<()> {
    let turn = identity_refreshes().entry(owner).or_default().turn.clone();
    turn.lock_owned().await
}

fn identity_refresh_is_due(owner: Uuid, now: Instant, gap: Duration) -> bool {
    let refreshes = identity_refreshes();
    let Some(refresh) = refreshes.get(&owner) else {
        return true;
    };
    let gap = if refresh.settled { gap } else { gap.min(UNSETTLED_REFRESH_GAP) };
    refresh.refreshed_at.is_none_or(|last| now.duration_since(last) >= gap)
}

pub async fn refresh_send_identities_if_older_than(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    client: &ApiClient,
    gap: Duration,
) -> bool {
    let owner = session.read().await.user_id;
    let refresh = async {
        let _turn = identity_refresh_turn(owner).await;
        if !identity_refresh_is_due(owner, Instant::now(), gap) {
            return false;
        }
        refresh_identities_in_turn(session, client).await;
        true
    };
    tokio::time::timeout(IDENTITY_REFRESH_DEADLINE, refresh).await.unwrap_or(false)
}

pub async fn forget_alias_identity(session: &std::sync::Arc<tokio::sync::RwLock<Session>>, address: &str) {
    let mut session = session.write().await;
    session.send_identities.retain(|identity| {
        identity.kind != SendIdentityKind::Alias || !identity.address.eq_ignore_ascii_case(address)
    });
    identity_refreshes().entry(session.user_id).or_default().forgotten += 1;
}

pub async fn doubt_alias_identity(session: &std::sync::Arc<tokio::sync::RwLock<Session>>, address: &str) {
    let owner = session.read().await.user_id;
    let until = Instant::now() + ALIAS_DOUBT;
    identity_refreshes().entry(owner).or_default().doubted.insert(address.to_lowercase(), until);
    forget_alias_identity(session, address).await;
}

pub fn trust_alias_identity(owner: Uuid, address: &str) {
    identity_refreshes().entry(owner).or_default().doubted.remove(&address.to_lowercase());
}

fn is_doubted(owner: Uuid, address: &str, now: Instant) -> bool {
    identity_refreshes()
        .get(&owner)
        .and_then(|refresh| refresh.doubted.get(&address.to_lowercase()))
        .is_some_and(|until| now < *until)
}

struct GatheredIdentities {
    identities: Vec<SendIdentity>,
    aliases_read: bool,
    domains_read: bool,
    unread_domains: Vec<String>,
    blocks_read: bool,
    slowed_down: bool,
}

impl GatheredIdentities {
    fn is_complete(&self) -> bool {
        self.aliases_read && self.domains_read && self.unread_domains.is_empty() && self.blocks_read
    }

    fn could_not_read(&self, identity: &SendIdentity) -> bool {
        match identity.kind {
            SendIdentityKind::Primary => false,
            SendIdentityKind::Alias => !self.aliases_read,
            SendIdentityKind::CustomDomain => {
                let domain = identity.address.rsplit('@').next().unwrap_or_default();
                !self.domains_read || self.unread_domains.iter().any(|unread| unread.eq_ignore_ascii_case(domain))
            }
        }
    }

    fn merged_with(mut self, known: Vec<SendIdentity>) -> Vec<SendIdentity> {
        for identity in &mut self.identities {
            let Some(before) = known.iter().find(|before| before.address.eq_ignore_ascii_case(&identity.address)) else {
                continue;
            };
            if !self.blocks_read {
                identity.sending_disabled = before.sending_disabled;
            }
            if identity.kind == SendIdentityKind::Primary && identity.display_name.is_none() {
                identity.display_name = before.display_name.clone();
            }
        }
        let kept: Vec<SendIdentity> = known.into_iter().filter(|identity| self.could_not_read(identity)).collect();
        self.identities.extend(kept);
        self.identities.sort_by_key(|identity| match identity.kind {
            SendIdentityKind::Primary => 0,
            SendIdentityKind::Alias => 1,
            SendIdentityKind::CustomDomain => 2,
        });
        self.identities
    }
}

// Rebuilds the send-as list from the server. Bridge builds it once at sign-in,
// so an address added afterwards stays invisible until the next restart. The SMTP
// server calls this when a client offers a sender it does not recognize.
pub async fn refresh_send_identities(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    client: &ApiClient,
) {
    let arrival = Instant::now();
    let owner = session.read().await.user_id;
    let refresh = async {
        let _turn = identity_refresh_turn(owner).await;
        if !was_refreshed_since(owner, arrival) {
            refresh_identities_in_turn(session, client).await;
        }
    };
    if tokio::time::timeout(IDENTITY_REFRESH_DEADLINE, refresh).await.is_err() {
        tracing::warn!("refreshing the account's addresses took too long; trying again later");
    }
}

async fn refresh_identities_in_turn(session: &std::sync::Arc<tokio::sync::RwLock<Session>>, client: &ApiClient) {
    for _ in 0..IDENTITY_REFRESH_ATTEMPTS {
        if refresh_identities_once(session, client).await {
            return;
        }
    }
    clear_identity_refresh(session.read().await.user_id);
}

async fn refresh_identities_once(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    client: &ApiClient,
) -> bool {
    let (access_token, email, passphrase, storage_keys, owner, (forgotten, blocks_applied)) = {
        let s = session.read().await;
        (
            s.access_token.to_string(),
            s.email.clone(),
            Zeroizing::new(s.vault_passphrase.clone()),
            s.ratchet_recovery.storage_keys.clone(),
            s.user_id,
            identity_changes(s.user_id),
        )
    };

    note_identity_refresh(owner, Instant::now());
    let mut fresh =
        gather_send_identities(client, &access_token, &owner, &email, None, &passphrase, &storage_keys).await;
    let default_sender_id = match fresh.slowed_down {
        true => None,
        false => fetch_default_sender_id(client, &access_token).await,
    };

    let mut s = session.write().await;
    if s.user_id != owner {
        return true;
    }
    let (forgotten_now, blocks_applied_now) = identity_changes(owner);
    if forgotten_now != forgotten {
        return false;
    }
    if fresh.is_complete() || fresh.slowed_down {
        settle_identity_refresh(owner);
    }
    fresh.blocks_read &= blocks_applied_now == blocks_applied;
    let known = std::mem::take(&mut s.send_identities);
    s.send_identities = fresh.merged_with(known);
    let now = Instant::now();
    s.send_identities.retain(|identity| {
        identity.kind != SendIdentityKind::Alias || !is_doubted(owner, &identity.address, now)
    });
    if default_sender_id.is_some() {
        s.default_sender_id = default_sender_id;
    }
    true
}

pub fn apply_sending_blocks(
    identities: &mut [SendIdentity],
    blocks: &crate::api_client::SendingBlocks,
) {
    for identity in identities.iter_mut() {
        identity.sending_disabled = match identity.kind {
            SendIdentityKind::Primary => blocks.primary,
            SendIdentityKind::Alias => blocks
                .alias_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&identity.sender_id)),
            SendIdentityKind::CustomDomain => identity
                .sender_id
                .strip_prefix("domain-")
                .is_some_and(|own| {
                    blocks
                        .domain_address_ids
                        .iter()
                        .any(|id| id.eq_ignore_ascii_case(own))
                }),
        };
    }
}

pub async fn refresh_sending_blocks(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    client: &ApiClient,
) -> bool {
    let access_token = session.read().await.access_token.to_string();
    match client.get_sending_blocks(&access_token).await {
        Ok(blocks) => {
            let mut session = session.write().await;
            apply_sending_blocks(&mut session.send_identities, &blocks);
            identity_refreshes().entry(session.user_id).or_default().blocks_applied += 1;
            true
        }
        Err(e) => {
            tracing::warn!("failed to read the sending blocks, the server still enforces them: {}", e);
            false
        }
    }
}

// The account's chosen default sender. A failure here is non-fatal: the session
// falls back to the primary address, which is what Bridge did before.
pub async fn load_login_salts(client: &ApiClient, access_token: &str, user_id: &Uuid) {
    let reported = match client.get_login_salts(access_token).await {
        Ok(encoded) => crate::crypto::login_salt_guard::decode_reported_salts(&encoded),
        Err(e) => {
            tracing::warn!("failed to read the sign-in salts: {}", e);
            Vec::new()
        }
    };
    let dir = crate::crypto::mail_legacy_retirement::mail_legacy_pin_dir();
    crate::crypto::login_salt_guard::remember_login_salts(dir.as_deref(), user_id, &reported);
}

pub async fn fetch_default_sender_id(client: &ApiClient, access_token: &str) -> Option<String> {
    match client.get_default_sender(access_token).await {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!("failed to read the default sender, using the primary address: {}", e);
            None
        }
    }
}

// Decrypts the user's aliases and custom-domain addresses and builds the send
// identity cache, mirroring use_sender_aliases.ts. The primary address is always
// the first entry with no auth hash. Failures to list/decrypt are non-fatal:
// they just yield fewer identities (internal mail send via primary keeps working).
pub async fn build_send_identities(
    client: &ApiClient,
    access_token: &str,
    owner: &Uuid,
    primary_email: &str,
    primary_display_name: Option<String>,
    passphrase: &[u8],
    vault_storage_keys: &[Zeroizing<[u8; 32]>],
) -> Vec<SendIdentity> {
    let gathered = gather_send_identities(
        client,
        access_token,
        owner,
        primary_email,
        primary_display_name,
        passphrase,
        vault_storage_keys,
    )
    .await;
    match gathered.is_complete() {
        true => {
            note_identity_refresh(*owner, Instant::now());
            settle_identity_refresh(*owner);
        }
        false => clear_identity_refresh(*owner),
    }
    gathered.identities
}

async fn unless_slowed_down<T>(
    slowed_down: &mut bool,
    request: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    if *slowed_down {
        return Err(BridgeError::Api("429: skipped after the server asked to slow down".to_string()));
    }
    let answer = request.await;
    *slowed_down = answer.as_ref().is_err_and(|e| e.to_string().contains("API error: 429"));
    answer
}

async fn gather_send_identities(
    client: &ApiClient,
    access_token: &str,
    owner: &Uuid,
    primary_email: &str,
    primary_display_name: Option<String>,
    passphrase: &[u8],
    vault_storage_keys: &[Zeroizing<[u8; 32]>],
) -> GatheredIdentities {
    let mut aliases_read = true;
    let mut domains_read = true;
    let mut unread_domains = Vec::new();
    let mut blocks_read = true;
    let mut slowed_down = false;
    let mut identities = vec![SendIdentity {
        address: primary_email.to_string(),
        auth_hash_b64: None,
        display_name: primary_display_name,
        kind: SendIdentityKind::Primary,
        enabled: true,
        sending_disabled: false,
        sender_id: "primary".to_string(),
    }];

    let derived_key = alias::storage_key_candidates(passphrase, vault_storage_keys);

    match unless_slowed_down(&mut slowed_down, client.list_all_aliases(access_token)).await {
        Ok(aliases) => {
            for a in aliases {
                if !a.is_enabled {
                    continue;
                }
                let local_part = match alias::decrypt_alias_local_part(
                    &derived_key,
                    &a.encrypted_local_part,
                    &a.local_part_nonce,
                    a.is_random,
                ).or_else(|err| alias::migrated_alias_field(&derived_key, owner, &a, false).ok_or(err)) {
                    Ok(lp) if !lp.is_empty() => lp,
                    other => {
                        tracing::warn!(
                            alias_id = %a.id,
                            domain = %a.domain,
                            "dropping alias send identity: local part did not decrypt ({}); sending from this alias will be rejected as an unknown identity",
                            match other {
                                Ok(_) => "decrypted empty".to_string(),
                                Err(e) => e.to_string(),
                            }
                        );
                        continue;
                    }
                };
                let display_name = match (&a.encrypted_display_name, &a.display_name_nonce) {
                    (Some(enc), Some(nonce)) => {
                        alias::decrypt_display_name(&derived_key, enc, nonce).ok()
                            .or_else(|| alias::migrated_alias_field(&derived_key, owner, &a, true))
                    }
                    _ => None,
                };
                // Use the server's stored alias_address_hash verbatim - it is the
                // exact value the send-authorization lookup keys on. Recomputing it
                // diverges for aliases whose stored hash predates the current
                // normalization, so the authoritative stored value is what works.
                identities.push(SendIdentity {
                    address: format!("{}@{}", local_part, a.domain),
                    auth_hash_b64: Some(a.alias_address_hash.clone()),
                    display_name,
                    kind: SendIdentityKind::Alias,
                    enabled: true,
                    sending_disabled: false,
                    sender_id: a.id.clone(),
                });
            }
        }
        Err(e) => {
            aliases_read = false;
            tracing::warn!("failed to list aliases for send identities: {}", e);
        }
    }

    match unless_slowed_down(&mut slowed_down, client.list_domains(access_token)).await {
        Ok(domains) => {
            for domain in domains.domains {
                if domain.status != "active" {
                    tracing::info!(
                        domain = %domain.domain_name,
                        status = %domain.status,
                        "skipping custom domain send identities: domain is not active"
                    );
                    continue;
                }
                let addresses = client.list_domain_addresses(access_token, &domain.id);
                let addrs = match unless_slowed_down(&mut slowed_down, addresses).await {
                    Ok(a) => a.addresses,
                    Err(e) => {
                        tracing::warn!("failed to list domain addresses for {}: {}", domain.domain_name, e);
                        unread_domains.push(domain.domain_name.clone());
                        continue;
                    }
                };
                for addr in addrs {
                    if !addr.is_enabled {
                        continue;
                    }
                    let local_part = match alias::decrypt_domain_local_part(
                        &derived_key,
                        &addr.encrypted_local_part,
                        &addr.local_part_nonce,
                    ) {
                        Ok(lp) if !lp.is_empty() => lp,
                        other => {
                            tracing::warn!(
                                address_id = %addr.id,
                                domain = %domain.domain_name,
                                "dropping custom-domain send identity: local part did not                                  decrypt ({}); sending from this address will be rejected as                                  an unknown identity",
                                match other {
                                    Ok(_) => "decrypted empty".to_string(),
                                    Err(e) => e.to_string(),
                                }
                            );
                            continue;
                        }
                    };
                    let display_name = match (&addr.encrypted_display_name, &addr.display_name_nonce)
                    {
                        (Some(enc), Some(nonce)) => {
                            alias::decrypt_display_name(&derived_key, enc, nonce).ok()
                        }
                        _ => None,
                    };
                    identities.push(SendIdentity {
                        address: format!("{}@{}", local_part, domain.domain_name),
                        auth_hash_b64: Some(addr.local_part_hash.clone()),
                        display_name,
                        kind: SendIdentityKind::CustomDomain,
                        enabled: true,
                        sending_disabled: false,
                        sender_id: format!("domain-{}", addr.id),
                    });
                }
            }
        }
        Err(e) => {
            domains_read = false;
            tracing::warn!("failed to list domains for send identities: {}", e);
        }
    }

    match unless_slowed_down(&mut slowed_down, client.get_sending_blocks(access_token)).await {
        Ok(blocks) => apply_sending_blocks(&mut identities, &blocks),
        Err(e) => {
            blocks_read = false;
            tracing::warn!("failed to read the sending blocks, the server still enforces them: {}", e);
        }
    }

    let custom_domain_count = identities
        .iter()
        .filter(|i| matches!(i.kind, SendIdentityKind::CustomDomain))
        .count();
    tracing::info!(
        total = identities.len(),
        aliases = identities
            .iter()
            .filter(|i| matches!(i.kind, SendIdentityKind::Alias))
            .count(),
        custom_domain = custom_domain_count,
        "built send identities"
    );

    GatheredIdentities { identities, aliases_read, domains_read, unread_domains, blocks_read, slowed_down }
}

pub struct VaultKeyMaterial {
    pub identity_key: String,
    pub data_kek: Option<Zeroizing<String>>,
    pub ratchet_identity_public: Option<String>,
    pub ratchet_keys: Vec<crate::crypto::ratchet::RatchetReceiverKeys>,
    pub inbound_keys: Vec<crate::crypto::inbound::InboundKeyCandidate>,
    pub previous_keys: Zeroizing<Vec<String>>,
    pub ratchet_recovery: crate::crypto::ratchet_recovery::RecoveryMaterial,
    pub mail_legacy_retired: bool,
    pub vault_bound: bool,
    pub vault_digest: String,
    pub opened_iterations: u32,
    pub recovered_write_count: Option<i64>,
}

pub fn reported_recovery(
    material: Result<VaultKeyMaterial>,
    recovered_write_count: Option<i64>,
) -> Result<VaultKeyMaterial> {
    material.map(|mut opened| {
        opened.recovered_write_count = recovered_write_count;
        opened
    })
}

pub fn decrypt_vault_key_material(
    encrypted_vault: &str,
    vault_nonce: &str,
    vault_kdf_iterations: Option<u32>,
    passphrase: &[u8],
) -> Result<VaultKeyMaterial> {
    let v = crate::crypto::vault::decrypt_vault_with_iterations(
        encrypted_vault,
        vault_nonce,
        passphrase,
        vault_kdf_iterations,
    )?;
    let ratchet_recovery = crate::crypto::ratchet_recovery::RecoveryMaterial::from_vault(&v, passphrase);
    crate::crypto::mail_legacy_retirement::note_vault_mail_legacy_marker(v.mail_legacy_retired);
    crate::crypto::envelope::remember_storage_envelope_keys(
        v.data_kek.as_deref(),
        &ratchet_recovery.storage_keys,
    );
    Ok(VaultKeyMaterial {
        identity_key: v.identity_key.clone(),
        data_kek: v.data_kek.clone().map(Zeroizing::new),
        ratchet_identity_public: v.ratchet_identity_public.clone(),
        ratchet_keys: crate::crypto::ratchet::build_receiver_key_sets(&v),
        inbound_keys: crate::crypto::inbound::build_inbound_key_candidates(&v),
        previous_keys: Zeroizing::new(collect_previous_identity_keys(&v)),
        ratchet_recovery,
        mail_legacy_retired: v.mail_legacy_retired,
        vault_bound: v.vault_bound,
        vault_digest: v.vault_digest.clone(),
        opened_iterations: v.opened_iterations,
        recovered_write_count: None,
    })
}

fn collect_previous_identity_keys(vault: &crate::crypto::vault::VaultContents) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for key in vault
        .previous_keys
        .iter()
        .flatten()
        .chain(vault.legacy_identity_keys.iter().flatten())
    {
        if !key.is_empty() && *key != vault.identity_key && !keys.contains(key) {
            keys.push(key.clone());
        }
    }
    keys
}

fn bound_inbound_keys(
    mut keys: Vec<crate::crypto::inbound::InboundKeyCandidate>,
    user_id: &Uuid,
) -> Vec<crate::crypto::inbound::InboundKeyCandidate> {
    crate::crypto::inbound::bind_inbound_owner(&mut keys, user_id);
    keys
}

pub fn inbound_keys_equal(
    a: &[crate::crypto::inbound::InboundKeyCandidate],
    b: &[crate::crypto::inbound::InboundKeyCandidate],
) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.ecdh_secret_d == y.ecdh_secret_d && x.pq_decap_key == y.pq_decap_key)
}

async fn fetch_external_pgp_key(
    client: &ApiClient,
    access_token: &str,
    user_id: &Uuid,
    data_kek: Option<&Zeroizing<String>>,
) -> Result<Option<crate::crypto::external_pgp_key::ExternalPgpKey>> {
    let result = crate::crypto::external_pgp_key::load_external_pgp_key(
        client,
        access_token,
        user_id,
        data_kek.map(|k| k.as_str()),
    )
    .await;
    if let Err(ref e) = result {
        if matches!(e, BridgeError::Crypto(_)) {
            tracing::warn!("external PGP key could not be verified or opened");
        } else {
            tracing::debug!("external PGP key fetch failed: {}", e);
        }
    }
    result
}

pub async fn refresh_external_pgp_key(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    client: &ApiClient,
) -> Result<()> {
    let (access_token, user_id, data_kek) = {
        let s = session.read().await;
        (s.access_token.clone(), s.user_id, s.data_kek.clone())
    };
    let loaded = fetch_external_pgp_key(client, &access_token, &user_id, data_kek.as_ref()).await?;
    let mut s = session.write().await;
    if s.user_id == user_id {
        s.external_pgp_key = loaded;
    }
    Ok(())
}

pub(crate) const EARLIER_VAULT: &str = "the server returned an earlier copy of this account's keys";

fn vault_refusal(user_id: &Uuid, material: &VaultKeyMaterial) -> Option<String> {
    floor_refusal(crate::auth::vault_floor::check_vault(user_id, material))
}

fn floor_refusal(checked: std::result::Result<bool, String>) -> Option<String> {
    match checked {
        Ok(true) => None,
        Ok(false) => Some(EARLIER_VAULT.to_string()),
        Err(e) => Some(format!(
            "the saved record of this account's keys on this device could not be read ({})",
            e
        )),
    }
}

fn admitted_vault(user_id: &Uuid, material: Result<VaultKeyMaterial>) -> Result<VaultKeyMaterial> {
    let material = material?;
    if let Some(reason) = vault_refusal(user_id, &material) {
        return Err(BridgeError::Crypto(reason));
    }
    if let Err(e) = crate::auth::vault_floor::record_vault(user_id, &material) {
        tracing::warn!("the record of this account's keys was not saved: {}", e);
    }
    Ok(material)
}

fn signed_in_vault(
    user_id: &Uuid,
    material: Result<VaultKeyMaterial>,
    paired: bool,
) -> Result<VaultKeyMaterial> {
    let material = material?;
    let refusal = if paired {
        floor_refusal(crate::auth::vault_floor::check_paired_vault(user_id, &material))
    } else {
        vault_refusal(user_id, &material)
    };
    if let Some(reason) = refusal {
        return Err(BridgeError::Auth(format!(
            "{}, so Aster Bridge did not sign in. To sign in with these keys, reset Aster Bridge and set it up again.",
            reason
        )));
    }
    let recorded = if paired {
        crate::auth::vault_floor::record_paired_vault(user_id, &material)
    } else {
        crate::auth::vault_floor::record_vault(user_id, &material)
    };
    if let Err(e) = recorded {
        tracing::warn!("the record of this account's keys was not saved: {}", e);
    }
    Ok(material)
}

fn record_mail_legacy_retirement(marked: bool, user_id: &Uuid) -> Result<()> {
    crate::crypto::mail_legacy_retirement::sync_mail_legacy_retirement(marked, user_id)
        .map(|_| ())
        .map_err(|e| BridgeError::Auth(format!("{}, so Aster Bridge did not use these keys", e)))
}

fn apply_vault_key_material(session: &mut Session, material: VaultKeyMaterial) -> Result<()> {
    record_mail_legacy_retirement(material.mail_legacy_retired, &session.user_id)?;
    if let Some(ref mut k) = session.identity_key {
        k.zeroize();
    }
    for keys in session.ratchet_keys.iter_mut() {
        keys.zeroize();
    }
    for keys in session.inbound_keys.iter_mut() {
        keys.zeroize();
    }
    session.identity_key = Some(material.identity_key);
    session.data_kek = material.data_kek;
    crate::crypto::envelope_v2::begin_envelope_v2_unlock(session.data_kek.as_deref().map(|k| k.as_str()));
    session.ratchet_identity_public = material.ratchet_identity_public;
    session.ratchet_keys = material.ratchet_keys;
    session.inbound_keys = material.inbound_keys;
    crate::crypto::inbound::bind_inbound_owner(&mut session.inbound_keys, &session.user_id);
    session.previous_keys = material.previous_keys;
    session.ratchet_recovery = material.ratchet_recovery;
    Ok(())
}

pub(crate) async fn use_session_write_key(session: &tokio::sync::RwLock<Session>) {
    let session = session.read().await;
    crate::crypto::envelope_v2::begin_envelope_v2_unlock(session.data_kek.as_deref().map(|k| k.as_str()));
}

pub fn passphrase_load_error(error: String) -> BridgeError {
    if device_identity::is_keystore_unavailable(&error) {
        BridgeError::KeystoreUnavailable(error)
    } else {
        BridgeError::Auth(error)
    }
}

pub async fn restore_or_login(
    config: &BridgeConfig,
    identity: &DeviceIdentity,
    client: &ApiClient,
) -> Result<Session> {
    let device_id = identity
        .device_id
        .ok_or_else(|| BridgeError::Auth("no device_id stored - first-time setup required".to_string()))?;

    if let Some(code) = crate::ops::held_code(&config.data_dir, device_id) {
        return crate::ops::finish_held_sign_in(client, identity, &config.data_dir, &code).await;
    }

    let passphrase = device_identity::load_passphrase(&config.data_dir)
        .map_err(passphrase_load_error)?
        .ok_or_else(|| {
            BridgeError::KeystoreUnavailable(
                "keystore unavailable: the saved sign-in is not in the system keystore".to_string(),
            )
        })?;
    crate::crypto::mail_legacy_retirement::set_mail_legacy_pin_dir(&config.data_dir);

    crate::auth::vault_floor::use_data_dir(&config.data_dir);
    let was_held = crate::guard::pending::load(&config.data_dir).is_some();
    match login_with_passphrase(identity, device_id, passphrase, client).await {
        Ok(session) if was_held && session.identity_key.is_none() => {
            crate::guard::pending::clear(&config.data_dir);
            device_identity::clear_passphrase(&config.data_dir);
            let _ = device_identity::clear_device_id(&config.data_dir);
            Err(BridgeError::Auth(
                "the sign-in did not unlock this account".to_string(),
            ))
        }
        Ok(session) => {
            crate::guard::pending::clear(&config.data_dir);
            Ok(session)
        }
        Err(BridgeError::GuardPending {
            device_id: held_device_id,
            activates_at,
            change_id,
        }) => {
            if held_device_id == device_id {
                if let Err(e) = crate::guard::pending::save(
                    &config.data_dir,
                    &crate::guard::pending::PendingActivation {
                        device_id,
                        activates_at,
                        change_id,
                        code: None,
                        replaced_device_id: None,
                    },
                ) {
                    tracing::warn!("couldn't save the pending activation record: {}", e);
                }
            }
            Err(BridgeError::GuardPending {
                device_id: held_device_id,
                activates_at,
                change_id,
            })
        }
        Err(e) => Err(e),
    }
}

pub async fn login_with_passphrase(
    identity: &DeviceIdentity,
    device_id: Uuid,
    passphrase: Vec<u8>,
    client: &ApiClient,
) -> Result<Session> {
    sign_in_with_passphrase(identity, device_id, passphrase, client, false).await
}

pub async fn login_after_pairing(
    identity: &DeviceIdentity,
    device_id: Uuid,
    passphrase: Vec<u8>,
    client: &ApiClient,
) -> Result<Session> {
    sign_in_with_passphrase(identity, device_id, passphrase, client, true).await
}

async fn sign_in_with_passphrase(
    identity: &DeviceIdentity,
    device_id: Uuid,
    passphrase: Vec<u8>,
    client: &ApiClient,
    paired: bool,
) -> Result<Session> {
    let challenge = client.device_challenge(device_id).await?;

    let signature = device_identity::sign_challenge(identity, &challenge.nonce)
        .map_err(BridgeError::Crypto)?;

    let login_resp = client
        .device_login(&crate::api_client::DeviceLoginRequest {
            challenge_id: challenge.challenge_id,
            signature,
        })
        .await?;

    let access_token = Zeroizing::new(login_resp
        .access_token
        .ok_or_else(|| BridgeError::Auth("no access token in login response".to_string()))?);

    let decrypted = reported_recovery(
        decrypt_vault_key_material(
            &login_resp.encrypted_vault,
            &login_resp.vault_nonce,
            login_resp.vault_kdf_iterations,
            &passphrase,
        ),
        login_resp.vault_recovered_write_count,
    );
    let vault_opened = decrypted.is_ok();
    let (identity_key, data_kek, ratchet_identity_public, ratchet_keys, inbound_keys, previous_keys, ratchet_recovery) =
        match signed_in_vault(&login_resp.user_id, decrypted, paired) {
            Err(e) if vault_opened => return Err(e),
            Ok(m) => {
                record_mail_legacy_retirement(m.mail_legacy_retired, &login_resp.user_id)?;
                (
                    Some(m.identity_key),
                    m.data_kek,
                    m.ratchet_identity_public,
                    m.ratchet_keys,
                    bound_inbound_keys(m.inbound_keys, &login_resp.user_id),
                    m.previous_keys,
                    m.ratchet_recovery,
                )
            }
            Err(e) => {
                if let Err(pin_error) =
                    crate::crypto::mail_legacy_retirement::sync_mail_legacy_retirement(false, &login_resp.user_id)
                {
                    tracing::warn!("{}", pin_error);
                }
                tracing::error!(
                    "vault decrypt failed during sign-in: {}; encrypted mail cannot be decrypted until you sign in again",
                    e
                );
                (None, None, None, Vec::new(), Vec::new(), Zeroizing::new(Vec::new()), Default::default())
            }
        };

    load_login_salts(client, &access_token, &login_resp.user_id).await;

    let send_identities = build_send_identities(
        client,
        &access_token,
        &login_resp.user_id,
        &login_resp.email,
        None,
        &passphrase,
        &ratchet_recovery.storage_keys,
    )
    .await;
    let default_sender_id = fetch_default_sender_id(client, &access_token).await;

    let account_keys = match identity_key.as_deref() {
        Some(ik) => {
            crate::crypto::account_key::load_account_keys(
                client,
                &access_token,
                ik,
                &previous_keys,
                &passphrase,
            )
            .await
        }
        None => Vec::new(),
    };
    let external_pgp_key = fetch_external_pgp_key(client, &access_token, &login_resp.user_id, data_kek.as_ref())
        .await
        .unwrap_or(None);

    crate::crypto::derived_key_cache::open(&passphrase);
    Ok(Session {
        user_id: login_resp.user_id,
        username: login_resp.username,
        email: login_resp.email,
        access_token,
        refresh_token: login_resp.refresh_token.map(Zeroizing::new),
        vault_passphrase: passphrase,
        identity_key,
        data_kek,
        ratchet_identity_public,
        ratchet_keys,
        inbound_keys,
        send_identities,
        default_sender_id,
        account_keys,
        previous_keys,
        ratchet_recovery,
        external_pgp_key,
    })
}

static REFRESH_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static REFRESH_REQUESTED: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub fn request_token_refresh() {
    REFRESH_REQUESTED.notify_one();
}

pub async fn token_refresh_requested() {
    REFRESH_REQUESTED.notified().await;
}

static SESSION_REJECTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_session_rejected(rejected: bool) {
    SESSION_REJECTED.store(rejected, std::sync::atomic::Ordering::SeqCst);
}

pub fn session_rejected() -> bool {
    SESSION_REJECTED.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(test)]
pub(crate) fn rejection_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
thread_local! {
    pub(crate) static FORCE_REJECTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn listeners_may_sign_in() -> bool {
    #[cfg(test)]
    {
        if FORCE_REJECTED.with(|forced| forced.get()) {
            return false;
        }
        let _serial = rejection_lock();
        !session_rejected()
    }
    #[cfg(not(test))]
    {
        !session_rejected()
    }
}

fn is_transient_refresh_error(error: &BridgeError) -> bool {
    match error {
        BridgeError::Network(_) => true,
        BridgeError::Api(msg) => msg.starts_with("429") || msg.starts_with('5'),
        _ => false,
    }
}

pub async fn refresh_access_token(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    device_id: uuid::Uuid,
    signing_key: &ed25519_dalek::SigningKey,
    client: &ApiClient,
) -> Result<()> {
    let observed = session.read().await.refresh_token.clone();
    let _gate = REFRESH_GATE.lock().await;
    let (user_id, refresh_token) = {
        let s = session.read().await;
        (s.user_id, s.refresh_token.clone())
    };
    if refresh_token.as_ref().map(|t| t.as_str()) != observed.as_ref().map(|t| t.as_str()) {
        return Ok(());
    }

    if let Some(refresh_token) = refresh_token {
        match client
            .refresh_session(&crate::api_client::RefreshSessionRequest {
                refresh_token: refresh_token.to_string(),
                expected_user_id: user_id.to_string(),
            })
            .await
        {
            Ok(resp) => {
                if let Some(access_token) = resp.access_token {
                    let mut s = session.write().await;
                    s.access_token = Zeroizing::new(access_token);
                    if let Some(rotated) = resp.refresh_token {
                        s.refresh_token = Some(Zeroizing::new(rotated));
                    }
                    return Ok(());
                }
                tracing::warn!("session refresh returned no access token; signing in with the device key");
            }
            Err(e) if is_transient_refresh_error(&e) => return Err(e),
            Err(e @ BridgeError::ClientUpgradeRequired(_)) => return Err(e),
            Err(e) => {
                tracing::warn!("session refresh failed ({}); signing in with the device key", e);
            }
        }
    }

    sign_in_and_reload_vault(session, device_id, signing_key, client).await
}

pub async fn reload_vault_keys(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    device_id: uuid::Uuid,
    signing_key: &ed25519_dalek::SigningKey,
    client: &ApiClient,
) -> Result<()> {
    let _gate = REFRESH_GATE.lock().await;
    sign_in_and_reload_vault(session, device_id, signing_key, client).await
}

async fn sign_in_and_reload_vault(
    session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
    device_id: uuid::Uuid,
    signing_key: &ed25519_dalek::SigningKey,
    client: &ApiClient,
) -> Result<()> {
    let challenge = client.device_challenge(device_id).await?;
    let signature = device_identity::sign_with_key(signing_key, &challenge.nonce)
        .map_err(BridgeError::Crypto)?;
    let login_resp = client
        .device_login(&crate::api_client::DeviceLoginRequest {
            challenge_id: challenge.challenge_id,
            signature,
        })
        .await?;
    let access_token = Zeroizing::new(login_resp
        .access_token
        .ok_or_else(|| BridgeError::Auth("no access token".to_string()))?);
    let (passphrase, session_user) = {
        let s = session.read().await;
        (Zeroizing::new(s.vault_passphrase.clone()), s.user_id)
    };
    let material = admitted_vault(
        &session_user,
        reported_recovery(
            decrypt_vault_key_material(
                &login_resp.encrypted_vault,
                &login_resp.vault_nonce,
                login_resp.vault_kdf_iterations,
                &passphrase,
            ),
            login_resp.vault_recovered_write_count,
        ),
    );
    let loaded_account_keys = match &material {
        Ok(m) => {
            crate::crypto::account_key::load_account_keys(
                client,
                &access_token,
                &m.identity_key,
                &m.previous_keys,
                &passphrase,
            )
            .await
        }
        Err(_) => Vec::new(),
    };
    let loaded_external_key = match &material {
        Ok(m) => Some(
            fetch_external_pgp_key(client, &access_token, &login_resp.user_id, m.data_kek.as_ref()).await,
        ),
        Err(_) => None,
    };
    let mut s = session.write().await;
    s.access_token = access_token;
    s.refresh_token = login_resp.refresh_token.map(Zeroizing::new);
    crate::crypto::account_key::merge_account_keys(&mut s.account_keys, loaded_account_keys);
    if let Some(Ok(external_key)) = loaded_external_key {
        s.external_pgp_key = external_key;
    }
    match material {
        Ok(m) => {
            if let Err(e) = apply_vault_key_material(&mut s, m) {
                tracing::warn!(
                    "vault refresh not applied during token refresh; keeping existing keys: {}",
                    e
                );
            }
        }
        Err(e) => tracing::warn!(
            "vault refresh failed during token refresh; keeping existing keys: {}",
            e
        ),
    }
    Ok(())
}

pub async fn first_time_setup(
    config: &BridgeConfig,
    identity: &DeviceIdentity,
    client: &ApiClient,
) -> Result<Session> {
    crate::crypto::mail_legacy_retirement::set_mail_legacy_pin_dir(&config.data_dir);
    let (ed25519_pk, mlkem_pk, x25519_pk) = device_identity::get_pubkeys(identity);
    let machine_name = whoami::devicename();

    let code_resp = client
        .generate_device_code(&crate::api_client::DeviceCodeRequest {
            ed25519_pk,
            mlkem_pk,
            x25519_pk,
            machine_name,
            device_type: "bridge".to_string(),
            envelope_versions: device_identity::ENVELOPE_VERSIONS.to_vec(),
        })
        .await?;

    println!("\n========================================");
    println!("   Aster Bridge - Device Setup");
    println!("========================================\n");
    println!("   Enter this code in Aster Mail:");
    println!("   Settings > Devices > Add Device\n");
    println!("   Code: {}\n", code_resp.code);
    println!("   Expires in {} seconds", code_resp.expires_in);
    println!("========================================\n");

    let code_normalized = code_resp.code.replace('-', "");
    let mut attempts = 0u32;
    let max_attempts = code_resp.expires_in / 3;

    loop {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        attempts += 1;

        if attempts > max_attempts as u32 {
            return Err(BridgeError::Auth("device code expired".to_string()));
        }

        let status = client.poll_device_code_status(&code_normalized).await?;

        match status.status.as_str() {
            "confirmed" => {
                let device_id = status
                    .device_id
                    .ok_or_else(|| BridgeError::Auth("no device_id in confirmation".to_string()))?;

                let sealed_envelope = status
                    .sealed_envelope
                    .ok_or_else(|| BridgeError::Auth("no sealed envelope".to_string()))?;

                let mut passphrase = device_identity::unseal_vault_envelope(identity, &sealed_envelope)
                    .map_err(BridgeError::Crypto)?;

                let challenge = client.device_challenge(device_id).await?;
                let signature = device_identity::sign_challenge(identity, &challenge.nonce)
                    .map_err(BridgeError::Crypto)?;

                let login_resp = client
                    .device_login(&crate::api_client::DeviceLoginRequest {
                        challenge_id: challenge.challenge_id,
                        signature,
                    })
                    .await?;

                let access_token = Zeroizing::new(login_resp
                    .access_token
                    .ok_or_else(|| BridgeError::Auth("no access token".to_string()))?);

                crate::auth::vault_floor::use_data_dir(&config.data_dir);
                let decrypted = reported_recovery(
                    decrypt_vault_key_material(
                        &login_resp.encrypted_vault,
                        &login_resp.vault_nonce,
                        login_resp.vault_kdf_iterations,
                        &passphrase,
                    ),
                    login_resp.vault_recovered_write_count,
                );
                let vault_opened = decrypted.is_ok();
                let (identity_key, data_kek, ratchet_identity_public, ratchet_keys, inbound_keys, previous_keys, ratchet_recovery) =
                    match signed_in_vault(&login_resp.user_id, decrypted, true) {
                        Ok(m) => {
                            if let Err(e) = record_mail_legacy_retirement(m.mail_legacy_retired, &login_resp.user_id) {
                                passphrase.zeroize();
                                return Err(e);
                            }
                            (
                                Some(m.identity_key),
                                m.data_kek,
                                m.ratchet_identity_public,
                                m.ratchet_keys,
                                bound_inbound_keys(m.inbound_keys, &login_resp.user_id),
                                m.previous_keys,
                                m.ratchet_recovery,
                            )
                        }
                        Err(e) if vault_opened => {
                            passphrase.zeroize();
                            return Err(e);
                        }
                        Err(e) => {
                            passphrase.zeroize();
                            tracing::error!("vault decrypt failed during setup: {}", e);
                            return Err(BridgeError::Auth(
                                "the sign-in did not unlock this account".to_string(),
                            ));
                        }
                    };

                device_identity::set_device_id(&config.data_dir, device_id)
                    .map_err(BridgeError::Auth)?;

                device_identity::store_passphrase(&config.data_dir, &passphrase)
                    .map_err(BridgeError::Auth)?;

                tracing::info!("Device enrolled successfully");

                load_login_salts(client, &access_token, &login_resp.user_id).await;

                let send_identities = build_send_identities(
                    client,
                    &access_token,
                    &login_resp.user_id,
                    &login_resp.email,
                    None,
                    &passphrase,
                    &ratchet_recovery.storage_keys,
                )
                .await;
                let default_sender_id = fetch_default_sender_id(client, &access_token).await;

                let account_keys = match identity_key.as_deref() {
                    Some(ik) => {
                        crate::crypto::account_key::load_account_keys(
                            client,
                            &access_token,
                            ik,
                            &previous_keys,
                            &passphrase,
                        )
                        .await
                    }
                    None => Vec::new(),
                };
                let external_pgp_key =
                    fetch_external_pgp_key(client, &access_token, &login_resp.user_id, data_kek.as_ref())
                        .await
                        .unwrap_or(None);

                crate::crypto::envelope_v2::begin_envelope_v2_unlock(
                    data_kek.as_deref().map(|k| k.as_str()),
                );
                crate::crypto::derived_key_cache::open(&passphrase);
                return Ok(Session {
                    user_id: login_resp.user_id,
                    username: login_resp.username,
                    email: login_resp.email,
                    access_token,
                    refresh_token: login_resp.refresh_token.map(Zeroizing::new),
                    vault_passphrase: passphrase,
                    identity_key,
                    data_kek,
                    ratchet_identity_public,
                    ratchet_keys,
                    inbound_keys,
                    send_identities,
                    default_sender_id,
                    account_keys,
                    previous_keys,
                    ratchet_recovery,
                    external_pgp_key,
                });
            }
            "expired" => {
                return Err(BridgeError::Auth("device code expired".to_string()));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn linked_device_without_a_readable_saved_sign_in_is_retried() {
        let _secrets = crate::secrets::test_backend_lock().await;
        let dir = tempfile::tempdir().unwrap();
        device_identity::get_or_create_identity(dir.path()).unwrap();
        device_identity::set_device_id(dir.path(), Uuid::new_v4()).unwrap();
        let identity = device_identity::get_or_create_identity(dir.path()).unwrap();
        let config = BridgeConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let client = ApiClient::new_with_base_url("http://127.0.0.1:9");

        let error = match restore_or_login(&config, &identity, &client).await {
            Ok(_) => panic!("sign-in must not succeed without the saved sign-in"),
            Err(error) => error,
        };

        assert!(matches!(error, BridgeError::KeystoreUnavailable(_)), "{error}");
        assert!(matches!(
            crate::runtime::restore_failure_step(&error, 0, 1),
            crate::runtime::RestoreStep::RetryIn(_)
        ));
        assert!(identity.device_id.is_some());
    }

    fn sample_session() -> Session {
        Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "alice".to_string(),
            email: "alice@astermail.org".to_string(),
            access_token: Zeroizing::new("token-abc".to_string()),
            refresh_token: None,
            vault_passphrase: b"passphrase-bytes".to_vec(),
            identity_key: Some("identity-key".to_string()),
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            send_identities: Vec::new(),
            default_sender_id: None,
            account_keys: Vec::new(),
            previous_keys: Default::default(),
            ratchet_recovery: Default::default(),
            external_pgp_key: None,
        }
    }

    fn identity(address: &str, kind: SendIdentityKind, enabled: bool, sender_id: &str) -> SendIdentity {
        SendIdentity {
            address: address.to_string(),
            auth_hash_b64: None,
            display_name: None,
            kind,
            enabled,
            sending_disabled: false,
            sender_id: sender_id.to_string(),
        }
    }

    fn blocks(primary: bool, alias_ids: &[&str], domain_address_ids: &[&str]) -> crate::api_client::SendingBlocks {
        crate::api_client::SendingBlocks {
            primary,
            alias_ids: alias_ids.iter().map(|s| s.to_string()).collect(),
            domain_address_ids: domain_address_ids.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn blocked_session() -> Session {
        let mut s = sample_session();
        s.send_identities = vec![
            identity("alice@astermail.org", SendIdentityKind::Primary, true, "primary"),
            identity("shop@astermail.org", SendIdentityKind::Alias, true, "11111111-aaaa-4aaa-8aaa-000000000001"),
            identity("x7k2@astermail.org", SendIdentityKind::Alias, true, "11111111-aaaa-4aaa-8aaa-000000000002"),
            identity("me@custom.test", SendIdentityKind::CustomDomain, true, "domain-22222222-bbbb-4bbb-8bbb-000000000001"),
            identity("you@custom.test", SendIdentityKind::CustomDomain, true, "domain-22222222-bbbb-4bbb-8bbb-000000000002"),
        ];
        s
    }

    #[test]
    fn display_sender_is_unknown_only_for_an_id_missing_from_the_list() {
        let s = blocked_session();
        assert!(!display_sender_is_unknown(None, &s.send_identities));
        assert!(!display_sender_is_unknown(Some(""), &s.send_identities));
        assert!(!display_sender_is_unknown(Some("primary"), &s.send_identities));
        assert!(!display_sender_is_unknown(Some("11111111-AAAA-4aaa-8aaa-000000000001"), &s.send_identities));
        assert!(!display_sender_is_unknown(Some("domain-22222222-bbbb-4bbb-8bbb-000000000002"), &s.send_identities));
        assert!(display_sender_is_unknown(Some("11111111-aaaa-4aaa-8aaa-000000000009"), &s.send_identities));
    }

    #[test]
    fn sending_blocks_mark_the_primary_aliases_and_domain_addresses() {
        let mut s = blocked_session();
        apply_sending_blocks(
            &mut s.send_identities,
            &blocks(
                true,
                &["11111111-AAAA-4AAA-8AAA-000000000002"],
                &["22222222-bbbb-4bbb-8bbb-000000000001"],
            ),
        );
        assert!(s.is_sending_disabled("alice@astermail.org"));
        assert!(s.is_sending_disabled("Alice@AsterMail.org"));
        assert!(!s.is_sending_disabled("shop@astermail.org"));
        assert!(s.is_sending_disabled("x7k2@astermail.org"));
        assert!(s.is_sending_disabled("me@custom.test"));
        assert!(!s.is_sending_disabled("you@custom.test"));
        assert!(!s.is_sending_disabled("stranger@custom.test"));
    }

    #[test]
    fn a_domain_address_id_never_blocks_an_alias_with_the_same_id() {
        let mut s = blocked_session();
        apply_sending_blocks(
            &mut s.send_identities,
            &blocks(false, &[], &["11111111-aaaa-4aaa-8aaa-000000000001"]),
        );
        assert!(!s.is_sending_disabled("shop@astermail.org"));
    }

    #[test]
    fn lifting_a_block_clears_the_mark() {
        let mut s = blocked_session();
        apply_sending_blocks(&mut s.send_identities, &blocks(true, &["11111111-aaaa-4aaa-8aaa-000000000001"], &[]));
        assert!(s.is_sending_disabled("shop@astermail.org"));
        apply_sending_blocks(&mut s.send_identities, &blocks(false, &[], &[]));
        assert!(!s.is_sending_disabled("alice@astermail.org"));
        assert!(!s.is_sending_disabled("shop@astermail.org"));
    }

    #[test]
    fn a_blocked_address_still_signs_in_to_receive_mail() {
        let mut s = blocked_session();
        apply_sending_blocks(
            &mut s.send_identities,
            &blocks(true, &["11111111-aaaa-4aaa-8aaa-000000000001"], &["22222222-bbbb-4bbb-8bbb-000000000001"]),
        );
        assert!(s.accepts_login_name("alice@astermail.org"));
        assert!(s.accepts_login_name("shop@astermail.org"));
        assert!(s.accepts_login_name("me@custom.test"));
    }

    #[test]
    fn an_older_server_without_the_primary_field_blocks_nothing_on_the_primary() {
        let parsed: crate::api_client::SendingBlocks =
            serde_json::from_str(r#"{"alias_ids":[],"domain_address_ids":[]}"#).unwrap();
        assert!(!parsed.primary);
        let parsed: crate::api_client::SendingBlocks = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, crate::api_client::SendingBlocks::default());
    }

    #[test]
    fn every_enabled_address_is_accepted_as_a_login_name() {
        let mut s = sample_session();
        s.send_identities = vec![
            identity("alice@astermail.org", SendIdentityKind::Primary, true, "primary"),
            identity("me@custom.test", SendIdentityKind::CustomDomain, true, "domain-1"),
            identity("shop@astermail.org", SendIdentityKind::Alias, true, "alias-1"),
            identity("old@custom.test", SendIdentityKind::CustomDomain, false, "domain-2"),
        ];
        assert!(s.accepts_login_name("alice@astermail.org"));
        assert!(s.accepts_login_name("ALICE@AsterMail.org"));
        assert!(s.accepts_login_name("me@custom.test"));
        assert!(s.accepts_login_name("Me@Custom.Test"));
        assert!(s.accepts_login_name("shop@astermail.org"));
        assert!(!s.accepts_login_name("old@custom.test"));
        assert!(!s.accepts_login_name("stranger@custom.test"));
        assert!(!s.accepts_login_name("alice"));
        assert!(!s.accepts_login_name(""));
    }

    #[test]
    fn a_signed_out_session_accepts_no_login_name() {
        let mut s = sample_session();
        s.send_identities = vec![identity(
            "me@custom.test",
            SendIdentityKind::CustomDomain,
            true,
            "domain-1",
        )];
        s.email = String::new();
        assert!(!s.accepts_login_name("me@custom.test"));
        assert!(!s.accepts_login_name(""));
    }

    #[test]
    fn the_shown_address_follows_the_default_sender() {
        let mut s = sample_session();
        s.send_identities = vec![
            identity("alice@astermail.org", SendIdentityKind::Primary, true, "primary"),
            identity("me@custom.test", SendIdentityKind::CustomDomain, true, "domain-1"),
        ];
        assert_eq!(s.default_sender_address(), "alice@astermail.org");
        s.default_sender_id = Some("domain-1".to_string());
        assert_eq!(s.default_sender_address(), "me@custom.test");
        s.default_sender_id = Some("domain-gone".to_string());
        assert_eq!(s.default_sender_address(), "alice@astermail.org");
    }

    #[test]
    fn session_fields_are_accessible() {
        let s = sample_session();
        assert_eq!(s.username, "alice");
        assert_eq!(s.email, "alice@astermail.org");
        assert_eq!(s.access_token.as_str(), "token-abc");
        assert_eq!(s.vault_passphrase, b"passphrase-bytes");
        assert_eq!(s.identity_key.as_deref(), Some("identity-key"));
    }

    #[test]
    fn dropping_session_does_not_panic() {
        let s = sample_session();
        drop(s);
    }

    #[test]
    fn dropping_session_without_identity_key_does_not_panic() {
        let s = Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "bob".to_string(),
            email: "bob@astermail.org".to_string(),
            access_token: Zeroizing::new(String::new()),
            refresh_token: None,
            vault_passphrase: Vec::new(),
            identity_key: None,
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            send_identities: Vec::new(),
            default_sender_id: None,
            account_keys: Vec::new(),
            previous_keys: Default::default(),
            ratchet_recovery: Default::default(),
            external_pgp_key: None,
        };
        drop(s);
    }

    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;

    use crate::crypto::vault::encrypt_vault_for_test;

    async fn serve_app(app: axum::Router) -> ApiClient {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ApiClient::new_with_base_url(&base)
    }

    fn session_with_addresses() -> std::sync::Arc<tokio::sync::RwLock<Session>> {
        let mut session = sample_session();
        session.send_identities = vec![
            identity("alice@astermail.org", SendIdentityKind::Primary, true, "primary"),
            identity("shop@astermail.org", SendIdentityKind::Alias, true, "alias-1"),
            identity("hello@example.test", SendIdentityKind::CustomDomain, true, "domain-1"),
        ];
        session.send_identities[0].display_name = Some("Alice".to_string());
        session.send_identities[1].sending_disabled = true;
        std::sync::Arc::new(tokio::sync::RwLock::new(session))
    }

    #[tokio::test]
    async fn a_failed_refresh_keeps_the_addresses_already_known() {
        let client = serve_app(axum::Router::new()).await;
        let session = session_with_addresses();

        refresh_send_identities(&session, &client).await;

        let session = session.read().await;
        let known: Vec<_> = session
            .send_identities
            .iter()
            .map(|one| (one.address.as_str(), one.sending_disabled))
            .collect();
        assert_eq!(
            known,
            [("alice@astermail.org", false), ("shop@astermail.org", true), ("hello@example.test", false)]
        );
        assert_eq!(session.send_identities[0].display_name.as_deref(), Some("Alice"));
    }

    #[tokio::test]
    async fn a_refresh_drops_addresses_that_are_gone() {
        use axum::{routing::get, Json, Router};
        let app = Router::new()
            .route(
                "/addresses/v1/aliases",
                get(|| async { Json(serde_json::json!({"aliases": [], "has_more": false})) }),
            )
            .route(
                "/addresses/v1/domains",
                get(|| async { Json(serde_json::json!({"domains": []})) }),
            );
        let client = serve_app(app).await;
        let session = session_with_addresses();

        refresh_send_identities(&session, &client).await;

        let session = session.read().await;
        assert_eq!(session.send_identities.len(), 1);
        assert_eq!(session.send_identities[0].display_name.as_deref(), Some("Alice"));
    }

    const STORAGE_KEY: [u8; 32] = [7u8; 32];

    struct HeldServer {
        aliases: std::sync::Mutex<Vec<serde_json::Value>>,
        alias_reads: std::sync::atomic::AtomicUsize,
        primary_blocked: std::sync::atomic::AtomicBool,
        hold_at: std::sync::Mutex<Option<&'static str>>,
        reached: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    async fn answer_held(
        axum::extract::State(server): axum::extract::State<std::sync::Arc<HeldServer>>,
        uri: axum::http::Uri,
    ) -> axum::Json<serde_json::Value> {
        let answer = match uri.path() {
            "/addresses/v1/aliases" => {
                server.alias_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                serde_json::json!({"aliases": *server.aliases.lock().unwrap(), "has_more": false})
            }
            "/addresses/v1/domains" => serde_json::json!({"domains": []}),
            "/addresses/v1/aliases/sending-blocks" => serde_json::json!({
                "primary": server.primary_blocked.load(std::sync::atomic::Ordering::SeqCst),
                "alias_ids": [],
                "domain_address_ids": []
            }),
            _ => serde_json::json!({"sender_id": null}),
        };
        let held = server.hold_at.lock().unwrap().take_if(|place| *place == uri.path()).is_some();
        if held {
            server.reached.notify_one();
            server.release.notified().await;
        }
        axum::Json(answer)
    }

    async fn held_server(hold_at: &'static str) -> (std::sync::Arc<HeldServer>, std::sync::Arc<ApiClient>) {
        let (sealed, nonce) = crate::crypto::alias::encrypt_alias_note(&STORAGE_KEY, "shop").unwrap();
        let server = std::sync::Arc::new(HeldServer {
            aliases: std::sync::Mutex::new(vec![serde_json::json!({
                "id": "alias-1",
                "encrypted_local_part": sealed,
                "local_part_nonce": nonce,
                "alias_address_hash": "aGFzaA==",
                "domain": "astermail.org",
                "is_enabled": true,
                "is_random": false
            })]),
            alias_reads: std::sync::atomic::AtomicUsize::new(0),
            primary_blocked: std::sync::atomic::AtomicBool::new(false),
            hold_at: std::sync::Mutex::new(Some(hold_at)),
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let client = serve_app(axum::Router::new().fallback(answer_held).with_state(server.clone())).await;
        (server, std::sync::Arc::new(client))
    }

    fn session_with_storage_key() -> std::sync::Arc<tokio::sync::RwLock<Session>> {
        let mut session = sample_session();
        session.ratchet_recovery.storage_keys = vec![Zeroizing::new(STORAGE_KEY)];
        session.send_identities = vec![identity("alice@astermail.org", SendIdentityKind::Primary, true, "primary")];
        std::sync::Arc::new(tokio::sync::RwLock::new(session))
    }

    fn start_refresh(
        session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
        client: &std::sync::Arc<ApiClient>,
    ) -> tokio::task::JoinHandle<()> {
        let (session, client) = (session.clone(), client.clone());
        tokio::spawn(async move { refresh_send_identities(&session, &client).await })
    }

    async fn knows_shop(session: &std::sync::Arc<tokio::sync::RwLock<Session>>) -> bool {
        session.read().await.send_identities.iter().any(|one| one.address == "shop@astermail.org")
    }

    #[tokio::test]
    async fn a_running_refresh_does_not_bring_back_a_forgotten_alias() {
        let (server, client) = held_server("/addresses/v1/domains").await;
        let session = session_with_storage_key();
        refresh_known_shop(&session, &server, &client).await;

        let running = start_refresh(&session, &client);
        server.reached.notified().await;
        server.aliases.lock().unwrap().clear();
        forget_alias_identity(&session, "shop@astermail.org").await;
        server.release.notify_one();
        running.await.unwrap();

        assert!(!knows_shop(&session).await);
    }

    async fn refresh_known_shop(
        session: &std::sync::Arc<tokio::sync::RwLock<Session>>,
        server: &HeldServer,
        client: &ApiClient,
    ) {
        let place = server.hold_at.lock().unwrap().take();
        refresh_send_identities(session, client).await;
        assert!(knows_shop(session).await);
        *server.hold_at.lock().unwrap() = place;
    }

    #[tokio::test]
    async fn a_running_refresh_keeps_newer_sending_blocks() {
        let (server, client) = held_server("/settings/v1/preferences/default-sender").await;
        let session = session_with_storage_key();

        let running = start_refresh(&session, &client);
        server.reached.notified().await;
        server.primary_blocked.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(refresh_sending_blocks(&session, &client).await);
        server.release.notify_one();
        running.await.unwrap();

        assert!(session.read().await.send_identities[0].sending_disabled);
        assert!(knows_shop(&session).await);
    }

    #[tokio::test]
    async fn an_incomplete_sign_in_list_is_read_again_right_away() {
        let client = serve_app(axum::Router::new()).await;
        let owner = Uuid::new_v4();
        note_identity_refresh(owner, Instant::now());

        build_send_identities(&client, "token", &owner, "alice@astermail.org", None, b"", &[]).await;

        assert!(identity_refresh_is_due(owner, Instant::now(), Duration::from_secs(600)));
    }

    #[tokio::test]
    async fn a_new_address_is_known_after_waiting_for_a_running_refresh() {
        let (server, client) = held_server("/settings/v1/preferences/default-sender").await;
        let session = session_with_storage_key();

        let running = start_refresh(&session, &client);
        server.reached.notified().await;
        let releasing = server.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            releasing.release.notify_one();
        });
        refresh_send_identities_if_older_than(&session, &client, Duration::from_secs(10)).await;

        assert!(knows_shop(&session).await);
        running.await.unwrap();
    }

    #[tokio::test]
    async fn waiting_connections_share_one_refresh() {
        let (server, client) = held_server("/addresses/v1/domains").await;
        let session = session_with_storage_key();

        let running = start_refresh(&session, &client);
        server.reached.notified().await;
        let waiting: Vec<_> = (0..3).map(|_| start_refresh(&session, &client)).collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        server.release.notify_one();
        running.await.unwrap();
        for one in waiting {
            one.await.unwrap();
        }

        assert_eq!(server.alias_reads.load(std::sync::atomic::Ordering::SeqCst), 2);
        refresh_send_identities(&session, &client).await;
        assert_eq!(server.alias_reads.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_does_not_wait_forever_for_its_turn() {
        let session = session_with_storage_key();
        let client = ApiClient::new_with_base_url("http://127.0.0.1:9");
        let owner = session.read().await.user_id;
        let _turn = identity_refresh_turn(owner).await;

        let limit = Duration::from_secs(120);
        assert!(tokio::time::timeout(limit, refresh_send_identities(&session, &client)).await.is_ok());
        let if_older = refresh_send_identities_if_older_than(&session, &client, Duration::ZERO);
        assert_eq!(tokio::time::timeout(limit, if_older).await, Ok(false));
    }

    #[tokio::test]
    async fn a_partial_refresh_is_repeated_sooner() {
        let is_due_after = |owner: Uuid, seconds: u64| {
            identity_refresh_is_due(owner, Instant::now() + Duration::from_secs(seconds), Duration::from_secs(600))
        };
        let (server, client) = held_server("/nowhere").await;
        let partial = serve_app(axum::Router::new()).await;
        let slowed = axum::Router::new().fallback(|| async { axum::http::StatusCode::TOO_MANY_REQUESTS });
        let slowed = serve_app(slowed).await;

        let session = session_with_storage_key();
        let owner = session.read().await.user_id;
        refresh_send_identities(&session, &partial).await;
        assert!(!is_due_after(owner, 30));
        assert!(is_due_after(owner, 61));

        refresh_send_identities(&session, &client).await;
        assert!(!is_due_after(owner, 61));
        assert!(is_due_after(owner, 601));

        refresh_send_identities(&session, &slowed).await;
        assert!(!is_due_after(owner, 61));
        assert!(server.alias_reads.load(std::sync::atomic::Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn an_alias_in_doubt_stays_away_until_that_settles() {
        let (server, client) = held_server("/nowhere").await;
        let session = session_with_storage_key();
        let owner = session.read().await.user_id;
        refresh_known_shop(&session, &server, &client).await;

        doubt_alias_identity(&session, "Shop@astermail.org").await;
        assert!(!knows_shop(&session).await);
        refresh_send_identities(&session, &client).await;
        assert!(!knows_shop(&session).await);

        trust_alias_identity(owner, "shop@astermail.org");
        refresh_send_identities(&session, &client).await;
        assert!(knows_shop(&session).await);

        doubt_alias_identity(&session, "shop@astermail.org").await;
        assert!(is_doubted(owner, "shop@astermail.org", Instant::now()));
        assert!(!is_doubted(owner, "shop@astermail.org", Instant::now() + ALIAS_DOUBT));
    }

    async fn spawn_device_login_server(encrypted_vault: String, vault_nonce: String) -> String {
        spawn_device_login_server_for(Uuid::new_v4(), encrypted_vault, vault_nonce).await
    }

    async fn spawn_device_login_server_for(user_id: Uuid, encrypted_vault: String, vault_nonce: String) -> String {
        use axum::{routing::post, Json, Router};
        let challenge = serde_json::json!({
            "challenge_id": Uuid::new_v4(),
            "nonce": URL_SAFE_NO_PAD.encode([1u8; 32]),
            "expires_in": 60
        });
        let login = serde_json::json!({
            "user_id": user_id,
            "username": "alice",
            "email": "alice@astermail.org",
            "access_token": "fresh-token",
            "encrypted_vault": encrypted_vault,
            "vault_nonce": vault_nonce
        });
        let app = Router::new()
            .route(
                "/core/v1/auth/refresh",
                post(|| async {
                    Json(serde_json::json!({
                        "access_token": "refreshed-token",
                        "refresh_token": "refresh-2",
                    }))
                }),
            )
            .route(
                "/core/v1/auth/device/challenge",
                post(move || {
                    let challenge = challenge.clone();
                    async move { Json(challenge) }
                }),
            )
            .route(
                "/core/v1/auth/device/login",
                post(move || {
                    let login = login.clone();
                    async move { Json(login) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn p256_jwk(sk: &p256::SecretKey) -> String {
        serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "d": URL_SAFE_NO_PAD.encode(sk.to_bytes().as_slice()),
        })
        .to_string()
    }

    #[tokio::test]
    async fn a_device_sign_in_after_a_rotation_keeps_the_rotated_identity() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let session = std::sync::Arc::new(tokio::sync::RwLock::new(sample_session()));
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let rotated_vault = serde_json::json!({
            "identity_key": "rotated-ik",
            "previous_keys": ["identity-key"],
        })
        .to_string();
        let (ev, vn) = encrypt_vault_for_test(rotated_vault.as_bytes(), b"passphrase-bytes");
        let rotated = ApiClient::new_with_base_url(&spawn_device_login_server(ev, vn).await);
        refresh_access_token(&session, Uuid::new_v4(), &signing_key, &rotated)
            .await
            .unwrap();
        assert_eq!(session.read().await.identity_key.as_deref(), Some("rotated-ik"));

        let stale_vault = serde_json::json!({ "identity_key": "identity-key" }).to_string();
        let (ev, vn) = encrypt_vault_for_test(stale_vault.as_bytes(), b"passphrase-bytes");
        let stale = ApiClient::new_with_base_url(&spawn_device_login_server(ev, vn).await);
        let _ = refresh_access_token(&session, Uuid::new_v4(), &signing_key, &stale).await;
        assert_eq!(session.read().await.identity_key.as_deref(), Some("rotated-ik"));
    }

    #[tokio::test]
    async fn refresh_updates_inbound_keys_when_vault_carries_new_identity() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let sk = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let vault_json = serde_json::json!({
            "identity_key": "new-ik",
            "ratchet_identity_public": "pub-b64",
            "ratchet_identity_key": p256_jwk(&sk),
        })
        .to_string();
        let (ev, vn) = encrypt_vault_for_test(vault_json.as_bytes(), b"passphrase-bytes");
        let base = spawn_device_login_server(ev, vn).await;
        let client = ApiClient::new_with_base_url(&base);
        let session = std::sync::Arc::new(tokio::sync::RwLock::new(sample_session()));
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);

        refresh_access_token(&session, Uuid::new_v4(), &signing_key, &client)
            .await
            .unwrap();

        let s = session.read().await;
        assert_eq!(s.access_token.as_str(), "fresh-token");
        assert_eq!(s.identity_key.as_deref(), Some("new-ik"));
        assert_eq!(s.ratchet_identity_public.as_deref(), Some("pub-b64"));
        assert_eq!(s.inbound_keys.len(), 1);
        assert_eq!(s.inbound_keys[0].ecdh_secret_d, sk.to_bytes().to_vec());
    }

    #[tokio::test]
    async fn reload_vault_keys_loads_new_identity_even_with_a_refresh_token() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let sk = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let vault_json = serde_json::json!({
            "identity_key": "new-ik",
            "ratchet_identity_public": "pub-b64",
            "ratchet_identity_key": p256_jwk(&sk),
        })
        .to_string();
        let (ev, vn) = encrypt_vault_for_test(vault_json.as_bytes(), b"passphrase-bytes");
        let base = spawn_device_login_server(ev, vn).await;
        let client = ApiClient::new_with_base_url(&base);
        let mut initial = sample_session();
        initial.refresh_token = Some(Zeroizing::new("refresh-1".to_string()));
        let session = std::sync::Arc::new(tokio::sync::RwLock::new(initial));
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);

        refresh_access_token(&session, Uuid::new_v4(), &signing_key, &client)
            .await
            .unwrap();
        {
            let s = session.read().await;
            assert_eq!(s.access_token.as_str(), "refreshed-token");
            assert!(s.inbound_keys.is_empty());
        }

        reload_vault_keys(&session, Uuid::new_v4(), &signing_key, &client)
            .await
            .unwrap();

        let s = session.read().await;
        assert_eq!(s.access_token.as_str(), "fresh-token");
        assert_eq!(s.identity_key.as_deref(), Some("new-ik"));
        assert_eq!(s.inbound_keys.len(), 1);
        assert_eq!(s.inbound_keys[0].ecdh_secret_d, sk.to_bytes().to_vec());
    }

    #[tokio::test]
    async fn refresh_keeps_old_keys_when_fresh_vault_does_not_decrypt() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let (ev, vn) = encrypt_vault_for_test(
            br#"{"identity_key":"unreachable"}"#,
            b"a-different-passphrase",
        );
        let base = spawn_device_login_server(ev, vn).await;
        let client = ApiClient::new_with_base_url(&base);
        let mut initial = sample_session();
        initial.inbound_keys = vec![crate::crypto::inbound::InboundKeyCandidate {
            ecdh_secret_d: vec![9u8; 32],
            pq_decap_key: None,
            owner: None,
        }];
        let session = std::sync::Arc::new(tokio::sync::RwLock::new(initial));
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);

        refresh_access_token(&session, Uuid::new_v4(), &signing_key, &client)
            .await
            .unwrap();

        let s = session.read().await;
        assert_eq!(s.access_token.as_str(), "fresh-token");
        assert_eq!(s.identity_key.as_deref(), Some("identity-key"));
        assert_eq!(s.inbound_keys.len(), 1);
        assert_eq!(s.inbound_keys[0].ecdh_secret_d, vec![9u8; 32]);
    }

    #[test]
    fn a_sign_in_refuses_a_vault_the_floor_retired_and_records_an_admitted_one() {
        use crate::auth::vault_floor::tests::material;
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let user = Uuid::new_v4();
        let first = signed_in_vault(&user, Ok(material("first", &[], None)), false).unwrap();
        assert_eq!(first.identity_key, "first");
        signed_in_vault(&user, Ok(material("second", &["first"], None)), false).unwrap();
        assert!(admitted_vault(&user, Ok(material("first", &[], None))).is_err());
        assert!(signed_in_vault(&user, Ok(material("first", &[], None)), false).is_err());
        assert!(admitted_vault(&user, Ok(material("second", &["first"], None))).is_ok());
        assert!(signed_in_vault(&user, Ok(material("second", &["first"], None)), false).is_ok());
        assert!(signed_in_vault(&user, Err(BridgeError::Crypto("bad".to_string())), false).is_err());
    }

    #[test]
    fn a_damaged_key_record_is_reported_as_unreadable_and_not_as_an_earlier_copy() {
        use crate::auth::vault_floor::tests::material;
        let (_serial, dir) = crate::auth::vault_floor::tests::isolated_root();
        let user = Uuid::new_v4();
        let floor_dir = dir.path().join("vault_floor");
        std::fs::create_dir_all(&floor_dir).unwrap();
        std::fs::write(floor_dir.join(format!("{}.json", user.simple())), b"{\"retired\": [").unwrap();
        let signed_in = signed_in_vault(&user, Ok(material("any", &[], None)), false)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        let refreshed = admitted_vault(&user, Ok(material("any", &[], None)))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        for message in [&signed_in, &refreshed] {
            assert!(message.contains("could not be read"), "{message}");
            assert!(!message.contains("earlier copy"), "{message}");
        }
    }

    #[tokio::test]
    async fn a_device_sign_in_stops_when_the_server_returns_a_retired_vault() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let user = Uuid::new_v4();
        let _ = crate::auth::vault_floor::record_vault(
            &user,
            &crate::auth::vault_floor::tests::material("identity-key", &["old-ik"], None),
        );
        let (ev, vn) = encrypt_vault_for_test(br#"{"identity_key":"old-ik"}"#, b"passphrase-bytes");
        let base = spawn_device_login_server_for(user, ev, vn).await;
        let client = ApiClient::new_with_base_url(&base);
        let identity = crate::auth::device_identity::tests::test_identity();

        let result = login_with_passphrase(&identity, Uuid::new_v4(), b"passphrase-bytes".to_vec(), &client).await;

        let refused = match &result {
            Ok(_) => false,
            Err(e) => e.to_string().contains("earlier copy"),
        };
        assert!(refused, "the sign-in went ahead with a retired vault");
    }

    #[tokio::test]
    async fn a_sign_in_leaves_the_write_key_to_the_started_bridge() {
        use crate::crypto::envelope_v2::unadmitted_write_key;
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let raw: [u8; 32] = std::array::from_fn(|i| 0xa1 ^ (i as u8));
        let vault = serde_json::json!({
            "identity_key": "identity-key",
            "data_kek": STANDARD.encode(raw),
        });
        let (ev, vn) = encrypt_vault_for_test(vault.to_string().as_bytes(), b"passphrase-bytes");
        let base = spawn_device_login_server(ev, vn).await;
        let client = ApiClient::new_with_base_url(&base);
        let identity = crate::auth::device_identity::tests::test_identity();

        let session = login_with_passphrase(&identity, Uuid::new_v4(), b"passphrase-bytes".to_vec(), &client)
            .await
            .unwrap();
        assert!(session.data_kek.is_some());
        assert_ne!(unadmitted_write_key().map(|k| *k), Some(raw));

        use_session_write_key(&tokio::sync::RwLock::new(session)).await;
        assert_eq!(unadmitted_write_key().map(|k| *k), Some(raw));
    }

    #[tokio::test]
    async fn a_forced_sign_in_keeps_the_keys_when_the_server_returns_a_retired_vault() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        let (ev, vn) = encrypt_vault_for_test(br#"{"identity_key":"old-ik"}"#, b"passphrase-bytes");
        let base = spawn_device_login_server(ev, vn).await;
        let client = ApiClient::new_with_base_url(&base);
        let initial = sample_session();
        let user = initial.user_id;
        let _ = crate::auth::vault_floor::record_vault(
            &user,
            &crate::auth::vault_floor::tests::material("identity-key", &["old-ik"], None),
        );
        let session = std::sync::Arc::new(tokio::sync::RwLock::new(initial));
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]);

        refresh_access_token(&session, Uuid::new_v4(), &signing_key, &client)
            .await
            .unwrap();

        let s = session.read().await;
        assert_eq!(s.access_token.as_str(), "fresh-token");
        assert_eq!(s.identity_key.as_deref(), Some("identity-key"));
    }

    struct RefreshServerState {
        current: std::sync::Mutex<String>,
        refresh_calls: std::sync::atomic::AtomicUsize,
        replays: std::sync::atomic::AtomicUsize,
        challenge_calls: std::sync::atomic::AtomicUsize,
        rate_limited: bool,
    }

    async fn spawn_refresh_server(rate_limited: bool) -> (String, std::sync::Arc<RefreshServerState>) {
        use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::post, Json, Router};
        use std::sync::atomic::Ordering;
        let state = std::sync::Arc::new(RefreshServerState {
            current: std::sync::Mutex::new("refresh-1".to_string()),
            refresh_calls: Default::default(),
            replays: Default::default(),
            challenge_calls: Default::default(),
            rate_limited,
        });
        let app = Router::new()
            .route(
                "/core/v1/auth/refresh",
                post(
                    |State(state): State<std::sync::Arc<RefreshServerState>>,
                     Json(body): Json<serde_json::Value>| async move {
                        state.refresh_calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        if state.rate_limited {
                            return (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response();
                        }
                        let mut current = state.current.lock().unwrap();
                        if body["refresh_token"].as_str() != Some(current.as_str()) {
                            state.replays.fetch_add(1, Ordering::SeqCst);
                            return (StatusCode::UNAUTHORIZED, "replayed").into_response();
                        }
                        let next = format!("refresh-{}", state.refresh_calls.load(Ordering::SeqCst) + 1);
                        *current = next.clone();
                        Json(serde_json::json!({
                            "access_token": format!("access-for-{}", next),
                            "refresh_token": next,
                        }))
                        .into_response()
                    },
                ),
            )
            .route(
                "/core/v1/auth/device/challenge",
                post(|State(state): State<std::sync::Arc<RefreshServerState>>| async move {
                    state.challenge_calls.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::SERVICE_UNAVAILABLE, "unused").into_response()
                }),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{}", port), state)
    }

    fn session_with_refresh_token() -> std::sync::Arc<tokio::sync::RwLock<Session>> {
        let mut session = sample_session();
        session.refresh_token = Some(Zeroizing::new("refresh-1".to_string()));
        std::sync::Arc::new(tokio::sync::RwLock::new(session))
    }

    #[tokio::test]
    async fn concurrent_refreshes_rotate_once_without_replaying_the_spent_token() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        use std::sync::atomic::Ordering;
        let (base, state) = spawn_refresh_server(false).await;
        let client = ApiClient::new_with_base_url(&base);
        let session = session_with_refresh_token();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);

        let (first, second) = tokio::join!(
            refresh_access_token(&session, Uuid::new_v4(), &signing_key, &client),
            refresh_access_token(&session, Uuid::new_v4(), &signing_key, &client),
        );

        first.unwrap();
        second.unwrap();
        assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.replays.load(Ordering::SeqCst), 0);
        assert_eq!(state.challenge_calls.load(Ordering::SeqCst), 0);
        let s = session.read().await;
        assert_eq!(s.refresh_token.as_ref().map(|t| t.as_str()), Some("refresh-2"));
        assert_eq!(s.access_token.as_str(), "access-for-refresh-2");
    }

    #[tokio::test]
    async fn a_rate_limited_refresh_waits_instead_of_signing_in_again() {
        let (_serial, _dir) = crate::auth::vault_floor::tests::isolated_root();
        use std::sync::atomic::Ordering;
        let (base, state) = spawn_refresh_server(true).await;
        let client = ApiClient::new_with_base_url(&base);
        let session = session_with_refresh_token();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]);

        let result = refresh_access_token(&session, Uuid::new_v4(), &signing_key, &client).await;

        assert!(result.is_err());
        assert_eq!(state.challenge_calls.load(Ordering::SeqCst), 0);
        let s = session.read().await;
        assert_eq!(s.refresh_token.as_ref().map(|t| t.as_str()), Some("refresh-1"));
        assert_eq!(s.access_token.as_str(), "token-abc");
    }

    #[test]
    fn inbound_keys_equal_detects_changes() {
        let a = vec![crate::crypto::inbound::InboundKeyCandidate {
            ecdh_secret_d: vec![1u8; 32],
            pq_decap_key: None,
            owner: None,
        }];
        let b = vec![crate::crypto::inbound::InboundKeyCandidate {
            ecdh_secret_d: vec![2u8; 32],
            pq_decap_key: None,
            owner: None,
        }];
        assert!(inbound_keys_equal(&a, &a.clone()));
        assert!(!inbound_keys_equal(&a, &b));
        assert!(!inbound_keys_equal(&a, &[]));
    }

    type ExternalKeyReply = std::sync::Arc<std::sync::Mutex<(u16, serde_json::Value)>>;

    async fn spawn_external_key_server(reply: ExternalKeyReply) -> String {
        use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
        let app = Router::new()
            .route(
                "/crypto/v1/keys/pgp/external",
                get(|State(reply): State<ExternalKeyReply>| async move {
                    let (status, body) = reply.lock().unwrap().clone();
                    (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
                }),
            )
            .with_state(reply);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn wrapped_external_record(data_kek: &str, user_id: &Uuid) -> (String, serde_json::Value) {
        let secret_key = crate::crypto::external_pgp_key::test_keys::curve25519_legacy_secret_key();
        let fingerprint = aster_crypto::import_secret_key_bytes(&secret_key)
            .unwrap()
            .fingerprint();
        let wrapped = crate::crypto::external_pgp_key::wrap_external_key_for_tests(
            data_kek,
            user_id,
            &fingerprint,
            &secret_key,
            [3u8; 12],
        );
        let body = serde_json::json!({
            "key": {"fingerprint": fingerprint.to_ascii_uppercase(), "wrapped_private_key": wrapped}
        });
        (fingerprint.to_ascii_lowercase(), body)
    }

    async fn loaded_external_fingerprint(session: &std::sync::Arc<tokio::sync::RwLock<Session>>) -> Option<String> {
        session
            .read()
            .await
            .external_pgp_key
            .as_ref()
            .map(|k| k.fingerprint().to_string())
    }

    async fn session_with_external_key_server(
        first_reply: serde_json::Value,
        data_kek: &str,
        user_id: Uuid,
    ) -> (std::sync::Arc<tokio::sync::RwLock<Session>>, ApiClient, ExternalKeyReply) {
        let reply: ExternalKeyReply = std::sync::Arc::new(std::sync::Mutex::new((200, first_reply)));
        let base = spawn_external_key_server(reply.clone()).await;
        let mut initial = sample_session();
        initial.user_id = user_id;
        initial.data_kek = Some(Zeroizing::new(data_kek.to_string()));
        (
            std::sync::Arc::new(tokio::sync::RwLock::new(initial)),
            ApiClient::new_with_base_url(&base),
            reply,
        )
    }

    #[tokio::test]
    async fn a_replaced_external_key_is_picked_up_without_signing_in_again() {
        let data_kek = STANDARD.encode([4u8; 32]);
        let user_id = Uuid::new_v4();
        let (first_fp, first_body) = wrapped_external_record(&data_kek, &user_id);
        let (second_fp, second_body) = wrapped_external_record(&data_kek, &user_id);
        let (session, client, reply) = session_with_external_key_server(first_body, &data_kek, user_id).await;

        refresh_external_pgp_key(&session, &client).await.unwrap();
        assert_eq!(loaded_external_fingerprint(&session).await, Some(first_fp));

        *reply.lock().unwrap() = (200, second_body);
        refresh_external_pgp_key(&session, &client).await.unwrap();
        assert_eq!(loaded_external_fingerprint(&session).await, Some(second_fp));
    }

    #[tokio::test]
    async fn a_removed_external_key_is_dropped_from_the_session() {
        let data_kek = STANDARD.encode([5u8; 32]);
        let user_id = Uuid::new_v4();
        let (fp, body) = wrapped_external_record(&data_kek, &user_id);
        let (session, client, reply) = session_with_external_key_server(body.clone(), &data_kek, user_id).await;

        refresh_external_pgp_key(&session, &client).await.unwrap();
        assert_eq!(loaded_external_fingerprint(&session).await, Some(fp.clone()));
        *reply.lock().unwrap() = (200, serde_json::json!({"key": null}));
        refresh_external_pgp_key(&session, &client).await.unwrap();
        assert_eq!(loaded_external_fingerprint(&session).await, None);

        *reply.lock().unwrap() = (200, body);
        refresh_external_pgp_key(&session, &client).await.unwrap();
        assert_eq!(loaded_external_fingerprint(&session).await, Some(fp));
        *reply.lock().unwrap() = (404, serde_json::json!({"error": "not found"}));
        refresh_external_pgp_key(&session, &client).await.unwrap();
        assert_eq!(loaded_external_fingerprint(&session).await, None);
    }

    #[tokio::test]
    async fn a_failed_external_key_refresh_keeps_the_loaded_key() {
        let data_kek = STANDARD.encode([6u8; 32]);
        let user_id = Uuid::new_v4();
        let (fp, body) = wrapped_external_record(&data_kek, &user_id);
        let (session, client, reply) = session_with_external_key_server(body, &data_kek, user_id).await;

        refresh_external_pgp_key(&session, &client).await.unwrap();
        *reply.lock().unwrap() = (500, serde_json::json!({"error": "unavailable"}));
        assert!(refresh_external_pgp_key(&session, &client).await.is_err());
        assert_eq!(loaded_external_fingerprint(&session).await, Some(fp));
    }

    #[tokio::test]
    async fn an_external_key_wrapped_for_another_account_is_not_loaded() {
        let data_kek = STANDARD.encode([7u8; 32]);
        let (_, body) = wrapped_external_record(&data_kek, &Uuid::new_v4());
        let (session, client, _reply) = session_with_external_key_server(body, &data_kek, Uuid::new_v4()).await;

        assert!(refresh_external_pgp_key(&session, &client).await.is_err());
        assert_eq!(loaded_external_fingerprint(&session).await, None);
    }

    mod guard_refresh {
        use super::*;
        use axum::http::{StatusCode, Uri};
        use axum::response::IntoResponse;
        use axum::routing::post;
        use axum::{Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        const GUARD_TOKEN: &str = "guard-token-must-stay-private";

        struct Mock {
            login_body: serde_json::Value,
            logins: AtomicUsize,
            unmatched: AtomicUsize,
        }

        async fn spawn(mock: Arc<Mock>) -> String {
            let login_mock = mock.clone();
            let fallback_mock = mock.clone();
            let app = Router::new()
                .route(
                    "/core/v1/auth/refresh",
                    post(|| async {
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({"error": "expired"})),
                        )
                    }),
                )
                .route(
                    "/core/v1/auth/device/challenge",
                    post(|| async {
                        Json(serde_json::json!({
                            "challenge_id": Uuid::new_v4(),
                            "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "expires_in": 60,
                        }))
                    }),
                )
                .route(
                    "/core/v1/auth/device/login",
                    post(move || {
                        let mock = login_mock.clone();
                        async move {
                            mock.logins.fetch_add(1, Ordering::SeqCst);
                            (StatusCode::FORBIDDEN, Json(mock.login_body.clone())).into_response()
                        }
                    }),
                )
                .fallback(move |uri: Uri| {
                    let mock = fallback_mock.clone();
                    async move {
                        mock.unmatched.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::NOT_FOUND, uri.path().to_string())
                    }
                });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            format!("http://127.0.0.1:{}", port)
        }

        fn session_with_refresh() -> Arc<tokio::sync::RwLock<Session>> {
            let mut session = sample_session();
            session.refresh_token = Some(Zeroizing::new("refresh-abc".to_string()));
            Arc::new(tokio::sync::RwLock::new(session))
        }

        async fn refresh_against(login_body: serde_json::Value) -> (Result<()>, Arc<Mock>, Arc<tokio::sync::RwLock<Session>>) {
            let mock = Arc::new(Mock {
                login_body,
                logins: AtomicUsize::new(0),
                unmatched: AtomicUsize::new(0),
            });
            let client = ApiClient::new_with_base_url(&spawn(mock.clone()).await);
            let session = session_with_refresh();
            let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
            let result = refresh_access_token(&session, Uuid::new_v4(), &key, &client).await;
            (result, mock, session)
        }

        #[tokio::test]
        async fn device_login_that_needs_approval_asks_to_sign_in_again() {
            let request_id = Uuid::new_v4();
            let (result, mock, session) = refresh_against(serde_json::json!({
                "error": crate::guard::error::REQUIRED_TEXT,
                "code": "GUARD_REQUIRED",
                "details": {"request_id": request_id, "guard_token": GUARD_TOKEN, "expires_at": "2026-11-15T10:00:00Z", "methods": ["number"]},
                "request_id": request_id,
                "guard_token": GUARD_TOKEN,
            }))
            .await;
            let err = result.expect_err("the server asks for approval");
            assert!(matches!(err, BridgeError::GuardRequired(_)));
            assert!(!crate::runtime::is_definitive_device_failure(&err));
            assert!(!err.to_string().contains(GUARD_TOKEN));
            assert!(!format!("{:?}", err).contains(GUARD_TOKEN));
            assert_eq!(
                crate::account_state::classify_error(&err),
                Some(crate::account_state::AccountState::SignInAgain)
            );
            assert_eq!(mock.logins.load(Ordering::SeqCst), 1);
            assert_eq!(mock.unmatched.load(Ordering::SeqCst), 0);
            let s = session.read().await;
            assert_eq!(s.access_token.as_str(), "token-abc");
            assert_eq!(s.refresh_token.as_ref().map(|t| t.as_str()), Some("refresh-abc"));
        }

        #[tokio::test]
        async fn device_login_held_for_activation_reports_pending() {
            let device_id = Uuid::new_v4();
            let (result, mock, _) = refresh_against(serde_json::json!({
                "error": "This device is waiting for activation.",
                "code": "GUARD_DEVICE_PENDING",
                "details": {"device_id": device_id, "activates_at": "2026-11-15T11:00:00Z", "change_id": null},
            }))
            .await;
            let err = result.expect_err("the device is held");
            assert!(matches!(err, BridgeError::GuardPending { device_id: id, .. } if id == device_id));
            assert!(!crate::runtime::is_definitive_device_failure(&err));
            assert_eq!(mock.unmatched.load(Ordering::SeqCst), 0);
        }
    }
}
