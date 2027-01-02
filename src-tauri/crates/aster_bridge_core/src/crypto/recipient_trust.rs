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
use sha2::{Digest, Sha256};

use crate::api_client::{ApiClient, PrekeyBundle};
use crate::crypto::address_identity::verify_address_entry;
use crate::crypto::internal_send::{is_internal_address, key_lookup_username};
use crate::crypto::ratchet::{
    is_p256_public, is_valid_one_time_prekey_id, PQ_IDENTITY_KEY_ID, X3DH_VERSION_KEY_BOUND,
    X3DH_VERSION_LEGACY, X3DH_VERSION_ONE_TIME_BOUND, X3DH_VERSION_TRANSCRIPT_BOUND,
};
use crate::db::Database;
use crate::error::BridgeError;

const CLEARTEXT_SIGNATURE_HEADER: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const CANONICAL_PREFIX_V1: &str = "aster-ratchet-prekey-v1:";
const CANONICAL_PREFIX_V2: &str = "aster-ratchet-prekey-v2:";
const CANONICAL_PREFIX_V3: &str = "aster-ratchet-prekey-v3:";
const CANONICAL_NUMBER_MAX_DIGITS: usize = 18;
pub const RECIPIENT_TRUST_PROTOCOL: u32 = 2;
const PIN_ID_DOMAIN: &[u8] = b"aster-bridge-recipient-pin-v1";
const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBinding {
    pub x3dh_version: i16,
    pub epoch: i64,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleVerdict {
    Verified {
        covers_pq_identity: bool,
        signed: Option<SignedBinding>,
        level: i64,
    },
    Tampered,
    Legacy,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecipientPin {
    pub identity_fingerprint: String,
    pub owner_fingerprint: String,
    pub pq_seen: bool,
    pub pq_fingerprint: String,
    pub transcript_bound: bool,
    pub binding_epoch: i64,
    pub binding_fingerprint: String,
    pub hosted: bool,
    pub flagged: bool,
    pub address_rooted: bool,
    pub signature_level: i64,
    pub x3dh_floor: i64,
    pub root_evidence: i64,
    pub unverified_notice: i64,
    pub opk_seen: bool,
    pub opk_grace_at: i64,
    pub retired_fingerprints: Vec<String>,
    pub pending_identity: String,
    pub first_account_key: String,
    pub owner_origin: i64,
    pub owner_saved_at: i64,
}

pub const OWNER_ORIGIN_UNRECORDED: i64 = 0;
pub const OWNER_ORIGIN_FIRST_USE: i64 = 1;
pub const OWNER_ORIGIN_USER_CONFIRMED: i64 = 2;
pub const OWNER_ORIGIN_SENDER_CONFIRMED: i64 = 3;
pub const OWNER_ORIGIN_CONTRADICTED: i64 = 4;
pub const OWNER_CLAIM_CLOCK_MARGIN_SECS: i64 = 15 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountKeyStanding {
    FirstUse,
    Known,
    Unrecorded,
    Unconfirmed,
}

pub fn account_key_standing(existing: Option<&RecipientPin>, owner_public_key: Option<&str>) -> AccountKeyStanding {
    let Some(pin) = existing.filter(|pin| holds_recipient_key(pin)) else {
        return AccountKeyStanding::FirstUse;
    };
    let Some(offered) = key_fingerprint(owner_public_key) else {
        return AccountKeyStanding::Unconfirmed;
    };
    if pin.owner_origin != OWNER_ORIGIN_CONTRADICTED && is_saved_account_key(pin, &offered) {
        if pin.owner_origin == OWNER_ORIGIN_UNRECORDED && !pin.owner_fingerprint.is_empty() {
            AccountKeyStanding::Unrecorded
        } else {
            AccountKeyStanding::Known
        }
    } else {
        AccountKeyStanding::Unconfirmed
    }
}

fn holds_recipient_key(pin: &RecipientPin) -> bool {
    pin.flagged
        || pin.address_rooted
        || !pin.retired_fingerprints.is_empty()
        || [
            &pin.identity_fingerprint,
            &pin.owner_fingerprint,
            &pin.pending_identity,
            &pin.first_account_key,
        ]
        .iter()
        .any(|value| !value.is_empty())
}

fn saved_account_key(pin: &RecipientPin) -> &str {
    if pin.owner_fingerprint.is_empty() {
        &pin.first_account_key
    } else {
        &pin.owner_fingerprint
    }
}

fn is_saved_account_key(pin: &RecipientPin, offered: &str) -> bool {
    let saved = saved_account_key(pin);
    !saved.is_empty()
        && !is_retired_key(pin, offered)
        && normalize_fingerprint(saved) == normalize_fingerprint(offered)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinWrite {
    pub id: String,
    pub expected: Option<RecipientPin>,
    pub pin: Option<RecipientPin>,
}

pub const PIN_WRITE_ATTEMPTS: usize = 3;

pub fn is_retired_key(pin: &RecipientPin, fingerprint: &str) -> bool {
    let fingerprint = normalize_fingerprint(fingerprint);
    !fingerprint.is_empty()
        && normalize_fingerprint(&pin.owner_fingerprint) != fingerprint
        && normalize_fingerprint(&pin.identity_fingerprint) != fingerprint
        && pin
            .retired_fingerprints
            .iter()
            .any(|retired| normalize_fingerprint(retired) == fingerprint)
}

fn retired_with(retired: &[String], replaced: &str, current: &[&str]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for value in retired.iter().map(|value| normalize_fingerprint(value)) {
        if !value.is_empty() && !kept.contains(&value) {
            kept.push(value);
        }
    }
    let replaced = normalize_fingerprint(replaced);
    let replaced_is_current = current
        .iter()
        .any(|value| normalize_fingerprint(value) == replaced);
    if !replaced.is_empty() && !replaced_is_current && !kept.contains(&replaced) {
        kept.push(replaced);
    }
    kept
}

pub const ONE_TIME_PREKEY_GRACE_SECS: i64 = 6 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OneTimePrekeyVerdict {
    Offered,
    NeverOffered,
    Grace,
    Withheld,
}

pub fn judge_one_time_prekey_offer(
    opk_seen: bool,
    grace_at: i64,
    offered: bool,
    now: i64,
) -> OneTimePrekeyVerdict {
    if offered {
        OneTimePrekeyVerdict::Offered
    } else if !opk_seen {
        OneTimePrekeyVerdict::NeverOffered
    } else if grace_at == 0 || grace_at > now || now - grace_at >= ONE_TIME_PREKEY_GRACE_SECS {
        OneTimePrekeyVerdict::Grace
    } else {
        OneTimePrekeyVerdict::Withheld
    }
}

fn one_time_prekey_verdict(base: &RecipientPin, target: &RatchetTarget, now: i64) -> OneTimePrekeyVerdict {
    if !target.key_bound {
        return OneTimePrekeyVerdict::NeverOffered;
    }
    judge_one_time_prekey_offer(base.opk_seen, base.opk_grace_at, target.one_time_prekey.is_some(), now)
}

fn watched_one_time_state(base: &RecipientPin, verdict: OneTimePrekeyVerdict, now: i64) -> (bool, i64) {
    match verdict {
        OneTimePrekeyVerdict::Offered => (true, base.opk_grace_at),
        OneTimePrekeyVerdict::Grace => (base.opk_seen, now),
        _ => (base.opk_seen, base.opk_grace_at),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

pub const ROOT_EVIDENCE_UNKNOWN: i64 = 0;
pub const ROOT_EVIDENCE_FIRST_CONTACT: i64 = 1;
pub const ROOT_EVIDENCE_SIGNED_BUNDLE: i64 = 2;
pub const ROOT_EVIDENCE_USER_CONFIRMED: i64 = 3;

pub const UNVERIFIED_NOTICE_NONE: i64 = 0;
pub const UNVERIFIED_NOTICE_PENDING: i64 = 1;
pub const UNVERIFIED_NOTICE_SHOWN: i64 = 2;

const NOTICE_MARK_DOMAIN: &[u8] = b"aster-bridge-key-notice-v1";

pub fn notice_mark(
    pin_id: &str,
    identity_fingerprint: &str,
    owner_fingerprint: &str,
    pq_fingerprint: &str,
    pending_identity: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(NOTICE_MARK_DOMAIN);
    for part in [
        pin_id,
        identity_fingerprint,
        owner_fingerprint,
        pq_fingerprint,
        pending_identity,
    ] {
        hasher.update([0u8]);
        hasher.update(part.as_bytes());
    }
    hex(&hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqTarget {
    pub public_key: Vec<u8>,
    pub key_id: i32,
    pub signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneTimePrekeyTarget {
    pub key_id: u32,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetTarget {
    pub identity_public: Vec<u8>,
    pub signed_prekey: Vec<u8>,
    pub pq_target: Option<PqTarget>,
    pub transcript_bound: bool,
    pub key_bound: bool,
    pub one_time_prekey: Option<OneTimePrekeyTarget>,
}

impl RatchetTarget {
    pub fn x3dh_version(&self) -> u8 {
        if self.key_bound && self.one_time_prekey.is_some() {
            X3DH_VERSION_ONE_TIME_BOUND
        } else if self.key_bound {
            X3DH_VERSION_KEY_BOUND
        } else if self.transcript_bound {
            X3DH_VERSION_TRANSCRIPT_BOUND
        } else {
            X3DH_VERSION_LEGACY
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendRoute {
    Ratchet(RatchetTarget),
    AccountKey,
}

#[derive(Debug)]
pub struct Evaluation {
    pub pin: Option<RecipientPin>,
    pub outcome: Result<SendRoute, BridgeError>,
    pub one_time_withheld: bool,
}

fn canonical_v1(bundle: &PrekeyBundle) -> String {
    format!(
        "{}{}.{}",
        CANONICAL_PREFIX_V1, bundle.kem_identity_key, bundle.signed_prekey
    )
}

fn canonical_v2(bundle: &PrekeyBundle) -> Option<String> {
    let pq = advertised_pq_identity_key(bundle)?;
    Some(format!(
        "{}{}.{}.{}",
        CANONICAL_PREFIX_V2, bundle.kem_identity_key, bundle.signed_prekey, pq
    ))
}

fn canonical_number(value: &str) -> Option<i64> {
    if value.is_empty()
        || value.len() > CANONICAL_NUMBER_MAX_DIGITS
        || value.starts_with('0')
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse::<i64>().ok().filter(|number| *number >= 1)
}

fn signed_v3(bundle: &PrekeyBundle, signed_text: &str) -> Option<SignedBinding> {
    let rest = signed_text.strip_prefix(CANONICAL_PREFIX_V3)?;
    let parts: Vec<&str> = rest.split('.').collect();
    let [kem, spk, pq, version, epoch] = parts.as_slice() else {
        return None;
    };
    if *kem != bundle.kem_identity_key
        || *spk != bundle.signed_prekey
        || *pq != advertised_pq_identity_key(bundle).unwrap_or_default()
    {
        return None;
    }
    let x3dh_version = i16::try_from(canonical_number(version)?).ok()?;
    let epoch = canonical_number(epoch)?;
    Some(SignedBinding {
        x3dh_version,
        epoch,
        fingerprint: hex(&Sha256::digest(signed_text.as_bytes())),
    })
}

fn advertised_pq_identity_key(bundle: &PrekeyBundle) -> Option<&str> {
    bundle
        .pq_kem_public_key
        .as_deref()
        .filter(|key| !key.is_empty())
}

fn cleartext_signature(bundle: &PrekeyBundle) -> Option<String> {
    let encoded = bundle.signed_prekey_signature.as_deref()?.trim();
    let decoded = STANDARD.decode(encoded).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    if text.trim_start().starts_with(CLEARTEXT_SIGNATURE_HEADER) {
        Some(text)
    } else {
        None
    }
}

pub fn verify_bundle(bundle: &PrekeyBundle, owner_public_key: Option<&str>) -> BundleVerdict {
    let Some(armored) = cleartext_signature(bundle) else {
        return BundleVerdict::Legacy;
    };
    let Some(owner_public_key) = owner_public_key else {
        return BundleVerdict::Unknown;
    };
    let signed_text = match aster_crypto::verify_cleartext_signature(owner_public_key, &armored) {
        Ok(Some(text)) => text,
        _ => return BundleVerdict::Tampered,
    };
    let signed_text = signed_text.trim();
    if let Some(signed) = signed_v3(bundle, signed_text) {
        return BundleVerdict::Verified {
            covers_pq_identity: advertised_pq_identity_key(bundle).is_some(),
            signed: Some(signed),
            level: 3,
        };
    }
    if canonical_v2(bundle).as_deref() == Some(signed_text) {
        return BundleVerdict::Verified {
            covers_pq_identity: true,
            signed: None,
            level: 2,
        };
    }
    if signed_text == canonical_v1(bundle) {
        return BundleVerdict::Verified {
            covers_pq_identity: false,
            signed: None,
            level: 1,
        };
    }
    BundleVerdict::Tampered
}

fn spelling_pin_id(account_id: &str, spelling: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PIN_ID_DOMAIN);
    hasher.update([0u8]);
    hasher.update(account_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(spelling.as_bytes());
    hex(&hasher.finalize())
}

fn split_pin_address(lowered: &str) -> Option<(&str, &str)> {
    let at = lowered.rfind('@')?;
    Some((&lowered[..at], &lowered[at + 1..]))
}

fn base_local_part(local: &str) -> &str {
    local.split('+').next().unwrap_or(local)
}

pub fn canonical_pin_address(address: &str) -> String {
    let lowered = address.trim().to_lowercase();
    let Some((local, domain)) = split_pin_address(&lowered) else {
        return lowered;
    };
    let base = base_local_part(local);
    let folded = if is_internal_address(&lowered) {
        base.replace('.', "")
    } else {
        base.to_string()
    };
    if folded.is_empty() || domain.is_empty() {
        return lowered;
    }
    format!("{}@{}", folded, domain)
}

pub fn pin_id(account_id: &str, address: &str) -> String {
    spelling_pin_id(account_id, &canonical_pin_address(address))
}

fn dotted_spellings(canonical: &str, limit: usize) -> Vec<String> {
    let Some((local, domain)) = split_pin_address(canonical) else {
        return Vec::new();
    };
    let letters: Vec<char> = local.chars().collect();
    if letters.len() < 2 || limit == 0 {
        return Vec::new();
    }
    let gaps = letters.len() - 1;
    let mut spellings = Vec::new();
    struct DotLayout<'a> {
        letters: &'a [char],
        domain: &'a str,
        gaps: usize,
        limit: usize,
    }
    fn place(layout: &DotLayout, remaining: usize, start: usize, dots: &mut Vec<usize>, spellings: &mut Vec<String>) {
        let DotLayout { letters, domain, gaps, limit } = *layout;
        if spellings.len() >= limit {
            return;
        }
        if remaining == 0 {
            let mut spelled = String::new();
            for (index, letter) in letters.iter().enumerate() {
                spelled.push(*letter);
                if dots.contains(&index) {
                    spelled.push('.');
                }
            }
            spellings.push(format!("{}@{}", spelled, domain));
            return;
        }
        let mut gap = start;
        while gap + remaining <= gaps {
            dots.push(gap);
            place(layout, remaining - 1, gap + 1, dots, spellings);
            dots.pop();
            if spellings.len() >= limit {
                return;
            }
            gap += 1;
        }
    }
    let layout = DotLayout { letters: &letters, domain, gaps, limit };
    let mut count = 1;
    while count <= gaps && spellings.len() < limit {
        place(&layout, count, 0, &mut Vec::new(), &mut spellings);
        count += 1;
    }
    spellings
}

const DOTTED_SPELLING_LIMIT: usize = 2048;

pub fn legacy_pin_ids(account_id: &str, address: &str) -> Vec<String> {
    let lowered = address.trim().to_lowercase();
    let canonical = canonical_pin_address(&lowered);
    let mut spellings = vec![lowered.clone()];
    if let Some((local, domain)) = split_pin_address(&lowered) {
        let base = base_local_part(local);
        if !base.is_empty() && !domain.is_empty() {
            spellings.push(format!("{}@{}", base, domain));
            let tag = &local[base.len()..];
            let dotless = base.replace('.', "");
            if !tag.is_empty() && !dotless.is_empty() && is_internal_address(&lowered) {
                spellings.push(format!("{}{}@{}", dotless, tag, domain));
            }
        }
    }
    if is_internal_address(&lowered) {
        spellings.extend(dotted_spellings(&canonical, DOTTED_SPELLING_LIMIT));
    }
    let mut ids: Vec<String> = Vec::new();
    for spelling in spellings {
        if spelling == canonical {
            continue;
        }
        let id = spelling_pin_id(account_id, &spelling);
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRead {
    pub id: String,
    pub pin: Option<RecipientPin>,
    pub from_legacy: bool,
}

impl PinRead {
    pub fn stored(&self) -> Option<RecipientPin> {
        if self.from_legacy {
            None
        } else {
            self.pin.clone()
        }
    }
}

pub fn read_recipient_pin(db: &Database, account_id: &str, address: &str) -> Result<PinRead, String> {
    let id = pin_id(account_id, address);
    if let Some(pin) = db.recipient_pin_get(&id)? {
        return Ok(PinRead {
            id,
            pin: Some(pin),
            from_legacy: false,
        });
    }
    let legacy = db.recipient_pin_first(&legacy_pin_ids(account_id, address))?;
    Ok(PinRead {
        from_legacy: legacy.is_some(),
        id,
        pin: legacy,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAcceptance {
    Accepted { fingerprint: String },
    Mismatch { fingerprint: Option<String> },
    Retired { fingerprint: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyToConfirm {
    Fingerprint(String),
    Retired(String),
    Missing,
}

fn key_to_confirm(existing: &RecipientPin, current: String) -> Result<String, String> {
    if is_retired_key(existing, &current) {
        return Err(current);
    }
    let pending = normalize_fingerprint(&existing.pending_identity);
    if pending.is_empty() || existing.address_rooted || !owner_is_pinned(existing, &current) {
        return Ok(current);
    }
    if is_retired_key(existing, &pending) {
        return Err(pending);
    }
    Ok(pending)
}

fn owner_is_pinned(existing: &RecipientPin, current: &str) -> bool {
    existing.owner_origin != OWNER_ORIGIN_CONTRADICTED
        && !existing.owner_fingerprint.is_empty()
        && normalize_fingerprint(&existing.owner_fingerprint) == normalize_fingerprint(current)
}

pub fn recipient_key_to_confirm(
    db: &Database,
    account_id: &str,
    address: &str,
    owner_public_key: Option<&str>,
) -> Result<KeyToConfirm, String> {
    let Some(current) = key_fingerprint(owner_public_key) else {
        return Ok(KeyToConfirm::Missing);
    };
    let existing = read_recipient_pin(db, account_id, address)?.pin.unwrap_or_default();
    Ok(match key_to_confirm(&existing, current) {
        Ok(fingerprint) => KeyToConfirm::Fingerprint(fingerprint),
        Err(fingerprint) => KeyToConfirm::Retired(fingerprint),
    })
}

pub fn retired_recipient_key(
    db: &Database,
    account_id: &str,
    address: &str,
    owner_public_key: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(fingerprint) = key_fingerprint(owner_public_key) else {
        return Ok(None);
    };
    let pin = read_recipient_pin(db, account_id, address)?.pin;
    Ok(pin
        .filter(|pin| is_retired_key(pin, &fingerprint))
        .map(|_| fingerprint))
}

pub fn key_fingerprint(owner_public_key: Option<&str>) -> Option<String> {
    owner_public_key.and_then(|key| aster_crypto::public_key_fingerprint_hex(key.as_bytes()))
}

pub fn format_fingerprint(fingerprint: &str) -> String {
    normalize_fingerprint(fingerprint)
        .to_uppercase()
        .as_bytes()
        .chunks(4)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn normalize_fingerprint(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_lowercase()
}

pub async fn fetch_recipient_account_key(
    client: &ApiClient,
    access_token: &str,
    address: &str,
) -> Result<Option<String>, BridgeError> {
    let username = key_lookup_username(address).ok_or_else(|| {
        BridgeError::RecipientKey(format!("{} has no username to look up", address))
    })?;
    client
        .get_recipient_public_key(
            access_token,
            &username,
            &crate::crypto::internal_send::recipient_lookup_address(address),
        )
        .await
}

pub fn accept_recipient_key(
    db: &Database,
    account_id: &str,
    address: &str,
    owner_public_key: Option<&str>,
    confirmed_fingerprint: &str,
) -> Result<KeyAcceptance, String> {
    let Some(current) = key_fingerprint(owner_public_key) else {
        return Ok(KeyAcceptance::Mismatch { fingerprint: None });
    };
    let confirmed = normalize_fingerprint(confirmed_fingerprint);
    for _ in 0..PIN_WRITE_ATTEMPTS {
        let read = read_recipient_pin(db, account_id, address)?;
        let stored = read.stored();
        let existing = read.pin.unwrap_or_default();
        let shown = match key_to_confirm(&existing, current.clone()) {
            Ok(shown) => shown,
            Err(fingerprint) if !confirmed.is_empty() && normalize_fingerprint(&fingerprint) == confirmed => {
                fingerprint
            }
            Err(fingerprint) => return Ok(KeyAcceptance::Retired { fingerprint }),
        };
        if confirmed.is_empty() || normalize_fingerprint(&shown) != confirmed {
            return Ok(KeyAcceptance::Mismatch { fingerprint: Some(shown) });
        }
        let mut pin = if shown == current && !existing.address_rooted {
            let pending_identity = existing.pending_identity.clone();
            let identity_moved = existing.owner_fingerprint.is_empty()
                && !pending_identity.is_empty()
                && !existing.identity_fingerprint.is_empty()
                && !existing.identity_fingerprint.eq_ignore_ascii_case(&pending_identity);
            let accepted = accepted_pin(RecipientPin { pending_identity: String::new(), ..existing }, &current);
            RecipientPin {
                pending_identity,
                root_evidence: if identity_moved {
                    accepted.root_evidence.min(ROOT_EVIDENCE_FIRST_CONTACT)
                } else {
                    accepted.root_evidence
                },
                ..accepted
            }
        } else {
            accepted_pin(existing, &current)
        };
        pin.retired_fingerprints
            .retain(|retired| normalize_fingerprint(retired) != confirmed);
        if db.recipient_pin_swap(&read.id, stored.as_ref(), &pin)? {
            return Ok(KeyAcceptance::Accepted { fingerprint: shown });
        }
    }
    Err("the saved recipient key changed while it was being updated, so try again".to_string())
}

fn accepted_pin(existing: RecipientPin, fingerprint: &str) -> RecipientPin {
    let owner_changed = !existing.owner_fingerprint.is_empty()
        && !existing.owner_fingerprint.eq_ignore_ascii_case(fingerprint);
    let replaces_first_key = existing.owner_fingerprint.is_empty()
        && !existing.first_account_key.is_empty()
        && !existing.first_account_key.eq_ignore_ascii_case(fingerprint);
    let (binding_epoch, binding_fingerprint) = if owner_changed || replaces_first_key {
        (0, String::new())
    } else {
        (existing.binding_epoch, existing.binding_fingerprint.clone())
    };
    let replaced = if owner_changed { existing.owner_fingerprint.as_str() } else { "" };
    let pending = normalize_fingerprint(&existing.pending_identity);
    let new_identity = owner_changed
        || existing.address_rooted
        || (!pending.is_empty() && !pending.eq_ignore_ascii_case(&existing.identity_fingerprint));
    let x3dh_floor = if new_identity { 0 } else { existing.x3dh_floor };
    if existing.address_rooted {
        let retired_fingerprints = retired_with(
            &existing.retired_fingerprints,
            replaced,
            &[fingerprint, &existing.identity_fingerprint],
        );
        return RecipientPin {
            owner_fingerprint: fingerprint.to_string(),
            retired_fingerprints,
            pending_identity: String::new(),
            identity_fingerprint: String::new(),
            pq_fingerprint: String::new(),
            binding_epoch,
            binding_fingerprint,
            signature_level: 0,
            flagged: false,
            address_rooted: false,
            x3dh_floor,
            root_evidence: ROOT_EVIDENCE_USER_CONFIRMED,
            first_account_key: String::new(),
            owner_origin: OWNER_ORIGIN_USER_CONFIRMED,
            owner_saved_at: unix_now(),
            ..existing
        };
    }
    let identity_fingerprint = if pending.is_empty() {
        existing.identity_fingerprint.clone()
    } else {
        pending.clone()
    };
    let retired_owner = retired_with(
        &existing.retired_fingerprints,
        replaced,
        &[fingerprint, &identity_fingerprint],
    );
    let retired_fingerprints = if pending.is_empty() {
        retired_owner
    } else {
        retired_with(
            &retired_owner,
            &existing.identity_fingerprint,
            &[fingerprint, &identity_fingerprint],
        )
    };
    let root_evidence = if existing.identity_fingerprint.is_empty() || !pending.is_empty() {
        ROOT_EVIDENCE_USER_CONFIRMED
    } else {
        existing.root_evidence
    };
    RecipientPin {
        owner_fingerprint: fingerprint.to_string(),
        identity_fingerprint,
        pending_identity: String::new(),
        binding_epoch,
        binding_fingerprint,
        signature_level: 0,
        flagged: false,
        x3dh_floor,
        root_evidence,
        retired_fingerprints,
        first_account_key: String::new(),
        owner_origin: OWNER_ORIGIN_USER_CONFIRMED,
        owner_saved_at: unix_now(),
        ..existing
    }
}

fn is_saved_identity(pin: &RecipientPin, identity_public_key: &str) -> bool {
    !pin.flagged
        && !pin.identity_fingerprint.is_empty()
        && key_fingerprint_hex(identity_public_key)
            .is_some_and(|fingerprint| pin.identity_fingerprint.eq_ignore_ascii_case(&fingerprint))
}

pub fn names_another_account_key(pin: &RecipientPin, identity_public_key: &str, claimed: &str) -> bool {
    let saved = saved_account_key(pin);
    pin.owner_origin != OWNER_ORIGIN_CONTRADICTED
        && is_saved_identity(pin, identity_public_key)
        && !saved.is_empty()
        && !normalize_fingerprint(claimed).is_empty()
        && normalize_fingerprint(saved) != normalize_fingerprint(claimed)
}

fn was_sent_after_key_was_saved(sent_at: i64, saved_at: i64, now: i64) -> bool {
    saved_at > 0
        && sent_at > saved_at.saturating_add(OWNER_CLAIM_CLOCK_MARGIN_SECS)
        && sent_at <= now.saturating_add(OWNER_CLAIM_CLOCK_MARGIN_SECS)
}

fn set_owner_origin(
    db: &Database,
    account_id: &str,
    address: &str,
    origin: i64,
    applies: impl Fn(&RecipientPin) -> bool,
) -> Result<bool, String> {
    for _ in 0..PIN_WRITE_ATTEMPTS {
        let read = read_recipient_pin(db, account_id, address)?;
        let stored = read.stored();
        let Some(pin) = read.pin.filter(|pin| applies(pin)) else {
            return Ok(false);
        };
        let noted = RecipientPin { owner_origin: origin, ..pin };
        if db.recipient_pin_swap(&read.id, stored.as_ref(), &noted)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn note_other_account_key(
    db: &Database,
    account_id: &str,
    address: &str,
    identity_public_key: &str,
    claimed: &str,
    sent_at: i64,
    now: i64,
) -> Result<bool, String> {
    set_owner_origin(db, account_id, address, OWNER_ORIGIN_CONTRADICTED, |pin| {
        names_another_account_key(pin, identity_public_key, claimed)
            && was_sent_after_key_was_saved(sent_at, pin.owner_saved_at, now)
    })
}

pub fn note_same_account_key(
    db: &Database,
    account_id: &str,
    address: &str,
    identity_public_key: &str,
    claimed: &str,
) -> Result<bool, String> {
    set_owner_origin(db, account_id, address, OWNER_ORIGIN_SENDER_CONFIRMED, |pin| {
        pin.owner_origin == OWNER_ORIGIN_UNRECORDED
            && is_saved_identity(pin, identity_public_key)
            && !pin.owner_fingerprint.is_empty()
            && normalize_fingerprint(&pin.owner_fingerprint) == normalize_fingerprint(claimed)
    })
}

pub fn note_sender_identity(
    db: &Database,
    account_id: &str,
    address: &str,
    identity_public_key: &str,
) -> Result<bool, String> {
    let Some(fingerprint) = key_fingerprint_hex(identity_public_key) else {
        return Ok(false);
    };
    for _ in 0..PIN_WRITE_ATTEMPTS {
        let read = read_recipient_pin(db, account_id, address)?;
        let stored = read.stored();
        let Some(pin) = read.pin else {
            return Ok(false);
        };
        if pin.flagged
            || pin.address_rooted
            || pin.identity_fingerprint.is_empty()
            || pin.root_evidence < ROOT_EVIDENCE_SIGNED_BUNDLE
            || pin.identity_fingerprint.eq_ignore_ascii_case(&fingerprint)
            || pin.pending_identity.eq_ignore_ascii_case(&fingerprint)
            || is_retired_key(&pin, &fingerprint)
        {
            return Ok(false);
        }
        let noted = RecipientPin {
            pending_identity: fingerprint.clone(),
            ..pin
        };
        if db.recipient_pin_swap(&read.id, stored.as_ref(), &noted)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn refuse(address: &str, reason: &str) -> BridgeError {
    BridgeError::RecipientKey(format!("{} for {}", reason, address))
}

fn accept_hint(address: &str, fingerprint: Option<&str>) -> String {
    match fingerprint {
        Some(fingerprint) => format!(
            "The key that {} publishes now has the fingerprint {}. If you expect this change, confirm this fingerprint with the recipient, then accept the key. In Aster Bridge, go to Settings > Advanced, click Accept key, enter the address, and click Show key, or run: aster-bridge recipient-key accept {} --fingerprint {}",
            address,
            format_fingerprint(fingerprint),
            address,
            normalize_fingerprint(fingerprint).to_uppercase()
        ),
        None => format!(
            "To see the fingerprint of the key that {} publishes now, run: aster-bridge recipient-key show {}",
            address, address
        ),
    }
}

fn untrusted(address: &str, fingerprint: Option<&str>) -> BridgeError {
    BridgeError::RecipientKey(format!(
        "The encryption keys for {} changed or failed verification, so the message was not sent. {}",
        address,
        accept_hint(address, fingerprint)
    ))
}

fn retired_key(address: &str) -> BridgeError {
    BridgeError::RecipientKey(format!(
        "The encryption key offered for {} is an older key that was replaced, so the message was not sent. Aster Bridge never trusts a replaced key again on its own. If the recipient went back to this key, confirm its fingerprint with them another way first. To see the key, marked as previously replaced, go to Settings > Advanced in Aster Bridge, click Accept key, enter the address, and click Show key, or run: aster-bridge recipient-key show {}. Otherwise, ask the recipient to publish a new key.",
        address, address
    ))
}

fn tampered(address: &str) -> BridgeError {
    BridgeError::RecipientKey(format!(
        "The encryption keys that {} publishes are not signed by the recipient's account key, so the message was not sent. Accepting the key does not fix this. Ask the recipient to sign in to Aster again so their keys are published again.",
        address
    ))
}

fn downgraded(address: &str) -> BridgeError {
    BridgeError::RecipientKey(format!(
        "The post-quantum key that {} published before is no longer available, so the message was not sent with weaker encryption. Accepting the key does not fix this. Ask the recipient to sign in to an up-to-date Aster app so their post-quantum keys are published again.",
        address
    ))
}

fn older_handshake(address: &str) -> BridgeError {
    BridgeError::RecipientKey(format!(
        "The keys that {} publishes start an encrypted conversation in an older way than Aster Bridge accepts for this recipient, so the message was not sent. Ask the recipient to sign in to an up-to-date Aster app, and then send the message again.",
        address
    ))
}

fn remembered_floor(base: &RecipientPin, identity_fingerprint: &str) -> i64 {
    if base.identity_fingerprint.is_empty()
        || base.identity_fingerprint.eq_ignore_ascii_case(identity_fingerprint)
    {
        base.x3dh_floor
    } else {
        0
    }
}

fn required_handshake_version(floor: i64) -> i64 {
    floor.clamp(
        i64::from(X3DH_VERSION_TRANSCRIPT_BOUND),
        i64::from(X3DH_VERSION_KEY_BOUND),
    )
}

fn stale_binding(address: &str) -> BridgeError {
    BridgeError::RecipientKey(format!(
        "The encryption keys that {} publishes now are older than the keys Aster Bridge already trusts for this recipient, so the message was not sent. This can mean that old keys are being replayed. Accepting the key does not fix this. Ask the recipient to sign in to an up-to-date Aster app so their current keys are published again.",
        address
    ))
}

fn weaker_signature_form(address: &str, level: i64, seen: i64) {
    tracing::warn!(
        "{} publishes keys in signature form {} after form {}; the keys are used but stay unverified",
        address,
        level,
        seen
    );
}

fn notice_after_weaker_form(notice: i64) -> i64 {
    if notice == UNVERIFIED_NOTICE_NONE {
        UNVERIFIED_NOTICE_PENDING
    } else {
        notice
    }
}

fn binding_is_stale(base: &RecipientPin, signed: Option<&SignedBinding>) -> bool {
    match signed {
        None => base.binding_epoch > 0,
        Some(signed) => {
            signed.epoch < base.binding_epoch
                || (signed.epoch == base.binding_epoch
                    && !base.binding_fingerprint.is_empty()
                    && signed.fingerprint != base.binding_fingerprint)
        }
    }
}

fn no_published_key(address: &str) -> BridgeError {
    BridgeError::RecipientKey(format!(
        "{} has no published encryption keys, so the message was not sent.",
        address
    ))
}

fn decode_key(address: &str, value: &str, what: &str) -> Result<Vec<u8>, BridgeError> {
    STANDARD
        .decode(value.trim())
        .map_err(|_| refuse(address, &format!("the {} is not valid base64", what)))
}

fn select_pq_target(
    bundle: &PrekeyBundle,
    covers_pq_identity: bool,
    address: &str,
) -> Result<Option<PqTarget>, BridgeError> {
    let identity = match advertised_pq_identity_key(bundle) {
        Some(key) => Some(decode_key(address, key, "post-quantum identity key")?),
        None => None,
    };
    let one_time = match &bundle.pq_prekey {
        Some(prekey) => Some((
            decode_key(address, &prekey.public_key, "post-quantum prekey")?,
            prekey.key_id as i32,
        )),
        None => None,
    };
    let advertises_pq = identity.is_some() || one_time.is_some();
    let identity = identity.filter(|key| key.len() == ML_KEM_768_PUBLIC_KEY_BYTES);
    let one_time = one_time.filter(|(key, _)| key.len() == ML_KEM_768_PUBLIC_KEY_BYTES);

    let malformed = || {
        refuse(
            address,
            "the published post-quantum key is malformed, and the message is not sent with weaker encryption",
        )
    };

    if covers_pq_identity {
        return match identity {
            Some(public_key) => Ok(Some(PqTarget {
                public_key,
                key_id: PQ_IDENTITY_KEY_ID,
                signed: true,
            })),
            None => Err(malformed()),
        };
    }
    if let Some((public_key, key_id)) = one_time {
        return Ok(Some(PqTarget {
            public_key,
            key_id,
            signed: false,
        }));
    }
    if let Some(public_key) = identity {
        return Ok(Some(PqTarget {
            public_key,
            key_id: PQ_IDENTITY_KEY_ID,
            signed: false,
        }));
    }
    if advertises_pq {
        return Err(malformed());
    }
    Ok(None)
}

fn select_one_time_prekey(bundle: &PrekeyBundle) -> Option<OneTimePrekeyTarget> {
    if bundle.x3dh_max_version.unwrap_or(1) < i16::from(X3DH_VERSION_ONE_TIME_BOUND) {
        return None;
    }
    let advertised = bundle.ec_one_time_prekey.as_ref()?;
    let key_id = advertised
        .get("key_id")
        .and_then(|value| value.as_u64())
        .and_then(|value| u32::try_from(value).ok())
        .filter(|key_id| is_valid_one_time_prekey_id(*key_id))?;
    let public_key = advertised
        .get("public_key")
        .and_then(|value| value.as_str())
        .and_then(|value| STANDARD.decode(value.trim()).ok())
        .filter(|public_key| is_p256_public(public_key))?;
    Some(OneTimePrekeyTarget { key_id, public_key })
}

fn ratchet_target(
    address: &str,
    bundle: &PrekeyBundle,
    covers_pq_identity: bool,
) -> Result<RatchetTarget, BridgeError> {
    Ok(RatchetTarget {
        identity_public: decode_key(address, &bundle.kem_identity_key, "identity key")?,
        signed_prekey: decode_key(address, &bundle.signed_prekey, "signed prekey")?,
        pq_target: select_pq_target(bundle, covers_pq_identity, address)?,
        transcript_bound: bundle.x3dh_max_version.unwrap_or(1)
            >= i16::from(X3DH_VERSION_TRANSCRIPT_BOUND),
        key_bound: bundle.x3dh_max_version.unwrap_or(1) >= i16::from(X3DH_VERSION_KEY_BOUND),
        one_time_prekey: select_one_time_prekey(bundle),
    })
}

fn changed_pin(existing: Option<&RecipientPin>, pin: RecipientPin) -> Option<RecipientPin> {
    if existing == Some(&pin) {
        None
    } else {
        Some(pin)
    }
}

fn owner_record(base: &RecipientPin, is_unproven: bool, now: i64) -> (i64, i64) {
    if is_unproven || !base.owner_fingerprint.is_empty() {
        (base.owner_origin, base.owner_saved_at)
    } else {
        (OWNER_ORIGIN_FIRST_USE, now)
    }
}

fn evidence_from_unchanged_identity(base: &RecipientPin) -> i64 {
    let has_account_key = !base.owner_fingerprint.is_empty() || !base.first_account_key.is_empty();
    if base.identity_fingerprint.is_empty() || has_account_key {
        return base.root_evidence;
    }
    base.root_evidence.max(ROOT_EVIDENCE_SIGNED_BUNDLE)
}

fn unconfirmed_account_key(address: &str, owner_fingerprint: &str) -> Evaluation {
    Evaluation {
        one_time_withheld: false,
        pin: None,
        outcome: Err(untrusted(address, Some(owner_fingerprint))),
    }
}

pub fn evaluate_recipient(
    address: &str,
    bundle: Option<&PrekeyBundle>,
    owner_public_key: Option<&str>,
    existing: Option<&RecipientPin>,
) -> Evaluation {
    evaluate_recipient_at(address, bundle, owner_public_key, existing, unix_now())
}

pub fn evaluate_recipient_at(
    address: &str,
    bundle: Option<&PrekeyBundle>,
    owner_public_key: Option<&str>,
    existing: Option<&RecipientPin>,
    now: i64,
) -> Evaluation {
    evaluate_recipient_with_floor(
        address,
        bundle,
        owner_public_key,
        existing,
        now,
        crate::config::enforce_remembered_handshake_floor(),
    )
}

pub fn evaluate_recipient_with_floor(
    address: &str,
    bundle: Option<&PrekeyBundle>,
    owner_public_key: Option<&str>,
    existing: Option<&RecipientPin>,
    now: i64,
    enforce_floor: bool,
) -> Evaluation {
    let base = existing.cloned().unwrap_or_default();
    let owner_fingerprint = owner_public_key
        .and_then(|key| aster_crypto::public_key_fingerprint_hex(key.as_bytes()));
    let owner_changed = owner_public_key.is_some()
        && !base.owner_fingerprint.is_empty()
        && !owner_fingerprint
            .as_deref()
            .is_some_and(|current| base.owner_fingerprint.eq_ignore_ascii_case(current));
    let verdict = bundle.map(|bundle| verify_bundle(bundle, owner_public_key));
    let leaves_address_keys = base.address_rooted && bundle.is_some();
    let owner_retired = owner_public_key.is_some()
        && owner_fingerprint
            .as_deref()
            .is_some_and(|current| is_retired_key(&base, current));
    let identity_retired = matches!(verdict, Some(BundleVerdict::Verified { .. }))
        && bundle
            .and_then(|bundle| key_fingerprint_hex(&bundle.kem_identity_key))
            .is_some_and(|offered| is_retired_key(&base, &offered));

    if verdict == Some(BundleVerdict::Tampered)
        || owner_changed
        || owner_retired
        || base.flagged
        || leaves_address_keys
    {
        let pending_identity = match (bundle, &verdict) {
            (Some(bundle), Some(BundleVerdict::Verified { .. })) if !base.address_rooted && !owner_retired => {
                key_fingerprint_hex(&bundle.kem_identity_key)
                    .filter(|offered| {
                        !base.identity_fingerprint.eq_ignore_ascii_case(offered)
                            && !is_retired_key(&base, offered)
                    })
                    .unwrap_or_else(|| base.pending_identity.clone())
            }
            _ => base.pending_identity.clone(),
        };
        let flagged_pin = RecipientPin {
            flagged: true,
            pending_identity,
            ..base
        };
        let outcome = Err(if verdict == Some(BundleVerdict::Tampered) {
            tampered(address)
        } else if owner_retired || identity_retired {
            retired_key(address)
        } else {
            let shown = owner_fingerprint
                .clone()
                .and_then(|current| key_to_confirm(&flagged_pin, current).ok());
            untrusted(address, shown.as_deref())
        });
        return Evaluation {
            one_time_withheld: false,
            pin: changed_pin(existing, flagged_pin),
            outcome,
        };
    }

    let (Some(_), Some(owner_fingerprint)) = (owner_public_key, owner_fingerprint) else {
        return Evaluation {
            one_time_withheld: false,
            pin: None,
            outcome: Err(no_published_key(address)),
        };
    };
    let is_unconfirmed = account_key_standing(existing, owner_public_key) == AccountKeyStanding::Unconfirmed;
    let is_unproven = !base.identity_fingerprint.is_empty() && base.owner_fingerprint.is_empty();

    if let (
        Some(bundle),
        Some(BundleVerdict::Verified {
            covers_pq_identity,
            signed,
            level,
        }),
    ) = (bundle, verdict)
    {
        if !is_unconfirmed && binding_is_stale(&base, signed.as_ref()) {
            return Evaluation {
                one_time_withheld: false,
                pin: None,
                outcome: Err(stale_binding(address)),
            };
        }
        let weaker_form = level < base.signature_level;
        if weaker_form {
            weaker_signature_form(address, level, base.signature_level);
        }
        let advertises_pq = advertised_pq_identity_key(bundle).is_some();
        let pq_pinned = !base.pq_fingerprint.is_empty();
        if (pq_pinned && !covers_pq_identity) || (base.pq_seen && !advertises_pq) {
            return Evaluation {
                one_time_withheld: false,
                pin: None,
                outcome: Err(downgraded(address)),
            };
        }
        let mut target = match ratchet_target(address, bundle, covers_pq_identity) {
            Ok(target) => target,
            Err(error) => {
                return Evaluation {
                    one_time_withheld: false,
                    pin: None,
                    outcome: Err(error),
                }
            }
        };
        let identity_fingerprint = hex(&Sha256::digest(&target.identity_public));
        if is_retired_key(&base, &identity_fingerprint) {
            return Evaluation {
                one_time_withheld: false,
                pin: changed_pin(
                    existing,
                    RecipientPin {
                        pending_identity: identity_fingerprint.clone(),
                        ..base.clone()
                    },
                ),
                outcome: Err(retired_key(address)),
            };
        }
        let identity_moved = !base.identity_fingerprint.is_empty()
            && !base.identity_fingerprint.eq_ignore_ascii_case(&identity_fingerprint);
        if identity_moved && (is_unproven || base.owner_origin == OWNER_ORIGIN_CONTRADICTED) {
            return Evaluation {
                pin: changed_pin(
                    existing,
                    RecipientPin {
                        pending_identity: identity_fingerprint,
                        ..base
                    },
                ),
                ..unconfirmed_account_key(address, &owner_fingerprint)
            };
        }
        let newer_binding = signed
            .as_ref()
            .is_some_and(|signed| signed.epoch > base.binding_epoch);
        if identity_moved && !newer_binding && base.root_evidence >= ROOT_EVIDENCE_SIGNED_BUNDLE {
            return Evaluation {
                one_time_withheld: false,
                pin: changed_pin(
                    existing,
                    RecipientPin {
                        pending_identity: identity_fingerprint.clone(),
                        ..base
                    },
                ),
                outcome: Err(untrusted(address, Some(&identity_fingerprint))),
            };
        }
        let key_bound_floor = i64::from(X3DH_VERSION_KEY_BOUND);
        let floor = remembered_floor(&base, &identity_fingerprint);
        match &signed {
            Some(signed) => {
                target.key_bound = signed.x3dh_version >= i16::from(X3DH_VERSION_KEY_BOUND);
                if signed.x3dh_version < i16::from(X3DH_VERSION_ONE_TIME_BOUND) {
                    target.one_time_prekey = None;
                }
            }
            None => target.key_bound = target.key_bound || floor >= key_bound_floor,
        }
        target.transcript_bound = match &signed {
            Some(signed) => signed.x3dh_version >= i16::from(X3DH_VERSION_TRANSCRIPT_BOUND),
            None => target.transcript_bound || base.transcript_bound || enforce_floor,
        };
        let x3dh_floor = match &signed {
            Some(signed) if enforce_floor => i64::from(signed.x3dh_version)
                .min(i64::from(target.x3dh_version()))
                .max(floor),
            Some(signed) => i64::from(signed.x3dh_version).min(key_bound_floor),
            None => floor,
        };
        let signed_below_floor = signed
            .as_ref()
            .is_some_and(|signed| i64::from(signed.x3dh_version) < required_handshake_version(floor));
        if enforce_floor && signed_below_floor {
            return Evaluation {
                one_time_withheld: false,
                pin: None,
                outcome: Err(older_handshake(address)),
            };
        }
        let pinned_transcript_bound = match &signed {
            Some(signed) if enforce_floor => {
                signed.x3dh_version >= i16::from(X3DH_VERSION_TRANSCRIPT_BOUND)
                    || base.transcript_bound
            }
            None if enforce_floor => base.transcript_bound,
            _ => target.transcript_bound,
        };
        let (binding_epoch, binding_fingerprint) = match signed {
            Some(signed) => (signed.epoch, signed.fingerprint),
            None => (base.binding_epoch, base.binding_fingerprint.clone()),
        };
        let one_time_verdict = one_time_prekey_verdict(&base, &target, now);
        let (opk_seen, opk_grace_at) = watched_one_time_state(&base, one_time_verdict, now);
        let replaced = if base.root_evidence >= ROOT_EVIDENCE_SIGNED_BUNDLE {
            base.identity_fingerprint.as_str()
        } else {
            ""
        };
        let retired_fingerprints = retired_with(
            &base.retired_fingerprints,
            replaced,
            &[&identity_fingerprint, &owner_fingerprint],
        );
        let pq_fingerprint = target
            .pq_target
            .as_ref()
            .filter(|pq| pq.signed)
            .map(|pq| hex(&Sha256::digest(&pq.public_key)))
            .unwrap_or_default();
        let settles_pending =
            newer_binding || base.pending_identity.eq_ignore_ascii_case(&identity_fingerprint);
        let (owner_origin, owner_saved_at) = owner_record(&base, is_unproven, now);
        let owner_fingerprint = if is_unproven { String::new() } else { owner_fingerprint };
        let (root_evidence, signature_level, binding_epoch, binding_fingerprint) =
            if is_unconfirmed {
                (
                    evidence_from_unchanged_identity(&base),
                    base.signature_level,
                    base.binding_epoch,
                    base.binding_fingerprint.clone(),
                )
            } else {
                (
                    base.root_evidence.max(ROOT_EVIDENCE_SIGNED_BUNDLE),
                    base.signature_level.max(level),
                    binding_epoch,
                    binding_fingerprint,
                )
            };
        let pin = RecipientPin {
            identity_fingerprint,
            owner_fingerprint,
            pq_seen: base.pq_seen || advertises_pq,
            pq_fingerprint,
            transcript_bound: pinned_transcript_bound,
            binding_epoch,
            binding_fingerprint,
            hosted: base.hosted,
            flagged: false,
            address_rooted: base.address_rooted,
            signature_level,
            x3dh_floor,
            root_evidence,
            unverified_notice: if weaker_form {
                notice_after_weaker_form(base.unverified_notice)
            } else {
                base.unverified_notice
            },
            opk_seen,
            opk_grace_at,
            retired_fingerprints,
            pending_identity: if settles_pending {
                String::new()
            } else {
                base.pending_identity.clone()
            },
            first_account_key: base.first_account_key.clone(),
            owner_origin,
            owner_saved_at,
        };
        return Evaluation {
            one_time_withheld: one_time_verdict == OneTimePrekeyVerdict::Withheld,
            pin: changed_pin(existing, pin),
            outcome: Ok(SendRoute::Ratchet(target)),
        };
    }

    if base.binding_epoch > 0 && !is_unconfirmed {
        return Evaluation {
            one_time_withheld: false,
            pin: None,
            outcome: Err(stale_binding(address)),
        };
    }
    let unverified_notice = if base.signature_level > 0 {
        weaker_signature_form(address, 0, base.signature_level);
        notice_after_weaker_form(base.unverified_notice)
    } else {
        base.unverified_notice
    };

    if base.pq_seen {
        return Evaluation {
            one_time_withheld: false,
            pin: None,
            outcome: Err(downgraded(address)),
        };
    }
    if is_unconfirmed {
        return unconfirmed_account_key(address, &owner_fingerprint);
    }

    let (owner_origin, owner_saved_at) = owner_record(&base, is_unproven, now);
    Evaluation {
        one_time_withheld: false,
        pin: changed_pin(
            existing,
            RecipientPin {
                owner_origin,
                owner_saved_at,
                owner_fingerprint: if is_unproven { String::new() } else { owner_fingerprint },
                unverified_notice,
                ..base
            },
        ),
        outcome: Ok(SendRoute::AccountKey),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryTrust {
    Account,
    Entry,
    Endorsed,
    Unverified,
    Replaced,
    Invalid,
    Downgraded,
}

impl DirectoryTrust {
    pub fn is_rejected(self) -> bool {
        matches!(self, Self::Replaced | Self::Invalid | Self::Downgraded)
    }
}

fn key_fingerprint_hex(public_key_b64: &str) -> Option<String> {
    STANDARD
        .decode(public_key_b64.trim())
        .ok()
        .map(|bytes| hex(&Sha256::digest(bytes)))
}

pub fn pin_vouches_for_identity(pin: Option<&RecipientPin>, identity_public_key: &str) -> bool {
    let Some(pin) = pin else {
        return false;
    };
    if pin.flagged || pin.identity_fingerprint.is_empty() {
        return false;
    }
    if !matches!(pin.root_evidence, ROOT_EVIDENCE_SIGNED_BUNDLE | ROOT_EVIDENCE_USER_CONFIRMED) {
        return false;
    }
    key_fingerprint_hex(identity_public_key)
        .is_some_and(|fingerprint| pin.identity_fingerprint.eq_ignore_ascii_case(&fingerprint))
}

pub fn is_address_scoped(bundle: &PrekeyBundle) -> bool {
    bundle.address_scoped == Some(true)
}

pub fn unscoped_trust(existing: Option<&RecipientPin>) -> DirectoryTrust {
    if existing.is_some_and(|pin| pin.address_rooted) {
        DirectoryTrust::Downgraded
    } else {
        DirectoryTrust::Account
    }
}

pub fn classify_scoped_entry(
    address: &str,
    bundle: &PrekeyBundle,
    existing: Option<&RecipientPin>,
) -> DirectoryTrust {
    let rooted = existing.is_some_and(|pin| pin.address_rooted);
    let verification = verify_address_entry(
        address,
        &bundle.kem_identity_key,
        &bundle.signed_prekey,
        advertised_pq_identity_key(bundle),
        bundle.signed_prekey_signature.as_deref().unwrap_or(""),
    );
    if !verification.valid {
        return if rooted {
            DirectoryTrust::Invalid
        } else {
            DirectoryTrust::Account
        };
    }
    if entry_is_retired(bundle, existing) {
        return DirectoryTrust::Replaced;
    }
    let Some(pin) = existing.filter(|pin| !pin.identity_fingerprint.is_empty()) else {
        return if existing.is_some_and(|pin| !pin.owner_fingerprint.is_empty()) {
            DirectoryTrust::Account
        } else {
            DirectoryTrust::Unverified
        };
    };
    let pinned = |key: &str| {
        key_fingerprint_hex(key).is_some_and(|fingerprint| pin.identity_fingerprint.eq_ignore_ascii_case(&fingerprint))
    };
    if pinned(&bundle.kem_identity_key) {
        return DirectoryTrust::Entry;
    }
    if verification.endorsers.iter().any(|endorser| pinned(endorser)) {
        return DirectoryTrust::Endorsed;
    }
    if rooted {
        DirectoryTrust::Replaced
    } else {
        DirectoryTrust::Account
    }
}

fn entry_is_retired(bundle: &PrekeyBundle, existing: Option<&RecipientPin>) -> bool {
    existing.is_some_and(|pin| {
        key_fingerprint_hex(&bundle.kem_identity_key).is_some_and(|fingerprint| is_retired_key(pin, &fingerprint))
    })
}

pub fn evaluate_address_entry(
    address: &str,
    bundle: &PrekeyBundle,
    trust: DirectoryTrust,
    existing: Option<&RecipientPin>,
    owner_public_key: Option<&str>,
) -> Evaluation {
    evaluate_address_entry_at(address, bundle, trust, existing, owner_public_key, unix_now())
}

pub fn evaluate_address_entry_at(
    address: &str,
    bundle: &PrekeyBundle,
    trust: DirectoryTrust,
    existing: Option<&RecipientPin>,
    owner_public_key: Option<&str>,
    now: i64,
) -> Evaluation {
    evaluate_address_entry_with_floor(
        address,
        bundle,
        trust,
        existing,
        owner_public_key,
        now,
        crate::config::enforce_remembered_handshake_floor(),
    )
}

pub fn evaluate_address_entry_with_floor(
    address: &str,
    bundle: &PrekeyBundle,
    trust: DirectoryTrust,
    existing: Option<&RecipientPin>,
    owner_public_key: Option<&str>,
    now: i64,
    enforce_floor: bool,
) -> Evaluation {
    let base = existing.cloned().unwrap_or_default();
    let owner_fingerprint = key_fingerprint(owner_public_key);
    let owner_retired = owner_fingerprint
        .as_deref()
        .is_some_and(|current| is_retired_key(&base, current));
    if entry_is_retired(bundle, existing) && !owner_retired && !base.flagged {
        return Evaluation {
            one_time_withheld: false,
            pin: None,
            outcome: Err(retired_key(address)),
        };
    }
    let refused = !matches!(
        trust,
        DirectoryTrust::Entry | DirectoryTrust::Endorsed | DirectoryTrust::Unverified
    );
    if refused || owner_retired || base.flagged {
        return Evaluation {
            one_time_withheld: false,
            pin: changed_pin(
                existing,
                RecipientPin {
                    flagged: true,
                    ..base
                },
            ),
            outcome: Err(if owner_retired {
                retired_key(address)
            } else {
                untrusted(address, owner_fingerprint.as_deref())
            }),
        };
    }
    if trust == DirectoryTrust::Unverified {
        tracing::warn!(
            "first contact with {}: its address key is trusted on first use and stays unverified until it is compared with the recipient",
            address
        );
    }
    let pq_key = advertised_pq_identity_key(bundle);
    if base.pq_seen && pq_key.is_none() {
        return Evaluation {
            one_time_withheld: false,
            pin: None,
            outcome: Err(downgraded(address)),
        };
    }
    let rooted_in_signed_evidence = trust != DirectoryTrust::Unverified
        && existing.is_none_or(|pin| pin.root_evidence >= ROOT_EVIDENCE_SIGNED_BUNDLE);
    let floor = key_fingerprint_hex(&bundle.kem_identity_key)
        .map_or(base.x3dh_floor, |offered| remembered_floor(&base, &offered));
    let decoded = (|| -> Result<RatchetTarget, BridgeError> {
        let pq_target = match pq_key {
            Some(key) => {
                let public_key = decode_key(address, key, "post-quantum identity key")?;
                if public_key.len() != ML_KEM_768_PUBLIC_KEY_BYTES {
                    return Err(refuse(
                        address,
                        "the published post-quantum key is malformed, and the message is not sent with weaker encryption",
                    ));
                }
                Some(PqTarget {
                    public_key,
                    key_id: PQ_IDENTITY_KEY_ID,
                    signed: rooted_in_signed_evidence,
                })
            }
            None => None,
        };
        Ok(RatchetTarget {
            identity_public: decode_key(address, &bundle.kem_identity_key, "identity key")?,
            signed_prekey: decode_key(address, &bundle.signed_prekey, "signed prekey")?,
            pq_target,
            transcript_bound: bundle.x3dh_max_version.unwrap_or(1)
                >= i16::from(X3DH_VERSION_TRANSCRIPT_BOUND)
                || base.transcript_bound
                || enforce_floor,
            key_bound: bundle.x3dh_max_version.unwrap_or(1) >= i16::from(X3DH_VERSION_KEY_BOUND)
                || (enforce_floor && floor >= i64::from(X3DH_VERSION_KEY_BOUND)),
            one_time_prekey: select_one_time_prekey(bundle),
        })
    })();
    let target = match decoded {
        Ok(target) => target,
        Err(error) => {
            return Evaluation {
                one_time_withheld: false,
                pin: None,
                outcome: Err(error),
            }
        }
    };
    let first_contact = trust == DirectoryTrust::Unverified;
    let (address_rooted, root_evidence) = if first_contact {
        (false, ROOT_EVIDENCE_FIRST_CONTACT)
    } else {
        (
            base.address_rooted || base.root_evidence >= ROOT_EVIDENCE_SIGNED_BUNDLE,
            base.root_evidence,
        )
    };
    let one_time_verdict = one_time_prekey_verdict(&base, &target, now);
    let (opk_seen, opk_grace_at) = watched_one_time_state(&base, one_time_verdict, now);
    let identity_fingerprint = hex(&Sha256::digest(&target.identity_public));
    let replaced = if base.address_rooted { base.identity_fingerprint.as_str() } else { "" };
    let retired_fingerprints = retired_with(
        &base.retired_fingerprints,
        replaced,
        &[&identity_fingerprint, &base.owner_fingerprint],
    );
    let pin = RecipientPin {
        identity_fingerprint,
        retired_fingerprints,
        owner_fingerprint: base.owner_fingerprint.clone(),
        pq_seen: base.pq_seen || target.pq_target.is_some(),
        pq_fingerprint: target
            .pq_target
            .as_ref()
            .map(|pq| hex(&Sha256::digest(&pq.public_key)))
            .unwrap_or_default(),
        transcript_bound: if enforce_floor {
            base.transcript_bound
        } else {
            target.transcript_bound
        },
        binding_epoch: base.binding_epoch,
        binding_fingerprint: base.binding_fingerprint.clone(),
        hosted: base.hosted,
        flagged: false,
        address_rooted,
        signature_level: base.signature_level,
        x3dh_floor: if enforce_floor && rooted_in_signed_evidence && target.x3dh_version() == X3DH_VERSION_ONE_TIME_BOUND {
            floor.max(i64::from(X3DH_VERSION_ONE_TIME_BOUND))
        } else {
            floor
        },
        root_evidence,
        unverified_notice: if first_contact && base.unverified_notice == UNVERIFIED_NOTICE_NONE {
            UNVERIFIED_NOTICE_PENDING
        } else {
            base.unverified_notice
        },
        opk_seen,
        opk_grace_at,
        pending_identity: base.pending_identity.clone(),
        owner_origin: base.owner_origin,
        owner_saved_at: if existing.is_some_and(holds_recipient_key) { base.owner_saved_at } else { now },
        first_account_key: if existing.is_some_and(holds_recipient_key) {
            base.first_account_key.clone()
        } else {
            owner_fingerprint.unwrap_or_default()
        },
    };
    Evaluation {
        one_time_withheld: one_time_verdict == OneTimePrekeyVerdict::Withheld,
        pin: changed_pin(existing, pin),
        outcome: Ok(SendRoute::Ratchet(target)),
    }
}

pub fn needs_root_review(pin: &RecipientPin) -> bool {
    pin.address_rooted && pin.root_evidence == ROOT_EVIDENCE_UNKNOWN
}

pub fn review_legacy_root(
    address: &str,
    pin: &RecipientPin,
    scoped: Option<&PrekeyBundle>,
    account_bundle: Option<&PrekeyBundle>,
    owner_public_key: Option<&str>,
) -> RecipientPin {
    if signed_root_evidence(address, pin, scoped, account_bundle, owner_public_key) {
        return RecipientPin {
            root_evidence: ROOT_EVIDENCE_SIGNED_BUNDLE,
            ..pin.clone()
        };
    }
    tracing::warn!("a saved recipient key was first seen in the directory, so it is now shown as not verified");
    RecipientPin {
        address_rooted: false,
        root_evidence: ROOT_EVIDENCE_FIRST_CONTACT,
        unverified_notice: UNVERIFIED_NOTICE_PENDING,
        ..pin.clone()
    }
}

fn signed_root_evidence(
    address: &str,
    pin: &RecipientPin,
    scoped: Option<&PrekeyBundle>,
    account_bundle: Option<&PrekeyBundle>,
    owner_public_key: Option<&str>,
) -> bool {
    let Some(owner) = key_fingerprint(owner_public_key) else {
        return false;
    };
    if pin.owner_fingerprint.is_empty() || normalize_fingerprint(&pin.owner_fingerprint) != normalize_fingerprint(&owner) {
        return false;
    }
    let Some(account) = account_bundle.filter(|bundle| !is_address_scoped(bundle)) else {
        return false;
    };
    if !matches!(verify_bundle(account, owner_public_key), BundleVerdict::Verified { .. }) {
        return false;
    }
    let pinned = |key: &str| {
        key_fingerprint_hex(key).is_some_and(|fingerprint| pin.identity_fingerprint.eq_ignore_ascii_case(&fingerprint))
    };
    if pinned(&account.kem_identity_key) {
        return true;
    }
    let Some(entry) = scoped.filter(|bundle| is_address_scoped(bundle)) else {
        return false;
    };
    if !pinned(&entry.kem_identity_key) {
        return false;
    }
    let Some(account_identity) = key_fingerprint_hex(&account.kem_identity_key) else {
        return false;
    };
    let verification = verify_address_entry(
        address,
        &entry.kem_identity_key,
        &entry.signed_prekey,
        advertised_pq_identity_key(entry),
        entry.signed_prekey_signature.as_deref().unwrap_or(""),
    );
    verification.valid
        && verification
            .endorsers
            .iter()
            .any(|endorser| key_fingerprint_hex(endorser).as_deref() == Some(account_identity.as_str()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn accepting_a_changed_key_lets_the_next_send_pin_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let first = owner("bob");
        let replaced = owner("bob");
        let id = pin_id("account", BOB);

        let pinned = evaluate_recipient(BOB, None, Some(&first.public_key), None);
        db.recipient_pin_put(&id, &pinned.pin.unwrap()).unwrap();

        let existing = db.recipient_pin_get(&id).unwrap();
        let refused = evaluate_recipient(BOB, None, Some(&replaced.public_key), existing.as_ref());
        assert!(refused.outcome.is_err());
        db.recipient_pin_put(&id, &refused.pin.unwrap()).unwrap();

        let existing = db.recipient_pin_get(&id).unwrap();
        assert!(
            evaluate_recipient(BOB, None, Some(&first.public_key), existing.as_ref())
                .outcome
                .is_err(),
            "a flagged recipient stays refused even when the old key comes back"
        );

        let shown = key_fingerprint(Some(&replaced.public_key)).unwrap();
        assert_eq!(
            accept_recipient_key(
                &db,
                "account",
                " Bob@AsterMail.org ",
                Some(&replaced.public_key),
                &format_fingerprint(&shown).to_lowercase(),
            )
            .unwrap(),
            KeyAcceptance::Accepted {
                fingerprint: shown.clone()
            }
        );

        let existing = db.recipient_pin_get(&id).unwrap();
        assert_eq!(existing.as_ref().unwrap().owner_fingerprint, shown);
        assert!(!existing.as_ref().unwrap().flagged);
        let accepted = evaluate_recipient(BOB, None, Some(&replaced.public_key), existing.as_ref());
        assert!(accepted.outcome.is_ok());
        assert!(accepted.pin.is_none());
    }

    #[test]
    fn accepting_pins_the_confirmed_key_so_a_later_swap_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let confirmed = owner("bob");
        let swapped = owner("mallory");
        let id = pin_id("account", BOB);
        let shown = key_fingerprint(Some(&confirmed.public_key)).unwrap();

        accept_recipient_key(&db, "account", BOB, Some(&confirmed.public_key), &shown).unwrap();

        let existing = db.recipient_pin_get(&id).unwrap();
        let refused = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&swapped)),
            Some(&swapped.public_key),
            existing.as_ref(),
        );
        assert!(matches!(refused.outcome, Err(BridgeError::RecipientKey(_))));
        assert!(refused.pin.unwrap().flagged);
    }

    #[test]
    fn accepting_refuses_when_the_server_key_no_longer_matches_the_fingerprint_shown() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let first = owner("bob");
        let seen = owner("bob");
        let served = owner("mallory");
        let id = pin_id("account", BOB);
        let flagged = RecipientPin {
            owner_fingerprint: key_fingerprint(Some(&first.public_key)).unwrap(),
            flagged: true,
            ..RecipientPin::default()
        };
        db.recipient_pin_put(&id, &flagged).unwrap();
        let shown = key_fingerprint(Some(&seen.public_key)).unwrap();

        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&served.public_key), &shown).unwrap(),
            KeyAcceptance::Mismatch {
                fingerprint: key_fingerprint(Some(&served.public_key))
            }
        );
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, None, &shown).unwrap(),
            KeyAcceptance::Mismatch { fingerprint: None }
        );
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&seen.public_key), " ").unwrap(),
            KeyAcceptance::Mismatch {
                fingerprint: Some(shown)
            }
        );
        assert_eq!(db.recipient_pin_get(&id).unwrap(), Some(flagged));
    }

    #[test]
    fn the_refusal_names_the_fingerprint_of_the_key_published_now() {
        let alice = owner("alice");
        let mallory = owner("mallory");
        let first = evaluate_recipient(BOB, None, Some(&alice.public_key), None)
            .pin
            .unwrap();
        let fingerprint = key_fingerprint(Some(&mallory.public_key)).unwrap();

        let message = match evaluate_recipient(BOB, None, Some(&mallory.public_key), Some(&first))
            .outcome
        {
            Err(BridgeError::RecipientKey(message)) => message,
            other => panic!("expected a refusal, got {:?}", other),
        };
        assert!(message.contains(&format_fingerprint(&fingerprint)));
        assert!(message.contains(&format!(
            "aster-bridge recipient-key accept {} --fingerprint {}",
            BOB, fingerprint
        )));
    }

    fn accepted_twice(db: &Database, first: &Owner, second: &Owner) -> (String, String) {
        let first_fingerprint = key_fingerprint(Some(&first.public_key)).unwrap();
        let second_fingerprint = key_fingerprint(Some(&second.public_key)).unwrap();
        assert_eq!(
            accept_recipient_key(db, "account", BOB, Some(&first.public_key), &first_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: first_fingerprint.clone() }
        );
        assert_eq!(
            accept_recipient_key(db, "account", BOB, Some(&second.public_key), &second_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: second_fingerprint.clone() }
        );
        (first_fingerprint, second_fingerprint)
    }

    #[test]
    fn a_replaced_account_key_returns_only_with_its_own_fingerprint() {
        let (_dir, db) = pin_db();
        let first = owner("bob");
        let second = owner("bob");
        let (first_fingerprint, second_fingerprint) = accepted_twice(&db, &first, &second);

        for typed in [second_fingerprint.clone(), "0000".to_string()] {
            let outcome = accept_recipient_key(&db, "account", BOB, Some(&first.public_key), &typed).unwrap();
            assert!(!matches!(outcome, KeyAcceptance::Accepted { .. }), "{outcome:?}");
        }
        let pin = read_recipient_pin(&db, "account", BOB).unwrap().pin.unwrap();
        assert_eq!(pin.owner_fingerprint, second_fingerprint);
        assert!(!pin.flagged);

        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&first.public_key), &first_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: first_fingerprint.clone() }
        );
        let pin = read_recipient_pin(&db, "account", BOB).unwrap().pin.unwrap();
        assert_eq!(pin.owner_fingerprint, first_fingerprint);
        let retired: Vec<String> = pin.retired_fingerprints.iter().map(|value| normalize_fingerprint(value)).collect();
        assert!(!retired.contains(&normalize_fingerprint(&first_fingerprint)));
        assert!(retired.contains(&normalize_fingerprint(&second_fingerprint)));
    }

    #[test]
    fn a_replaced_account_key_is_refused_without_an_accept_command() {
        let (_dir, db) = pin_db();
        let first = owner("bob");
        let second = owner("bob");
        let (first_fingerprint, _) = accepted_twice(&db, &first, &second);
        let pin = read_recipient_pin(&db, "account", BOB).unwrap().pin;

        let refused = evaluate_recipient(BOB, Some(&signed_v2_bundle(&first)), Some(&first.public_key), pin.as_ref());
        let message = match &refused.outcome {
            Err(BridgeError::RecipientKey(message)) => message.clone(),
            other => panic!("expected a refusal, got {:?}", other),
        };
        assert!(!offers_to_accept(&refused.outcome), "{message}");
        assert!(!message.contains(&format_fingerprint(&first_fingerprint)), "{message}");
        assert!(message.contains("replaced"), "{message}");
    }

    #[test]
    fn a_replaced_identity_key_is_refused_even_when_signed() {
        let alice = owner("alice");
        let original = signed_v3_bundle(&alice, 2, 1);
        let first = evaluate_recipient(BOB, Some(&original), Some(&alice.public_key), None)
            .pin
            .unwrap();

        let mut rotated = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        rotated.kem_identity_key = STANDARD.encode([0x05u8; 65]);
        let text = canonical_v3(&rotated, "2", "2");
        sign(&mut rotated, &alice, &text);
        let moved = evaluate_recipient(BOB, Some(&rotated), Some(&alice.public_key), Some(&first))
            .pin
            .unwrap();
        assert_ne!(moved.identity_fingerprint, first.identity_fingerprint);
        assert_eq!(moved.retired_fingerprints, vec![first.identity_fingerprint.clone()]);

        let legacy_original = account_bundle_with_identity(&alice, &original.kem_identity_key);
        let unbound = RecipientPin {
            binding_epoch: 0,
            binding_fingerprint: String::new(),
            ..moved.clone()
        };
        for (pin, bundle) in [(&moved, &original), (&unbound, &legacy_original)] {
            let replayed = evaluate_recipient(BOB, Some(bundle), Some(&alice.public_key), Some(pin));
            assert!(replayed.outcome.is_err());
            assert!(replayed.pin.as_ref().is_none_or(|kept| kept.identity_fingerprint == pin.identity_fingerprint
                && kept.owner_fingerprint == pin.owner_fingerprint));
        }
        assert!(evaluate_recipient(BOB, Some(&rotated), Some(&alice.public_key), Some(&moved))
            .outcome
            .is_ok());
    }

    fn sent_to(evaluation: Evaluation) -> String {
        hex(&Sha256::digest(ratchet(evaluation).identity_public))
    }

    fn identity_fingerprint_of(identity_b64: &str) -> String {
        key_fingerprint_hex(identity_b64).unwrap()
    }

    #[test]
    fn an_older_bundle_without_an_epoch_never_replaces_a_pinned_identity() {
        let alice = owner("alice");
        let older = account_bundle_with_identity(&alice, &STANDARD.encode([0x07u8; 65]));
        let current = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let pin = evaluate_recipient(BOB, Some(&current), Some(&alice.public_key), None)
            .pin
            .unwrap();
        assert_eq!(pin.root_evidence, ROOT_EVIDENCE_SIGNED_BUNDLE);

        let replayed = evaluate_recipient(BOB, Some(&older), Some(&alice.public_key), Some(&pin));
        assert!(replayed.outcome.is_err());
        let noted = replayed.pin.unwrap();
        assert_eq!(noted.identity_fingerprint, pin.identity_fingerprint);
        assert!(noted.retired_fingerprints.is_empty());
        assert_eq!(noted.pending_identity, identity_fingerprint_of(&older.kem_identity_key));

        let restored = evaluate_recipient(BOB, Some(&current), Some(&alice.public_key), Some(&noted));
        assert!(restored.pin.is_none());
        assert_eq!(sent_to(restored), pin.identity_fingerprint);
    }

    #[test]
    fn a_confirmed_identity_stays_pinned_across_bundles_without_an_epoch() {
        let alice = owner("alice");
        let current = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let older = account_bundle_with_identity(&alice, &STANDARD.encode([0x07u8; 65]));
        let mut pin = evaluate_recipient(BOB, Some(&current), Some(&alice.public_key), None)
            .pin
            .unwrap();
        pin.root_evidence = ROOT_EVIDENCE_USER_CONFIRMED;

        let mut stored = pin.clone();
        for bundle in [&older, &current, &older, &current] {
            let evaluation = evaluate_recipient(BOB, Some(bundle), Some(&alice.public_key), Some(&stored));
            assert_eq!(evaluation.outcome.is_ok(), std::ptr::eq(bundle, &current));
            if let Some(next) = evaluation.pin {
                stored = next;
            }
            assert_eq!(stored.identity_fingerprint, pin.identity_fingerprint);
            assert!(stored.retired_fingerprints.is_empty());
        }
    }

    #[test]
    fn a_key_change_without_an_epoch_is_sent_only_after_acceptance_and_the_old_key_stays_retired() {
        let alice = owner("alice");
        let old_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let new_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x09u8; 65]));
        let pin = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), None)
            .pin
            .unwrap();

        let changed = evaluate_recipient(BOB, Some(&new_key), Some(&alice.public_key), Some(&pin));
        assert!(changed.outcome.is_err());
        let noted = changed.pin.unwrap();
        assert_eq!(noted.identity_fingerprint, pin.identity_fingerprint);

        let pinned = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), Some(&noted));
        assert!(pinned.pin.is_none());
        assert_eq!(sent_to(pinned), pin.identity_fingerprint);

        let accepted = accepted_pin(noted, &pin.owner_fingerprint);
        assert_eq!(accepted.identity_fingerprint, identity_fingerprint_of(&new_key.kem_identity_key));
        assert_eq!(accepted.retired_fingerprints, vec![pin.identity_fingerprint.clone()]);
        assert!(accepted.pending_identity.is_empty());
        assert_eq!(accepted.root_evidence, ROOT_EVIDENCE_USER_CONFIRMED);

        let sent = evaluate_recipient(BOB, Some(&new_key), Some(&alice.public_key), Some(&accepted));
        assert_eq!(sent_to(sent), accepted.identity_fingerprint);
        for _ in 0..2 {
            let replayed = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), Some(&accepted));
            assert!(replayed.pin.as_ref().is_none_or(|kept| kept.identity_fingerprint == accepted.identity_fingerprint
                && kept.owner_fingerprint == accepted.owner_fingerprint));
            let message = replayed.outcome.unwrap_err().to_string();
            assert!(message.contains("replaced"), "{message}");
        }
    }

    #[test]
    fn accepting_a_changed_key_pins_the_key_that_was_shown() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let id = pin_id("account", BOB);
        let old_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let shown_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x09u8; 65]));
        let later_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x0au8; 65]));
        let pin = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), None)
            .pin
            .unwrap();
        db.recipient_pin_put(&id, &pin).unwrap();

        let refused = evaluate_recipient(BOB, Some(&shown_key), Some(&alice.public_key), Some(&pin));
        let account_fingerprint = key_fingerprint(Some(&alice.public_key)).unwrap();
        let shown = identity_fingerprint_of(&shown_key.kem_identity_key);
        let Err(BridgeError::RecipientKey(message)) = &refused.outcome else {
            panic!("expected a refusal, got {:?}", refused.outcome);
        };
        assert!(message.contains(&format_fingerprint(&shown)), "{message}");
        assert!(!message.contains(&format_fingerprint(&account_fingerprint)), "{message}");
        let mut flagged = refused.pin.clone().unwrap();
        flagged.flagged = true;
        let refused_again = evaluate_recipient(BOB, Some(&shown_key), Some(&alice.public_key), Some(&flagged));
        let Err(BridgeError::RecipientKey(message)) = &refused_again.outcome else {
            panic!("expected a refusal, got {:?}", refused_again.outcome);
        };
        assert!(message.contains(&format_fingerprint(&shown)), "{message}");
        assert!(!message.contains(&format_fingerprint(&account_fingerprint)), "{message}");
        db.recipient_pin_put(&id, &refused.pin.unwrap()).unwrap();

        assert_eq!(
            recipient_key_to_confirm(&db, "account", BOB, Some(&alice.public_key)).unwrap(),
            KeyToConfirm::Fingerprint(shown.clone())
        );
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &account_fingerprint).unwrap(),
            KeyAcceptance::Mismatch { fingerprint: Some(shown.clone()) }
        );
        assert_eq!(db.recipient_pin_get(&id).unwrap().unwrap().identity_fingerprint, pin.identity_fingerprint);
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &format_fingerprint(&shown)).unwrap(),
            KeyAcceptance::Accepted { fingerprint: shown.clone() }
        );
        let accepted = db.recipient_pin_get(&id).unwrap().unwrap();
        assert_eq!(accepted.identity_fingerprint, shown);
        assert_eq!(accepted.retired_fingerprints, vec![pin.identity_fingerprint.clone()]);
        assert!(accepted.pending_identity.is_empty());

        assert!(evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), Some(&accepted))
            .outcome
            .is_err());
        let later = evaluate_recipient(BOB, Some(&later_key), Some(&alice.public_key), Some(&accepted));
        assert!(later.outcome.is_err());
        assert_eq!(later.pin.unwrap().identity_fingerprint, accepted.identity_fingerprint);
    }

    #[test]
    fn mail_from_a_changed_key_is_vouched_for_once_the_key_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let id = pin_id("account", BOB);
        let old_identity = STANDARD.encode([0x08u8; 65]);
        let new_identity = STANDARD.encode([0x09u8; 65]);
        let pin = evaluate_recipient(
            BOB,
            Some(&account_bundle_with_identity(&alice, &old_identity)),
            Some(&alice.public_key),
            None,
        )
        .pin
        .unwrap();
        db.recipient_pin_put(&id, &pin).unwrap();
        assert!(!pin_vouches_for_identity(Some(&pin), &new_identity));

        assert!(note_sender_identity(&db, "account", BOB, &new_identity).unwrap());
        assert!(!note_sender_identity(&db, "account", BOB, &new_identity).unwrap());
        let noted = db.recipient_pin_get(&id).unwrap().unwrap();
        assert!(!pin_vouches_for_identity(Some(&noted), &new_identity));
        assert!(pin_vouches_for_identity(Some(&noted), &old_identity));

        let shown = identity_fingerprint_of(&new_identity);
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &shown).unwrap(),
            KeyAcceptance::Accepted { fingerprint: shown.clone() }
        );
        let accepted = db.recipient_pin_get(&id).unwrap().unwrap();
        assert!(pin_vouches_for_identity(Some(&accepted), &new_identity));
        assert!(!pin_vouches_for_identity(Some(&accepted), &old_identity));
        assert!(!note_sender_identity(&db, "account", BOB, &old_identity).unwrap());
    }

    #[test]
    fn a_first_contact_identity_still_follows_a_bundle_without_an_epoch() {
        let alice = owner("alice");
        let current = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let rotated = account_bundle_with_identity(&alice, &STANDARD.encode([0x09u8; 65]));
        let pin = RecipientPin {
            root_evidence: ROOT_EVIDENCE_FIRST_CONTACT,
            ..evaluate_recipient(BOB, Some(&current), Some(&alice.public_key), None)
                .pin
                .unwrap()
        };
        let moved = evaluate_recipient(BOB, Some(&rotated), Some(&alice.public_key), Some(&pin))
            .pin
            .unwrap();
        assert_ne!(moved.identity_fingerprint, pin.identity_fingerprint);
    }

    #[test]
    fn fingerprints_are_grouped_for_display_and_compared_without_separators() {
        assert_eq!(format_fingerprint("c5dfc7e1d649"), "C5DF C7E1 D649");
        assert_eq!(normalize_fingerprint("C5:DF c7e1	D649"), "c5dfc7e1d649");
    }
    use crate::api_client::BundlePqPrekey;

    const INTEROP_PUBLIC_KEY: &str = r####"-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEanzDJBYJKwYBBAHaRw8BAQdArxoxl4uqH6QOcVAyuptjvbQIJ2XzcIPi
HSVFyC0ayL/NHVZlY3RvciA8dmVjdG9yQGFzdGVybWFpbC5vcmc+wsATBBMW
CgCFBYJqfMMkAwsJBwkQANAd09mPjFZFFAAAAAAAHAAgc2FsdEBub3RhdGlv
bnMub3BlbnBncGpzLm9yZ7OuU//7oJxy45KJyVjkLSN2IDOAOgPS5ZNf9hcr
fvo3BRUKCA4MBBYAAgECGQECmwMCHgEWIQTF38fh1knLrChOnDwA0B3T2Y+M
VgAAg6wBANNoZ8zqVo9u0SWkiC32zcY0Rn/3ROxybjCmob6AIak2AP9i5gWr
YV5wL95HX3qYUk1u/F472NQRGiJu3wbAZkQWA844BGp8wyQSCisGAQQBl1UB
BQEBB0D6YtgOSWgGymqKRYjmHcmmex+IjWKr4W+AqQCUrZuxEwMBCAfCvgQY
FgoAcAWCanzDJAkQANAd09mPjFZFFAAAAAAAHAAgc2FsdEBub3RhdGlvbnMu
b3BlbnBncGpzLm9yZ1wLOHqgm6Tt6hvAc0CX3M3WeNTXZp4lB2SNS9e0lKgq
ApsMFiEExd/H4dZJy6woTpw8ANAd09mPjFYAAOrCAQCIvEazLoEw8siIzIQP
mRAzxACeO34358Q7+LE45z5JVgD/XHvynRacIiyRcIYYCPyN0nGuXJBOMJmU
cpt8U1ja3gU=
=/x1e
-----END PGP PUBLIC KEY BLOCK-----
"####;

    const INTEROP_CLEARTEXT_SIGNATURE: &str = r####"-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

aster-ratchet-prekey-v1:BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=.ERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERE=
-----BEGIN PGP SIGNATURE-----

wrsEARYKAG0Fgmp8wyQJEADQHdPZj4xWRRQAAAAAABwAIHNhbHRAbm90YXRp
b25zLm9wZW5wZ3Bqcy5vcmeA+5Zo3PblgnZrYeTfQEnQdSe/yVOplV11/emI
fqpsrhYhBMXfx+HWScusKE6cPADQHdPZj4xWAAC7vAD+Nx9BIXX+yhcmu8d7
/bKeFWp6+9lh7BFXt4b7AzMOyP8A/30z7mXQ6Xq7mFrDY+2K4qs7Gsa9cmSq
X1OEWHpsCOAO
=IpgX
-----END PGP SIGNATURE-----
"####;

    pub(crate) struct Owner {
        pub keypair: aster_crypto::KeyPair,
        pub public_key: String,
    }

    pub(crate) fn owner(name: &str) -> Owner {
        let keypair =
            aster_crypto::generate_keypair(name, &format!("{}@astermail.org", name)).unwrap();
        let public_key = keypair.public_key_armored().unwrap();
        Owner {
            keypair,
            public_key,
        }
    }

    pub(crate) fn unsigned_bundle(pq_identity: Option<Vec<u8>>) -> PrekeyBundle {
        PrekeyBundle {
            kem_identity_key: STANDARD.encode([0x04u8; 65]),
            signed_prekey: STANDARD.encode([0x11u8; 65]),
            signed_prekey_signature: None,
            pq_prekey: None,
            pq_kem_public_key: pq_identity.map(|key| STANDARD.encode(key)),
            x3dh_max_version: Some(2),
            ec_one_time_prekey: None,
            address_scoped: None,
        }
    }

    pub(crate) fn sign(bundle: &mut PrekeyBundle, owner: &Owner, text: &str) {
        let armored = aster_crypto::sign_cleartext_message(text, &owner.keypair).unwrap();
        bundle.signed_prekey_signature = Some(STANDARD.encode(armored));
    }

    pub(crate) fn signed_v2_bundle(owner: &Owner) -> PrekeyBundle {
        let mut bundle = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        let text = canonical_v2(&bundle).unwrap();
        sign(&mut bundle, owner, &text);
        bundle
    }

    pub(crate) fn canonical_v3(bundle: &PrekeyBundle, version: &str, epoch: &str) -> String {
        format!(
            "{}{}.{}.{}.{}.{}",
            CANONICAL_PREFIX_V3,
            bundle.kem_identity_key,
            bundle.signed_prekey,
            advertised_pq_identity_key(bundle).unwrap_or_default(),
            version,
            epoch
        )
    }

    pub(crate) fn signed_v3_bundle(owner: &Owner, version: i16, epoch: i64) -> PrekeyBundle {
        let mut bundle = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        let text = canonical_v3(&bundle, &version.to_string(), &epoch.to_string());
        sign(&mut bundle, owner, &text);
        bundle
    }

    pub(crate) fn signed_v1_bundle(owner: &Owner, pq_identity: Option<Vec<u8>>) -> PrekeyBundle {
        let mut bundle = unsigned_bundle(pq_identity);
        let text = canonical_v1(&bundle);
        sign(&mut bundle, owner, &text);
        bundle
    }

    const BOB: &str = "bob@astermail.org";

    fn ratchet(evaluation: Evaluation) -> RatchetTarget {
        match evaluation.outcome {
            Ok(SendRoute::Ratchet(target)) => target,
            other => panic!("expected the ratchet route, got {:?}", other),
        }
    }

    fn one_time_prekey(fill: u8, len: usize) -> Option<BundlePqPrekey> {
        Some(BundlePqPrekey {
            key_id: 77,
            public_key: STANDARD.encode(vec![fill; len]),
        })
    }

    #[test]
    fn a_signature_made_by_the_web_client_verifies() {
        let mut bundle = unsigned_bundle(None);
        bundle.signed_prekey_signature = Some(STANDARD.encode(INTEROP_CLEARTEXT_SIGNATURE));

        assert_eq!(
            verify_bundle(&bundle, Some(INTEROP_PUBLIC_KEY)),
            BundleVerdict::Verified {
                covers_pq_identity: false,
                signed: None,
                level: 1,
            }
        );
    }

    #[test]
    fn a_swapped_prekey_under_a_valid_signature_is_tampered() {
        let mut bundle = unsigned_bundle(None);
        bundle.signed_prekey_signature = Some(STANDARD.encode(INTEROP_CLEARTEXT_SIGNATURE));
        bundle.signed_prekey = STANDARD.encode([0x12u8; 65]);

        assert_eq!(
            verify_bundle(&bundle, Some(INTEROP_PUBLIC_KEY)),
            BundleVerdict::Tampered
        );
        let evaluation =
            evaluate_recipient(BOB, Some(&bundle), Some(INTEROP_PUBLIC_KEY), None);
        let Err(BridgeError::RecipientKey(message)) = &evaluation.outcome else {
            panic!("a tampered bundle must be refused");
        };
        assert!(message.contains("Accepting the key does not fix this"), "{message}");
        assert!(!message.contains("--fingerprint"), "{message}");
        assert!(evaluation.pin.unwrap().flagged);
    }

    #[test]
    fn a_signature_from_another_key_is_tampered() {
        let alice = owner("alice");
        let mallory = owner("mallory");
        let bundle = signed_v2_bundle(&mallory);

        assert_eq!(
            verify_bundle(&bundle, Some(&alice.public_key)),
            BundleVerdict::Tampered
        );
    }

    #[test]
    fn a_v2_signed_bundle_is_verified_and_seals_to_the_signed_post_quantum_key() {
        let alice = owner("alice");
        let mut bundle = signed_v2_bundle(&alice);
        bundle.pq_prekey = one_time_prekey(0x33, ML_KEM_768_PUBLIC_KEY_BYTES);

        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        let pin = evaluation.pin.clone().unwrap();
        let target = ratchet(evaluation).pq_target.unwrap();

        assert_eq!(target.key_id, PQ_IDENTITY_KEY_ID);
        assert_eq!(target.public_key, vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]);
        assert!(target.signed);
        assert!(pin.pq_seen);
        assert_eq!(
            pin.pq_fingerprint,
            hex(&Sha256::digest(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]))
        );
        assert!(!pin.flagged);
        assert!(!pin.identity_fingerprint.is_empty());
    }

    #[test]
    fn a_v1_signed_bundle_without_a_post_quantum_key_is_verified() {
        let alice = owner("alice");
        let bundle = signed_v1_bundle(&alice, None);

        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        let pin = evaluation.pin.clone().unwrap();

        assert!(ratchet(evaluation).pq_target.is_none());
        assert!(!pin.pq_seen);
        assert!(!pin.identity_fingerprint.is_empty());
    }

    #[test]
    fn a_v1_signed_bundle_with_a_post_quantum_key_is_sealed_not_refused() {
        let alice = owner("alice");
        let mut bundle = signed_v1_bundle(&alice, Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        bundle.pq_prekey = one_time_prekey(0x33, ML_KEM_768_PUBLIC_KEY_BYTES);

        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        let pin = evaluation.pin.clone().unwrap();
        let target = ratchet(evaluation).pq_target.unwrap();
        assert_eq!(target.key_id, 77);
        assert_eq!(target.public_key, vec![0x33; ML_KEM_768_PUBLIC_KEY_BYTES]);
        assert!(!target.signed);
        assert!(pin.pq_seen);
        assert!(pin.pq_fingerprint.is_empty());

        bundle.pq_prekey = None;
        let target = ratchet(evaluate_recipient(
            BOB,
            Some(&bundle),
            Some(&alice.public_key),
            None,
        ))
        .pq_target
        .unwrap();
        assert_eq!(target.key_id, PQ_IDENTITY_KEY_ID);
        assert!(!target.signed);
    }

    #[test]
    fn a_signed_post_quantum_key_with_the_wrong_size_never_falls_back_to_an_unsigned_one() {
        let alice = owner("alice");
        let mut bundle = unsigned_bundle(Some(vec![0x22; 100]));
        let text = canonical_v2(&bundle).unwrap();
        sign(&mut bundle, &alice, &text);
        bundle.pq_prekey = one_time_prekey(0x33, ML_KEM_768_PUBLIC_KEY_BYTES);

        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        assert!(matches!(evaluation.outcome, Err(BridgeError::RecipientKey(_))));
        assert!(evaluation.pin.is_none());
    }

    #[test]
    fn a_pinned_signed_post_quantum_key_is_not_replaced_by_an_unsigned_one() {
        let alice = owner("alice");
        let first = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&alice)),
            Some(&alice.public_key),
            None,
        )
        .pin
        .unwrap();
        assert!(!first.pq_fingerprint.is_empty());

        let mut unsigned_pq =
            signed_v1_bundle(&alice, Some(vec![0x44; ML_KEM_768_PUBLIC_KEY_BYTES]));
        unsigned_pq.pq_prekey = one_time_prekey(0x55, ML_KEM_768_PUBLIC_KEY_BYTES);
        let refused =
            evaluate_recipient(BOB, Some(&unsigned_pq), Some(&alice.public_key), Some(&first));
        assert!(matches!(refused.outcome, Err(BridgeError::RecipientKey(_))));
        assert!(refused.pin.is_none());

        let mut rotated = unsigned_bundle(Some(vec![0x66; ML_KEM_768_PUBLIC_KEY_BYTES]));
        let text = canonical_v2(&rotated).unwrap();
        sign(&mut rotated, &alice, &text);
        let evaluation =
            evaluate_recipient(BOB, Some(&rotated), Some(&alice.public_key), Some(&first));
        let pin = evaluation.pin.clone().unwrap();
        let target = ratchet(evaluation).pq_target.unwrap();
        assert!(target.signed);
        assert_eq!(target.public_key, vec![0x66; ML_KEM_768_PUBLIC_KEY_BYTES]);
        assert_eq!(
            pin.pq_fingerprint,
            hex(&Sha256::digest(vec![0x66; ML_KEM_768_PUBLIC_KEY_BYTES]))
        );
    }

    #[test]
    fn an_unsigned_handshake_version_never_lowers_the_pinned_one() {
        let alice = owner("alice");
        let mut bundle = signed_v3_bundle(&alice, 2, 1);
        bundle.x3dh_max_version = Some(2);
        let first = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        let pin = first.pin.clone().unwrap();
        assert!(pin.transcript_bound);
        assert!(ratchet(first).transcript_bound);

        for version in [None, Some(1)] {
            bundle.x3dh_max_version = version;
            let evaluation =
                evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), Some(&pin));
            assert!(evaluation.pin.is_none());
            assert!(ratchet(evaluation).transcript_bound);
        }
    }

    #[test]
    fn the_first_send_after_a_key_rotation_keeps_the_pinned_handshake_version() {
        let alice = owner("alice");
        let mut bundle = signed_v3_bundle(&alice, 2, 1);
        bundle.x3dh_max_version = Some(2);
        let pin = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None)
            .pin
            .unwrap();

        let mut rotated = unsigned_bundle(Some(vec![0x66; ML_KEM_768_PUBLIC_KEY_BYTES]));
        rotated.kem_identity_key = STANDARD.encode([0x05u8; 65]);
        rotated.x3dh_max_version = Some(1);
        let text = canonical_v3(&rotated, "2", "2");
        sign(&mut rotated, &alice, &text);

        let evaluation =
            evaluate_recipient(BOB, Some(&rotated), Some(&alice.public_key), Some(&pin));
        let accepted = evaluation.pin.clone().unwrap();
        assert!(pin.transcript_bound);
        assert!(accepted.transcript_bound);
        assert_eq!(accepted.x3dh_floor, 2);
        assert_eq!(accepted.binding_epoch, 2);
        assert_ne!(accepted.identity_fingerprint, pin.identity_fingerprint);
        assert!(ratchet(evaluation).transcript_bound);
    }

    #[test]
    fn a_signed_handshake_version_wins_over_the_unsigned_one() {
        let alice = owner("alice");
        let mut bundle = signed_v3_bundle(&alice, 2, 4);
        bundle.x3dh_max_version = Some(1);
        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        let pin = evaluation.pin.clone().unwrap();
        assert!(ratchet(evaluation).transcript_bound);
        assert!(pin.transcript_bound);
        assert_eq!(pin.binding_epoch, 4);

        let mut older_device = signed_v3_bundle(&alice, 1, 5);
        older_device.x3dh_max_version = Some(2);
        let evaluation =
            evaluate_recipient(BOB, Some(&older_device), Some(&alice.public_key), Some(&pin));
        assert!(evaluation.pin.is_none());
        assert!(evaluation.outcome.is_err());
    }

    #[test]
    fn a_v3_binding_reports_the_signed_version_and_epoch() {
        let alice = owner("alice");
        let bundle = signed_v3_bundle(&alice, 2, 12);
        let BundleVerdict::Verified {
            covers_pq_identity,
            signed: Some(signed),
            level: 3,
        } = verify_bundle(&bundle, Some(&alice.public_key))
        else {
            panic!("a v3 binding must verify");
        };
        assert!(covers_pq_identity);
        assert_eq!(signed.x3dh_version, 2);
        assert_eq!(signed.epoch, 12);
        assert_eq!(signed.fingerprint.len(), 64);

        let mut classical = unsigned_bundle(None);
        let text = canonical_v3(&classical, "1", "3");
        sign(&mut classical, &alice, &text);
        assert!(matches!(
            verify_bundle(&classical, Some(&alice.public_key)),
            BundleVerdict::Verified {
                covers_pq_identity: false,
                signed: Some(_),
                level: 3,
            }
        ));
    }

    #[test]
    fn a_v3_binding_over_other_keys_or_with_a_loose_number_is_tampered() {
        let alice = owner("alice");
        for (version, epoch) in [("02", "3"), ("2", "03"), ("2", "0"), ("0", "3"), ("2", "+3"), ("2", ""), ("2", "1234567890123456789")] {
            let mut bundle = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
            let text = canonical_v3(&bundle, version, epoch);
            sign(&mut bundle, &alice, &text);
            assert_eq!(
                verify_bundle(&bundle, Some(&alice.public_key)),
                BundleVerdict::Tampered,
                "{version}.{epoch}"
            );
        }

        let mut swapped = signed_v3_bundle(&alice, 2, 3);
        swapped.pq_kem_public_key = Some(STANDARD.encode(vec![0x23; ML_KEM_768_PUBLIC_KEY_BYTES]));
        assert_eq!(
            verify_bundle(&swapped, Some(&alice.public_key)),
            BundleVerdict::Tampered
        );

        let mut stripped = signed_v3_bundle(&alice, 2, 3);
        stripped.pq_kem_public_key = None;
        assert_eq!(
            verify_bundle(&stripped, Some(&alice.public_key)),
            BundleVerdict::Tampered
        );

        let mut extra = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        let text = format!("{}.9", canonical_v3(&extra, "2", "3"));
        sign(&mut extra, &alice, &text);
        assert_eq!(
            verify_bundle(&extra, Some(&alice.public_key)),
            BundleVerdict::Tampered
        );
    }

    #[test]
    fn a_replayed_or_stale_binding_is_refused_once_a_signed_epoch_is_pinned() {
        let alice = owner("alice");
        let current = signed_v3_bundle(&alice, 2, 5);
        let pin = evaluate_recipient(BOB, Some(&current), Some(&alice.public_key), None)
            .pin
            .unwrap();
        assert_eq!(pin.binding_epoch, 5);
        assert!(!pin.binding_fingerprint.is_empty());

        let same = evaluate_recipient(BOB, Some(&current), Some(&alice.public_key), Some(&pin));
        assert!(same.outcome.is_ok());
        assert!(same.pin.is_none());

        let mut other_binding_same_epoch = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        other_binding_same_epoch.signed_prekey = STANDARD.encode([0x12u8; 65]);
        let text = canonical_v3(&other_binding_same_epoch, "2", "5");
        sign(&mut other_binding_same_epoch, &alice, &text);

        let stale = [
            Some(signed_v3_bundle(&alice, 2, 4)),
            Some(other_binding_same_epoch),
            Some(signed_v2_bundle(&alice)),
            Some(signed_v1_bundle(&alice, Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]))),
            Some(unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]))),
            None,
        ];
        for bundle in &stale {
            let evaluation =
                evaluate_recipient(BOB, bundle.as_ref(), Some(&alice.public_key), Some(&pin));
            let Err(BridgeError::RecipientKey(message)) = &evaluation.outcome else {
                panic!("a stale binding must be refused");
            };
            assert!(message.contains("older than the keys"), "{message}");
            assert!(message.contains("Accepting the key does not fix this"), "{message}");
            assert!(evaluation.pin.is_none());
        }

        let newer = signed_v3_bundle(&alice, 2, 6);
        let evaluation = evaluate_recipient(BOB, Some(&newer), Some(&alice.public_key), Some(&pin));
        assert!(evaluation.outcome.is_ok());
        assert_eq!(evaluation.pin.unwrap().binding_epoch, 6);
    }

    #[test]
    fn a_weaker_signature_form_is_used_and_keeps_the_strongest_form_seen() {
        let alice = owner("alice");
        let v1 = signed_v1_bundle(&alice, None);
        let v1_pin = evaluate_recipient(BOB, Some(&v1), Some(&alice.public_key), None)
            .pin
            .unwrap();
        assert_eq!(v1_pin.signature_level, 1);
        let unsigned = unsigned_bundle(None);
        let weaker = evaluate_recipient(BOB, Some(&unsigned), Some(&alice.public_key), Some(&v1_pin));
        assert!(matches!(weaker.outcome, Ok(SendRoute::AccountKey)));
        assert!(weaker.pin.is_some(), "a weaker signature form must record the unverified notice on the pin");
        let weaker_pin = weaker.pin.unwrap();
        assert_eq!(weaker_pin.signature_level, 1);
        assert_eq!(weaker_pin.unverified_notice, UNVERIFIED_NOTICE_PENDING);

        let v2_pin = evaluate_recipient(BOB, Some(&signed_v2_bundle(&alice)), Some(&alice.public_key), Some(&v1_pin))
            .pin
            .unwrap();
        assert_eq!(v2_pin.signature_level, 2);
        let v1_with_pq = signed_v1_bundle(&alice, Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        let after_v2 = evaluate_recipient(BOB, Some(&v1_with_pq), Some(&alice.public_key), Some(&v2_pin));
        assert!(after_v2.outcome.is_err(), "a pinned post-quantum key still refuses a form that drops it");

        let other = owner("other");
        let moved = accepted_pin(v2_pin.clone(), &key_fingerprint(Some(&other.public_key)).unwrap());
        assert_eq!(moved.signature_level, 0);
        let same = accepted_pin(v2_pin, &key_fingerprint(Some(&alice.public_key)).unwrap());
        assert_eq!(same.signature_level, 0);
    }

    #[test]
    fn a_weaker_signature_form_raises_the_unverified_notice_once() {
        let alice = owner("alice");
        let v1 = signed_v1_bundle(&alice, None);
        let v1_pin = evaluate_recipient(BOB, Some(&v1), Some(&alice.public_key), None)
            .pin
            .unwrap();
        assert_eq!(v1_pin.signature_level, 1);
        let calm = RecipientPin {
            unverified_notice: UNVERIFIED_NOTICE_NONE,
            ..v1_pin
        };
        let same_form = evaluate_recipient(BOB, Some(&v1), Some(&alice.public_key), Some(&calm));
        assert_eq!(
            same_form.pin.map(|pin| pin.unverified_notice).unwrap_or(calm.unverified_notice),
            UNVERIFIED_NOTICE_NONE
        );

        let unsigned = evaluate_recipient(BOB, Some(&unsigned_bundle(None)), Some(&alice.public_key), Some(&calm));
        assert!(matches!(unsigned.outcome, Ok(SendRoute::AccountKey)));
        assert_eq!(unsigned.pin.map(|pin| pin.unverified_notice), Some(UNVERIFIED_NOTICE_PENDING));

        let stronger_seen = RecipientPin {
            signature_level: 2,
            ..calm.clone()
        };
        let older_form = evaluate_recipient(BOB, Some(&v1), Some(&alice.public_key), Some(&stronger_seen));
        assert!(matches!(older_form.outcome, Ok(SendRoute::Ratchet(_))));
        assert!(older_form.pin.is_some(), "an older signature form after a stronger one must record the unverified notice");
        let older_pin = older_form.pin.unwrap();
        assert_eq!(older_pin.signature_level, 2);
        assert_eq!(older_pin.unverified_notice, UNVERIFIED_NOTICE_PENDING);

        let dismissed = RecipientPin {
            unverified_notice: UNVERIFIED_NOTICE_SHOWN,
            ..calm
        };
        let again = evaluate_recipient(BOB, Some(&unsigned_bundle(None)), Some(&alice.public_key), Some(&dismissed));
        assert_eq!(
            again.pin.map(|pin| pin.unverified_notice).unwrap_or(dismissed.unverified_notice),
            UNVERIFIED_NOTICE_SHOWN
        );
    }

    #[test]
    fn a_recipient_whose_clients_publish_v1_or_unsigned_keys_is_not_refused() {
        let alice = owner("alice");
        let v1 = signed_v1_bundle(&alice, None);
        let pin = evaluate_recipient(BOB, Some(&v1), Some(&alice.public_key), None)
            .pin
            .unwrap();
        assert!(matches!(
            evaluate_recipient(BOB, Some(&v1), Some(&alice.public_key), Some(&pin)).outcome,
            Ok(SendRoute::Ratchet(_))
        ));
        assert!(matches!(
            evaluate_recipient(BOB, Some(&unsigned_bundle(None)), Some(&alice.public_key), Some(&pin)).outcome,
            Ok(SendRoute::AccountKey)
        ));
        assert!(matches!(
            evaluate_recipient(BOB, None, Some(&alice.public_key), Some(&pin)).outcome,
            Ok(SendRoute::AccountKey)
        ));
    }

    #[test]
    fn a_signed_handshake_version_overrides_the_advertised_one() {
        let alice = owner("alice");
        let mut bundle = signed_v3_bundle(&alice, 2, 1);
        bundle.x3dh_max_version = Some(4);
        bundle.ec_one_time_prekey = Some(serde_json::json!({
            "key_id": 41,
            "public_key": STANDARD.encode(p256_public()),
        }));
        let chosen = ratchet(evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None));
        assert_eq!(chosen.one_time_prekey, None);
        assert_eq!(chosen.x3dh_version(), 2);
    }

    #[test]
    fn a_signed_key_bound_binding_is_not_raised_by_an_unsigned_one_time_prekey() {
        let alice = owner("alice");
        let mut bundle = signed_v3_bundle(&alice, 3, 1);
        bundle.x3dh_max_version = Some(4);
        bundle.ec_one_time_prekey = Some(serde_json::json!({
            "key_id": 41,
            "public_key": STANDARD.encode(p256_public()),
        }));
        let chosen = ratchet(evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None));
        assert_eq!(chosen.one_time_prekey, None);
        assert_eq!(chosen.x3dh_version(), 3);

        let mut bundle = signed_v3_bundle(&alice, 4, 1);
        bundle.x3dh_max_version = Some(4);
        bundle.ec_one_time_prekey = Some(serde_json::json!({
            "key_id": 41,
            "public_key": STANDARD.encode(p256_public()),
        }));
        let chosen = ratchet(evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None));
        assert!(chosen.one_time_prekey.is_some());
        assert_eq!(chosen.x3dh_version(), 4);
    }

    #[test]
    fn bindings_without_an_epoch_keep_working_until_one_is_pinned() {
        let alice = owner("alice");
        let pin = evaluate_recipient(BOB, Some(&signed_v2_bundle(&alice)), Some(&alice.public_key), None)
            .pin
            .unwrap();
        assert_eq!(pin.binding_epoch, 0);
        let again = evaluate_recipient(BOB, Some(&signed_v2_bundle(&alice)), Some(&alice.public_key), Some(&pin));
        assert!(again.outcome.is_ok());

        let upgraded = evaluate_recipient(BOB, Some(&signed_v3_bundle(&alice, 2, 1)), Some(&alice.public_key), Some(&pin));
        assert!(upgraded.outcome.is_ok());
        assert_eq!(upgraded.pin.unwrap().binding_epoch, 1);
    }

    #[test]
    fn a_legacy_pin_without_a_post_quantum_fingerprint_is_upgraded_by_the_next_verified_bundle() {
        let alice = owner("alice");
        let legacy = RecipientPin {
            identity_fingerprint: "aa".to_string(),
            owner_fingerprint: key_fingerprint(Some(&alice.public_key)).unwrap(),
            pq_seen: true,
            ..RecipientPin::default()
        };

        let mut unsigned_pq = signed_v1_bundle(&alice, Some(vec![0x44; ML_KEM_768_PUBLIC_KEY_BYTES]));
        unsigned_pq.pq_prekey = one_time_prekey(0x55, ML_KEM_768_PUBLIC_KEY_BYTES);
        let unverified = evaluate_recipient(BOB, Some(&unsigned_pq), Some(&alice.public_key), Some(&legacy));
        let still_legacy = unverified.pin.clone().unwrap();
        assert!(!ratchet(unverified).pq_target.unwrap().signed);
        assert!(still_legacy.pq_fingerprint.is_empty());

        for bundle in [signed_v2_bundle(&alice), signed_v3_bundle(&alice, 2, 7)] {
            let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), Some(&legacy));
            let upgraded = evaluation.pin.clone().unwrap();
            assert!(ratchet(evaluation).pq_target.unwrap().signed);
            assert_eq!(
                upgraded.pq_fingerprint,
                hex(&Sha256::digest(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]))
            );
            let refused = evaluate_recipient(BOB, Some(&unsigned_pq), Some(&alice.public_key), Some(&upgraded));
            assert!(refused.outcome.is_err());
        }

        let replay_floor = RecipientPin {
            binding_epoch: 9,
            binding_fingerprint: "ff".to_string(),
            ..legacy
        };
        let replayed = evaluate_recipient(BOB, Some(&signed_v3_bundle(&alice, 2, 7)), Some(&alice.public_key), Some(&replay_floor));
        assert!(replayed.outcome.is_err());
        assert!(replayed.pin.is_none());
    }

    #[test]
    fn accepting_a_key_never_lowers_pinned_protection() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let id = pin_id("account", BOB);
        let mut bundle = signed_v3_bundle(&alice, 2, 8);
        bundle.x3dh_max_version = Some(2);
        let mut pin = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None)
            .pin
            .unwrap();
        pin.flagged = true;
        db.recipient_pin_put(&id, &pin).unwrap();

        let shown = key_fingerprint(Some(&alice.public_key)).unwrap();
        accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &shown).unwrap();
        let accepted = db.recipient_pin_get(&id).unwrap().unwrap();
        assert_eq!(
            accepted,
            RecipientPin {
                flagged: false,
                signature_level: 0,
                owner_origin: OWNER_ORIGIN_USER_CONFIRMED,
                owner_saved_at: accepted.owner_saved_at,
                ..pin.clone()
            }
        );

        for weaker in [signed_v1_bundle(&alice, None), signed_v3_bundle(&alice, 2, 7)] {
            assert!(evaluate_recipient(BOB, Some(&weaker), Some(&alice.public_key), Some(&accepted))
                .outcome
                .is_err());
        }
        let mut unsigned_version = signed_v3_bundle(&alice, 2, 9);
        unsigned_version.x3dh_max_version = Some(1);
        assert!(ratchet(evaluate_recipient(BOB, Some(&unsigned_version), Some(&alice.public_key), Some(&accepted))).transcript_bound);
    }

    #[test]
    fn a_held_account_key_is_the_one_shown_for_acceptance() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let id = pin_id("account", BOB);
        let account_key = key_fingerprint(Some(&alice.public_key)).unwrap();
        let pending = "ab".repeat(32);
        for (origin, shown) in [
            (OWNER_ORIGIN_USER_CONFIRMED, normalize_fingerprint(&pending)),
            (OWNER_ORIGIN_CONTRADICTED, normalize_fingerprint(&account_key)),
        ] {
            let pin = RecipientPin {
                owner_fingerprint: account_key.clone(),
                identity_fingerprint: "cd".repeat(32),
                pending_identity: pending.clone(),
                owner_origin: origin,
                ..RecipientPin::default()
            };
            db.recipient_pin_put(&id, &pin).unwrap();
            let KeyToConfirm::Fingerprint(offered) =
                recipient_key_to_confirm(&db, "account", BOB, Some(&alice.public_key)).unwrap()
            else {
                panic!("no key offered");
            };
            assert_eq!(normalize_fingerprint(&offered), shown);
        }
    }

    #[test]
    fn only_the_saved_identity_can_speak_for_its_account_key() {
        let identity = STANDARD.encode([4u8; 65]);
        let other_identity = STANDARD.encode([5u8; 65]);
        let pin = RecipientPin {
            owner_fingerprint: "aa".repeat(20),
            identity_fingerprint: key_fingerprint_hex(&identity).unwrap(),
            owner_saved_at: 1_000,
            ..RecipientPin::default()
        };
        let claimed = "bb".repeat(20);
        assert!(names_another_account_key(&pin, &identity, &claimed));
        assert!(!names_another_account_key(&pin, &other_identity, &claimed));

        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        db.recipient_pin_put(&pin_id("account", BOB), &pin).unwrap();
        let saved = pin.owner_fingerprint.clone();
        let (sent_at, now) = (100_000, 100_000);
        assert!(!note_other_account_key(&db, "account", BOB, &other_identity, &claimed, sent_at, now).unwrap());
        assert!(!note_same_account_key(&db, "account", BOB, &other_identity, &saved).unwrap());
        assert!(note_same_account_key(&db, "account", BOB, &identity, &saved).unwrap());
        assert!(note_other_account_key(&db, "account", BOB, &identity, &claimed, sent_at, now).unwrap());
    }

    #[test]
    fn accepting_a_new_account_key_keeps_the_post_quantum_floor_and_resets_the_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let reset = owner("alice");
        let id = pin_id("account", BOB);
        let pin = evaluate_recipient(BOB, Some(&signed_v3_bundle(&alice, 2, 40)), Some(&alice.public_key), None)
            .pin
            .unwrap();
        db.recipient_pin_put(&id, &pin).unwrap();

        let refused = evaluate_recipient(BOB, Some(&signed_v3_bundle(&reset, 2, 1)), Some(&reset.public_key), Some(&pin));
        assert!(refused.outcome.is_err());
        db.recipient_pin_put(&id, &refused.pin.unwrap()).unwrap();

        let shown = key_fingerprint(Some(&reset.public_key)).unwrap();
        let KeyToConfirm::Fingerprint(confirmed) =
            recipient_key_to_confirm(&db, "account", BOB, Some(&reset.public_key)).unwrap()
        else {
            panic!("the new key can be confirmed");
        };
        assert!(matches!(
            accept_recipient_key(&db, "account", BOB, Some(&reset.public_key), &confirmed).unwrap(),
            KeyAcceptance::Accepted { .. }
        ));
        let accepted = db.recipient_pin_get(&id).unwrap().unwrap();
        assert_eq!(accepted.owner_fingerprint, shown);
        assert!(!accepted.flagged);
        assert!(accepted.pq_seen);
        assert_eq!(accepted.pq_fingerprint, pin.pq_fingerprint);
        assert!(accepted.transcript_bound);
        assert_eq!(accepted.binding_epoch, 0);

        assert!(evaluate_recipient(BOB, Some(&signed_v3_bundle(&reset, 2, 1)), Some(&reset.public_key), Some(&accepted))
            .outcome
            .is_ok());
        let downgraded = evaluate_recipient(BOB, Some(&signed_v1_bundle(&reset, None)), Some(&reset.public_key), Some(&accepted));
        let Err(BridgeError::RecipientKey(message)) = downgraded.outcome else {
            panic!("a dropped post-quantum key must stay refused after Accept");
        };
        assert!(message.contains("Accepting the key does not fix this"), "{message}");
        assert!(!message.contains("--fingerprint"), "{message}");
    }

    #[test]
    fn an_unsigned_bundle_routes_to_the_account_key_without_pinning_its_identity() {
        let alice = owner("alice");
        let mut bundle = unsigned_bundle(None);
        assert_eq!(
            verify_bundle(&bundle, Some(&alice.public_key)),
            BundleVerdict::Legacy
        );

        bundle.signed_prekey_signature = Some(STANDARD.encode("c2hhMjU2LWhhc2g="));
        assert_eq!(
            verify_bundle(&bundle, Some(&alice.public_key)),
            BundleVerdict::Legacy
        );

        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        let pin = evaluation.pin.unwrap();
        assert_eq!(evaluation.outcome.unwrap(), SendRoute::AccountKey);
        assert!(pin.identity_fingerprint.is_empty());
        assert!(!pin.owner_fingerprint.is_empty());
        assert!(!pin.pq_seen);
    }

    #[test]
    fn an_unsigned_bundle_with_a_post_quantum_key_routes_to_the_account_key() {
        let alice = owner("alice");
        let bundle = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));

        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);

        assert!(!evaluation.pin.unwrap().pq_seen);
        assert_eq!(evaluation.outcome.unwrap(), SendRoute::AccountKey);
    }

    #[test]
    fn a_recipient_without_a_bundle_routes_to_the_account_key() {
        let alice = owner("alice");

        let evaluation = evaluate_recipient(BOB, None, Some(&alice.public_key), None);

        assert_eq!(evaluation.outcome.unwrap(), SendRoute::AccountKey);
    }

    #[test]
    fn a_recipient_without_a_published_account_key_is_refused() {
        let alice = owner("alice");
        let signed = signed_v2_bundle(&alice);
        assert_eq!(verify_bundle(&signed, None), BundleVerdict::Unknown);

        for bundle in [Some(&signed), Some(&unsigned_bundle(None)), None] {
            let evaluation = evaluate_recipient(BOB, bundle, None, None);
            assert!(matches!(evaluation.outcome, Err(BridgeError::RecipientKey(_))));
            assert!(evaluation.pin.is_none());
        }
    }

    #[test]
    fn a_malformed_post_quantum_key_never_falls_back_to_classical() {
        let alice = owner("alice");
        let mut bundle = signed_v1_bundle(&alice, None);
        bundle.pq_prekey = one_time_prekey(0x33, 100);

        let evaluation = evaluate_recipient(BOB, Some(&bundle), Some(&alice.public_key), None);
        assert!(matches!(evaluation.outcome, Err(BridgeError::RecipientKey(_))));

        bundle.pq_prekey = None;
        assert!(ratchet(evaluate_recipient(
            BOB,
            Some(&bundle),
            Some(&alice.public_key),
            None
        ))
        .pq_target
        .is_none());
    }

    #[test]
    fn a_changed_account_key_is_refused_until_the_pin_is_cleared() {
        let alice = owner("alice");
        let mallory = owner("mallory");
        let first = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&alice)),
            Some(&alice.public_key),
            None,
        )
        .pin
        .unwrap();

        let swapped = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&mallory)),
            Some(&mallory.public_key),
            Some(&first),
        );
        let message = match &swapped.outcome {
            Err(BridgeError::RecipientKey(message)) => message.clone(),
            other => panic!("expected a refusal, got {:?}", other),
        };
        assert!(message.contains("aster-bridge recipient-key accept bob@astermail.org"));
        let flagged = swapped.pin.unwrap();
        assert!(flagged.flagged);
        assert_eq!(flagged.owner_fingerprint, first.owner_fingerprint);

        let restored = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&alice)),
            Some(&alice.public_key),
            Some(&flagged),
        );
        assert!(matches!(restored.outcome, Err(BridgeError::RecipientKey(_))));
        assert!(restored.pin.is_none());

        let accepted = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&mallory)),
            Some(&mallory.public_key),
            None,
        );
        assert!(accepted.outcome.is_ok());

        let unchanged = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&alice)),
            Some(&alice.public_key),
            Some(&first),
        );
        assert!(unchanged.outcome.is_ok());
        assert!(unchanged.pin.is_none());
    }

    #[test]
    fn a_changed_account_key_is_refused_on_the_account_key_route() {
        let alice = owner("alice");
        let mallory = owner("mallory");
        let first = evaluate_recipient(BOB, None, Some(&alice.public_key), None)
            .pin
            .unwrap();

        let swapped = evaluate_recipient(BOB, None, Some(&mallory.public_key), Some(&first));

        assert!(matches!(swapped.outcome, Err(BridgeError::RecipientKey(_))));
        assert!(swapped.pin.unwrap().flagged);
    }

    #[test]
    fn an_identity_key_rotated_under_the_pinned_account_key_is_accepted() {
        let alice = owner("alice");
        let first = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&alice)),
            Some(&alice.public_key),
            None,
        )
        .pin
        .unwrap();

        let mut rotated = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        rotated.kem_identity_key = STANDARD.encode([0x05u8; 65]);
        let text = canonical_v2(&rotated).unwrap();
        sign(&mut rotated, &alice, &text);

        let evaluation =
            evaluate_recipient(BOB, Some(&rotated), Some(&alice.public_key), Some(&first));
        assert!(evaluation.outcome.is_err());
        let noted = evaluation.pin.unwrap();
        assert_eq!(noted.identity_fingerprint, first.identity_fingerprint);

        let mut bound = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        bound.kem_identity_key = rotated.kem_identity_key.clone();
        let text = canonical_v3(&bound, "2", "1");
        sign(&mut bound, &alice, &text);
        let evaluation =
            evaluate_recipient(BOB, Some(&bound), Some(&alice.public_key), Some(&first));
        let pin = evaluation.pin.clone().unwrap();
        assert!(evaluation.outcome.is_ok());
        assert_ne!(pin.identity_fingerprint, first.identity_fingerprint);
        assert_eq!(pin.owner_fingerprint, first.owner_fingerprint);

        let forward = evaluate_recipient(BOB, Some(&bound), Some(&alice.public_key), Some(&noted));
        assert!(forward.outcome.is_ok());
        let forward = forward.pin.unwrap();
        assert_eq!(forward.identity_fingerprint, pin.identity_fingerprint);
        assert!(forward.pending_identity.is_empty());
        assert_eq!(forward.retired_fingerprints, vec![first.identity_fingerprint.clone()]);
    }

    #[test]
    fn a_dropped_post_quantum_key_is_refused() {
        let alice = owner("alice");
        let first = evaluate_recipient(
            BOB,
            Some(&signed_v2_bundle(&alice)),
            Some(&alice.public_key),
            None,
        )
        .pin
        .unwrap();
        assert!(first.pq_seen);

        let weaker = [
            Some(signed_v1_bundle(&alice, None)),
            Some(signed_v1_bundle(
                &alice,
                Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]),
            )),
            Some(unsigned_bundle(None)),
            Some(unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]))),
            None,
        ];
        for bundle in &weaker {
            let evaluation =
                evaluate_recipient(BOB, bundle.as_ref(), Some(&alice.public_key), Some(&first));
            assert!(matches!(evaluation.outcome, Err(BridgeError::RecipientKey(_))));
            assert!(evaluation.pin.is_none());
        }
    }

    #[test]
    fn a_bundle_advertising_the_bound_handshake_selects_it() {
        let alice = owner("alice");
        let mut bundle = signed_v2_bundle(&alice);
        for advertised in [None, Some(1)] {
            bundle.x3dh_max_version = advertised;
            let sealed = ratchet(with_floor(&bundle, &alice, None, true));
            assert_eq!(sealed.x3dh_version(), 2);
            assert_eq!(sealed.one_time_prekey, None);
            assert!(!ratchet(with_floor(&bundle, &alice, None, false)).transcript_bound);
        }
        bundle.x3dh_max_version = Some(2);
        assert!(ratchet(with_floor(&bundle, &alice, None, true)).transcript_bound);
    }

    #[test]
    fn unsigned_advertisements_cannot_weaken_the_handshake_floor() {
        let alice = owner("alice");
        let mut bundle = signed_v2_bundle(&alice);
        bundle.x3dh_max_version = Some(3);
        let evaluation = with_floor(&bundle, &alice, None, true);
        let pin = evaluation.pin.clone().unwrap();
        assert_eq!(ratchet(evaluation).x3dh_version(), 3);
        assert!(!pin.transcript_bound);
        assert_eq!(pin.x3dh_floor, 0);

        bundle.x3dh_max_version = Some(2);
        assert_eq!(ratchet(with_floor(&bundle, &alice, Some(&pin), true)).x3dh_version(), 2);
        for version in [Some(1), None] {
            bundle.x3dh_max_version = version;
            assert_eq!(ratchet(with_floor(&bundle, &alice, Some(&pin), true)).x3dh_version(), 2);
            assert_eq!(ratchet(with_floor(&bundle, &alice, None, false)).x3dh_version(), 1);
        }
        bundle.x3dh_max_version = Some(99);
        assert_eq!(ratchet(with_floor(&bundle, &alice, Some(&pin), true)).x3dh_version(), 3);
    }

    fn p256_public() -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToSec1Point;
        <p256::SecretKey as p256::elliptic_curve::Generate>::generate()
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    fn advertised_one_time_prekey(key_id: u64, public_key: &[u8]) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "key_id": key_id,
            "public_key": STANDARD.encode(public_key),
        }))
    }

    fn chosen_target(bundle: &PrekeyBundle, owner: &Owner) -> RatchetTarget {
        ratchet(evaluate_recipient(BOB, Some(bundle), Some(&owner.public_key), None))
    }

    #[test]
    fn the_one_time_bound_handshake_needs_a_usable_one_time_prekey() {
        let alice = owner("alice");
        let mut bundle = signed_v2_bundle(&alice);
        let public = p256_public();

        bundle.x3dh_max_version = Some(4);
        assert_eq!(chosen_target(&bundle, &alice).x3dh_version(), 3);
        assert_eq!(chosen_target(&bundle, &alice).one_time_prekey, None);

        bundle.ec_one_time_prekey = advertised_one_time_prekey(41, &public);
        let chosen = chosen_target(&bundle, &alice);
        assert_eq!(chosen.x3dh_version(), 4);
        assert_eq!(
            chosen.one_time_prekey,
            Some(OneTimePrekeyTarget {
                key_id: 41,
                public_key: public.clone()
            })
        );

        bundle.x3dh_max_version = Some(99);
        assert_eq!(chosen_target(&bundle, &alice).x3dh_version(), 4);

        for advertised in [Some(3i16), Some(2), Some(1), None] {
            bundle.x3dh_max_version = advertised;
            let chosen = chosen_target(&bundle, &alice);
            assert_eq!(chosen.one_time_prekey, None);
            assert_eq!(i16::from(chosen.x3dh_version()), advertised.unwrap_or(2).max(2));
        }
    }

    #[test]
    fn a_peer_that_published_one_time_prekeys_gets_one_send_without_them_per_window() {
        let alice = owner("alice");
        let address = "alice@astermail.org";
        let mut offered = signed_v2_bundle(&alice);
        offered.x3dh_max_version = Some(4);
        offered.ec_one_time_prekey = advertised_one_time_prekey(41, &p256_public());
        let mut stripped = signed_v2_bundle(&alice);
        stripped.x3dh_max_version = Some(4);
        stripped.ec_one_time_prekey = None;
        let start = 1_800_000_000;
        let ratchet_with = |evaluation: &Evaluation| match &evaluation.outcome {
            Ok(SendRoute::Ratchet(target)) => Some(target.one_time_prekey.is_some()),
            _ => None,
        };

        let never = evaluate_recipient_at(address, Some(&stripped), Some(&alice.public_key), None, start);
        assert_eq!(ratchet_with(&never), Some(false));
        assert!(!never.pin.expect("first pin").opk_seen);

        let first = evaluate_recipient_at(address, Some(&offered), Some(&alice.public_key), None, start);
        assert_eq!(ratchet_with(&first), Some(true));
        let pin = first.pin.expect("first pin");
        assert!(pin.opk_seen);
        assert_eq!(pin.opk_grace_at, 0);

        let grace = evaluate_recipient_at(address, Some(&stripped), Some(&alice.public_key), Some(&pin), start + 10);
        assert_eq!(ratchet_with(&grace), Some(false));
        let pin = grace.pin.expect("grace recorded");
        assert!(pin.opk_seen);
        assert_eq!(pin.opk_grace_at, start + 10);

        let withheld = evaluate_recipient_at(address, Some(&stripped), Some(&alice.public_key), Some(&pin), start + 70);
        assert_eq!(ratchet_with(&withheld), Some(false));
        assert!(withheld.one_time_withheld);
        assert!(withheld.pin.is_none());

        let back = evaluate_recipient_at(address, Some(&offered), Some(&alice.public_key), Some(&pin), start + 80);
        assert_eq!(ratchet_with(&back), Some(true));

        let later = evaluate_recipient_at(
            address,
            Some(&stripped),
            Some(&alice.public_key),
            Some(&pin),
            start + 10 + ONE_TIME_PREKEY_GRACE_SECS,
        );
        assert_eq!(ratchet_with(&later), Some(false));
        assert_eq!(later.pin.expect("grace renewed").opk_grace_at, start + 10 + ONE_TIME_PREKEY_GRACE_SECS);
    }

    #[test]
    fn a_malformed_one_time_prekey_keeps_the_key_bound_handshake() {
        let alice = owner("alice");
        let mut bundle = signed_v2_bundle(&alice);
        bundle.x3dh_max_version = Some(4);
        let public = p256_public();
        let mut compressed_tag = public.clone();
        compressed_tag[0] = 0x02;
        let mut off_curve = public.clone();
        off_curve[64] ^= 0x01;
        let malformed = vec![
            advertised_one_time_prekey(0, &public),
            advertised_one_time_prekey(2_147_483_648, &public),
            advertised_one_time_prekey(u64::MAX, &public),
            advertised_one_time_prekey(41, &public[..64]),
            advertised_one_time_prekey(41, &[]),
            advertised_one_time_prekey(41, &compressed_tag),
            advertised_one_time_prekey(41, &off_curve),
            advertised_one_time_prekey(41, &[0x04u8; 65]),
            Some(serde_json::json!({ "key_id": "41", "public_key": STANDARD.encode(&public) })),
            Some(serde_json::json!({ "key_id": 41, "public_key": 7 })),
            Some(serde_json::json!({ "key_id": 41, "public_key": "not base64" })),
            Some(serde_json::json!({ "public_key": STANDARD.encode(&public) })),
            Some(serde_json::json!({ "key_id": 41 })),
            Some(serde_json::json!("41")),
            Some(serde_json::Value::Null),
        ];

        for advertised in malformed {
            bundle.ec_one_time_prekey = advertised.clone();
            let chosen = chosen_target(&bundle, &alice);
            assert_eq!(chosen.one_time_prekey, None, "{:?}", advertised);
            assert_eq!(chosen.x3dh_version(), 3, "{:?}", advertised);
        }

        bundle.ec_one_time_prekey = advertised_one_time_prekey(2_147_483_647, &public);
        assert_eq!(chosen_target(&bundle, &alice).x3dh_version(), 4);
    }

    #[test]
    fn a_signed_statement_below_the_key_bound_handshake_blocks_the_one_time_bound_one() {
        let alice = owner("alice");
        let public = p256_public();
        for (signed_version, expected) in [(1i16, 1u8), (2, 2), (3, 3), (4, 4)] {
            let mut bundle = signed_v3_bundle(&alice, signed_version, 5);
            bundle.x3dh_max_version = Some(4);
            bundle.ec_one_time_prekey = advertised_one_time_prekey(41, &public);
            if signed_version < 2 {
                assert!(with_floor(&bundle, &alice, None, true).outcome.is_err());
                continue;
            }
            assert_eq!(
                chosen_target(&bundle, &alice).x3dh_version(),
                expected,
                "signed {}",
                signed_version
            );
        }
    }

    #[test]
    fn a_bundle_without_the_one_time_prekey_field_still_parses() {
        let bundle: PrekeyBundle = serde_json::from_value(serde_json::json!({
            "kem_identity_key": "a",
            "signed_prekey": "b",
            "x3dh_max_version": 3
        }))
        .unwrap();
        assert!(bundle.ec_one_time_prekey.is_none());

        let bundle: PrekeyBundle = serde_json::from_value(serde_json::json!({
            "kem_identity_key": "a",
            "signed_prekey": "b",
            "x3dh_max_version": 4,
            "ec_one_time_prekey": [1, 2, 3]
        }))
        .unwrap();
        assert!(select_one_time_prekey(&bundle).is_none());
    }

    #[test]
    fn pin_ids_are_scoped_to_the_account_and_ignore_case() {
        assert_eq!(pin_id("a", "Bob@Astermail.org"), pin_id("a", "bob@astermail.org"));
        assert_ne!(pin_id("a", "bob@astermail.org"), pin_id("b", "bob@astermail.org"));
        assert_eq!(pin_id("a", "bob@astermail.org").len(), 64);
    }

    #[test]
    fn dotted_and_tagged_spellings_share_one_pin() {
        let canonical = pin_id("a", "bob@astermail.org");
        for spelling in ["b.o.b@astermail.org", "Bob+news@astermail.org", "b.ob+x@Astermail.org", " bob@astermail.org "] {
            assert_eq!(pin_id("a", spelling), canonical, "{spelling}");
        }
        assert_eq!(canonical_pin_address("b.ob+x@aster.cx"), "bob@aster.cx");
        assert_eq!(canonical_pin_address("b.ob+x@aster.me"), "bob@aster.me");
        assert_eq!(canonical_pin_address("j.doe+x@example.com"), "j.doe@example.com");
        assert_ne!(pin_id("a", "j.doe@example.com"), pin_id("a", "jdoe@example.com"));
    }

    fn pin_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[3u8; 32]).unwrap();
        (dir, db)
    }

    #[test]
    fn a_pin_saved_under_a_dotted_spelling_is_found_for_every_variant() {
        let (_dir, db) = pin_db();
        let pin = RecipientPin {
            identity_fingerprint: "ab".repeat(32),
            ..Default::default()
        };
        let legacy = spelling_pin_id("a", "b.ob@astermail.org");
        db.recipient_pin_put(&legacy, &pin).unwrap();
        for spelling in ["bob@astermail.org", "b.o.b+news@astermail.org", "bo.b@astermail.org"] {
            let read = read_recipient_pin(&db, "a", spelling).unwrap();
            assert_eq!(read.pin.as_ref(), Some(&pin), "{spelling}");
            assert!(read.from_legacy);
            assert_eq!(read.id, pin_id("a", "bob@astermail.org"));
        }
        db.recipient_pin_put(&pin_id("a", "bob@astermail.org"), &pin).unwrap();
        let read = read_recipient_pin(&db, "a", "b.ob+x@astermail.org").unwrap();
        assert!(!read.from_legacy);
        assert_eq!(read.pin, Some(pin));
    }

    #[test]
    fn unreadable_pin_storage_is_an_error_not_a_first_contact() {
        let (_dir, db) = pin_db();
        db.with_conn(|conn| conn.execute_batch("DROP TABLE recipient_key_pin")).unwrap();
        assert!(read_recipient_pin(&db, "a", "bob@astermail.org").is_err());
    }

    fn scoped_entry(address: &str) -> PrekeyBundle {
        let entry = crate::crypto::address_identity::tests::fixed_keyring()
            .sign_entry(address)
            .unwrap();
        PrekeyBundle {
            kem_identity_key: entry.kem_identity_key,
            signed_prekey: entry.signed_prekey,
            signed_prekey_signature: Some(entry.signed_prekey_signature),
            pq_prekey: None,
            pq_kem_public_key: entry.pq_kem_public_key,
            x3dh_max_version: Some(2),
            ec_one_time_prekey: None,
            address_scoped: Some(true),
        }
    }

    fn pinned_to(key_b64: &str, rooted: bool) -> RecipientPin {
        RecipientPin {
            identity_fingerprint: key_fingerprint_hex(key_b64).unwrap(),
            address_rooted: rooted,
            ..Default::default()
        }
    }

    const ALIAS: &str = "alias@example.org";

    fn entry_endorser(bundle: &PrekeyBundle) -> String {
        let verification = crate::crypto::address_identity::verify_address_entry(
            ALIAS,
            &bundle.kem_identity_key,
            &bundle.signed_prekey,
            bundle.pq_kem_public_key.as_deref(),
            bundle.signed_prekey_signature.as_deref().unwrap(),
        );
        assert!(verification.valid);
        verification.endorsers.first().expect("the fixed vault endorses its entries").clone()
    }

    fn account_bundle_with_identity(account: &Owner, identity_b64: &str) -> PrekeyBundle {
        let mut bundle = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        bundle.kem_identity_key = identity_b64.to_string();
        let text = canonical_v2(&bundle).unwrap();
        sign(&mut bundle, account, &text);
        bundle
    }

    fn legacy_rooted(identity_b64: &str, owner_fingerprint: &str) -> RecipientPin {
        RecipientPin {
            owner_fingerprint: owner_fingerprint.to_string(),
            pq_seen: true,
            ..pinned_to(identity_b64, true)
        }
    }

    #[test]
    fn a_valid_entry_on_first_contact_is_used_but_stays_unverified() {
        let bundle = scoped_entry(ALIAS);
        assert!(is_address_scoped(&bundle));
        assert_eq!(classify_scoped_entry(ALIAS, &bundle, None), DirectoryTrust::Unverified);
        let evaluation = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Unverified, None, None);
        let pin = evaluation.pin.unwrap();
        assert!(!pin.address_rooted);
        assert_eq!(pin.root_evidence, ROOT_EVIDENCE_FIRST_CONTACT);
        assert_eq!(pin.identity_fingerprint, key_fingerprint_hex(&bundle.kem_identity_key).unwrap());
        match evaluation.outcome {
            Ok(SendRoute::Ratchet(target)) => assert!(target.pq_target.is_some_and(|pq| !pq.signed)),
            other => panic!("expected a ratchet route: {other:?}"),
        }
        assert_eq!(classify_scoped_entry(ALIAS, &bundle, Some(&pin)), DirectoryTrust::Entry);
        let again = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Entry, Some(&pin), None);
        assert!(again.outcome.is_ok());
        assert!(again.pin.is_none());
        assert!(!needs_root_review(&pin));
    }

    #[test]
    fn a_key_known_only_from_the_server_is_reported_unverified_and_not_signed() {
        let bundle = scoped_entry(ALIAS);
        let first = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Unverified, None, None);
        let pin = first.pin.clone().expect("first contact is pinned");
        assert_eq!(pin.root_evidence, ROOT_EVIDENCE_FIRST_CONTACT);
        assert!(!pin.address_rooted);
        assert_eq!(pin.unverified_notice, UNVERIFIED_NOTICE_PENDING);
        assert!(!pin_vouches_for_identity(Some(&pin), &bundle.kem_identity_key));
        let first_pq = ratchet(first).pq_target.expect("the entry advertises a post-quantum key");
        assert!(!first_pq.signed, "a first-contact post-quantum key was reported as signed");

        for trust in [DirectoryTrust::Entry, DirectoryTrust::Endorsed] {
            let later = evaluate_address_entry(ALIAS, &bundle, trust, Some(&pin), None);
            assert!(
                !ratchet(later).pq_target.unwrap().signed,
                "a key pinned on first contact was reported as signed on a later send ({trust:?})"
            );
        }

        let legacy = RecipientPin {
            address_rooted: true,
            root_evidence: ROOT_EVIDENCE_UNKNOWN,
            ..pin.clone()
        };
        let later = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Entry, Some(&legacy), None);
        assert!(
            !ratchet(later).pq_target.unwrap().signed,
            "a legacy pin with no signed evidence was reported as signed"
        );

        for root_evidence in [ROOT_EVIDENCE_SIGNED_BUNDLE, ROOT_EVIDENCE_USER_CONFIRMED] {
            let vouched = RecipientPin { root_evidence, ..pin.clone() };
            let later = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Entry, Some(&vouched), None);
            assert!(ratchet(later).pq_target.unwrap().signed);
        }
    }

    #[test]
    fn an_account_key_is_known_after_first_use_or_acceptance_only() {
        let bundle = scoped_entry(ALIAS);
        let (first, other) = (owner("first"), owner("other"));
        let standing = |pin: &RecipientPin, owner: &Owner| account_key_standing(Some(pin), Some(&owner.public_key));
        assert_eq!(account_key_standing(None, Some(&other.public_key)), AccountKeyStanding::FirstUse);
        let hosted = RecipientPin { hosted: true, ..Default::default() };
        assert_eq!(standing(&hosted, &other), AccountKeyStanding::FirstUse);

        let pin = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Unverified, None, Some(&first.public_key))
            .pin
            .unwrap();
        assert!(pin.owner_fingerprint.is_empty());
        assert_eq!(standing(&pin, &first), AccountKeyStanding::Known);
        assert_eq!(standing(&pin, &other), AccountKeyStanding::Unconfirmed);
        assert_eq!(account_key_standing(Some(&pin), None), AccountKeyStanding::Unconfirmed);

        let older = RecipientPin { first_account_key: String::new(), ..pin.clone() };
        let later = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Entry, Some(&older), Some(&other.public_key));
        assert!(later.outcome.is_ok() && later.pin.is_none());
        assert_eq!(standing(&older, &other), AccountKeyStanding::Unconfirmed);

        for pin in [&pin, &older] {
            let named = account_bundle_with_identity(&other, &bundle.kem_identity_key);
            let sent = evaluate_recipient(ALIAS, Some(&named), Some(&other.public_key), Some(pin));
            assert!(sent.outcome.is_ok());
            let after = sent.pin.unwrap();
            assert!(after.owner_fingerprint.is_empty());
            let expected = if pin.first_account_key.is_empty() {
                ROOT_EVIDENCE_SIGNED_BUNDLE
            } else {
                ROOT_EVIDENCE_FIRST_CONTACT
            };
            assert_eq!(after.root_evidence, expected);
            assert_eq!(pin_vouches_for_identity(Some(&after), &bundle.kem_identity_key), pin.first_account_key.is_empty());
            assert_eq!(after.first_account_key, pin.first_account_key);
            assert_eq!(standing(&after, &other), AccountKeyStanding::Unconfirmed);

            let (_dir, db) = pin_db();
            db.recipient_pin_put(&pin_id("a", ALIAS), &after).unwrap();
            assert_eq!(db.recipient_pin_get(&pin_id("a", ALIAS)).unwrap().as_ref(), Some(&after));
            let shown = key_fingerprint(Some(&other.public_key)).unwrap();
            assert_eq!(
                accept_recipient_key(&db, "a", ALIAS, Some(&other.public_key), &shown),
                Ok(KeyAcceptance::Accepted { fingerprint: shown.clone() })
            );
            let accepted = db.recipient_pin_get(&pin_id("a", ALIAS)).unwrap().unwrap();
            assert_eq!(standing(&accepted, &other), AccountKeyStanding::Known);
            assert_eq!(standing(&accepted, &first), AccountKeyStanding::Unconfirmed);
        }

        let named = account_bundle_with_identity(&first, &bundle.kem_identity_key);
        let same = evaluate_recipient(ALIAS, Some(&named), Some(&first.public_key), Some(&pin)).pin.unwrap();
        assert!(same.owner_fingerprint.is_empty());
        assert_eq!(standing(&same, &first), AccountKeyStanding::Known);
        assert_eq!(same.root_evidence, ROOT_EVIDENCE_SIGNED_BUNDLE);
    }

    fn pins_saved_from_an_entry(first: &Owner) -> Vec<(RecipientPin, bool)> {
        let bundle = scoped_entry(ALIAS);
        let pin = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Unverified, None, Some(&first.public_key))
            .pin
            .unwrap();
        let older = RecipientPin { first_account_key: String::new(), ..pin.clone() };
        vec![(pin, true), (older, false)]
    }

    fn assert_accept_settles(pin: &RecipientPin, offered: &Owner, bundle: Option<&PrekeyBundle>) -> RecipientPin {
        let refused = evaluate_recipient(ALIAS, bundle, Some(&offered.public_key), Some(pin));
        let shown = key_fingerprint(Some(&offered.public_key)).unwrap();
        let pin = refused.pin.as_ref().unwrap_or(pin);
        let Err(BridgeError::RecipientKey(text)) = refused.outcome else {
            panic!("the message was not refused");
        };
        assert!(text.contains(ALIAS) && text.contains("Accept key") && text.contains(&format_fingerprint(&shown)));
        let (_dir, db) = pin_db();
        db.recipient_pin_put(&pin_id("a", ALIAS), pin).unwrap();
        assert_eq!(
            accept_recipient_key(&db, "a", ALIAS, Some(&offered.public_key), &shown),
            Ok(KeyAcceptance::Accepted { fingerprint: shown.clone() })
        );
        let accepted = db.recipient_pin_get(&pin_id("a", ALIAS)).unwrap().unwrap();
        let sent = evaluate_recipient(ALIAS, bundle, Some(&offered.public_key), Some(&accepted));
        assert!(sent.outcome.is_ok());
        let after = sent.pin.unwrap_or(accepted);
        assert!(after.pending_identity.is_empty());
        assert!(evaluate_recipient(ALIAS, bundle, Some(&offered.public_key), Some(&after)).outcome.is_ok());
        after
    }

    #[test]
    fn a_new_identity_from_an_account_key_you_dont_know_waits_for_acceptance() {
        let (first, other) = (owner("first"), owner("other"));
        let identity = scoped_entry(ALIAS).kem_identity_key;
        for (pin, _) in pins_saved_from_an_entry(&first) {
            let named = account_bundle_with_identity(&first, &identity);
            let raised = evaluate_recipient(ALIAS, Some(&named), Some(&first.public_key), Some(&pin)).pin.unwrap_or(pin.clone());
            for pin in [&pin, &raised] {
                for offered in [&first, &other] {
                    for bundle in [signed_v2_bundle(offered), signed_v3_bundle(offered, 3, 9)] {
                        let after = assert_accept_settles(pin, offered, Some(&bundle));
                        assert!(pin_vouches_for_identity(Some(&after), &bundle.kem_identity_key));
                    }
                }
            }
        }
    }

    #[test]
    fn a_new_identity_signed_by_an_accepted_account_key_sends_without_a_question() {
        let first = owner("first");
        for (pin, _) in pins_saved_from_an_entry(&first) {
            let confirmed = assert_accept_settles(&pin, &first, Some(&signed_v2_bundle(&first)));
            assert!(!confirmed.owner_fingerprint.is_empty());
            let next = signed_v3_bundle(&first, 3, 9);
            let sent = evaluate_recipient(ALIAS, Some(&next), Some(&first.public_key), Some(&confirmed));
            assert!(matches!(sent.outcome, Ok(SendRoute::Ratchet(_))));
        }
    }

    #[test]
    fn a_first_key_that_signed_a_binding_gives_way_to_the_key_you_accept() {
        let (first, other) = (owner("first"), owner("other"));
        let (pin, _) = pins_saved_from_an_entry(&first).remove(0);
        let bound = RecipientPin { binding_epoch: 20, binding_fingerprint: "bound".to_string(), ..pin };
        assert_accept_settles(&bound, &other, Some(&signed_v3_bundle(&other, 3, 9)));
    }

    #[test]
    fn accepting_a_key_for_an_unchanged_identity_keeps_its_evidence() {
        let first = owner("first");
        let identity = scoped_entry(ALIAS).kem_identity_key;
        for (pin, _) in pins_saved_from_an_entry(&first) {
            let pin = RecipientPin { root_evidence: ROOT_EVIDENCE_SIGNED_BUNDLE, ..pin };
            let (_dir, db) = pin_db();
            db.recipient_pin_put(&pin_id("a", ALIAS), &pin).unwrap();
            let shown = key_fingerprint(Some(&first.public_key)).unwrap();
            accept_recipient_key(&db, "a", ALIAS, Some(&first.public_key), &shown).unwrap();
            let accepted = db.recipient_pin_get(&pin_id("a", ALIAS)).unwrap().unwrap();
            assert_eq!(Some(accepted.owner_fingerprint.clone()), key_fingerprint(Some(&first.public_key)));
            assert!(pin_vouches_for_identity(Some(&accepted), &identity));
        }
    }

    #[test]
    fn a_text_send_without_a_bundle_needs_a_known_account_key() {
        let (first, other) = (owner("first"), owner("other"));
        for (pin, knows_first) in pins_saved_from_an_entry(&first) {
            let pin = RecipientPin { pq_seen: false, pq_fingerprint: String::new(), ..pin };
            assert_accept_settles(&pin, &other, None);
            let sent = evaluate_recipient(ALIAS, None, Some(&first.public_key), Some(&pin));
            assert_eq!(sent.outcome.is_ok(), knows_first);
        }
        let hosted = RecipientPin { hosted: true, ..Default::default() };
        for existing in [None, Some(&hosted)] {
            let sent = evaluate_recipient(ALIAS, None, Some(&other.public_key), existing);
            assert_eq!(sent.outcome.unwrap(), SendRoute::AccountKey);
        }
    }

    #[test]
    fn unchanged_keys_from_before_the_account_key_was_saved_still_send() {
        let first = owner("first");
        for (pin, _) in pins_saved_from_an_entry(&first) {
            let entry = scoped_entry(ALIAS);
            let trust = classify_scoped_entry(ALIAS, &entry, Some(&pin));
            assert_eq!(trust, DirectoryTrust::Entry);
            assert!(evaluate_address_entry(ALIAS, &entry, trust, Some(&pin), Some(&first.public_key)).outcome.is_ok());
            let named = account_bundle_with_identity(&first, &entry.kem_identity_key);
            let sent = evaluate_recipient(ALIAS, Some(&named), Some(&first.public_key), Some(&pin));
            assert!(matches!(sent.outcome, Ok(SendRoute::Ratchet(_))));
            let after = sent.pin.unwrap();
            assert!(evaluate_recipient(ALIAS, Some(&named), Some(&first.public_key), Some(&after)).outcome.is_ok());
        }
    }

    #[test]
    fn a_signed_bundle_for_an_unchanged_identity_says_nothing_about_the_account_key() {
        let (first, other) = (owner("first"), owner("other"));
        let identity = scoped_entry(ALIAS).kem_identity_key;
        let older = pins_saved_from_an_entry(&first).pop().unwrap().0;
        for signer in [&first, &other] {
            let named = account_bundle_with_identity(signer, &identity);
            let sent = evaluate_recipient(ALIAS, Some(&named), Some(&signer.public_key), Some(&older));
            assert!(sent.outcome.is_ok());
            let raised = sent.pin.unwrap();
            assert!(pin_vouches_for_identity(Some(&raised), &identity));
            assert!(raised.owner_fingerprint.is_empty() && raised.first_account_key.is_empty());
            let (_dir, db) = pin_db();
            db.recipient_pin_put(&pin_id("a", ALIAS), &raised).unwrap();
            let raised = db.recipient_pin_get(&pin_id("a", ALIAS)).unwrap().unwrap();
            for offered in [&first, &other] {
                assert_eq!(
                    account_key_standing(Some(&raised), Some(&offered.public_key)),
                    AccountKeyStanding::Unconfirmed
                );
                for moved in [signed_v2_bundle(offered), signed_v3_bundle(offered, 3, 9)] {
                    assert_accept_settles(&raised, offered, Some(&moved));
                }
                let without_pq = RecipientPin { pq_seen: false, pq_fingerprint: String::new(), ..raised.clone() };
                assert_accept_settles(&without_pq, offered, None);
            }
        }
        let invalid = PrekeyBundle {
            signed_prekey_signature: None,
            ..account_bundle_with_identity(&first, &identity)
        };
        let sent = evaluate_recipient(ALIAS, Some(&invalid), Some(&first.public_key), Some(&older));
        assert!(sent.outcome.is_err() && sent.pin.is_none_or(|pin| pin.root_evidence == ROOT_EVIDENCE_FIRST_CONTACT));
    }

    #[test]
    fn a_first_contact_entry_is_reported_to_the_user_as_unverified() {
        let bundle = scoped_entry(ALIAS);
        let pin = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Unverified, None, None)
            .pin
            .unwrap();
        assert_eq!(pin.unverified_notice, UNVERIFIED_NOTICE_PENDING);
        let shown = RecipientPin {
            unverified_notice: UNVERIFIED_NOTICE_SHOWN,
            identity_fingerprint: String::new(),
            ..pin.clone()
        };
        let kept = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Unverified, Some(&shown), None)
            .pin
            .unwrap();
        assert_eq!(kept.unverified_notice, UNVERIFIED_NOTICE_SHOWN);
        let verified = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Endorsed, None, None)
            .pin
            .unwrap();
        assert_eq!(verified.unverified_notice, UNVERIFIED_NOTICE_NONE);
    }

    #[test]
    fn a_first_contact_pin_falls_back_to_the_account_key_when_the_entry_changes() {
        let bundle = scoped_entry(ALIAS);
        let trust = classify_scoped_entry(ALIAS, &bundle, None);
        let pin = evaluate_address_entry(ALIAS, &bundle, trust, None, None).pin.unwrap();
        assert_eq!(unscoped_trust(Some(&pin)), DirectoryTrust::Account);
        let moved = RecipientPin {
            identity_fingerprint: key_fingerprint_hex(&STANDARD.encode([0x04u8; 65])).unwrap(),
            ..pin.clone()
        };
        assert_eq!(classify_scoped_entry(ALIAS, &bundle, Some(&moved)), DirectoryTrust::Account);
        let account = owner("alias");
        let saved = evaluate_address_entry(ALIAS, &bundle, trust, None, Some(&account.public_key)).pin.unwrap();
        let after = assert_accept_settles(&saved, &account, Some(&signed_v2_bundle(&account)));
        assert_eq!(after.root_evidence, ROOT_EVIDENCE_SIGNED_BUNDLE);
    }

    #[test]
    fn an_address_entry_is_rooted_only_after_a_signed_bundle_vouches_for_it() {
        let account = owner("alias");
        let entry = scoped_entry(ALIAS);
        let endorser = entry_endorser(&entry);
        let account_bundle = account_bundle_with_identity(&account, &endorser);
        let signed = evaluate_recipient(ALIAS, Some(&account_bundle), Some(&account.public_key), None)
            .pin
            .unwrap();
        assert_eq!(signed.root_evidence, ROOT_EVIDENCE_SIGNED_BUNDLE);
        assert!(!signed.address_rooted);
        assert_eq!(classify_scoped_entry(ALIAS, &entry, Some(&signed)), DirectoryTrust::Endorsed);
        let rooted = evaluate_address_entry(ALIAS, &entry, DirectoryTrust::Endorsed, Some(&signed), Some(&account.public_key))
            .pin
            .unwrap();
        assert!(rooted.address_rooted);
        assert_eq!(rooted.root_evidence, ROOT_EVIDENCE_SIGNED_BUNDLE);
        assert!(!needs_root_review(&rooted));
        assert_eq!(unscoped_trust(Some(&rooted)), DirectoryTrust::Downgraded);
    }

    #[test]
    fn a_legacy_pin_verified_by_a_signed_bundle_stays_verified() {
        let account = owner("alias");
        let shown = key_fingerprint(Some(&account.public_key)).unwrap();
        let entry = scoped_entry(ALIAS);

        let direct_bundle = signed_v2_bundle(&account);
        let direct = legacy_rooted(&direct_bundle.kem_identity_key, &shown);
        assert!(needs_root_review(&direct));
        let reviewed = review_legacy_root(ALIAS, &direct, Some(&entry), Some(&direct_bundle), Some(&account.public_key));
        assert_eq!(
            reviewed,
            RecipientPin {
                root_evidence: ROOT_EVIDENCE_SIGNED_BUNDLE,
                ..direct.clone()
            }
        );
        assert_eq!(reviewed.unverified_notice, UNVERIFIED_NOTICE_NONE);
        assert!(!needs_root_review(&reviewed));
        assert_eq!(unscoped_trust(Some(&reviewed)), DirectoryTrust::Downgraded);

        let endorsed_bundle = account_bundle_with_identity(&account, &entry_endorser(&entry));
        let endorsed = legacy_rooted(&entry.kem_identity_key, &shown.to_uppercase());
        let reviewed = review_legacy_root(ALIAS, &endorsed, Some(&entry), Some(&endorsed_bundle), Some(&account.public_key));
        assert_eq!(
            reviewed,
            RecipientPin {
                root_evidence: ROOT_EVIDENCE_SIGNED_BUNDLE,
                ..endorsed.clone()
            }
        );
        assert_eq!(classify_scoped_entry(ALIAS, &entry, Some(&reviewed)), DirectoryTrust::Entry);
        let kept = evaluate_address_entry(ALIAS, &entry, DirectoryTrust::Entry, Some(&reviewed), None);
        assert!(kept.outcome.is_ok());
        let saved = kept.pin.unwrap_or_else(|| reviewed.clone());
        assert_eq!(
            (saved.identity_fingerprint.as_str(), saved.address_rooted, saved.root_evidence, saved.unverified_notice),
            (reviewed.identity_fingerprint.as_str(), true, ROOT_EVIDENCE_SIGNED_BUNDLE, UNVERIFIED_NOTICE_NONE)
        );
        let mut replaced = scoped_entry(ALIAS);
        replaced.kem_identity_key = STANDARD.encode([0x04u8; 65]);
        assert_eq!(classify_scoped_entry(ALIAS, &replaced, Some(&reviewed)), DirectoryTrust::Invalid);
    }

    #[test]
    fn a_legacy_pin_from_a_server_minted_entry_is_shown_as_not_verified() {
        let account = owner("alias");
        let mallory = owner("mallory");
        let shown = key_fingerprint(Some(&account.public_key)).unwrap();
        let entry = scoped_entry(ALIAS);
        let signed_bundle = signed_v2_bundle(&account);
        let endorsed_bundle = account_bundle_with_identity(&account, &entry_endorser(&entry));
        let forged_bundle = account_bundle_with_identity(&mallory, &entry.kem_identity_key);
        let unsigned = {
            let mut bundle = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
            bundle.kem_identity_key = entry.kem_identity_key.clone();
            bundle
        };

        let first_contact = legacy_rooted(&entry.kem_identity_key, "");
        let other_owner = legacy_rooted(&entry.kem_identity_key, &key_fingerprint(Some(&mallory.public_key)).unwrap());
        let owned = legacy_rooted(&entry.kem_identity_key, &shown);
        let cases: [(&RecipientPin, Option<&PrekeyBundle>, Option<&PrekeyBundle>, Option<&str>); 8] = [
            (&first_contact, Some(&entry), Some(&endorsed_bundle), Some(&account.public_key)),
            (&first_contact, Some(&entry), Some(&forged_bundle), Some(&mallory.public_key)),
            (&other_owner, Some(&entry), Some(&endorsed_bundle), Some(&account.public_key)),
            (&owned, Some(&entry), Some(&signed_bundle), Some(&account.public_key)),
            (&owned, Some(&entry), Some(&unsigned), Some(&account.public_key)),
            (&owned, Some(&entry), Some(&forged_bundle), Some(&account.public_key)),
            (&owned, None, Some(&endorsed_bundle), Some(&account.public_key)),
            (&owned, Some(&entry), None, Some(&account.public_key)),
        ];
        for (index, (pin, scoped, account_bundle, owner_key)) in cases.into_iter().enumerate() {
            assert!(needs_root_review(pin));
            let reviewed = review_legacy_root(ALIAS, pin, scoped, account_bundle, owner_key);
            assert_eq!(
                reviewed,
                RecipientPin {
                    address_rooted: false,
                    root_evidence: ROOT_EVIDENCE_FIRST_CONTACT,
                    unverified_notice: UNVERIFIED_NOTICE_PENDING,
                    ..pin.clone()
                },
                "case {index}"
            );
            assert!(!needs_root_review(&reviewed));
        }

        let demoted = review_legacy_root(ALIAS, &owned, Some(&entry), Some(&signed_bundle), Some(&account.public_key));
        assert_eq!(classify_scoped_entry(ALIAS, &entry, Some(&demoted)), DirectoryTrust::Entry);
        let kept = evaluate_address_entry(ALIAS, &entry, DirectoryTrust::Entry, Some(&demoted), Some(&account.public_key));
        assert!(kept.outcome.is_ok());
        let saved = kept.pin.unwrap_or_else(|| demoted.clone());
        assert_eq!(
            (saved.identity_fingerprint.as_str(), saved.address_rooted, saved.root_evidence, saved.unverified_notice),
            (demoted.identity_fingerprint.as_str(), false, ROOT_EVIDENCE_FIRST_CONTACT, UNVERIFIED_NOTICE_PENDING)
        );
        assert_eq!(unscoped_trust(Some(&demoted)), DirectoryTrust::Account);
        let fallback = evaluate_recipient(ALIAS, Some(&signed_bundle), Some(&account.public_key), Some(&demoted));
        assert!(matches!(fallback.outcome, Ok(SendRoute::Ratchet(_))));
        let saved = fallback.pin.unwrap();
        assert!(!saved.address_rooted && !saved.flagged);
        assert_eq!(saved.unverified_notice, UNVERIFIED_NOTICE_PENDING);
    }

    #[test]
    fn accepting_a_new_identity_starts_the_handshake_version_again() {
        let pin = RecipientPin {
            owner_fingerprint: "owner".to_string(),
            identity_fingerprint: "first".to_string(),
            x3dh_floor: 3,
            ..RecipientPin::default()
        };
        assert_eq!(accepted_pin(pin.clone(), "owner").x3dh_floor, 3);
        assert_eq!(accepted_pin(pin.clone(), "other").x3dh_floor, 0);
        let replaced = RecipientPin { pending_identity: "second".to_string(), ..pin.clone() };
        assert_eq!(accepted_pin(replaced, "owner").x3dh_floor, 0);
        let rooted = RecipientPin { address_rooted: true, ..pin };
        assert_eq!(accepted_pin(rooted, "owner").x3dh_floor, 0);
    }

    #[test]
    fn accepting_a_key_records_the_confirmation_as_evidence() {
        let rooted = legacy_rooted(&STANDARD.encode([0x04u8; 65]), "old");
        let accepted = accepted_pin(rooted, "new");
        assert_eq!(accepted.root_evidence, ROOT_EVIDENCE_USER_CONFIRMED);
        assert!(accepted.identity_fingerprint.is_empty() && !accepted.address_rooted);
        let first_contact = RecipientPin {
            root_evidence: ROOT_EVIDENCE_FIRST_CONTACT,
            ..pinned_to(&STANDARD.encode([0x04u8; 65]), false)
        };
        assert_eq!(accepted_pin(first_contact, "new").root_evidence, ROOT_EVIDENCE_FIRST_CONTACT);
    }

    #[test]
    fn an_entry_endorsed_by_the_pinned_key_is_accepted() {
        let bundle = scoped_entry(ALIAS);
        let verification = crate::crypto::address_identity::verify_address_entry(
            ALIAS,
            &bundle.kem_identity_key,
            &bundle.signed_prekey,
            bundle.pq_kem_public_key.as_deref(),
            bundle.signed_prekey_signature.as_deref().unwrap(),
        );
        assert!(verification.valid);
        let endorser = verification.endorsers.first().expect("the fixed vault endorses its entries");
        let pinned = pinned_to(endorser, true);
        assert_eq!(classify_scoped_entry(ALIAS, &bundle, Some(&pinned)), DirectoryTrust::Endorsed);
        assert!(evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Endorsed, Some(&pinned), None).outcome.is_ok());
        let loose = pinned_to(endorser, false);
        assert_eq!(classify_scoped_entry(ALIAS, &bundle, Some(&loose)), DirectoryTrust::Endorsed);
    }

    #[test]
    fn a_replaced_or_invalid_entry_for_a_rooted_pin_is_refused() {
        let bundle = scoped_entry(ALIAS);
        let other = STANDARD.encode([0x04u8; 65]);
        let rooted = pinned_to(&other, true);
        assert_eq!(classify_scoped_entry(ALIAS, &bundle, Some(&rooted)), DirectoryTrust::Replaced);
        assert!(evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Replaced, Some(&rooted), None).outcome.is_err());

        let loose = pinned_to(&other, false);
        assert_eq!(classify_scoped_entry(ALIAS, &bundle, Some(&loose)), DirectoryTrust::Account);

        let mut forged = scoped_entry(ALIAS);
        forged.signed_prekey = STANDARD.encode([0x11u8; 65]);
        let pinned = pinned_to(&bundle.kem_identity_key, true);
        assert_eq!(classify_scoped_entry(ALIAS, &forged, Some(&pinned)), DirectoryTrust::Invalid);
        assert!(evaluate_address_entry(ALIAS, &forged, DirectoryTrust::Invalid, Some(&pinned), None).outcome.is_err());
        assert_eq!(classify_scoped_entry(ALIAS, &forged, None), DirectoryTrust::Account);
        assert_eq!(classify_scoped_entry("other@example.org", &bundle, None), DirectoryTrust::Account);
    }

    fn offers_to_accept(outcome: &Result<SendRoute, BridgeError>) -> bool {
        matches!(outcome, Err(BridgeError::RecipientKey(message)) if message.contains("recipient-key accept"))
    }

    #[test]
    fn a_refused_address_entry_can_be_accepted_like_any_changed_key() {
        let (_dir, db) = pin_db();
        let account = owner("alias");
        let shown = key_fingerprint(Some(&account.public_key)).unwrap();
        let bundle = scoped_entry(ALIAS);
        let mut forged = scoped_entry(ALIAS);
        forged.signed_prekey = STANDARD.encode([0x11u8; 65]);
        let other = STANDARD.encode([0x04u8; 65]);
        let cases = [
            (DirectoryTrust::Replaced, &bundle, pinned_to(&other, true)),
            (DirectoryTrust::Downgraded, &bundle, pinned_to(&other, true)),
            (DirectoryTrust::Invalid, &forged, pinned_to(&bundle.kem_identity_key, true)),
        ];
        for (trust, served, rooted) in cases {
            let rooted = RecipientPin {
                owner_fingerprint: shown.clone(),
                pq_seen: true,
                pq_fingerprint: "pq".to_string(),
                ..rooted
            };
            let id = read_recipient_pin(&db, "a", ALIAS).unwrap().id;
            db.recipient_pin_put(&id, &rooted).unwrap();

            let refused = evaluate_address_entry(ALIAS, served, trust, Some(&rooted), Some(&account.public_key));
            assert!(offers_to_accept(&refused.outcome), "{trust:?}");
            let flagged = refused.pin.expect("the refusal is recorded");
            assert!(flagged.flagged && flagged.address_rooted);
            db.recipient_pin_put(&id, &flagged).unwrap();

            assert_eq!(
                accept_recipient_key(&db, "a", ALIAS, Some(&account.public_key), &shown).unwrap(),
                KeyAcceptance::Accepted { fingerprint: shown.clone() }
            );
            let accepted = read_recipient_pin(&db, "a", ALIAS).unwrap().pin.unwrap();
            assert!(!accepted.flagged && !accepted.address_rooted);
            assert!(accepted.identity_fingerprint.is_empty());
            assert!(accepted.pq_seen);
            assert_eq!(classify_scoped_entry(ALIAS, served, Some(&accepted)), DirectoryTrust::Account);
            let next = evaluate_recipient(
                ALIAS,
                Some(&signed_v2_bundle(&account)),
                Some(&account.public_key),
                Some(&accepted),
            );
            assert!(matches!(next.outcome, Ok(SendRoute::Ratchet(_))), "{trust:?}");
        }
    }

    #[test]
    fn a_flagged_entry_pin_offers_the_accept_path() {
        let account = owner("alias");
        let bundle = scoped_entry(ALIAS);
        let flagged = RecipientPin {
            flagged: true,
            ..pinned_to(&bundle.kem_identity_key, true)
        };
        let evaluation = evaluate_address_entry(ALIAS, &bundle, DirectoryTrust::Entry, Some(&flagged), Some(&account.public_key));
        assert!(offers_to_accept(&evaluation.outcome));
        assert!(evaluation.pin.is_none());
    }

    #[test]
    fn a_rooted_pin_answered_by_the_account_bundle_offers_the_accept_path() {
        let account = owner("alias");
        let shown = key_fingerprint(Some(&account.public_key)).unwrap();
        let rooted = RecipientPin {
            owner_fingerprint: shown.clone(),
            ..pinned_to(&STANDARD.encode([0x04u8; 65]), true)
        };
        let account_bundle = signed_v2_bundle(&account);
        let refused = evaluate_recipient(ALIAS, Some(&account_bundle), Some(&account.public_key), Some(&rooted));
        assert!(offers_to_accept(&refused.outcome));
        let flagged = refused.pin.unwrap();
        assert!(flagged.flagged);

        let accepted = accepted_pin(flagged, &shown);
        assert!(!accepted.address_rooted && !accepted.flagged);
        let next = evaluate_recipient(ALIAS, Some(&account_bundle), Some(&account.public_key), Some(&accepted));
        assert!(matches!(next.outcome, Ok(SendRoute::Ratchet(_))));

        let no_bundle = evaluate_recipient(ALIAS, None, Some(&account.public_key), Some(&rooted));
        assert!(matches!(no_bundle.outcome, Ok(SendRoute::AccountKey)));
    }

    #[test]
    fn accepting_a_key_for_a_pin_without_an_address_entry_is_unchanged() {
        let loose = RecipientPin {
            identity_fingerprint: "id".to_string(),
            owner_fingerprint: "old".to_string(),
            pq_seen: true,
            pq_fingerprint: "pq".to_string(),
            binding_epoch: 3,
            binding_fingerprint: "binding".to_string(),
            transcript_bound: true,
            hosted: true,
            flagged: true,
            address_rooted: false,
            signature_level: 2,
            x3dh_floor: 3,
            root_evidence: ROOT_EVIDENCE_SIGNED_BUNDLE,
            unverified_notice: UNVERIFIED_NOTICE_SHOWN,
            first_account_key: "account".to_string(),
            owner_origin: OWNER_ORIGIN_CONTRADICTED,
            owner_saved_at: 5,
            opk_seen: true,
            opk_grace_at: 5,
            retired_fingerprints: Vec::new(),
            pending_identity: String::new(),
        };
        let accept = |shown: &str| {
            let accepted = accepted_pin(loose.clone(), shown);
            assert!(accepted.owner_saved_at > 5);
            RecipientPin { owner_saved_at: 5, ..accepted }
        };
        assert_eq!(
            accept("old"),
            RecipientPin {
                signature_level: 0,
                flagged: false,
                first_account_key: String::new(),
                owner_origin: OWNER_ORIGIN_USER_CONFIRMED,
                ..loose.clone()
            }
        );
        assert_eq!(
            accept("new"),
            RecipientPin {
                owner_fingerprint: "new".to_string(),
                binding_epoch: 0,
                binding_fingerprint: String::new(),
                signature_level: 0,
                flagged: false,
                x3dh_floor: 0,
                retired_fingerprints: vec!["old".to_string()],
                first_account_key: String::new(),
                owner_origin: OWNER_ORIGIN_USER_CONFIRMED,
                ..loose.clone()
            }
        );
    }

    #[test]
    fn an_unscoped_answer_for_a_rooted_pin_is_a_downgrade() {
        let rooted = pinned_to(&STANDARD.encode([0x04u8; 65]), true);
        assert_eq!(unscoped_trust(Some(&rooted)), DirectoryTrust::Downgraded);
        assert_eq!(unscoped_trust(None), DirectoryTrust::Account);
        let loose = pinned_to(&STANDARD.encode([0x04u8; 65]), false);
        assert_eq!(unscoped_trust(Some(&loose)), DirectoryTrust::Account);
    }

    fn with_floor(
        bundle: &PrekeyBundle,
        owner: &Owner,
        existing: Option<&RecipientPin>,
        enforce_floor: bool,
    ) -> Evaluation {
        evaluate_recipient_with_floor(
            BOB,
            Some(bundle),
            Some(&owner.public_key),
            existing,
            0,
            enforce_floor,
        )
    }

    fn entry_with_floor(
        bundle: &PrekeyBundle,
        trust: DirectoryTrust,
        existing: Option<&RecipientPin>,
        enforce_floor: bool,
    ) -> Evaluation {
        evaluate_address_entry_with_floor(ALIAS, bundle, trust, existing, None, 0, enforce_floor)
    }

    #[test]
    fn with_the_handshake_floor_switch_a_first_handshake_below_version_two_is_refused() {
        let alice = owner("alice");
        let mut legacy = signed_v1_bundle(&alice, Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        legacy.x3dh_max_version = None;
        assert_eq!(
            ratchet(with_floor(&legacy, &alice, None, false)).x3dh_version(),
            1
        );
        let raised = with_floor(&legacy, &alice, None, true);
        assert_eq!(raised.pin.clone().unwrap().x3dh_floor, 0);
        assert_eq!(ratchet(raised).x3dh_version(), 2);

        let signed_one = signed_v3_bundle(&alice, 1, 1);
        assert!(with_floor(&signed_one, &alice, None, false).outcome.is_ok());
        assert!(with_floor(&signed_one, &alice, None, true).outcome.is_err());

        let signed_two = signed_v3_bundle(&alice, 2, 1);
        assert_eq!(
            ratchet(with_floor(&signed_two, &alice, None, true)).x3dh_version(),
            2
        );
    }

    #[test]
    fn a_first_send_to_an_account_without_a_reported_version_is_sealed() {
        let alice = owner("alice");
        let mut bundle = signed_v2_bundle(&alice);
        bundle.x3dh_max_version = Some(1);
        let evaluation = with_floor(&bundle, &alice, None, true);
        assert_eq!(ratchet(evaluation).x3dh_version(), 2);
    }

    #[test]
    fn a_remembered_version_applies_to_the_identity_key_it_was_seen_with() {
        let alice = owner("alice");
        let pin = with_floor(&signed_v3_bundle(&alice, 3, 4), &alice, None, true)
            .pin
            .unwrap();

        let mut rotated = unsigned_bundle(Some(vec![0x22; ML_KEM_768_PUBLIC_KEY_BYTES]));
        rotated.kem_identity_key = STANDARD.encode([0x05u8; 65]);
        let text = canonical_v3(&rotated, "2", "5");
        sign(&mut rotated, &alice, &text);

        let evaluation = with_floor(&rotated, &alice, Some(&pin), true);
        assert_eq!(evaluation.pin.clone().unwrap().x3dh_floor, 2);
        assert_eq!(ratchet(evaluation).x3dh_version(), 2);
    }

    #[test]
    fn a_signed_one_time_handshake_remembers_version_four() {
        let alice = owner("alice");
        let mut first = signed_v3_bundle(&alice, 4, 1);
        first.x3dh_max_version = Some(4);
        first.ec_one_time_prekey = advertised_one_time_prekey(41, &p256_public());
        let allowed = with_floor(&first, &alice, None, true);
        assert!(allowed.outcome.is_ok());
        let pin = allowed.pin.unwrap();
        assert_eq!(pin.x3dh_floor, 4);
        first.ec_one_time_prekey = None;
        let used_up = with_floor(&first, &alice, Some(&pin), true);
        assert_eq!(ratchet(used_up).x3dh_version(), 3);
    }

    #[test]
    fn with_the_handshake_floor_switch_a_signed_binding_cannot_lower_the_remembered_version() {
        let alice = owner("alice");
        let first = with_floor(&signed_v3_bundle(&alice, 3, 4), &alice, None, true);
        let pin = first.pin.clone().unwrap();
        assert_eq!(pin.x3dh_floor, 3);
        assert_eq!(ratchet(first).x3dh_version(), 3);

        let lower = signed_v3_bundle(&alice, 2, 5);
        let refused = with_floor(&lower, &alice, Some(&pin), true);
        assert!(refused.pin.is_none());
        assert!(refused.outcome.is_err());

        let allowed = with_floor(&lower, &alice, Some(&pin), false);
        assert_eq!(allowed.pin.clone().unwrap().x3dh_floor, 2);
        assert_eq!(ratchet(allowed).x3dh_version(), 2);

        let same = with_floor(&signed_v3_bundle(&alice, 3, 6), &alice, Some(&pin), true);
        assert_eq!(same.pin.clone().unwrap().x3dh_floor, 3);
        assert_eq!(ratchet(same).x3dh_version(), 3);
    }

    #[test]
    fn with_the_handshake_floor_switch_an_unsigned_version_is_not_remembered() {
        let alice = owner("alice");
        let mut bundle = signed_v2_bundle(&alice);
        bundle.x3dh_max_version = Some(2);

        let off = with_floor(&bundle, &alice, None, false);
        assert!(off.pin.clone().unwrap().transcript_bound);

        let on = with_floor(&bundle, &alice, None, true);
        let pin = on.pin.clone().unwrap();
        assert!(!pin.transcript_bound);
        assert_eq!(pin.x3dh_floor, 0);
        assert_eq!(ratchet(on).x3dh_version(), 2);

        bundle.x3dh_max_version = None;
        assert_eq!(ratchet(with_floor(&bundle, &alice, Some(&pin), true)).x3dh_version(), 2);
    }

    #[test]
    fn with_the_handshake_floor_switch_an_address_key_keeps_the_remembered_version() {
        let mut bundle = scoped_entry(ALIAS);
        bundle.x3dh_max_version = Some(1);
        assert!(
            entry_with_floor(&bundle, DirectoryTrust::Unverified, None, false)
                .outcome
                .is_ok()
        );
        let raised = entry_with_floor(&bundle, DirectoryTrust::Unverified, None, true);
        assert_eq!(ratchet(raised).x3dh_version(), 2);

        let pin = RecipientPin {
            x3dh_floor: 3,
            ..pinned_to(&bundle.kem_identity_key, false)
        };
        bundle.x3dh_max_version = Some(2);
        assert!(
            entry_with_floor(&bundle, DirectoryTrust::Entry, Some(&pin), false)
                .outcome
                .is_ok()
        );
        let raised = entry_with_floor(&bundle, DirectoryTrust::Entry, Some(&pin), true);
        assert_eq!(ratchet(raised).x3dh_version(), 3);

        bundle.x3dh_max_version = Some(3);
        let kept = entry_with_floor(&bundle, DirectoryTrust::Entry, Some(&pin), true);
        assert_eq!(kept.pin.clone().unwrap().x3dh_floor, 3);
        assert_eq!(ratchet(kept).x3dh_version(), 3);
    }

    #[test]
    fn with_the_handshake_floor_switch_an_address_key_does_not_raise_the_remembered_version() {
        let bundle = scoped_entry(ALIAS);
        let pin = pinned_to(&bundle.kem_identity_key, false);
        let off = entry_with_floor(&bundle, DirectoryTrust::Entry, Some(&pin), false);
        assert!(off.pin.unwrap().transcript_bound);
        let on = entry_with_floor(&bundle, DirectoryTrust::Entry, Some(&pin), true);
        let on_pin = on.pin.clone().unwrap();
        assert!(!on_pin.transcript_bound);
        assert_eq!(on_pin.x3dh_floor, 0);
        assert_eq!(ratchet(on).x3dh_version(), 2);
    }

    #[test]
    fn replaced_keys_are_never_dropped_from_the_retired_list() {
        let many: Vec<String> = (0..100u8).map(|n| hex(&[n; 32])).collect();
        let kept = retired_with(&many, &hex(&[0xffu8; 32]), &[]);
        assert_eq!(kept.len(), 101);
        assert_eq!(kept[0], many[0]);
        let pin = RecipientPin {
            owner_fingerprint: hex(&[0xeeu8; 32]),
            retired_fingerprints: kept,
            ..RecipientPin::default()
        };
        assert!(is_retired_key(&pin, &many[0]));
        assert!(retired_with(&pin.retired_fingerprints, "", &[&many[0]]).contains(&many[0]));
    }

    #[test]
    fn a_replaced_key_waiting_for_acceptance_needs_its_own_fingerprint() {
        let (_dir, db) = pin_db();
        let alice = owner("alice");
        let old_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let replaced = identity_fingerprint_of(&STANDARD.encode([0x09u8; 65]));
        let pin = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), None)
            .pin
            .unwrap();
        let stale = RecipientPin {
            flagged: true,
            pending_identity: replaced.clone(),
            retired_fingerprints: vec![replaced.clone()],
            ..pin.clone()
        };
        let id = read_recipient_pin(&db, "account", BOB).unwrap().id;
        db.recipient_pin_put(&id, &stale).unwrap();

        let account_fingerprint = key_fingerprint(Some(&alice.public_key)).unwrap();
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &account_fingerprint).unwrap(),
            KeyAcceptance::Retired { fingerprint: replaced.clone() }
        );
        assert_eq!(
            recipient_key_to_confirm(&db, "account", BOB, Some(&alice.public_key)).unwrap(),
            KeyToConfirm::Retired(replaced.clone())
        );
        let kept = read_recipient_pin(&db, "account", BOB).unwrap().pin.unwrap();
        assert_eq!(kept, stale);

        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &replaced).unwrap(),
            KeyAcceptance::Accepted { fingerprint: replaced.clone() }
        );
        let back = read_recipient_pin(&db, "account", BOB).unwrap().pin.unwrap();
        assert_eq!(back.identity_fingerprint, replaced);
        assert!(!back.flagged);
        assert!(!back.retired_fingerprints.contains(&replaced));
        assert!(is_retired_key(&back, &pin.identity_fingerprint));
    }

    #[test]
    fn a_send_to_a_replaced_key_says_why_and_how_to_recover() {
        let alice = owner("alice");
        let old_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let pin = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), None)
            .pin
            .unwrap();
        for flagged in [false, true] {
            let moved_on = RecipientPin {
                identity_fingerprint: identity_fingerprint_of(&STANDARD.encode([0x09u8; 65])),
                retired_fingerprints: vec![pin.identity_fingerprint.clone()],
                root_evidence: ROOT_EVIDENCE_USER_CONFIRMED,
                flagged,
                ..pin.clone()
            };
            let refused = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), Some(&moved_on));
            let Err(BridgeError::RecipientKey(message)) = &refused.outcome else {
                panic!("expected a refusal, got {:?}", refused.outcome);
            };
            assert!(message.contains("replaced"), "{message}");
            assert!(message.contains("previously replaced"), "{message}");
            assert!(message.contains("publish a new key"), "{message}");
            assert!(!offers_to_accept(&refused.outcome), "{message}");
            assert!(refused.pin.is_none_or(|next| {
                next.identity_fingerprint == moved_on.identity_fingerprint
                    && (next.pending_identity.is_empty() || next.pending_identity == pin.identity_fingerprint)
            }));
        }
    }

    #[test]
    fn accepting_a_changed_key_refuses_an_account_key_that_was_not_shown() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let mallory = owner("mallory");
        let id = pin_id("account", BOB);
        let old_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]));
        let shown_key = account_bundle_with_identity(&alice, &STANDARD.encode([0x09u8; 65]));
        let pin = evaluate_recipient(BOB, Some(&old_key), Some(&alice.public_key), None)
            .pin
            .unwrap();
        let waiting = evaluate_recipient(BOB, Some(&shown_key), Some(&alice.public_key), Some(&pin))
            .pin
            .unwrap();
        db.recipient_pin_put(&id, &waiting).unwrap();
        let shown = identity_fingerprint_of(&shown_key.kem_identity_key);
        let alice_fingerprint = key_fingerprint(Some(&alice.public_key)).unwrap();
        let mallory_fingerprint = key_fingerprint(Some(&mallory.public_key)).unwrap();

        assert_eq!(
            recipient_key_to_confirm(&db, "account", BOB, Some(&alice.public_key)).unwrap(),
            KeyToConfirm::Fingerprint(shown.clone())
        );
        assert_eq!(
            recipient_key_to_confirm(&db, "account", BOB, Some(&mallory.public_key)).unwrap(),
            KeyToConfirm::Fingerprint(mallory_fingerprint.clone())
        );
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&mallory.public_key), &shown).unwrap(),
            KeyAcceptance::Mismatch { fingerprint: Some(mallory_fingerprint.clone()) }
        );
        let kept = db.recipient_pin_get(&id).unwrap().unwrap();
        assert_eq!(kept, waiting);
        assert!(!is_retired_key(&kept, &alice_fingerprint));

        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&mallory.public_key), &mallory_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: mallory_fingerprint.clone() }
        );
        let owner_only = db.recipient_pin_get(&id).unwrap().unwrap();
        assert_eq!(owner_only.owner_fingerprint, mallory_fingerprint);
        assert_eq!(owner_only.identity_fingerprint, pin.identity_fingerprint);
        assert_eq!(normalize_fingerprint(&owner_only.pending_identity), shown);
        assert_eq!(
            recipient_key_to_confirm(&db, "account", BOB, Some(&mallory.public_key)).unwrap(),
            KeyToConfirm::Fingerprint(shown.clone())
        );
    }

    #[test]
    fn a_replaced_account_key_that_returns_names_the_way_back() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let carol = owner("carol");
        let dave = owner("dave");
        let id = pin_id("account", BOB);
        let pin = evaluate_recipient(
            BOB,
            Some(&account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]))),
            Some(&alice.public_key),
            None,
        )
        .pin
        .unwrap();
        db.recipient_pin_put(&id, &pin).unwrap();
        let alice_fingerprint = key_fingerprint(Some(&alice.public_key)).unwrap();
        let carol_fingerprint = key_fingerprint(Some(&carol.public_key)).unwrap();
        let dave_fingerprint = key_fingerprint(Some(&dave.public_key)).unwrap();
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&carol.public_key), &carol_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: carol_fingerprint.clone() }
        );
        let moved = db.recipient_pin_get(&id).unwrap().unwrap();

        let refused = evaluate_recipient(BOB, None, Some(&alice.public_key), Some(&moved));
        let Err(BridgeError::RecipientKey(message)) = &refused.outcome else {
            panic!("expected a refusal, got {:?}", refused.outcome);
        };
        assert!(message.contains("publish a new key"), "{message}");
        assert!(message.contains("another way"), "{message}");
        assert!(message.contains("recipient-key show"), "{message}");
        assert!(message.contains("previously replaced"), "{message}");
        assert!(!offers_to_accept(&refused.outcome));
        assert_eq!(
            recipient_key_to_confirm(&db, "account", BOB, Some(&alice.public_key)).unwrap(),
            KeyToConfirm::Retired(alice_fingerprint.clone())
        );
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &carol_fingerprint).unwrap(),
            KeyAcceptance::Retired { fingerprint: alice_fingerprint.clone() }
        );
        assert_eq!(db.recipient_pin_get(&id).unwrap().unwrap(), moved);
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&alice.public_key), &alice_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: alice_fingerprint.clone() }
        );
        let returned = db.recipient_pin_get(&id).unwrap().unwrap();
        assert_eq!(returned.owner_fingerprint, alice_fingerprint);
        assert!(!returned
            .retired_fingerprints
            .iter()
            .any(|value| normalize_fingerprint(value) == normalize_fingerprint(&alice_fingerprint)));
        assert!(is_retired_key(&returned, &carol_fingerprint));

        assert_eq!(
            recipient_key_to_confirm(&db, "account", BOB, Some(&dave.public_key)).unwrap(),
            KeyToConfirm::Fingerprint(dave_fingerprint.clone())
        );
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&dave.public_key), &dave_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: dave_fingerprint.clone() }
        );
        let back = db.recipient_pin_get(&id).unwrap().unwrap();
        assert_eq!(back.owner_fingerprint, dave_fingerprint);
        assert!(is_retired_key(&back, &alice_fingerprint));
        assert!(is_retired_key(&back, &carol_fingerprint));
    }

    #[test]
    fn a_stale_pin_write_never_replaces_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let id = pin_id("account", BOB);
        let other = pin_id("account", "carol@astermail.org");
        let first = RecipientPin {
            owner_fingerprint: hex(&[0x01u8; 32]),
            ..RecipientPin::default()
        };
        let accepted = RecipientPin {
            owner_fingerprint: hex(&[0x02u8; 32]),
            retired_fingerprints: vec![hex(&[0x01u8; 32])],
            root_evidence: ROOT_EVIDENCE_USER_CONFIRMED,
            ..RecipientPin::default()
        };
        let stale = RecipientPin {
            opk_seen: true,
            ..first.clone()
        };
        assert!(db.recipient_pin_swap(&id, None, &first).unwrap());
        assert!(!db.recipient_pin_swap(&id, None, &accepted).unwrap());
        assert!(db.recipient_pin_swap(&id, Some(&first), &accepted).unwrap());
        assert!(!db.recipient_pin_swap(&id, Some(&first), &stale).unwrap());
        assert_eq!(db.recipient_pin_get(&id).unwrap().unwrap(), accepted);

        let both = [
            PinWrite { id: other.clone(), expected: None, pin: Some(first.clone()) },
            PinWrite { id: id.clone(), expected: Some(first.clone()), pin: Some(stale.clone()) },
        ];
        assert!(!db.recipient_pins_commit(&both).unwrap());
        assert_eq!(db.recipient_pin_get(&other).unwrap(), None);
        assert_eq!(db.recipient_pin_get(&id).unwrap().unwrap(), accepted);
        let unchanged = [PinWrite { id: id.clone(), expected: Some(first.clone()), pin: None }];
        assert!(!db.recipient_pins_commit(&unchanged).unwrap());
    }

    #[test]
    fn an_accept_reads_the_saved_key_again_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let alice = owner("alice");
        let carol = owner("carol");
        let id = pin_id("account", BOB);
        let pin = evaluate_recipient(
            BOB,
            Some(&account_bundle_with_identity(&alice, &STANDARD.encode([0x08u8; 65]))),
            Some(&alice.public_key),
            None,
        )
        .pin
        .unwrap();
        let retired = hex(&[0x0bu8; 32]);
        db.recipient_pin_put(
            &id,
            &RecipientPin {
                retired_fingerprints: vec![retired.clone()],
                ..pin
            },
        )
        .unwrap();
        let carol_fingerprint = key_fingerprint(Some(&carol.public_key)).unwrap();
        assert_eq!(
            accept_recipient_key(&db, "account", BOB, Some(&carol.public_key), &carol_fingerprint).unwrap(),
            KeyAcceptance::Accepted { fingerprint: carol_fingerprint.clone() }
        );
        let saved = db.recipient_pin_get(&id).unwrap().unwrap();
        assert!(saved.retired_fingerprints.contains(&retired));
        assert!(is_retired_key(&saved, &key_fingerprint(Some(&alice.public_key)).unwrap()));
    }
}
