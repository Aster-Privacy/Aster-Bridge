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
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::alias::encrypt_alias_note;
use crate::error::Result;

const HMAC_INFO: &[u8] = b"blocked-senders-hmac-v1";

fn signed(storage_key: &[u8; 32], text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(storage_key);
    hasher.update(HMAC_INFO);
    let key = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key[..]).expect("hmac key any length");
    mac.update(text.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

pub fn address_token(storage_key: &[u8; 32], address: &str) -> String {
    signed(storage_key, address)
}

pub fn domain_token(storage_key: &[u8; 32], domain: &str) -> String {
    signed(storage_key, &format!("domain:{domain}"))
}

pub fn address_hash(address: &str) -> String {
    Sha256::digest(address.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sealed_block(storage_key: &[u8; 32], address: &str, blocked_at: &str) -> Result<Value> {
    let details = json!({
        "email": address,
        "blocked_at": blocked_at,
        "is_domain": false,
        "_encrypted_at": blocked_at,
    });
    let (sealed, nonce) = encrypt_alias_note(storage_key, &details.to_string())?;
    let integrity_hash = signed(storage_key, &format!("{sealed}:{nonce}:blocked-senders-v1"));
    Ok(json!({
        "sender_token": address_token(storage_key, address),
        "sender_hash": address_hash(address),
        "encrypted_sender_data": sealed,
        "sender_data_nonce": nonce,
        "integrity_hash": integrity_hash,
        "is_domain": false,
        "action": "spam",
    }))
}
