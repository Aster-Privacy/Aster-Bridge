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
use std::collections::HashSet;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::api_client::AttachmentResponse;
use crate::crypto::envelope::{decrypt_pbkdf2_envelope, encrypt_pbkdf2_envelope};
use crate::crypto::external_pgp_key::ExternalPgpKey;
use crate::error::{BridgeError, Result};

const SESSION_KEY_LEN: usize = 32;
const DATA_NONCE_LEN: usize = 12;
pub const DEFAULT_ATTACHMENT_CONTENT_TYPE: &str = "application/octet-stream";
pub const ATTACHMENT_MANIFEST_FIELD: &str = "attachment_manifest";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AttachmentKeyEntry {
    pub key: Option<String>,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub content_id: Option<String>,
    pub size: Option<i64>,
    pub sha256: Option<String>,
    pub is_inline: Option<bool>,
    pub from_manifest: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DecryptedAttachment {
    pub seq: i64,
    pub filename: String,
    pub content_type: String,
    pub content_id: Option<String>,
    pub is_inline: bool,
    pub data: Vec<u8>,
}

#[derive(Debug, Default)]
struct RowMeta {
    filename: Option<String>,
    content_type: Option<String>,
    session_key: Option<String>,
    content_id: Option<String>,
    is_inline: Option<bool>,
}

pub fn attachment_data_aad(seq: i64) -> Vec<u8> {
    format!("aster-attachment-v2|att={}|part=data", seq).into_bytes()
}

pub fn normalize_content_type(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        Some(s) if s.contains('/') => s.to_ascii_lowercase(),
        _ => DEFAULT_ATTACHMENT_CONTENT_TYPE.to_string(),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{:02x}", byte))
        .collect()
}

fn manifest_entry(seq: usize, sealed: &serde_json::Value) -> Option<serde_json::Value> {
    let field = |name: &str| sealed.get(name).and_then(|v| v.as_str());
    let meta_bytes = Zeroizing::new(STANDARD.decode(field("recipient_encrypted_meta")?).ok()?);
    let meta: serde_json::Value = serde_json::from_slice(&meta_bytes).ok()?;
    let key = meta.get("session_key").and_then(|v| v.as_str())?;
    let encrypted_data = STANDARD.decode(field("encrypted_data")?).ok()?;
    let data_nonce = STANDARD.decode(field("data_nonce")?).ok()?;
    if data_nonce.len() != DATA_NONCE_LEN {
        return None;
    }
    let slot = i64::try_from(seq).ok()?;
    let plain = Zeroizing::new(decrypt_data(slot, &encrypted_data, &data_nonce, key).ok()?);
    let mut entry = serde_json::Map::new();
    entry.insert("seq".to_string(), serde_json::json!(seq));
    entry.insert("key".to_string(), serde_json::json!(key));
    entry.insert("size".to_string(), serde_json::json!(plain.len()));
    entry.insert("sha256".to_string(), serde_json::json!(sha256_hex(&plain)));
    entry.insert(
        "filename".to_string(),
        serde_json::json!(meta.get("filename").and_then(|v| v.as_str()).unwrap_or("")),
    );
    entry.insert(
        "content_type".to_string(),
        serde_json::json!(normalize_content_type(
            meta.get("content_type").and_then(|v| v.as_str())
        )),
    );
    if let Some(content_id) = meta
        .get("content_id")
        .and_then(|v| v.as_str())
        .filter(|c| !c.trim().is_empty())
    {
        entry.insert("content_id".to_string(), serde_json::json!(content_id));
    }
    entry.insert(
        "is_inline".to_string(),
        serde_json::json!(meta.get("is_inline").and_then(|v| v.as_bool()).unwrap_or(false)),
    );
    Some(serde_json::Value::Object(entry))
}

pub fn send_attachment_manifest(payload: &serde_json::Value) -> Option<Vec<serde_json::Value>> {
    let Some(list) = payload.get("attachments").and_then(|v| v.as_array()) else {
        return Some(Vec::new());
    };
    let mut manifest = Vec::with_capacity(list.len());
    for (seq, sealed) in list.iter().enumerate() {
        match manifest_entry(seq, sealed) {
            Some(entry) => manifest.push(entry),
            None => {
                tracing::warn!("attachment {} could not be listed in the message envelope", seq);
                return None;
            }
        }
    }
    Some(manifest)
}

pub fn placeholder_filename(seq: i64, content_type: &str) -> String {
    let ext = match content_type {
        "application/pdf" => "pdf",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "text/plain" => "txt",
        "text/html" => "html",
        "application/zip" => "zip",
        _ => "bin",
    };
    format!("attachment-{}.{}", seq + 1, ext)
}

fn is_sealed_meta_nonce(nonce: &[u8]) -> bool {
    nonce.len() == DATA_NONCE_LEN && nonce.iter().any(|b| *b != 0)
}

fn is_unkeyed_nonce(nonce: &[u8]) -> bool {
    nonce.len() == DATA_NONCE_LEN && nonce.iter().all(|b| *b == 0)
}

fn open_imported_meta(
    encrypted_meta: &[u8],
    meta_nonce: &[u8],
    row_key_allowed: bool,
) -> Option<RowMeta> {
    if !is_unkeyed_nonce(meta_nonce) {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_slice(encrypted_meta).ok()?;
    let session_key = match parsed.get("session_key").and_then(|x| x.as_str())? {
        "" => None,
        _ if row_key_allowed => Some(json_string(&parsed, "session_key")?),
        _ => return None,
    };
    parsed.get("filename").and_then(|x| x.as_str())?;
    parsed.get("content_type").and_then(|x| x.as_str())?;
    Some(RowMeta {
        filename: json_string(&parsed, "filename"),
        content_type: json_string(&parsed, "content_type"),
        session_key,
        content_id: json_string(&parsed, "content_id"),
        is_inline: parsed.get("is_inline").and_then(|x| x.as_bool()),
    })
}

fn json_string(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn row_meta_from_json(v: &serde_json::Value) -> Option<RowMeta> {
    if !v.is_object() {
        return None;
    }
    let filename = json_string(v, "filename");
    let session_key = json_string(v, "session_key");
    if filename.is_none() {
        decode_session_key(session_key.as_deref()?).ok()?;
    }
    Some(RowMeta {
        filename,
        content_type: json_string(v, "content_type"),
        session_key,
        content_id: json_string(v, "content_id"),
        is_inline: v.get("is_inline").and_then(|x| x.as_bool()),
    })
}

fn decode_session_key(b64: &str) -> Result<Zeroizing<[u8; SESSION_KEY_LEN]>> {
    let raw = Zeroizing::new(
        STANDARD
            .decode(b64.trim())
            .map_err(|e| BridgeError::Crypto(format!("attachment key decode: {}", e)))?,
    );
    if raw.len() != SESSION_KEY_LEN {
        return Err(BridgeError::Crypto(
            "attachment key has the wrong length".to_string(),
        ));
    }
    let mut key = Zeroizing::new([0u8; SESSION_KEY_LEN]);
    key.copy_from_slice(&raw);
    Ok(key)
}

fn open_sealed_meta(encrypted_meta: &[u8], meta_nonce: &[u8], key_b64: &str) -> Option<RowMeta> {
    let key = decode_session_key(key_b64).ok()?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice()).ok()?;
    let plain = cipher
        .decrypt(Nonce::from_slice(meta_nonce), encrypted_meta)
        .ok()?;
    let parsed: serde_json::Value = serde_json::from_slice(&plain).ok()?;
    let mut meta = row_meta_from_json(&parsed)?;
    meta.session_key = Some(key_b64.to_string());
    Some(meta)
}

fn open_vault_key_meta(
    encrypted_meta: &[u8],
    meta_nonce: &[u8],
    storage_keys: &[Zeroizing<[u8; 32]>],
) -> Option<RowMeta> {
    if meta_nonce.len() != DATA_NONCE_LEN {
        return None;
    }
    let nonce = Nonce::from_slice(meta_nonce);
    for key in storage_keys {
        let Ok(cipher) = Aes256Gcm::new_from_slice(key.as_slice()) else {
            continue;
        };
        let Ok(plain) = cipher.decrypt(nonce, encrypted_meta) else {
            continue;
        };
        let plain = Zeroizing::new(plain);
        if let Some(meta) = serde_json::from_slice::<serde_json::Value>(&plain)
            .ok()
            .and_then(|parsed| row_meta_from_json(&parsed))
        {
            return Some(meta);
        }
    }
    None
}

fn open_client_authored_meta(
    encrypted_meta_b64: &str,
    encrypted_meta: &[u8],
    meta_nonce: &[u8],
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    storage_keys: &[Zeroizing<[u8; 32]>],
    external_key: Option<&ExternalPgpKey>,
) -> Option<RowMeta> {
    if let Ok(text) = std::str::from_utf8(encrypted_meta) {
        if text.starts_with("-----BEGIN PGP MESSAGE-----") {
            let decrypted = crate::crypto::envelope::decrypt_own_or_external_pgp(
                text,
                identity_key,
                previous_keys,
                passphrase,
                external_key,
            )
            .ok()?;
            let parsed: serde_json::Value = serde_json::from_slice(&decrypted).ok()?;
            return row_meta_from_json(&parsed);
        }
    }
    if let Ok(plain) =
        crate::crypto::envelope::decrypt_storage_key_envelope(encrypted_meta_b64, storage_keys)
    {
        let plain = Zeroizing::new(plain);
        if let Some(meta) = serde_json::from_str::<serde_json::Value>(&plain)
            .ok()
            .and_then(|parsed| row_meta_from_json(&parsed))
        {
            return Some(meta);
        }
    }
    if let Ok(plain) = decrypt_pbkdf2_envelope(encrypted_meta_b64, passphrase) {
        let plain = Zeroizing::new(plain);
        if let Some(meta) = serde_json::from_str::<serde_json::Value>(&plain)
            .ok()
            .and_then(|parsed| row_meta_from_json(&parsed))
        {
            return Some(meta);
        }
    }
    open_vault_key_meta(encrypted_meta, meta_nonce, storage_keys)
}

fn decrypt_data(
    seq: i64,
    encrypted_data: &[u8],
    data_nonce: &[u8],
    key_b64: &str,
) -> Result<Vec<u8>> {
    decrypt_data_at_slot(seq, encrypted_data, data_nonce, key_b64, true)
}

fn decrypt_data_at_slot(
    seq: i64,
    encrypted_data: &[u8],
    data_nonce: &[u8],
    key_b64: &str,
    unbound_allowed: bool,
) -> Result<Vec<u8>> {
    if data_nonce.len() != DATA_NONCE_LEN {
        return Err(BridgeError::Crypto(
            "attachment data nonce has the wrong length".to_string(),
        ));
    }
    let key = decode_session_key(key_b64)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|e| BridgeError::Crypto(format!("attachment cipher init: {}", e)))?;
    let nonce = Nonce::from_slice(data_nonce);
    let aad = attachment_data_aad(seq);
    if let Ok(plain) = cipher.decrypt(
        nonce,
        Payload {
            msg: encrypted_data,
            aad: &aad,
        },
    ) {
        return Ok(plain);
    }
    if !unbound_allowed {
        return Err(BridgeError::Crypto("attachment data decrypt failed".to_string()));
    }
    cipher
        .decrypt(nonce, encrypted_data)
        .map_err(|_| BridgeError::Crypto("attachment data decrypt failed".to_string()))
}

pub fn decrypt_attachment(
    row: &AttachmentResponse,
    entry: Option<&AttachmentKeyEntry>,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
) -> Result<DecryptedAttachment> {
    decrypt_attachment_with_external_key(row, entry, passphrase, identity_key, previous_keys, None, true)
}

pub fn decrypt_attachment_with_external_key(
    row: &AttachmentResponse,
    entry: Option<&AttachmentKeyEntry>,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    external_key: Option<&ExternalPgpKey>,
    raw_rows_allowed: bool,
) -> Result<DecryptedAttachment> {
    let storage_keys = crate::crypto::envelope::mail_storage_envelope_keys();
    decrypt_attachment_with_storage_keys(
        row,
        entry,
        passphrase,
        identity_key,
        previous_keys,
        &storage_keys,
        external_key,
        raw_rows_allowed,
    )
}

#[allow(clippy::too_many_arguments)]
fn decrypt_attachment_with_storage_keys(
    row: &AttachmentResponse,
    entry: Option<&AttachmentKeyEntry>,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    storage_keys: &[Zeroizing<[u8; 32]>],
    external_key: Option<&ExternalPgpKey>,
    raw_rows_allowed: bool,
) -> Result<DecryptedAttachment> {
    let seq = row.seq_num as i64;
    let encrypted_meta = STANDARD
        .decode(row.encrypted_meta.trim())
        .map_err(|e| BridgeError::Crypto(format!("attachment meta decode: {}", e)))?;
    let meta_nonce = if row.meta_nonce.trim().is_empty() {
        Vec::new()
    } else {
        STANDARD
            .decode(row.meta_nonce.trim())
            .map_err(|e| BridgeError::Crypto(format!("attachment meta nonce decode: {}", e)))?
    };
    let entry_key = entry
        .and_then(|e| e.key.as_deref())
        .map(str::trim)
        .filter(|k| !k.is_empty());

    let mut row_meta: Option<RowMeta> = None;
    if is_sealed_meta_nonce(&meta_nonce) {
        if let Some(key) = entry_key {
            row_meta = open_sealed_meta(&encrypted_meta, &meta_nonce, key);
        }
    }
    if row_meta.is_none() && !encrypted_meta.is_empty() {
        row_meta = open_client_authored_meta(
            row.encrypted_meta.trim(),
            &encrypted_meta,
            &meta_nonce,
            passphrase,
            identity_key,
            previous_keys,
            storage_keys,
            external_key,
        );
    }
    let from_manifest = entry.is_some_and(|e| e.from_manifest);
    let raw_allowed = raw_rows_allowed && !from_manifest;
    let imported_meta = if row_meta.is_none() && raw_allowed {
        open_imported_meta(&encrypted_meta, &meta_nonce, entry_key.is_none())
    } else {
        None
    };
    let imported_row = imported_meta.is_some();
    let row_meta = row_meta.or(imported_meta).unwrap_or_default();

    let session_key = match entry_key {
        Some(key) => Some(key.to_string()),
        None => row_meta.session_key.clone(),
    };

    let content_type = normalize_content_type(
        entry
            .and_then(|e| e.content_type.as_deref())
            .filter(|s| s.contains('/'))
            .or(row_meta.content_type.as_deref().filter(|_| !from_manifest)),
    );
    let filename = entry
        .and_then(|e| e.filename.clone())
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty())
        .or_else(|| row_meta.filename.clone().filter(|_| !from_manifest))
        .unwrap_or_else(|| placeholder_filename(seq, &content_type));
    let content_id = entry
        .and_then(|e| e.content_id.clone())
        .filter(|c| !c.trim().is_empty())
        .or_else(|| row_meta.content_id.clone().filter(|_| !from_manifest));
    let is_inline = match entry.and_then(|e| e.is_inline) {
        Some(listed) => listed,
        None if from_manifest => false,
        None => row_meta.is_inline.unwrap_or(false),
    };

    let encrypted_data = STANDARD
        .decode(row.encrypted_data.trim())
        .map_err(|e| BridgeError::Crypto(format!("attachment data decode: {}", e)))?;
    let data_nonce = STANDARD
        .decode(row.data_nonce.trim())
        .map_err(|e| BridgeError::Crypto(format!("attachment data nonce decode: {}", e)))?;

    let unbound_allowed = (!from_manifest && (entry_key.is_some() || row_meta.session_key.is_some()))
        || entry
            .and_then(|e| e.sha256.as_deref())
            .is_some_and(|h| !h.trim().is_empty());
    let stored_unkeyed = raw_allowed && is_unkeyed_nonce(&data_nonce);
    let data = match session_key {
        Some(key) => {
            match decrypt_data_at_slot(seq, &encrypted_data, &data_nonce, &key, unbound_allowed) {
                Ok(plain) => plain,
                Err(_) if stored_unkeyed && entry_key.is_some() => encrypted_data,
                Err(e) => return Err(e),
            }
        }
        None if stored_unkeyed && imported_row => encrypted_data,
        None => {
            return Err(BridgeError::Crypto(
                "attachment key unavailable".to_string(),
            ))
        }
    };
    if data.is_empty() {
        return Err(BridgeError::Crypto(
            "attachment payload is empty".to_string(),
        ));
    }
    if let Some(expected) = entry.and_then(|e| e.size) {
        if expected != data.len() as i64 {
            return Err(BridgeError::Crypto(
                "attachment size does not match the envelope".to_string(),
            ));
        }
    }
    if let Some(expected) = entry.and_then(|e| e.sha256.as_deref()) {
        if !expected.trim().eq_ignore_ascii_case(&sha256_hex(&data)) {
            return Err(BridgeError::Crypto(
                "attachment content does not match the envelope".to_string(),
            ));
        }
    }

    Ok(DecryptedAttachment {
        seq,
        filename,
        content_type,
        content_id,
        is_inline,
        data,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct OutgoingAttachment {
    pub name: String,
    pub mime_type: String,
    pub content_id: Option<String>,
    pub is_inline: bool,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SealedAttachment {
    pub encrypted_data: Vec<u8>,
    pub data_nonce: [u8; DATA_NONCE_LEN],
    pub sender_meta: String,
    pub sender_meta_nonce: [u8; DATA_NONCE_LEN],
    pub plain_meta: Zeroizing<String>,
}

fn invitation_method(kind: &mail_parser::ContentType<'_>) -> String {
    let is_calendar = kind.ctype().eq_ignore_ascii_case("text")
        && kind.subtype().is_some_and(|sub| sub.eq_ignore_ascii_case("calendar"));
    let method = kind.attribute("method").unwrap_or_default().to_ascii_uppercase();
    match is_calendar && matches!(method.as_str(), "REQUEST" | "CANCEL" | "REPLY") {
        true => format!("; method={method}"),
        false => String::new(),
    }
}

fn pictures_in_the_text(parsed: &mail_parser::Message<'_>) -> HashSet<String> {
    let ends = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | '&' | '?' | '#');
    let mut shown = HashSet::new();
    for part in &parsed.parts {
        if let mail_parser::PartType::Html(html) = &part.body {
            let html = html.to_ascii_lowercase();
            let links = html.split("cid:").skip(1);
            shown.extend(links.map(|link| link.split(ends).next().unwrap_or_default().replace("%40", "@")));
        }
    }
    shown
}

pub fn mime_attachments(parsed: &mail_parser::Message<'_>, max_bytes: usize) -> Vec<OutgoingAttachment> {
    use mail_parser::MimeHeaders;

    let pictures = pictures_in_the_text(parsed);
    let mut out = Vec::new();
    for part in parsed.attachments() {
        let data = part.contents();
        if data.is_empty() || data.len() > max_bytes {
            continue;
        }
        let name = part
            .attachment_name()
            .map(|s| s.chars().filter(|c| !c.is_control()).collect::<String>())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("attachment-{}", out.len() + 1));
        let mime_type = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}{}", ct.ctype(), sub, invitation_method(ct)),
                None => ct.ctype().to_string(),
            })
            .unwrap_or_else(|| DEFAULT_ATTACHMENT_CONTENT_TYPE.to_string());
        let content_id = part
            .content_id()
            .map(|s| s.trim_matches(&['<', '>'][..]).to_string())
            .filter(|s| !s.is_empty());
        let is_marked_as_file = part
            .content_disposition()
            .is_some_and(|disposition| !disposition.ctype().eq_ignore_ascii_case("inline"));
        let is_picture = mime_type.to_ascii_lowercase().starts_with("image/");
        let is_inline = content_id.as_ref().is_some_and(|id| {
            !is_marked_as_file || is_picture && pictures.contains(&id.to_ascii_lowercase())
        });
        out.push(OutgoingAttachment {
            is_inline,
            name,
            mime_type,
            content_id,
            data: data.to_vec(),
        });
    }
    out
}

pub fn seal_attachment(
    attachment: &OutgoingAttachment,
    passphrase: &[u8],
    slot: usize,
) -> Result<SealedAttachment> {
    seal_attachment_with_own_key(attachment, passphrase, None, slot)
}

pub fn seal_attachment_with_own_key(
    attachment: &OutgoingAttachment,
    passphrase: &[u8],
    own_key: Option<&str>,
    slot: usize,
) -> Result<SealedAttachment> {
    let v2_key = crate::crypto::envelope_v2::envelope_v2_write_key();
    seal_attachment_in_form(attachment, passphrase, own_key, v2_key.as_deref(), slot)
}

fn v2_meta_nonce() -> [u8; DATA_NONCE_LEN] {
    let mut nonce = [0u8; DATA_NONCE_LEN];
    nonce[0] = 2;
    nonce
}

fn seal_attachment_in_form(
    attachment: &OutgoingAttachment,
    passphrase: &[u8],
    own_key: Option<&str>,
    v2_key: Option<&[u8; 32]>,
    slot: usize,
) -> Result<SealedAttachment> {
    use rand_core::{OsRng, RngCore};

    let mut session_key = Zeroizing::new([0u8; SESSION_KEY_LEN]);
    OsRng.fill_bytes(&mut *session_key);
    let cipher = Aes256Gcm::new_from_slice(&*session_key)
        .map_err(|e| BridgeError::Crypto(format!("attachment cipher init: {}", e)))?;
    let mut data_nonce = [0u8; DATA_NONCE_LEN];
    OsRng.fill_bytes(&mut data_nonce);
    let seq = i64::try_from(slot)
        .map_err(|_| BridgeError::Crypto("attachment slot out of range".to_string()))?;
    let aad = attachment_data_aad(seq);
    let encrypted_data = cipher
        .encrypt(
            Nonce::from_slice(&data_nonce),
            Payload {
                msg: attachment.data.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|_| {
            BridgeError::Crypto(format!("attachment encrypt failed for {}", attachment.name))
        })?;
    let plain_meta = Zeroizing::new(
        serde_json::json!({
            "filename": attachment.name,
            "content_type": attachment.mime_type,
            "session_key": STANDARD.encode(*session_key),
            "content_id": attachment.content_id,
            "is_inline": attachment.is_inline,
        })
        .to_string(),
    );
    let own_sealed = own_key.and_then(|key| {
        crate::crypto::sent_copy::seal_sent_envelope(&plain_meta, key, passphrase)
    });
    let mut sender_meta_nonce = [0u8; DATA_NONCE_LEN];
    let sender_meta = match own_sealed {
        Some(sealed) => sealed,
        None => {
            if own_key.is_some() {
                tracing::warn!("attachment meta seal to the identity key failed, using the passphrase envelope");
            }
            match v2_key {
                Some(key) => {
                    sender_meta_nonce = v2_meta_nonce();
                    crate::crypto::envelope::encrypt_storage_key_envelope(&plain_meta, key)?
                }
                None => {
                    if super::mail_legacy_retirement::is_mail_legacy_retired() {
                        return Err(BridgeError::Crypto("attachment metadata requires an account key".to_string()));
                    }
                    OsRng.fill_bytes(&mut sender_meta_nonce);
                    encrypt_pbkdf2_envelope(&plain_meta, passphrase)?
                }
            }
        }
    };
    Ok(SealedAttachment {
        encrypted_data,
        data_nonce,
        sender_meta,
        sender_meta_nonce,
        plain_meta,
    })
}

pub fn send_attachment_value(sealed: &SealedAttachment) -> serde_json::Value {
    serde_json::json!({
        "encrypted_data": STANDARD.encode(&sealed.encrypted_data),
        "data_nonce": STANDARD.encode(sealed.data_nonce),
        "sender_encrypted_meta": sealed.sender_meta,
        "sender_meta_nonce": STANDARD.encode(sealed.sender_meta_nonce),
        "recipient_encrypted_meta": STANDARD.encode(sealed.plain_meta.as_bytes()),
    })
}

pub fn seal_send_attachments(
    attachments: &[OutgoingAttachment],
    passphrase: &[u8],
) -> Result<Vec<serde_json::Value>> {
    seal_send_attachments_with_own_key(attachments, passphrase, None)
}

pub fn seal_send_attachments_with_own_key(
    attachments: &[OutgoingAttachment],
    passphrase: &[u8],
    own_key: Option<&str>,
) -> Result<Vec<serde_json::Value>> {
    attachments
        .iter()
        .enumerate()
        .map(|(slot, a)| {
            seal_attachment_with_own_key(a, passphrase, own_key, slot).map(|s| send_attachment_value(&s))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rand_core::{OsRng, RngCore};

    fn sealed_session_key(sealed: &SealedAttachment) -> String {
        let meta: serde_json::Value = serde_json::from_str(&sealed.plain_meta).unwrap();
        meta["session_key"].as_str().unwrap().to_string()
    }

    #[test]
    fn a_slot_write_is_bound_without_a_server_switch() {
        let att = outgoing("a.txt", "text/plain", None, b"file body");
        let sealed = seal_attachment_with_own_key(&att, b"vault-pass", None, 3).unwrap();
        let key_b64 = sealed_session_key(&sealed);
        let key = decode_session_key(&key_b64).unwrap();
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).unwrap();
        assert!(cipher
            .decrypt(Nonce::from_slice(&sealed.data_nonce), sealed.encrypted_data.as_ref())
            .is_err());
        assert_eq!(
            decrypt_data(3, &sealed.encrypted_data, &sealed.data_nonce, &key_b64).ok(),
            Some(b"file body".to_vec())
        );
    }

    #[test]
    fn a_single_seal_is_bound_to_the_slot_it_is_given() {
        let att = outgoing("a.txt", "text/plain", None, b"file body");
        let sealed = seal_attachment(&att, b"vault-pass", 4).unwrap();
        let key_b64 = sealed_session_key(&sealed);
        assert_eq!(
            decrypt_data(4, &sealed.encrypted_data, &sealed.data_nonce, &key_b64).ok(),
            Some(b"file body".to_vec())
        );
        assert!(decrypt_data(0, &sealed.encrypted_data, &sealed.data_nonce, &key_b64).is_err());
    }

    #[test]
    fn a_bound_attachment_opens_only_at_its_own_slot() {
        let att = outgoing("a.txt", "text/plain", None, b"file body");
        let sealed = seal_attachment_in_form(&att, b"vault-pass", None, None, 2).unwrap();
        let key_b64 = sealed_session_key(&sealed);
        let key = decode_session_key(&key_b64).unwrap();
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).unwrap();
        assert!(cipher
            .decrypt(Nonce::from_slice(&sealed.data_nonce), sealed.encrypted_data.as_ref())
            .is_err());
        assert_eq!(
            decrypt_data(2, &sealed.encrypted_data, &sealed.data_nonce, &key_b64).unwrap(),
            b"file body"
        );
        assert!(decrypt_data(1, &sealed.encrypted_data, &sealed.data_nonce, &key_b64).is_err());
    }

    #[test]
    fn the_send_manifest_lists_bound_attachments() {
        let first = outgoing("a.txt", "text/plain", None, b"first");
        let second = outgoing("b.txt", "text/plain", None, b"second body");
        let list = vec![
            send_attachment_value(&seal_attachment_in_form(&first, b"p", None, None, 0).unwrap()),
            send_attachment_value(&seal_attachment_in_form(&second, b"p", None, None, 1).unwrap()),
        ];
        let manifest = send_attachment_manifest(&serde_json::json!({ "attachments": list })).unwrap();
        assert_eq!(manifest.len(), 2);
        assert_eq!(manifest[1]["size"], 11);
        assert_eq!(manifest[1]["sha256"], sha256_hex(b"second body"));
    }

    fn outgoing(name: &str, mime: &str, content_id: Option<&str>, data: &[u8]) -> OutgoingAttachment {
        OutgoingAttachment {
            name: name.to_string(),
            mime_type: mime.to_string(),
            content_id: content_id.map(|s| s.to_string()),
            is_inline: content_id.is_some(),
            data: data.to_vec(),
        }
    }

    fn server_decrypt(value: &serde_json::Value) -> (Vec<u8>, serde_json::Value) {
        let meta_bytes = STANDARD
            .decode(value["recipient_encrypted_meta"].as_str().unwrap())
            .unwrap();
        let meta: serde_json::Value = serde_json::from_slice(&meta_bytes).unwrap();
        let key = STANDARD.decode(meta["session_key"].as_str().unwrap()).unwrap();
        assert_eq!(key.len(), 32);
        let nonce = STANDARD.decode(value["data_nonce"].as_str().unwrap()).unwrap();
        assert_eq!(nonce.len(), 12);
        let ct = STANDARD.decode(value["encrypted_data"].as_str().unwrap()).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let aad = attachment_data_aad(0);
        let plain = cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: ct.as_ref(), aad: &aad })
            .unwrap();
        (plain, meta)
    }

    #[test]
    fn sealed_send_attachment_is_readable_by_the_server_delivery_path() {
        let att = outgoing("report.pdf", "application/pdf", None, b"hello pdf");
        let value = send_attachment_value(&seal_attachment(&att, b"pass", 0).unwrap());
        let (plain, meta) = server_decrypt(&value);
        assert_eq!(plain, b"hello pdf");
        assert_eq!(meta["filename"], "report.pdf");
        assert_eq!(meta["content_type"], "application/pdf");
        assert_eq!(meta["is_inline"], false);
        assert!(meta["content_id"].is_null());
        let meta_nonce = STANDARD
            .decode(value["sender_meta_nonce"].as_str().unwrap())
            .unwrap();
        assert_eq!(meta_nonce.len(), 12);
    }

    #[test]
    fn sealed_send_attachment_sender_copy_opens_with_the_passphrase() {
        let att = outgoing("logo.png", "image/png", Some("logo@aster"), b"\x89PNG");
        let sealed = seal_attachment(&att, b"vault-pass", 0).unwrap();
        let (plain, meta) = server_decrypt(&send_attachment_value(&sealed));
        assert_eq!(plain, b"\x89PNG");
        assert_eq!(meta["content_id"], "logo@aster");
        assert_eq!(meta["is_inline"], true);
        let sender_row = AttachmentResponse {
            encrypted_meta: sealed.sender_meta.clone(),
            ..row(
                0,
                &sealed.encrypted_data,
                &sealed.data_nonce,
                b"",
                &sealed.sender_meta_nonce,
            )
        };
        let opened = decrypt_attachment(&sender_row, None, b"vault-pass", None, &[]).unwrap();
        assert_eq!(opened.data, b"\x89PNG");
        assert_eq!(opened.filename, "logo.png");
        assert_eq!(opened.content_id.as_deref(), Some("logo@aster"));
        assert!(opened.is_inline);
    }

    #[test]
    fn a_received_copy_opens_with_its_row_key_only_when_allowed() {
        let att = outgoing("notes.txt", "text/plain", None, b"plain notes");
        let sealed = seal_attachment(&att, b"vault-pass", 0).unwrap();
        let received_row = row(
            0,
            &sealed.encrypted_data,
            &sealed.data_nonce,
            sealed.plain_meta.as_bytes(),
            &[0u8; 12],
        );
        let open = |allowed| {
            decrypt_attachment_with_external_key(&received_row, None, b"other-pass", None, &[], None, allowed)
        };
        assert!(open(false).is_err());
        let out = open(true).unwrap();
        assert_eq!(out.filename, "notes.txt");
        assert_eq!(out.data, b"plain notes");
    }

    #[test]
    fn every_seal_uses_a_fresh_key_and_nonce() {
        let att = outgoing("a.bin", "application/octet-stream", None, b"same bytes");
        let one = seal_attachment(&att, b"p", 0).unwrap();
        let two = seal_attachment(&att, b"p", 0).unwrap();
        assert_ne!(one.encrypted_data, two.encrypted_data);
        assert_ne!(one.data_nonce, two.data_nonce);
        assert_ne!(one.sender_meta_nonce, two.sender_meta_nonce);
    }

    #[test]
    fn mime_attachments_extracts_regular_and_inline_parts() {
        let raw = concat!(
            "From: a@b.c\r\n",
            "To: d@e.f\r\n",
            "Subject: mixed\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"OUTER\"\r\n",
            "\r\n",
            "--OUTER\r\n",
            "Content-Type: multipart/related; boundary=\"INNER\"\r\n",
            "\r\n",
            "--INNER\r\n",
            "Content-Type: text/html\r\n",
            "\r\n",
            "<p><img src=\"cid:pic@aster\"></p>\r\n",
            "--INNER\r\n",
            "Content-Type: image/png; name=\"pic.png\"\r\n",
            "Content-ID: <pic@aster>\r\n",
            "Content-Disposition: inline; filename=\"pic.png\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "iVBORw0=\r\n",
            "--INNER--\r\n",
            "--OUTER\r\n",
            "Content-Type: application/pdf; name=\"report.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"report.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "aGVsbG8gcGRm\r\n",
            "--OUTER--\r\n"
        )
        .as_bytes();
        let parsed = mail_parser::MessageParser::default().parse(raw).unwrap();
        let list = mime_attachments(&parsed, 1024 * 1024);
        assert_eq!(list.len(), 2);
        let pic = list.iter().find(|a| a.name == "pic.png").unwrap();
        assert_eq!(pic.mime_type, "image/png");
        assert_eq!(pic.content_id.as_deref(), Some("pic@aster"));
        assert!(pic.is_inline);
        assert_eq!(pic.data, b"\x89PNG\r");
        let pdf = list.iter().find(|a| a.name == "report.pdf").unwrap();
        assert_eq!(pdf.mime_type, "application/pdf");
        assert!(!pdf.is_inline);
        assert_eq!(pdf.data, b"hello pdf");
    }

    #[test]
    fn a_named_file_with_a_content_id_is_not_part_of_the_text() {
        let is_inline = |headers: &str| {
            let raw = format!(
                "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
                 --B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
                 --B\r\nContent-Type: application/pdf\r\nContent-ID: <f@aster>\r\n{headers}\r\n%PDF\r\n--B--\r\n"
            );
            let parsed = mail_parser::MessageParser::default()
                .parse(raw.as_bytes())
                .unwrap();
            mime_attachments(&parsed, 1024)[0].is_inline
        };
        assert!(!is_inline(
            "Content-Disposition: attachment; filename=\"report.pdf\"\r\n"
        ));
        assert!(!is_inline("Content-Disposition: attachment\r\n"));
        assert!(is_inline(
            "Content-Disposition: inline; filename=\"report.pdf\"\r\n"
        ));
        assert!(is_inline(""));
    }

    #[test]
    fn a_picture_the_text_shows_is_part_of_it_however_it_is_marked() {
        let raw = concat!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"B\"\r\n\r\n",
            "--B\r\nContent-Type: text/html\r\n\r\n<p><img src=\"cid:pic@aster\"></p>\r\n",
            "--B\r\nContent-Type: image/png; name=\"pic.png\"\r\nContent-ID: <pic@aster>\r\n",
            "Content-Disposition: attachment; filename=\"pic.png\"\r\n\r\nPNG\r\n",
            "--B\r\nContent-Type: image/png; name=\"photo.png\"\r\nContent-ID: <photo@aster>\r\n",
            "Content-Disposition: attachment; filename=\"photo.png\"\r\n\r\nPNG\r\n--B--\r\n"
        );
        let parsed = mail_parser::MessageParser::default()
            .parse(raw.as_bytes())
            .unwrap();
        let list = mime_attachments(&parsed, 1024);
        let marks: Vec<_> = list
            .iter()
            .map(|file| (file.name.as_str(), file.is_inline))
            .collect();
        assert_eq!(marks, [("pic.png", true), ("photo.png", false)]);
    }

    #[test]
    fn mime_attachments_keeps_the_method_of_an_invitation() {
        let kind = |content_type: &str| {
            let raw = format!(
                "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
                 --B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
                 --B\r\nContent-Type: {content_type}\r\n\
                 Content-Disposition: attachment; filename=\"invite.ics\"\r\n\r\nBEGIN:VCALENDAR\r\n--B--\r\n"
            );
            let parsed = mail_parser::MessageParser::default().parse(raw.as_bytes()).unwrap();
            mime_attachments(&parsed, 1024)[0].mime_type.clone()
        };
        assert_eq!(kind("text/calendar; method=REPLY; charset=utf-8"), "text/calendar; method=REPLY");
        assert_eq!(kind("text/calendar; method=\"request\""), "text/calendar; method=REQUEST");
        assert_eq!(kind("text/calendar; method=OTHER"), "text/calendar");
        assert_eq!(kind("text/plain; method=REPLY"), "text/plain");
    }

    #[test]
    fn mime_attachments_skips_oversized_parts() {
        let raw = concat!(
            "From: a@b.c\r\n",
            "Subject: big\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"B\"\r\n",
            "\r\n",
            "--B\r\n",
            "Content-Type: text/plain\r\n",
            "\r\n",
            "body\r\n",
            "--B\r\n",
            "Content-Type: application/octet-stream; name=\"big.bin\"\r\n",
            "Content-Disposition: attachment; filename=\"big.bin\"\r\n",
            "\r\n",
            "0123456789\r\n",
            "--B--\r\n"
        )
        .as_bytes();
        let parsed = mail_parser::MessageParser::default().parse(raw).unwrap();
        assert!(mime_attachments(&parsed, 4).is_empty());
        assert_eq!(mime_attachments(&parsed, 64).len(), 1);
    }

    #[test]
    fn mime_attachments_strip_control_chars_from_encoded_names() {
        let raw = concat!(
            "From: a@b.c\r\n",
            "Subject: names\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"B\"\r\n",
            "\r\n",
            "--B\r\n",
            "Content-Type: text/plain\r\n",
            "\r\n",
            "body\r\n",
            "--B\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename*=UTF-8''x%0D%0Aa9%20OK%20done.txt\r\n",
            "\r\n",
            "data\r\n",
            "--B\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename*=UTF-8''%0D%0A%00\r\n",
            "\r\n",
            "data\r\n",
            "--B\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename=\"   \"\r\n",
            "\r\n",
            "data\r\n",
            "--B--\r\n"
        )
        .as_bytes();
        let parsed = mail_parser::MessageParser::default().parse(raw).unwrap();
        let list = mime_attachments(&parsed, 1024);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].name, "xa9 OK done.txt");
        assert_eq!(list[1].name, "attachment-2");
        assert_eq!(list[2].name, "attachment-3");
        assert!(list.iter().all(|a| !a.name.chars().any(char::is_control)));
    }

    fn random_key() -> [u8; 32] {
        let mut k = [0u8; 32];
        OsRng.fill_bytes(&mut k);
        k
    }

    fn random_nonce() -> [u8; 12] {
        let mut n = [0u8; 12];
        OsRng.fill_bytes(&mut n);
        n
    }

    fn seal(key: &[u8; 32], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        cipher
            .encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad })
            .unwrap()
    }

    fn row(
        seq: i16,
        data: &[u8],
        data_nonce: &[u8],
        meta: &[u8],
        meta_nonce: &[u8],
    ) -> AttachmentResponse {
        AttachmentResponse {
            id: format!("att-{}", seq),
            mail_item_id: "mail-1".to_string(),
            encrypted_data: STANDARD.encode(data),
            data_nonce: STANDARD.encode(data_nonce),
            encrypted_meta: STANDARD.encode(meta),
            meta_nonce: STANDARD.encode(meta_nonce),
            size_bytes: data.len() as i64,
            seq_num: seq,
            created_at: None,
        }
    }

    #[test]
    fn bridge_uploaded_attachment_round_trips_with_the_passphrase() {
        let key = random_key();
        let nonce = random_nonce();
        let plain = b"%PDF-1.7 hello".to_vec();
        let ct = seal(&key, &nonce, &plain, b"");
        let meta = serde_json::json!({
            "filename": "report.pdf",
            "content_type": "application/pdf",
            "session_key": STANDARD.encode(key),
            "content_id": null,
            "is_inline": false,
        })
        .to_string();
        let sealed_meta = encrypt_pbkdf2_envelope(&meta, b"pass").unwrap();
        let r = AttachmentResponse {
            encrypted_meta: sealed_meta,
            ..row(0, &ct, &nonce, b"", &random_nonce())
        };
        let out = decrypt_attachment(&r, None, b"pass", None, &[]).unwrap();
        assert_eq!(out.filename, "report.pdf");
        assert_eq!(out.content_type, "application/pdf");
        assert_eq!(out.data, plain);
        assert!(!out.is_inline);
        assert_eq!(out.content_id, None);
    }

    #[test]
    fn a_sealed_entry_without_a_hash_needs_the_slot_bound_form() {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let mut nonce = [0u8; DATA_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let plain = b"unbound file body";
        let unbound = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), plain.as_ref())
            .unwrap();
        let r = row(2, &unbound, &nonce, b"", &[0u8; 12]);
        let listed = |sha256: Option<String>, from_manifest: bool| AttachmentKeyEntry {
            key: Some(STANDARD.encode(key)),
            filename: Some("notes.txt".to_string()),
            content_type: Some("text/plain".to_string()),
            content_id: None,
            size: None,
            sha256,
            is_inline: None,
            from_manifest,
        };
        assert!(decrypt_attachment(&r, Some(&listed(None, true)), b"pass", None, &[]).is_err());
        assert!(decrypt_attachment(&r, Some(&listed(Some(" ".to_string()), true)), b"pass", None, &[]).is_err());
        let hashed = decrypt_attachment(&r, Some(&listed(Some(sha256_hex(plain)), true)), b"pass", None, &[]).unwrap();
        assert_eq!(hashed.data, plain);
        let legacy = decrypt_attachment(&r, Some(&listed(None, false)), b"pass", None, &[]).unwrap();
        assert_eq!(legacy.data, plain);
    }

    #[test]
    fn bound_interop_vector_opens_only_at_its_slot() {
        let key: Vec<u8> = (0u8..32).collect();
        let nonce: Vec<u8> = (100u8..112).collect();
        let sealed = STANDARD
            .decode("KnSrCB3JN+pKAzyAtwAEiWK0Y2n/A4EnWy1F74Tph6cRl+lEq4yU")
            .unwrap();
        let key_b64 = STANDARD.encode(&key);
        let out = decrypt_data(3, &sealed, &nonce, &key_b64).unwrap();
        assert_eq!(out, b"bound attachment vector");
        assert!(decrypt_data(4, &sealed, &nonce, &key_b64).is_err());
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert!(decrypt_data(3, &tampered, &nonce, &key_b64).is_err());
    }

    #[test]
    fn server_sealed_meta_opens_with_the_envelope_key() {
        let key = random_key();
        let nonce = random_nonce();
        let plain = b"PNG bytes".to_vec();
        let ct = seal(&key, &nonce, &plain, &attachment_data_aad(3));
        let meta_json = serde_json::json!({
            "filename": "pic.png",
            "content_type": "image/png",
            "content_id": "cid-7"
        })
        .to_string();
        let meta_nonce = random_nonce();
        let sealed_meta = seal(&key, &meta_nonce, meta_json.as_bytes(), b"");
        let r = row(3, &ct, &nonce, &sealed_meta, &meta_nonce);
        let entry = AttachmentKeyEntry {
            key: Some(STANDARD.encode(key)),
            ..Default::default()
        };
        let out = decrypt_attachment(&r, Some(&entry), b"unrelated", None, &[]).unwrap();
        assert_eq!(out.filename, "pic.png");
        assert_eq!(out.content_type, "image/png");
        assert_eq!(out.content_id.as_deref(), Some("cid-7"));
        assert_eq!(out.data, plain);
    }

    #[test]
    fn envelope_names_win_over_row_meta_and_key_falls_back_to_the_entry() {
        let key = random_key();
        let nonce = random_nonce();
        let plain = vec![1u8, 2, 3, 4];
        let ct = seal(&key, &nonce, &plain, b"");
        let r = row(0, &ct, &nonce, b"not-json-and-not-an-envelope", &[0u8; 12]);
        let entry = AttachmentKeyEntry {
            key: Some(STANDARD.encode(key)),
            filename: Some("from-envelope.bin".to_string()),
            content_type: Some("Application/Octet-Stream".to_string()),
            content_id: None,
            size: Some(4),
            ..Default::default()
        };
        let out = decrypt_attachment(&r, Some(&entry), b"pass", None, &[]).unwrap();
        assert_eq!(out.filename, "from-envelope.bin");
        assert_eq!(out.content_type, "application/octet-stream");
        assert_eq!(out.data, plain);
    }

    #[test]
    fn a_row_key_never_overrides_the_envelope_key() {
        let envelope_key = random_key();
        let server_key = random_key();
        let nonce = random_nonce();
        let forged = seal(&server_key, &nonce, b"swapped bytes", b"");
        let meta = serde_json::json!({
            "filename": "invoice.pdf",
            "content_type": "application/pdf",
            "session_key": STANDARD.encode(server_key)
        })
        .to_string();
        let entry = AttachmentKeyEntry {
            key: Some(STANDARD.encode(envelope_key)),
            ..Default::default()
        };
        let r = row(0, &forged, &nonce, meta.as_bytes(), &[0u8; 12]);
        assert!(decrypt_attachment(&r, Some(&entry), b"pass", None, &[]).is_err());

        let genuine = seal(&envelope_key, &nonce, b"real bytes", b"");
        let r = row(0, &genuine, &nonce, meta.as_bytes(), &[0u8; 12]);
        let out = decrypt_attachment(&r, Some(&entry), b"pass", None, &[]).unwrap();
        assert_eq!(out.data, b"real bytes");
    }

    #[test]
    fn an_imported_file_opens_with_its_envelope_entry() {
        let key = random_key();
        let meta_nonce = random_nonce();
        let bytes = b"raw stored bytes plus a tag";
        let meta = serde_json::json!({ "filename": "scan.pdf", "content_type": "application/pdf" }).to_string();
        let sealed_meta = seal(&key, &meta_nonce, meta.as_bytes(), b"");
        let entry = |size: usize, from_manifest: bool, sha256: Option<String>| AttachmentKeyEntry {
            key: Some(STANDARD.encode(key)),
            size: Some(size as i64),
            sha256,
            from_manifest,
            ..Default::default()
        };
        let r = row(0, bytes, &[0u8; 12], &sealed_meta, &meta_nonce);
        let open = |r: &AttachmentResponse, e: AttachmentKeyEntry| {
            decrypt_attachment(r, Some(&e), b"pass", None, &[])
        };
        let out = open(&r, entry(bytes.len(), false, None)).unwrap();
        assert_eq!(out.data, bytes);
        assert_eq!(out.filename, "scan.pdf");
        assert!(open(&r, entry(bytes.len() + 1, false, None)).is_err());
        assert!(open(&r, entry(bytes.len(), true, None)).is_err());
        assert!(open(&r, entry(bytes.len(), true, Some(sha256_hex(bytes)))).is_err());

        let keyed = row(0, bytes, &random_nonce(), &sealed_meta, &meta_nonce);
        assert!(open(&keyed, entry(bytes.len(), false, None)).is_err());
    }

    #[test]
    fn an_imported_file_waits_until_raw_rows_are_allowed() {
        let key = random_key();
        let nonce = random_nonce();
        let bytes = b"%PDF-1.7 statement";
        let entry = AttachmentKeyEntry { key: Some(STANDARD.encode(key)), ..Default::default() };
        let blank = serde_json::json!({ "filename": "statement.pdf", "content_type": "application/pdf", "session_key": "" }).to_string();
        let unkeyed = row(0, bytes, &[0u8; 12], blank.as_bytes(), &[0u8; 12]);
        let open = |r: &AttachmentResponse, e: Option<&AttachmentKeyEntry>, raw_rows_allowed: bool| {
            decrypt_attachment_with_external_key(r, e, b"pass", None, &[], None, raw_rows_allowed)
        };
        for listed in [None, Some(&entry)] {
            assert!(open(&unkeyed, listed, false).is_err());
            assert_eq!(open(&unkeyed, listed, true).unwrap().data, bytes);
        }

        let sealed = row(0, &seal(&key, &nonce, bytes, b""), &nonce, b"", &[0u8; 12]);
        assert_eq!(open(&sealed, Some(&entry), false).unwrap().data, bytes);
    }

    #[test]
    fn an_imported_file_opens_from_its_unkeyed_row() {
        let meta = |session_key: &str| {
            serde_json::json!({
                "filename": "statement.pdf",
                "content_type": "application/pdf",
                "session_key": session_key,
                "content_id": "part1",
            })
            .to_string()
        };
        let blank = meta("");
        let bytes = b"%PDF-1.7 statement";
        let r = row(0, bytes, &[0u8; 12], blank.as_bytes(), &[0u8; 12]);
        let out = decrypt_attachment(&r, None, b"pass", None, &[]).unwrap();
        assert_eq!(out.data, bytes);
        assert_eq!(out.filename, "statement.pdf");
        assert_eq!(out.content_type, "application/pdf");
        assert_eq!(out.content_id.as_deref(), Some("part1"));

        let listed = AttachmentKeyEntry { from_manifest: true, ..Default::default() };
        assert!(decrypt_attachment(&r, Some(&listed), b"pass", None, &[]).is_err());

        let with_key = meta(&STANDARD.encode(random_key()));
        for refused in [
            row(0, bytes, &random_nonce(), blank.as_bytes(), &[0u8; 12]),
            row(0, bytes, &[0u8; 12], blank.as_bytes(), &random_nonce()),
            row(0, bytes, &[0u8; 12], with_key.as_bytes(), &[0u8; 12]),
            row(0, b"", &[0u8; 12], blank.as_bytes(), &[0u8; 12]),
        ] {
            assert!(decrypt_attachment(&refused, None, b"pass", None, &[]).is_err());
        }
    }

    #[test]
    fn stored_plaintext_is_refused_when_only_the_row_meta_carries_a_key() {
        let meta = serde_json::json!({
            "filename": "report.pdf",
            "content_type": "application/pdf",
            "session_key": STANDARD.encode(random_key()),
        })
        .to_string();
        let r = AttachmentResponse {
            encrypted_meta: encrypt_pbkdf2_envelope(&meta, b"pass").unwrap(),
            ..row(0, b"%PDF-1.7 swapped", &[0u8; 12], b"", &random_nonce())
        };
        assert!(decrypt_attachment(&r, None, b"pass", None, &[]).is_err());
    }

    #[test]
    fn a_size_that_differs_from_the_envelope_is_refused() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"12345", b"");
        let r = row(0, &ct, &nonce, b"", &[0u8; 12]);
        let entry = |size| AttachmentKeyEntry {
            key: Some(STANDARD.encode(key)),
            size: Some(size),
            ..Default::default()
        };
        assert!(decrypt_attachment(&r, Some(&entry(4)), b"pass", None, &[]).is_err());
        assert!(decrypt_attachment(&r, Some(&entry(5)), b"pass", None, &[]).is_ok());
    }

    #[test]
    fn pgp_meta_opens_with_a_protected_identity_key() {
        let owner = crate::crypto::account_key::tests::protected_keypair("vault pass");
        let key = random_key();
        let nonce = random_nonce();
        let plain = b"sent attachment".to_vec();
        let ct = seal(&key, &nonce, &plain, b"");
        let meta = serde_json::json!({
            "filename": "sent.txt",
            "content_type": "text/plain",
            "session_key": STANDARD.encode(key)
        })
        .to_string();
        let armored = aster_crypto::encrypt_message(meta.as_bytes(), &[&owner.public_key()]).unwrap();
        let r = row(0, &ct, &nonce, &armored, &[0u8; 12]);
        let owner_armored = owner.to_armored().unwrap();

        let out = decrypt_attachment(&r, None, b"vault pass", Some(&owner_armored), &[]).unwrap();
        assert_eq!(out.filename, "sent.txt");
        assert_eq!(out.data, plain);
        assert!(decrypt_attachment(&r, None, b"wrong", Some(&owner_armored), &[]).is_err());

        let rotated = crate::crypto::account_key::tests::protected_keypair("vault pass");
        let rotated_armored = rotated.to_armored().unwrap();
        assert!(decrypt_attachment(&r, None, b"vault pass", Some(&rotated_armored), &[]).is_err());
        let out = decrypt_attachment(&r, None, b"vault pass", Some(&rotated_armored), &[owner_armored]).unwrap();
        assert_eq!(out.data, plain);
    }

    #[test]
    fn a_listed_file_opens_when_the_row_record_is_empty() {
        let owner = crate::crypto::account_key::tests::protected_keypair("vault pass");
        let owner_armored = owner.to_armored().unwrap();
        let other = crate::crypto::account_key::tests::protected_keypair("vault pass");
        let list = seal_send_attachments(
            &[
                outgoing("plan.pdf", "application/pdf", None, b"first file"),
                outgoing("logo.png", "image/png", Some("cid-1"), b"second file"),
            ],
            b"pass",
        )
        .unwrap();
        let manifest = send_attachment_manifest(&serde_json::json!({ "attachments": list })).unwrap();
        for reader in [&owner, &other] {
            let record = aster_crypto::encrypt_message(b"{}", &[&reader.public_key()]).unwrap();
            for (seq, (name, data)) in [("plan.pdf", &b"first file"[..]), ("logo.png", &b"second file"[..])]
                .into_iter()
                .enumerate()
            {
                let sealed = AttachmentResponse {
                    encrypted_meta: STANDARD.encode(&record),
                    ..recipient_row(seq as i16, &list[seq], &serde_json::json!({}))
                };
                let entry = manifest_key_entry(&manifest[seq]);
                let out = decrypt_attachment(&sealed, Some(&entry), b"vault pass", Some(&owner_armored), &[]).unwrap();
                assert_eq!(out.filename, name);
                assert_eq!(out.data, data);
                assert!(decrypt_attachment(&sealed, None, b"vault pass", Some(&owner_armored), &[]).is_err());
            }
        }
    }

    #[test]
    fn pgp_meta_to_the_external_key_opens_only_with_that_key() {
        let owner = crate::crypto::account_key::tests::protected_keypair("vault pass");
        let owner_armored = owner.to_armored().unwrap();
        let bytes = crate::crypto::external_pgp_key::test_keys::curve25519_legacy_secret_key();
        let external = crate::crypto::external_pgp_key::external_key_for_tests(&bytes);
        let pair = aster_crypto::import_secret_key_bytes(&bytes).unwrap();
        let key = random_key();
        let nonce = random_nonce();
        let plain = b"outside attachment".to_vec();
        let ct = seal(&key, &nonce, &plain, b"");
        let meta = serde_json::json!({
            "filename": "outside.txt",
            "content_type": "text/plain",
            "session_key": STANDARD.encode(key)
        })
        .to_string();
        let armored = aster_crypto::encrypt_message(meta.as_bytes(), &[&pair.public_key()]).unwrap();
        let r = row(0, &ct, &nonce, &armored, &[0u8; 12]);

        assert!(decrypt_attachment(&r, None, b"vault pass", Some(&owner_armored), &[]).is_err());
        let out = decrypt_attachment_with_external_key(
            &r,
            None,
            b"vault pass",
            Some(&owner_armored),
            &[],
            Some(&external),
            true,
        )
        .unwrap();
        assert_eq!(out.filename, "outside.txt");
        assert_eq!(out.data, plain);
    }

    #[test]
    fn a_row_key_opens_its_file_only_when_allowed() {
        let key = random_key();
        let nonce = random_nonce();
        let plain = b"csv,data".to_vec();
        let meta = row_key_meta(&STANDARD.encode(key));
        for aad in [attachment_data_aad(3), Vec::new()] {
            let ct = seal(&key, &nonce, &plain, &aad);
            let r = row(3, &ct, &nonce, meta.as_bytes(), &[0u8; 12]);
            let open = |allowed| decrypt_attachment_with_external_key(&r, None, b"pass", None, &[], None, allowed);
            assert!(open(false).is_err());
            let out = open(true).unwrap();
            assert_eq!(out.filename, "x.csv");
            assert_eq!(out.content_type, "text/csv");
            assert_eq!(out.data, plain);
        }
    }

    fn row_key_meta(session_key: &str) -> String {
        serde_json::json!({
            "filename": "x.csv",
            "content_type": "text/csv",
            "session_key": session_key,
        })
        .to_string()
    }

    #[test]
    fn a_row_key_needs_a_complete_row_and_matching_data() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"csv,data", &attachment_data_aad(0));
        let meta = row_key_meta(&STANDARD.encode(key));
        let open = |r: &AttachmentResponse| decrypt_attachment(r, None, b"pass", None, &[]);
        assert!(open(&row(0, &ct, &nonce, meta.as_bytes(), &[0u8; 12])).is_ok());

        for meta_nonce in [Vec::new(), vec![0u8; 11], vec![0u8; 16], random_nonce().to_vec()] {
            assert!(open(&row(0, &ct, &nonce, meta.as_bytes(), &meta_nonce)).is_err());
        }

        let complete: serde_json::Value = serde_json::from_str(&meta).unwrap();
        for field in ["filename", "content_type", "session_key"] {
            for replacement in [None, Some(serde_json::json!(7))] {
                let mut partial = complete.clone();
                match replacement {
                    Some(value) => partial[field] = value,
                    None => {
                        partial.as_object_mut().unwrap().remove(field);
                    }
                }
                let r = row(0, &ct, &nonce, partial.to_string().as_bytes(), &[0u8; 12]);
                assert!(open(&r).is_err(), "{field}");
            }
        }

        let mut changed = ct.clone();
        changed[0] ^= 1;
        let empty = seal(&key, &nonce, b"", &attachment_data_aad(0));
        let other_key = row_key_meta(&STANDARD.encode(random_key()));
        let short_key = row_key_meta(&STANDARD.encode([1u8; 16]));
        let blank_key = row_key_meta(" ");
        for refused in [
            row(0, &changed, &nonce, meta.as_bytes(), &[0u8; 12]),
            row(1, &ct, &nonce, meta.as_bytes(), &[0u8; 12]),
            row(0, &empty, &nonce, meta.as_bytes(), &[0u8; 12]),
            row(0, &ct, &nonce, other_key.as_bytes(), &[0u8; 12]),
            row(0, &ct, &nonce, short_key.as_bytes(), &[0u8; 12]),
            row(0, b"csv,data", &[0u8; 12], meta.as_bytes(), &[0u8; 12]),
            row(0, b"csv,data", &[0u8; 12], blank_key.as_bytes(), &[0u8; 12]),
        ] {
            assert!(open(&refused).is_err());
        }
    }

    #[test]
    fn a_row_key_is_not_used_when_the_message_lists_the_file() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"csv,data", &attachment_data_aad(0));
        let meta = row_key_meta(&STANDARD.encode(key));
        let r = row(0, &ct, &nonce, meta.as_bytes(), &[0u8; 12]);
        let open = |entry: AttachmentKeyEntry| decrypt_attachment(&r, Some(&entry), b"pass", None, &[]);
        assert!(open(AttachmentKeyEntry { from_manifest: true, ..Default::default() }).is_err());
        assert!(open(AttachmentKeyEntry {
            key: Some(STANDARD.encode(random_key())),
            ..Default::default()
        })
        .is_err());
        assert!(open(AttachmentKeyEntry { size: Some(3), ..Default::default() }).is_err());
        assert!(open(AttachmentKeyEntry { size: Some(8), ..Default::default() }).is_ok());
    }

    const VECTOR_DATA_KEK: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const VECTOR_LEGACY_KEK: [u8; 32] = [
        32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54,
        55, 56, 57, 58, 59, 60, 61, 62, 63,
    ];
    const VECTOR_CURRENT: &str = "oKGio6SlpqeoqaqrrK2ur8DBwsPExcbHyMnKyxmUrphDVc4W9hq0u8Q/kCWAkTj6oNg/L8FnTtfoYrei0cSkxxjeICkSF8UMMji/";
    const V2_META_NONCE: [u8; 12] = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    fn ring(keys: &[[u8; 32]]) -> Vec<Zeroizing<[u8; 32]>> {
        keys.iter().map(|k| Zeroizing::new(*k)).collect()
    }

    fn sealed_attachment(name: &str) -> ([u8; 12], Vec<u8>, Vec<u8>, String) {
        let key = random_key();
        let nonce = random_nonce();
        let plain = format!("body of {}", name).into_bytes();
        let ct = seal(&key, &nonce, &plain, b"");
        let meta = serde_json::json!({
            "filename": name,
            "content_type": "image/png",
            "session_key": STANDARD.encode(key),
        })
        .to_string();
        (nonce, plain, ct, meta)
    }

    fn v2_row(
        meta: &str,
        writer: &[u8; 32],
        meta_nonce: &[u8],
        ct: &[u8],
        nonce: &[u8; 12],
    ) -> AttachmentResponse {
        AttachmentResponse {
            encrypted_meta: crate::crypto::envelope::encrypt_storage_key_envelope(meta, writer)
                .unwrap(),
            ..row(0, ct, nonce, b"", meta_nonce)
        }
    }

    fn open_with(
        r: &AttachmentResponse,
        entry: Option<&AttachmentKeyEntry>,
        passphrase: &[u8],
        keys: &[[u8; 32]],
    ) -> Result<DecryptedAttachment> {
        decrypt_attachment_with_storage_keys(r, entry, passphrase, None, &[], &ring(keys), None, true)
    }

    #[test]
    fn vector_keys_match_the_envelope_v2_vector() {
        let plain = crate::crypto::envelope::decrypt_storage_key_envelope(
            VECTOR_CURRENT,
            &ring(&[VECTOR_DATA_KEK]),
        )
        .unwrap();
        assert_eq!(plain, r#"{"subject":"Vector test","n":7}"#);
        assert!(crate::crypto::envelope::decrypt_storage_key_envelope(
            VECTOR_CURRENT,
            &ring(&[VECTOR_LEGACY_KEK]),
        )
        .is_err());
    }

    #[test]
    fn a_vector_without_a_session_key_cannot_admit_raw_bytes() {
        let r = AttachmentResponse {
            encrypted_meta: VECTOR_CURRENT.to_string(),
            ..row(0, b"raw stored bytes", &[0u8; 12], b"", &V2_META_NONCE)
        };
        assert!(open_with(&r, None, b"pass", &[VECTOR_DATA_KEK]).is_err());
    }

    #[test]
    fn a_sealed_attachment_without_a_filename_gets_the_default_name() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"contents", &attachment_data_aad(0));
        let metadata = serde_json::json!({"session_key": STANDARD.encode(key)}).to_string();
        let r = v2_row(&metadata, &VECTOR_DATA_KEK, &V2_META_NONCE, &ct, &nonce);
        let out = open_with(&r, None, b"pass", &[VECTOR_DATA_KEK]).unwrap();
        assert_eq!(out.filename, "attachment-1.bin");
        assert_eq!(out.data, b"contents");
        assert!(row_meta_from_json(&serde_json::json!({"session_key": "invalid"})).is_none());
        assert!(row_meta_from_json(&serde_json::json!({})).is_none());
    }

    #[test]
    fn v2_meta_with_the_marker_nonce_opens_with_the_data_kek() {
        let (nonce, plain, ct, meta) = sealed_attachment("photo.png");
        let r = v2_row(&meta, &VECTOR_DATA_KEK, &V2_META_NONCE, &ct, &nonce);
        let out = open_with(&r, None, b"pass", &[VECTOR_DATA_KEK]).unwrap();
        assert_eq!(out.filename, "photo.png");
        assert_eq!(out.content_type, "image/png");
        assert_eq!(out.data, plain);
    }

    #[test]
    fn v2_meta_written_under_a_legacy_kek_opens_from_the_ring() {
        let (nonce, plain, ct, meta) = sealed_attachment("ring.png");
        let r = v2_row(&meta, &VECTOR_LEGACY_KEK, &V2_META_NONCE, &ct, &nonce);
        let out = open_with(&r, None, b"pass", &[VECTOR_DATA_KEK, VECTOR_LEGACY_KEK]).unwrap();
        assert_eq!(out.filename, "ring.png");
        assert_eq!(out.data, plain);
        assert!(open_with(&r, None, b"pass", &[VECTOR_DATA_KEK]).is_err());
    }

    #[test]
    fn v2_meta_with_a_zero_random_or_missing_nonce_opens() {
        for meta_nonce in [vec![0u8; 12], random_nonce().to_vec(), Vec::new()] {
            let (nonce, plain, ct, meta) = sealed_attachment("zero.png");
            let r = v2_row(&meta, &VECTOR_DATA_KEK, &meta_nonce, &ct, &nonce);
            let out = open_with(&r, None, b"pass", &[VECTOR_DATA_KEK]).unwrap();
            assert_eq!(out.filename, "zero.png");
            assert_eq!(out.data, plain);
        }
    }

    #[test]
    fn v2_meta_without_its_key_yields_no_session_key() {
        let (nonce, _, ct, meta) = sealed_attachment("locked.png");
        let r = v2_row(&meta, &VECTOR_DATA_KEK, &V2_META_NONCE, &ct, &nonce);
        assert!(open_with(&r, None, b"pass", &[VECTOR_LEGACY_KEK]).is_err());
        assert!(open_with(&r, None, b"pass", &[]).is_err());
    }

    #[test]
    fn vault_key_meta_opens_with_the_data_kek_or_a_legacy_kek() {
        for writer in [VECTOR_DATA_KEK, VECTOR_LEGACY_KEK] {
            let (nonce, plain, ct, meta) = sealed_attachment("f6.png");
            let meta_nonce = random_nonce();
            let sealed_meta = seal(&writer, &meta_nonce, meta.as_bytes(), b"");
            let r = row(0, &ct, &nonce, &sealed_meta, &meta_nonce);
            let out = open_with(&r, None, b"pass", &[VECTOR_DATA_KEK, VECTOR_LEGACY_KEK]).unwrap();
            assert_eq!(out.filename, "f6.png");
            assert_eq!(out.content_type, "image/png");
            assert_eq!(out.data, plain);
        }
    }

    #[test]
    fn vault_key_meta_needs_its_own_nonce_and_key() {
        let (nonce, _, ct, meta) = sealed_attachment("f6.png");
        let meta_nonce = random_nonce();
        let sealed_meta = seal(&VECTOR_DATA_KEK, &meta_nonce, meta.as_bytes(), b"");
        let r = row(0, &ct, &nonce, &sealed_meta, &random_nonce());
        assert!(open_with(&r, None, b"pass", &[VECTOR_DATA_KEK]).is_err());
        let r = row(0, &ct, &nonce, &sealed_meta, &meta_nonce);
        assert!(open_with(&r, None, b"pass", &[VECTOR_LEGACY_KEK]).is_err());
        assert!(open_with(&r, None, b"pass", &[]).is_err());
    }

    #[test]
    fn existing_meta_formats_are_unchanged_with_storage_keys_present() {
        let keys = [VECTOR_DATA_KEK, VECTOR_LEGACY_KEK];

        let (nonce, plain, ct, meta) = sealed_attachment("pbkdf2.png");
        let r = AttachmentResponse {
            encrypted_meta: encrypt_pbkdf2_envelope(&meta, b"pass").unwrap(),
            ..row(0, &ct, &nonce, b"", &random_nonce())
        };
        let with = open_with(&r, None, b"pass", &keys).unwrap();
        let without = open_with(&r, None, b"pass", &[]).unwrap();
        assert_eq!(with.filename, "pbkdf2.png");
        assert_eq!(with.filename, without.filename);
        assert_eq!(with.content_type, without.content_type);
        assert_eq!(with.data, plain);
        assert_eq!(with.data, without.data);
        assert!(open_with(&r, None, b"wrong", &keys).is_err());
        assert!(open_with(&r, None, b"wrong", &[]).is_err());

        let (nonce, plain, ct, meta) = sealed_attachment("plain.png");
        let r = row(0, &ct, &nonce, meta.as_bytes(), &[0u8; 12]);
        for storage_keys in [&keys[..], &[]] {
            let open = |allowed| {
                decrypt_attachment_with_storage_keys(
                    &r,
                    None,
                    b"pass",
                    None,
                    &[],
                    &ring(storage_keys),
                    None,
                    allowed,
                )
            };
            assert!(open(false).is_err());
            assert_eq!(open(true).unwrap().data, plain);
        }

        let key = random_key();
        let data_nonce = random_nonce();
        let ct = seal(&key, &data_nonce, b"PNG bytes", &attachment_data_aad(3));
        let meta = serde_json::json!({
            "filename": "server.png",
            "content_type": "image/png",
        })
        .to_string();
        let meta_nonce = random_nonce();
        let sealed_meta = seal(&key, &meta_nonce, meta.as_bytes(), b"");
        let entry = AttachmentKeyEntry {
            key: Some(STANDARD.encode(key)),
            ..Default::default()
        };
        let r = row(3, &ct, &data_nonce, &sealed_meta, &meta_nonce);
        let with = open_with(&r, Some(&entry), b"pass", &keys).unwrap();
        let without = open_with(&r, Some(&entry), b"pass", &[]).unwrap();
        assert_eq!(with.filename, "server.png");
        assert_eq!(with.filename, without.filename);
        assert_eq!(with.data, b"PNG bytes".to_vec());
        assert_eq!(with.data, without.data);

        let r = row(0, b"raw stored bytes", &[0u8; 12], b"", &[0u8; 12]);
        assert!(open_with(&r, None, b"pass", &keys).is_err());
    }

    #[test]
    fn stored_plaintext_attachment_is_refused_even_with_a_zero_nonce() {
        let plain = b"raw stored bytes".to_vec();
        let r = row(0, &plain, &[0u8; 12], b"", &[0u8; 12]);
        assert!(decrypt_attachment(&r, None, b"pass", None, &[]).is_err());

        let r = row(0, &plain, &random_nonce(), b"", &[0u8; 12]);
        assert!(decrypt_attachment(&r, None, b"pass", None, &[]).is_err());
    }

    #[test]
    fn a_wrong_key_never_yields_bytes() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"secret", b"");
        let r = row(0, &ct, &nonce, b"", &[0u8; 12]);
        let entry = AttachmentKeyEntry {
            key: Some(STANDARD.encode(random_key())),
            ..Default::default()
        };
        assert!(decrypt_attachment(&r, Some(&entry), b"pass", None, &[]).is_err());
    }

    #[test]
    fn an_empty_payload_is_rejected() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"", b"");
        let r = row(0, &ct, &nonce, b"", &[0u8; 12]);
        let entry = AttachmentKeyEntry {
            key: Some(STANDARD.encode(key)),
            ..Default::default()
        };
        assert!(decrypt_attachment(&r, Some(&entry), b"pass", None, &[]).is_err());
    }

    #[test]
    fn placeholder_names_follow_the_content_type() {
        assert_eq!(
            placeholder_filename(0, "application/pdf"),
            "attachment-1.pdf"
        );
        assert_eq!(placeholder_filename(2, "image/jpeg"), "attachment-3.jpg");
        assert_eq!(placeholder_filename(1, "weird/thing"), "attachment-2.bin");
    }

    const OWN_PASS: &str = "correct horse battery staple";

    fn own_key() -> String {
        crate::crypto::account_key::tests::protected_keypair(OWN_PASS)
            .to_armored()
            .unwrap()
    }

    fn sender_row(sealed: &SealedAttachment) -> AttachmentResponse {
        AttachmentResponse {
            encrypted_meta: sealed.sender_meta.clone(),
            ..row(
                0,
                &sealed.encrypted_data,
                &sealed.data_nonce,
                b"",
                &sealed.sender_meta_nonce,
            )
        }
    }

    #[test]
    fn own_key_seal_writes_armored_meta_with_a_zero_nonce() {
        let key = own_key();
        let att = outgoing("report.pdf", "application/pdf", None, b"pdf bytes");
        let sealed = seal_attachment_with_own_key(&att, OWN_PASS.as_bytes(), Some(&key), 0).unwrap();
        let armored = String::from_utf8(STANDARD.decode(&sealed.sender_meta).unwrap()).unwrap();
        assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"));
        assert!(!armored.contains("report.pdf"));
        assert_eq!(sealed.sender_meta_nonce, [0u8; 12]);
        let value = send_attachment_value(&sealed);
        assert_eq!(
            STANDARD.decode(value["sender_meta_nonce"].as_str().unwrap()).unwrap(),
            vec![0u8; 12]
        );
        let (plain, meta) = server_decrypt(&value);
        assert_eq!(plain, b"pdf bytes");
        assert_eq!(meta["filename"], "report.pdf");
    }

    #[test]
    fn own_key_sealed_meta_opens_through_the_reader() {
        let key = own_key();
        let att = outgoing("logo.png", "image/png", Some("logo@aster"), b"logo bytes");
        let sealed = seal_attachment_with_own_key(&att, OWN_PASS.as_bytes(), Some(&key), 0).unwrap();
        let opened =
            decrypt_attachment(&sender_row(&sealed), None, OWN_PASS.as_bytes(), Some(&key), &[])
                .unwrap();
        assert_eq!(opened.data, b"logo bytes");
        assert_eq!(opened.filename, "logo.png");
        assert_eq!(opened.content_id.as_deref(), Some("logo@aster"));
        assert!(opened.is_inline);
    }

    #[test]
    fn own_key_sealed_meta_opens_from_previous_keys() {
        let key = own_key();
        let current = own_key();
        let att = outgoing("a.txt", "text/plain", None, b"moved key");
        let sealed = seal_attachment_with_own_key(&att, OWN_PASS.as_bytes(), Some(&key), 0).unwrap();
        let opened = decrypt_attachment(
            &sender_row(&sealed),
            None,
            OWN_PASS.as_bytes(),
            Some(&current),
            &[key],
        )
        .unwrap();
        assert_eq!(opened.data, b"moved key");
        assert_eq!(opened.filename, "a.txt");
    }

    #[test]
    fn own_key_sealed_meta_is_closed_to_another_key() {
        let key = own_key();
        let other = own_key();
        let att = outgoing("secret.txt", "text/plain", None, b"secret");
        let sealed = seal_attachment_with_own_key(&att, OWN_PASS.as_bytes(), Some(&key), 0).unwrap();
        let opened =
            decrypt_attachment(&sender_row(&sealed), None, OWN_PASS.as_bytes(), Some(&other), &[]);
        assert!(opened.map(|a| a.data != b"secret").unwrap_or(true));
    }

    #[test]
    fn own_key_seal_falls_back_to_the_passphrase_envelope() {
        let att = outgoing("b.txt", "text/plain", None, b"fallback");
        for key in [Some(r#"{"kty":"EC"}"#), None] {
            let sealed = seal_attachment_with_own_key(&att, b"vault-pass", key, 0).unwrap();
            let raw = STANDARD.decode(&sealed.sender_meta).unwrap();
            assert!(!String::from_utf8_lossy(&raw).contains("BEGIN PGP"));
            assert!(sealed.sender_meta_nonce.iter().any(|b| *b != 0));
            let opened =
                decrypt_attachment(&sender_row(&sealed), None, b"vault-pass", None, &[]).unwrap();
            assert_eq!(opened.data, b"fallback");
            assert_eq!(opened.filename, "b.txt");
        }
    }

    #[test]
    fn own_key_seal_falls_back_for_a_wrong_passphrase() {
        let key = own_key();
        let att = outgoing("c.txt", "text/plain", None, b"wrong pass");
        let sealed = seal_attachment_with_own_key(&att, b"not the key pass", Some(&key), 0).unwrap();
        assert!(sealed.sender_meta_nonce.iter().any(|b| *b != 0));
        let opened =
            decrypt_attachment(&sender_row(&sealed), None, b"not the key pass", None, &[]).unwrap();
        assert_eq!(opened.data, b"wrong pass");
    }

    #[test]
    fn admitted_session_writes_a_marker_nonce_v2_meta() {
        let att = outgoing("v2.txt", "text/plain", Some("v2@aster"), b"v2 bytes");
        for key in [None, Some(r#"{"kty":"EC"}"#)] {
            let sealed =
                seal_attachment_in_form(&att, b"vault-pass", key, Some(&VECTOR_DATA_KEK), 0).unwrap();
            assert_eq!(sealed.sender_meta_nonce, V2_META_NONCE);
            let value = send_attachment_value(&sealed);
            assert_eq!(value["sender_meta_nonce"], "AgAAAAAAAAAAAAAA");
            assert!(decrypt_pbkdf2_envelope(&sealed.sender_meta, b"vault-pass").is_err());
            let plain = crate::crypto::envelope::decrypt_storage_key_envelope(
                &sealed.sender_meta,
                &ring(&[VECTOR_DATA_KEK]),
            )
            .unwrap();
            assert_eq!(plain.as_str(), sealed.plain_meta.as_str());
            assert!(crate::crypto::envelope::decrypt_storage_key_envelope(
                &sealed.sender_meta,
                &ring(&[VECTOR_LEGACY_KEK]),
            )
            .is_err());

            let r = sender_row(&sealed);
            let opened = open_with(&r, None, b"vault-pass", &[VECTOR_DATA_KEK]).unwrap();
            assert_eq!(opened.data, b"v2 bytes");
            assert_eq!(opened.filename, "v2.txt");
            assert_eq!(opened.content_id.as_deref(), Some("v2@aster"));
            assert!(open_with(&r, None, b"vault-pass", &[]).is_err());
        }
    }

    #[test]
    fn admitted_session_keeps_the_identity_key_seal_first() {
        let key = own_key();
        let att = outgoing("pgp.txt", "text/plain", None, b"pgp first");
        let sealed = seal_attachment_in_form(
            &att,
            OWN_PASS.as_bytes(),
            Some(&key),
            Some(&VECTOR_DATA_KEK),
            0,
        )
        .unwrap();
        assert_eq!(sealed.sender_meta_nonce, [0u8; DATA_NONCE_LEN]);
        let raw = STANDARD.decode(&sealed.sender_meta).unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("BEGIN PGP"));
    }

    #[test]
    fn unadmitted_session_keeps_the_passphrase_envelope() {
        let att = outgoing("old.txt", "text/plain", None, b"old bytes");
        for key in [None, Some(r#"{"kty":"EC"}"#)] {
            let sealed = seal_attachment_in_form(&att, b"vault-pass", key, None, 0).unwrap();
            assert_ne!(sealed.sender_meta_nonce, V2_META_NONCE);
            assert!(sealed.sender_meta_nonce.iter().any(|b| *b != 0));
            let plain = decrypt_pbkdf2_envelope(&sealed.sender_meta, b"vault-pass").unwrap();
            assert_eq!(plain.as_str(), sealed.plain_meta.as_str());
            let fresh = encrypt_pbkdf2_envelope(&sealed.plain_meta, b"vault-pass").unwrap();
            assert_eq!(
                STANDARD.decode(&sealed.sender_meta).unwrap().len(),
                STANDARD.decode(&fresh).unwrap().len()
            );
            assert!(crate::crypto::envelope::decrypt_storage_key_envelope(
                &sealed.sender_meta,
                &ring(&[VECTOR_DATA_KEK]),
            )
            .is_err());
            let opened = open_with(&sender_row(&sealed), None, b"vault-pass", &[]).unwrap();
            assert_eq!(opened.data, b"old bytes");
            assert_eq!(opened.filename, "old.txt");
        }
    }

    #[test]
    fn the_v2_write_key_is_released_only_after_admission() {
        let mut state = crate::crypto::envelope_v2::EnvelopeV2State::new();
        state.begin_unlock(Some(&STANDARD.encode(VECTOR_DATA_KEK)));
        assert!(state.write_key().is_none());
        let generation = state.start_attempt(std::time::Instant::now());
        state.record(generation, crate::crypto::envelope_v2::Level2Admission::Admitted);
        let key = state.write_key().unwrap();
        assert_eq!(*key, VECTOR_DATA_KEK);
    }

    fn manifest_key_entry(entry: &serde_json::Value) -> AttachmentKeyEntry {
        let text = |name: &str| entry.get(name).and_then(|v| v.as_str()).map(str::to_string);
        AttachmentKeyEntry {
            key: text("key"),
            filename: text("filename"),
            content_type: text("content_type"),
            content_id: text("content_id"),
            size: entry.get("size").and_then(|v| v.as_i64()),
            sha256: text("sha256"),
            is_inline: entry.get("is_inline").and_then(|v| v.as_bool()),
            from_manifest: true,
        }
    }

    pub(crate) fn recipient_row(seq: i16, value: &serde_json::Value, meta: &serde_json::Value) -> AttachmentResponse {
        AttachmentResponse {
            encrypted_meta: STANDARD.encode(meta.to_string().as_bytes()),
            ..row(
                seq,
                &STANDARD.decode(value["encrypted_data"].as_str().unwrap()).unwrap(),
                &STANDARD.decode(value["data_nonce"].as_str().unwrap()).unwrap(),
                b"",
                &[0u8; 12],
            )
        }
    }

    #[test]
    fn the_send_manifest_lists_every_sealed_part_with_its_hash() {
        let list = seal_send_attachments(
            &[
                outgoing("report.pdf", "application/pdf", None, b"%PDF-1.7 body"),
                outgoing("logo.png", "image/png", Some("cid-1"), b"PNG bytes"),
            ],
            b"pass",
        )
        .unwrap();
        let manifest = send_attachment_manifest(&serde_json::json!({ "attachments": list })).unwrap();
        assert_eq!(manifest.len(), 2);
        assert_eq!(manifest[0]["seq"], 0);
        assert_eq!(manifest[0]["filename"], "report.pdf");
        assert_eq!(manifest[0]["content_type"], "application/pdf");
        assert_eq!(manifest[0]["size"], 13);
        assert_eq!(manifest[0]["sha256"], sha256_hex(b"%PDF-1.7 body"));
        assert_eq!(manifest[0]["is_inline"], false);
        assert!(manifest[0].get("content_id").is_none());
        assert_eq!(manifest[1]["seq"], 1);
        assert_eq!(manifest[1]["content_id"], "cid-1");
        assert_eq!(manifest[1]["is_inline"], true);
        let (_, meta) = server_decrypt(&list[0]);
        assert_eq!(manifest[0]["key"], meta["session_key"]);

        assert_eq!(send_attachment_manifest(&serde_json::json!({})), Some(Vec::new()));
        assert_eq!(send_attachment_manifest(&serde_json::json!({ "attachments": [] })), Some(Vec::new()));
        let broken = serde_json::json!({ "attachments": [list[0].clone(), {"encrypted_data": "AAAA"}] });
        assert_eq!(send_attachment_manifest(&broken), None);
    }

    #[test]
    fn a_manifest_entry_rejects_swapped_content_and_ignores_row_names() {
        let list = seal_send_attachments(
            &[outgoing("invoice.pdf", "application/pdf", None, b"real invoice")],
            b"pass",
        )
        .unwrap();
        let manifest = send_attachment_manifest(&serde_json::json!({ "attachments": list })).unwrap();
        let entry = manifest_key_entry(&manifest[0]);
        let (_, sender_meta) = server_decrypt(&list[0]);
        let hostile_meta = serde_json::json!({
            "filename": "invoice.pdf.exe",
            "content_type": "application/x-msdownload",
            "session_key": sender_meta["session_key"],
            "content_id": "cid-forged",
            "is_inline": true,
        });
        let opened = decrypt_attachment(
            &recipient_row(0, &list[0], &hostile_meta),
            Some(&entry),
            b"other",
            None,
            &[],
        )
        .unwrap();
        assert_eq!(opened.filename, "invoice.pdf");
        assert_eq!(opened.content_type, "application/pdf");
        assert_eq!(opened.content_id, None);
        assert!(!opened.is_inline);
        assert_eq!(opened.data, b"real invoice");

        let unnamed = AttachmentKeyEntry {
            filename: None,
            content_type: None,
            ..entry.clone()
        };
        let fallback = decrypt_attachment(
            &recipient_row(0, &list[0], &hostile_meta),
            Some(&unnamed),
            b"other",
            None,
            &[],
        )
        .unwrap();
        assert_eq!(fallback.content_type, DEFAULT_ATTACHMENT_CONTENT_TYPE);
        assert!(!fallback.filename.contains("exe"));

        let key: [u8; 32] = STANDARD
            .decode(entry.key.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let nonce = random_nonce();
        let swapped = seal(&key, &nonce, b"fake invoice", b"");
        let forged = AttachmentResponse {
            encrypted_meta: STANDARD.encode(hostile_meta.to_string().as_bytes()),
            ..row(0, &swapped, &nonce, b"", &[0u8; 12])
        };
        let error = decrypt_attachment(&forged, Some(&entry), b"other", None, &[]).unwrap_err();
        assert!(error.to_string().contains("does not match the envelope"));
    }

    #[test]
    fn seal_send_attachments_with_own_key_seals_every_part() {
        let key = own_key();
        let list = seal_send_attachments_with_own_key(
            &[
                outgoing("x.txt", "text/plain", None, b"x"),
                outgoing("y.txt", "text/plain", None, b"y"),
            ],
            OWN_PASS.as_bytes(),
            Some(&key),
        )
        .unwrap();
        assert_eq!(list.len(), 2);
        for value in &list {
            let raw = STANDARD
                .decode(value["sender_encrypted_meta"].as_str().unwrap())
                .unwrap();
            assert!(raw.starts_with(b"-----BEGIN PGP MESSAGE-----"));
        }
    }
}
