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
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::sync::Mutex as StdMutex;
use tokio::sync::{broadcast, mpsc, oneshot, RwLock};
use zeroize::{Zeroize, Zeroizing};

use crate::api_client::{ApiClient, MailItem, MailListQuery};
use crate::auth::session::Session;
use crate::crypto::envelope::{
    decrypt_envelope_noting_origin_with_external_key, decrypt_envelope_with_external_key,
    decrypt_envelope_with_previous_keys,
};
use crate::crypto::attachment::{decrypt_attachment_with_external_key, AttachmentKeyEntry};
use crate::crypto::external_pgp_key::ExternalPgpKey;
use crate::crypto::sealed_details::SEALED_DETAILS_META_KEY;
use crate::db::SENDER_RECHECK_META_KEY;
use crate::db::{
    AttachmentWrite, BodyRewrite, CachedAttachment, CachedMessage, CachedSyncState, Database, ATTACHMENTS_FAILED,
    ATTACHMENTS_NONE, ATTACHMENTS_PENDING, ATTACHMENTS_STORED,
};
use crate::error::BridgeError;
use crate::jmap::state::StateChange;
use crate::list_unsubscribe::UnsubscribeHeaders;

mod history;
pub mod on_demand;

const POLL_INTERVAL_SECS: u64 = 30;
const DEEP_SYNC_INTERVAL_SECS: u64 = 300;
const TRIGGER_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(5);
const RATE_LIMIT_PAUSE: std::time::Duration = std::time::Duration::from_secs(60);
const RATE_LIMIT_MESSAGE: &str = "sync paused: the server asked Aster Bridge to slow down";

fn is_rate_limit_message(message: &str) -> bool {
    message.contains("API error: 429")
}

fn sync_is_paused(paused_until: Option<tokio::time::Instant>, now: tokio::time::Instant) -> bool {
    paused_until.is_some_and(|until| now < until)
}

fn pause_after(result: &Result<(), String>, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
    match result {
        Err(e) if e == RATE_LIMIT_MESSAGE => Some(now + RATE_LIMIT_PAUSE),
        _ => None,
    }
}

pub struct SyncTrigger {
    pub done: oneshot::Sender<Result<(), String>>,
}

pub type SyncTriggerTx = mpsc::Sender<SyncTrigger>;
pub type SyncTriggerRx = mpsc::Receiver<SyncTrigger>;

pub fn sync_trigger_channel() -> (SyncTriggerTx, SyncTriggerRx) {
    mpsc::channel(8)
}

static GLOBAL_SYNC_TRIGGER: OnceLock<StdMutex<Option<SyncTriggerTx>>> = OnceLock::new();

fn emit_sync_progress(
    folder: &str,
    done: usize,
    total: usize,
    folder_done: usize,
    folder_total: usize,
) {
    let progress = crate::events::SyncProgress {
        folder: folder.to_string(),
        done,
        total,
        folder_done,
        folder_total,
    };
    crate::events::emit(|sink| sink.sync_progress(&progress));
}

fn emit_sync_done(failed: bool) {
    crate::events::emit(|sink| sink.sync_done(failed));
}

fn emit_bridge_access_revoked() {
    crate::events::emit(|sink| sink.access_revoked());
}

pub fn emit_import_progress(progress: &crate::imap::append::ImportProgress) {
    crate::events::emit(|sink| sink.import_progress(progress));
}

pub fn notify_send_failed() {
    crate::events::emit(|sink| sink.send_failed());
}

pub fn emit_session_expired() {
    crate::events::emit(|sink| sink.session_expired());
}

async fn check_plan_access(session: &Arc<RwLock<Session>>, client: &Arc<ApiClient>) -> bool {
    let token = {
        let s = session.read().await;
        (*s.access_token).clone()
    };
    match client.get_plan_info(&token).await {
        Ok(info) => info.has_bridge_access,
        Err(BridgeError::PlanUpgradeRequired(_)) => false,
        Err(_) => true,
    }
}

pub fn set_global_sync_trigger(tx: Option<SyncTriggerTx>) {
    let cell = GLOBAL_SYNC_TRIGGER.get_or_init(|| StdMutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = tx;
    }
}

pub fn clear_global_sync_trigger_if(tx: &SyncTriggerTx) {
    let Some(cell) = GLOBAL_SYNC_TRIGGER.get() else { return; };
    if let Ok(mut guard) = cell.lock() {
        if guard.as_ref().is_some_and(|current| current.same_channel(tx)) {
            *guard = None;
        }
    }
}

pub fn try_kick_sync() {
    let Some(cell) = GLOBAL_SYNC_TRIGGER.get() else { return; };
    let tx_opt = cell.lock().ok().and_then(|g| g.clone());
    let Some(tx) = tx_opt else { return; };
    tokio::spawn(async move {
        let (done_tx, _done_rx) = oneshot::channel();
        let _ = tx.try_send(SyncTrigger { done: done_tx });
    });
}

struct FolderQuery {
    label: &'static str,
    query: MailListQuery,
}

fn build_folder_queries() -> Vec<FolderQuery> {
    vec![
        FolderQuery {
            label: "inbox",
            query: MailListQuery {
                item_type: Some("received".to_string()),
                is_trashed: None,
                is_archived: None,
                is_spam: None,
                limit: Some(100),
                cursor: None,
            },
        },
        FolderQuery {
            label: "sent",
            query: MailListQuery {
                item_type: Some("sent".to_string()),
                is_trashed: None,
                is_archived: None,
                is_spam: None,
                limit: Some(100),
                cursor: None,
            },
        },
        FolderQuery {
            label: "drafts",
            query: MailListQuery {
                item_type: Some("draft".to_string()),
                is_trashed: None,
                is_archived: None,
                is_spam: None,
                limit: Some(100),
                cursor: None,
            },
        },
        FolderQuery {
            label: "trash",
            query: MailListQuery {
                item_type: None,
                is_trashed: Some(true),
                is_archived: None,
                is_spam: None,
                limit: Some(100),
                cursor: None,
            },
        },
        FolderQuery {
            label: "spam",
            query: MailListQuery {
                item_type: None,
                is_trashed: None,
                is_archived: None,
                is_spam: Some(true),
                limit: Some(100),
                cursor: None,
            },
        },
        FolderQuery {
            label: "archive",
            query: MailListQuery {
                item_type: None,
                is_trashed: None,
                is_archived: Some(true),
                is_spam: None,
                limit: Some(100),
                cursor: None,
            },
        },
    ]
}

fn is_valid_item_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn json_str(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
}

pub fn envelope_header(v: &serde_json::Value, name: &str) -> Option<String> {
    let headers = v.get("raw_headers")?.as_array()?;
    headers
        .iter()
        .find(|h| {
            h.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|n| n.trim().eq_ignore_ascii_case(name))
        })
        .and_then(|h| h.get("value").and_then(|x| x.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

const DEFAULT_ATTACHMENT_CONTENT_TYPE: &str = "application/octet-stream";
const ATTACHMENT_PLACEHOLDER_NAME: &str = "Attachment";

#[derive(Debug, Clone, Default, PartialEq)]
struct EnvelopeAttachment {
    seq: Option<i64>,
    filename: Option<String>,
    content_type: String,
    content_id: Option<String>,
    size: Option<i64>,
    key: Option<String>,
    sha256: Option<String>,
    is_inline: Option<bool>,
    from_manifest: bool,
}

fn json_trimmed_string(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn normalize_content_type(raw: Option<String>) -> String {
    match raw {
        Some(s) if s.contains('/') => s.to_ascii_lowercase(),
        _ => DEFAULT_ATTACHMENT_CONTENT_TYPE.to_string(),
    }
}

const NO_ATTACHMENTS_LISTED_META_KEY: &str = "no_attachments_listed";
const ATTACHMENT_LIST_UNREADABLE_META_KEY: &str = "attachment_list_unreadable";

fn manifest_entry_seq(entry: &serde_json::Value) -> Option<i64> {
    let seq = entry.get("seq")?;
    if let Some(n) = seq.as_i64() {
        return (n >= 0).then_some(n);
    }
    let n = seq.as_f64()?;
    (n.is_finite() && n >= 0.0 && n.fract() == 0.0 && n <= i64::MAX as f64).then_some(n as i64)
}

fn manifest_entry_key(entry: &serde_json::Value) -> Option<String> {
    entry
        .get("key")
        .and_then(|x| x.as_str())
        .filter(|k| !k.is_empty())
        .map(|k| k.trim().to_string())
}

fn parse_attachment_manifest(entries: &[serde_json::Value]) -> Option<Vec<EnvelopeAttachment>> {
    let mut listed: BTreeMap<i64, EnvelopeAttachment> = BTreeMap::new();
    for entry in entries {
        if !entry.is_object() {
            return None;
        }
        let seq = manifest_entry_seq(entry)?;
        let key = manifest_entry_key(entry)?;
        let parsed = EnvelopeAttachment {
            seq: Some(seq),
            filename: json_trimmed_string(entry, "filename"),
            content_type: normalize_content_type(json_trimmed_string(entry, "content_type")),
            content_id: json_trimmed_string(entry, "content_id"),
            size: entry.get("size").and_then(|x| x.as_i64()).filter(|n| *n >= 0),
            key: Some(key),
            sha256: json_trimmed_string(entry, "sha256").map(|h| h.to_ascii_lowercase()),
            is_inline: Some(entry.get("is_inline").and_then(|x| x.as_bool()).unwrap_or(false)),
            from_manifest: true,
        };
        listed.insert(seq, parsed);
    }
    Some(listed.into_values().collect())
}

fn envelope_attachment_manifest(v: &serde_json::Value) -> Option<Vec<EnvelopeAttachment>> {
    v.get(crate::crypto::attachment::ATTACHMENT_MANIFEST_FIELD)
        .and_then(|x| x.as_array())
        .and_then(|entries| parse_attachment_manifest(entries.as_slice()))
}

fn envelope_lists_no_attachments(v: &serde_json::Value) -> bool {
    envelope_attachment_manifest(v).is_some_and(|listed| listed.is_empty())
}

fn envelope_list_unreadable(v: &serde_json::Value) -> bool {
    !v.is_object()
        || (v.get(crate::crypto::attachment::ATTACHMENT_MANIFEST_FIELD).is_some()
            && envelope_attachment_manifest(v).is_none())
}

fn message_body_opened(body: Option<&str>) -> bool {
    body.is_none_or(|body| {
        !is_ratchet_placeholder(body) && !crate::crypto::pgp_mime::contains_armored_message(body)
    })
}

fn cached_meta_flag(raw_headers: Option<&str>, key: &str) -> bool {
    raw_headers
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|meta| meta.get(key).and_then(|x| x.as_bool()))
        .unwrap_or(false)
}

fn listed_no_attachments(raw_headers: Option<&str>) -> bool {
    cached_meta_flag(raw_headers, NO_ATTACHMENTS_LISTED_META_KEY)
}

fn attachment_list_unreadable(raw_headers: Option<&str>) -> bool {
    cached_meta_flag(raw_headers, ATTACHMENT_LIST_UNREADABLE_META_KEY)
}

fn mark_no_attachments_listed(meta_map: &mut serde_json::Map<String, serde_json::Value>) {
    meta_map.insert("attachment_count".to_string(), serde_json::json!(0));
    meta_map.remove("attachments");
    meta_map.remove(ATTACHMENT_LIST_UNREADABLE_META_KEY);
    meta_map.remove(crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG);
    meta_map.insert(NO_ATTACHMENTS_LISTED_META_KEY.to_string(), serde_json::json!(true));
}

fn listed_attachment_count(raw_headers: Option<&str>) -> Option<i64> {
    raw_headers
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|meta| meta.get("attachment_count").and_then(|x| x.as_i64()))
}

fn sealed_list_satisfied(entries: &[EnvelopeAttachment], written: &[(i64, &[u8])]) -> bool {
    if !entries.iter().any(|e| e.from_manifest) {
        return true;
    }
    entries.len() == written.len()
        && entries.iter().all(|entry| {
            entry.from_manifest
                && written
                    .iter()
                    .find(|(seq, _)| Some(*seq) == entry.seq)
                    .is_some_and(|(_, data)| {
                        entry.size.is_none_or(|size| size == data.len() as i64)
                            && entry.sha256.as_deref().is_none_or(|expected| {
                                expected.eq_ignore_ascii_case(&crate::crypto::attachment::sha256_hex(data))
                            })
                    })
        })
}

fn attachment_write_allowed(current: Option<&str>, snapshot: Option<&str>, written: &[(i64, &[u8])]) -> bool {
    let entries = cached_attachment_entries(current);
    if entries != cached_attachment_entries(snapshot)
        || attachment_list_unreadable(current) != attachment_list_unreadable(snapshot)
    {
        return false;
    }
    if written.is_empty() {
        return listed_no_attachments(current) || !entries.iter().any(|e| e.from_manifest);
    }
    !listed_no_attachments(current)
        && listed_attachment_count(current) != Some(0)
        && sealed_list_satisfied(&entries, written)
}

fn written_parts(list: &[CachedAttachment]) -> Vec<(i64, &[u8])> {
    list.iter().map(|a| (a.seq, a.data.as_slice())).collect()
}

fn store_downloaded_attachments(
    db: &Database,
    aster_id: &str,
    snapshot: Option<&str>,
    list: &[CachedAttachment],
) -> std::result::Result<bool, String> {
    store_checked_download(db, aster_id, None, snapshot, list, None)
}

fn store_checked_download(
    db: &Database,
    aster_id: &str,
    expected_state: Option<i64>,
    snapshot: Option<&str>,
    list: &[CachedAttachment],
    body: Option<BodyRewrite<'_>>,
) -> std::result::Result<bool, String> {
    let written = written_parts(list);
    let write = if list.is_empty() {
        AttachmentWrite::Clear(ATTACHMENTS_NONE)
    } else {
        AttachmentWrite::Replace(list)
    };
    db.write_attachments_checked(aster_id, expected_state, write, body, |current| {
        attachment_write_allowed(current, snapshot, &written)
    })
}

fn fail_pending_download(db: &Database, msg: &CachedMessage) {
    match db.write_attachments_checked(
        &msg.aster_id,
        Some(ATTACHMENTS_PENDING),
        AttachmentWrite::Clear(ATTACHMENTS_FAILED),
        None,
        |_| true,
    ) {
        Ok(true) => requeue_if_opened_since(db, msg),
        Ok(false) => {}
        Err(e) => tracing::warn!("marking attachments for {} unavailable failed: {}", msg.aster_id, e),
    }
}

fn requeue_if_opened_since(db: &Database, msg: &CachedMessage) {
    if msg.body_text.as_deref().is_some_and(is_ratchet_placeholder) && !db_body_is_placeholder(db, &msg.aster_id) {
        requeue_attachments(db, &msg.aster_id);
    }
}

fn requeue_attachments(db: &Database, aster_id: &str) {
    if let Err(e) = db.drop_attachment_parts(aster_id, ATTACHMENTS_PENDING) {
        tracing::warn!("attachment reset for {} failed: {}", aster_id, e);
    }
}

fn store_backlog_download(
    db: &Database,
    msg: &CachedMessage,
    meta_json: Option<&str>,
    list: &[CachedAttachment],
) -> std::result::Result<bool, String> {
    let body = msg.body_text.clone().unwrap_or_default();
    let cleaned = crate::message_render::strip_legacy_note(&body);
    let rewrite_needed = cleaned.is_some() || meta_json != msg.raw_headers.as_deref();
    let new_body = cleaned.unwrap_or(body);
    let rewrite = rewrite_needed.then(|| BodyRewrite {
        seen_raw_headers: msg.raw_headers.as_deref(),
        seen_body: msg.body_text.as_deref(),
        body: &new_body,
        raw_headers: meta_json,
    });
    store_checked_download(db, &msg.aster_id, None, msg.raw_headers.as_deref(), list, rewrite)
}

fn parse_envelope_attachments(v: &serde_json::Value) -> Vec<EnvelopeAttachment> {
    if let Some(listed) = envelope_attachment_manifest(v) {
        return listed;
    }
    let Some(entries) = v.get("attachment_keys").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut seen_seq: HashSet<i64> = HashSet::new();
    let mut keyed: Vec<EnvelopeAttachment> = Vec::new();
    let mut unkeyed: Vec<EnvelopeAttachment> = Vec::new();
    for entry in entries {
        if !entry.is_object() {
            continue;
        }
        let seq = entry.get("seq").and_then(|x| x.as_i64());
        let parsed = EnvelopeAttachment {
            seq,
            filename: json_trimmed_string(entry, "filename"),
            content_type: normalize_content_type(json_trimmed_string(entry, "content_type")),
            content_id: json_trimmed_string(entry, "content_id"),
            size: entry.get("size").and_then(|x| x.as_i64()).filter(|n| *n >= 0),
            key: json_trimmed_string(entry, "key"),
            ..Default::default()
        };
        match seq {
            Some(s) => {
                if !seen_seq.insert(s) {
                    continue;
                }
                keyed.push(parsed);
            }
            None => unkeyed.push(parsed),
        }
    }
    keyed.sort_by_key(|a| a.seq.unwrap_or(0));
    keyed.extend(unkeyed);
    keyed
}

fn attachment_display_name(a: &EnvelopeAttachment) -> String {
    a.filename
        .clone()
        .unwrap_or_else(|| ATTACHMENT_PLACEHOLDER_NAME.to_string())
}

const ATTACHMENT_INLINE_DOWNLOADS_PER_PASS: usize = 25;
const ATTACHMENT_BACKLOG_BATCH: usize = 25;
const ATTACHMENT_BACKLOG_PER_PASS: usize = 100;
const ATTACHMENT_BACKLOG_CONCURRENCY: usize = 4;
const ATTACHMENT_BACKLOG_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);
const ATTACHMENT_MAX_ATTEMPTS: i64 = 5;

enum AttachmentFetchError {
    Transport(String),
    Permanent(String),
    Content(String),
}

fn api_status_code(message: &str) -> Option<u16> {
    message
        .split_whitespace()
        .next()
        .map(|token| token.trim_end_matches(':'))
        .and_then(|token| token.parse::<u16>().ok())
}

fn is_transient_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || (500..600).contains(&status)
}

fn is_permanent_status(status: u16) -> bool {
    matches!(status, 404 | 410)
}

fn classify_api_error(e: BridgeError) -> AttachmentFetchError {
    match e {
        BridgeError::Network(_) | BridgeError::Auth(_) => {
            AttachmentFetchError::Transport(e.to_string())
        }
        BridgeError::Crypto(_) => AttachmentFetchError::Permanent(e.to_string()),
        BridgeError::Api(ref message) => match api_status_code(message) {
            Some(status) if is_transient_status(status) => {
                AttachmentFetchError::Transport(e.to_string())
            }
            Some(status) if is_permanent_status(status) => {
                AttachmentFetchError::Permanent(e.to_string())
            }
            _ => AttachmentFetchError::Content(e.to_string()),
        },
        other => AttachmentFetchError::Content(other.to_string()),
    }
}

fn classify_decrypt_error(e: BridgeError) -> AttachmentFetchError {
    match e {
        BridgeError::Crypto(_) => AttachmentFetchError::Permanent(e.to_string()),
        other => AttachmentFetchError::Content(other.to_string()),
    }
}

fn key_entry(a: &EnvelopeAttachment) -> AttachmentKeyEntry {
    AttachmentKeyEntry {
        key: a.key.clone(),
        filename: a.filename.clone(),
        content_type: Some(a.content_type.clone()),
        content_id: a.content_id.clone(),
        size: a.size,
        sha256: a.sha256.clone(),
        is_inline: a.is_inline,
        from_manifest: a.from_manifest,
    }
}

fn cached_attachment_entries(raw_headers: Option<&str>) -> Vec<EnvelopeAttachment> {
    let Some(raw) = raw_headers else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(list) = parsed.get("attachments").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    list.iter()
        .filter(|e| e.is_object())
        .map(|e| EnvelopeAttachment {
            seq: e.get("seq").and_then(|x| x.as_i64()),
            filename: json_trimmed_string(e, "name").filter(|n| n != ATTACHMENT_PLACEHOLDER_NAME),
            content_type: normalize_content_type(json_trimmed_string(e, "type")),
            content_id: json_trimmed_string(e, "cid"),
            size: e.get("size").and_then(|x| x.as_i64()).filter(|n| *n >= 0),
            key: json_trimmed_string(e, "key"),
            sha256: json_trimmed_string(e, "sha256"),
            is_inline: e.get("inline").and_then(|x| x.as_bool()),
            from_manifest: e.get("listed").and_then(|x| x.as_bool()).unwrap_or(false),
        })
        .collect()
}

fn entry_for_row(
    entries: &[EnvelopeAttachment],
    seq: i64,
    position: usize,
) -> Option<&EnvelopeAttachment> {
    entries.iter().find(|e| e.seq == Some(seq)).or_else(|| {
        if entries.iter().all(|e| e.seq.is_none()) {
            entries.get(position)
        } else {
            None
        }
    })
}

fn expected_attachment_count(item: &MailItem, entries: &[EnvelopeAttachment]) -> usize {
    let declared = item.attachment_count.map(|n| n.max(0) as usize);
    if entries.is_empty() && declared == Some(0) {
        return 0;
    }
    let flagged = usize::from(item.has_attachments == Some(true));
    entries.len().max(declared.unwrap_or(0)).max(flagged)
}

fn cached_meta_object(raw_headers: Option<&str>) -> serde_json::Map<String, serde_json::Value> {
    raw_headers
        .and_then(|r| serde_json::from_str::<serde_json::Value>(r).ok())
        .and_then(|v| match v {
            serde_json::Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default()
}

fn merge_attachment_meta(raw_headers: Option<&str>, entries: &[EnvelopeAttachment], unsigned: bool) -> String {
    let mut map = cached_meta_object(raw_headers);
    map.insert(
        "attachment_count".to_string(),
        serde_json::json!(entries.len()),
    );
    map.insert("attachments".to_string(), attachment_meta_json(entries));
    if !unsigned && entries.iter().any(|e| e.from_manifest) {
        map.remove(ATTACHMENT_LIST_UNREADABLE_META_KEY);
    }
    if unsigned && !entries.is_empty() {
        map.insert(
            crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG.to_string(),
            serde_json::json!(true),
        );
    }
    serde_json::Value::Object(map).to_string()
}

pub(crate) fn trust_local_attachments(db: &Database, aster_id: &str) -> Result<(), String> {
    let Some(cached) = db.get_cached_message(aster_id)? else {
        return Ok(());
    };
    let Some(mut meta) = cached
        .raw_headers
        .as_deref()
        .and_then(|r| serde_json::from_str::<serde_json::Value>(r).ok())
    else {
        return Ok(());
    };
    let Some(map) = meta.as_object_mut() else {
        return Ok(());
    };
    if map.remove(crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG).is_none() {
        return Ok(());
    }
    db.set_cached_raw_headers(aster_id, &meta.to_string())
}

fn mark_attachments_unverified(raw_headers: Option<&str>) -> String {
    let mut map = cached_meta_object(raw_headers);
    map.insert(
        crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG.to_string(),
        serde_json::json!(true),
    );
    serde_json::Value::Object(map).to_string()
}

const ADDRESS_META_VERSION_KEY: &str = "addresses_v";
const SENDER_META_VERSION_KEY: &str = "sender_v";
const SENDER_META_VERSION: i64 = 2;

#[derive(Debug, Clone, Default, PartialEq)]
struct EnvelopeAddresses {
    cc: Option<String>,
    bcc: Option<String>,
    reply_to: Option<String>,
}

impl EnvelopeAddresses {
    fn from_envelope(envelope: &serde_json::Value) -> Self {
        Self {
            cc: crate::address::envelope_cc(envelope),
            bcc: crate::address::envelope_bcc(envelope),
            reply_to: crate::address::envelope_reply_to(envelope),
        }
    }

    fn is_empty(&self) -> bool {
        self.cc.is_none() && self.bcc.is_none() && self.reply_to.is_none()
    }

    fn write_to(&self, meta: &mut serde_json::Map<String, serde_json::Value>) {
        for (key, value) in [("cc", &self.cc), ("bcc", &self.bcc), ("reply_to", &self.reply_to)] {
            if let Some(v) = value {
                meta.insert(key.to_string(), serde_json::json!(v));
            }
        }
        meta.insert(ADDRESS_META_VERSION_KEY.to_string(), serde_json::json!(1));
    }
}

fn cached_meta_map(db: &Database, aster_id: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    let existing = db.get_cached_message(aster_id).ok()??;
    meta_map_of(&existing)
}

fn meta_map_of(msg: &CachedMessage) -> Option<serde_json::Map<String, serde_json::Value>> {
    match serde_json::from_str::<serde_json::Value>(msg.raw_headers.as_deref()?).ok()? {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}

fn sender_needs_notice(
    db: &Database,
    origin: crate::crypto::envelope::EnvelopeOrigin,
    sender_address: &str,
    opened: Option<&crate::crypto::pgp_mime::DecryptedMime>,
) -> bool {
    use crate::crypto::envelope::EnvelopeOrigin;
    use crate::crypto::internal_send::{
        claims_aster_identity, is_aster_system_address, unsigned_sender_needs_notice,
    };

    if opened.is_some_and(|opened| own_signature_confirms(db, sender_address, opened)) {
        return false;
    }
    let outer = match origin {
        EnvelopeOrigin::SelfAuthored => false,
        EnvelopeOrigin::UnsignedPgp => unsigned_sender_needs_notice(db, sender_address),
        EnvelopeOrigin::Inbound => {
            !is_aster_system_address(sender_address) && claims_aster_identity(db, sender_address)
        }
        EnvelopeOrigin::UnprotectedKey => claims_aster_identity(db, sender_address),
    };
    let inner = opened.is_some_and(|opened| {
        if origin.authenticated() {
            !opened.confirms_sender(sender_address)
        } else {
            unsigned_sender_needs_notice(db, sender_address)
        }
    });
    outer || inner
}

fn own_signature_confirms(
    db: &Database,
    sender_address: &str,
    opened: &crate::crypto::pgp_mime::DecryptedMime,
) -> bool {
    db.aster_sender_scope().is_some_and(|scope| {
        scope.is_own_address(sender_address) && opened.is_signed_by_owner_as(|address| scope.is_own_address(address))
    })
}

fn opened_body(
    db: &Database,
    sender_address: &str,
    opened: &crate::crypto::pgp_mime::DecryptedMime,
) -> (String, bool) {
    let (body, is_html) = opened.body().unwrap_or_default();
    let is_html = is_html
        || (opened.is_bare()
            && crate::message_render::has_html_marks(&body)
            && crate::crypto::internal_send::claims_aster_identity(db, sender_address));
    (body, is_html)
}

fn envelope_files(item: &MailItem, parsed: &serde_json::Value, opened_parts: usize) -> (Vec<EnvelopeAttachment>, usize) {
    let mut attachments = parse_envelope_attachments(parsed);
    let mut expected = expected_attachment_count(item, &attachments);
    if opened_parts > 0 {
        let listed = attachments.len();
        attachments.retain(|a| !listed_placeholder(a));
        expected = if attachments.is_empty() {
            0
        } else {
            expected.saturating_sub(listed - attachments.len()).max(attachments.len())
        };
    }
    (attachments, expected)
}

fn files_outside_signature(attachments: &[EnvelopeAttachment], expected: usize, opened_parts: usize) -> bool {
    !attachments.is_empty() || expected > opened_parts
}

fn limit_cached_body(body: &mut String) {
    const MAX_CACHED_BODY_BYTES: usize = 5 * 1024 * 1024;
    if body.len() > MAX_CACHED_BODY_BYTES {
        let mut end = MAX_CACHED_BODY_BYTES;
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        body.truncate(end);
        body.push_str("\n[truncated]");
    }
}

fn envelope_body(parsed: &serde_json::Value) -> (Option<String>, bool) {
    let html = json_str(parsed, "body_html")
        .or_else(|| json_str(parsed, "html_body"))
        .or_else(|| json_str(parsed, "html"));
    let is_html = html.is_some();
    let body = html
        .or_else(|| json_str(parsed, "body_text"))
        .or_else(|| json_str(parsed, "text_body"))
        .or_else(|| json_str(parsed, "body"))
        .or_else(|| json_str(parsed, "text"));
    (body, is_html)
}

fn envelope_plain_text(parsed: &serde_json::Value) -> Option<String> {
    json_str(parsed, "body_text").or_else(|| json_str(parsed, "text_body"))
}

fn sender_verdict_outdated(meta: &serde_json::Map<String, serde_json::Value>) -> bool {
    let is_set = |key: &str| meta.get(key).and_then(serde_json::Value::as_bool).unwrap_or(false);
    is_set("sender_unverified")
        && !is_set(crate::db::SENDER_HELD_META_KEY)
        && meta.get(SENDER_META_VERSION_KEY).and_then(serde_json::Value::as_i64).unwrap_or(0) < SENDER_META_VERSION
        && !meta.contains_key("draft_api")
}

#[allow(clippy::too_many_arguments)]
fn rejudge_cached_sender(
    db: &Database,
    folder: &str,
    item: &MailItem,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
) -> bool {
    let Ok(Some(cached)) = db.get_cached_message(&item.id) else {
        return false;
    };
    let Some(mut meta) = meta_map_of(&cached) else {
        return false;
    };
    if !sender_verdict_outdated(&meta) || db.aster_sender_scope().is_none() {
        return false;
    }
    let Some(cached_body) = cached.body_text.as_deref() else {
        return false;
    };
    let Ok((plaintext, origin)) = decrypt_envelope_noting_origin_with_external_key(
        &item.encrypted_envelope,
        Some(&item.envelope_nonce),
        passphrase,
        identity_key,
        previous_keys,
        inbound_keys,
        external_key,
    ) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&plaintext) else {
        return false;
    };
    let same_sender = crate::threading::addresses_in(cached.sender.as_deref().unwrap_or(""))
        == crate::threading::addresses_in(extract_from_field(&parsed).as_deref().unwrap_or(""));
    let sender_address = envelope_sender_address(&parsed);
    let (envelope_text, envelope_is_html) = envelope_body(&parsed);
    let opened = envelope_text.as_deref().and_then(|body| {
        crate::crypto::pgp_mime::open_armored_body(body, identity_key, previous_keys, passphrase, external_key)
    });
    let (mut body, is_html) = match opened.as_ref() {
        Some(opened) => opened_body(db, &sender_address, opened),
        None => (envelope_text.unwrap_or_default(), envelope_is_html),
    };
    limit_cached_body(&mut body);
    let same_message = same_sender
        && crate::crypto::ratchet::find_ratchet_object(&parsed).is_none()
        && crate::db::strip_c0_controls(&body) == cached_body;
    let keeps_notice = !same_message || sender_needs_notice(db, origin, &sender_address, opened.as_ref());
    meta.insert(SENDER_META_VERSION_KEY.to_string(), serde_json::json!(SENDER_META_VERSION));
    if !keeps_notice {
        meta.remove("sender_unverified");
    }
    let own_signed = opened.as_ref().filter(|opened| {
        !keeps_notice && !origin.authenticated() && own_signature_confirms(db, &sender_address, opened)
    });
    if let Some(opened) = own_signed {
        let opened_parts = opened.attachments.len();
        let (attachments, expected) = envelope_files(item, &parsed, opened_parts);
        if files_outside_signature(&attachments, expected, opened_parts) {
            meta.insert(crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG.to_string(), serde_json::json!(true));
        }
    }
    let gains_html = same_message && is_html && meta.get("is_html").and_then(serde_json::Value::as_bool) == Some(false);
    if gains_html {
        meta.insert("is_html".to_string(), serde_json::json!(true));
    }
    let unchanged = keeps_notice && !gains_html;
    let raw = serde_json::Value::Object(meta).to_string();
    let written = if unchanged {
        db.set_cached_raw_headers(&item.id, &raw)
    } else {
        db.update_opened_body(&item.id, cached_body, &raw)
    };
    if let Err(e) = written {
        tracing::warn!("sender check not saved for {}: {}", item.id, e);
        return false;
    }
    if unchanged {
        return false;
    }
    if cached.imap_uid > 0 {
        let _ = db.remove_uid_mapping(cached.imap_uid as i64, folder);
    }
    let _ = db.assign_uid_if_missing(folder, &item.id);
    true
}

#[allow(clippy::too_many_arguments)]
fn backfill_cached_addresses(
    db: &Database,
    folder: &str,
    item: &MailItem,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
) -> bool {
    let Ok(Some(cached)) = db.get_cached_message(&item.id) else {
        return false;
    };
    let Some(mut meta) = meta_map_of(&cached) else {
        return false;
    };
    if meta.contains_key(ADDRESS_META_VERSION_KEY) || meta.contains_key("draft_api") {
        return false;
    }
    let Ok(plaintext) = decrypt_envelope_with_external_key(
        &item.encrypted_envelope,
        Some(&item.envelope_nonce),
        passphrase,
        identity_key,
        previous_keys,
        inbound_keys,
        external_key,
    ) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&plaintext) else {
        return false;
    };
    let addresses = EnvelopeAddresses::from_envelope(&parsed);
    let sealed_cc = meta
        .contains_key(SEALED_DETAILS_META_KEY)
        .then(|| meta.get("cc").cloned());
    addresses.write_to(&mut meta);
    if let Some(sealed_cc) = sealed_cc {
        match sealed_cc {
            Some(cc) => meta.insert("cc".to_string(), cc),
            None => meta.remove("cc"),
        };
    }
    let raw = serde_json::Value::Object(meta).to_string();
    if let Err(e) = db.set_cached_raw_headers(&item.id, &raw) {
        tracing::warn!("address backfill failed for {}: {}", item.id, e);
        return false;
    }
    if addresses.is_empty() {
        return false;
    }
    if cached.imap_uid > 0 {
        let _ = db.remove_uid_mapping(cached.imap_uid as i64, folder);
    }
    let _ = db.assign_uid_if_missing(folder, &item.id);
    true
}



#[allow(clippy::too_many_arguments)]
async fn fetch_and_decrypt_attachments(
    client: &ApiClient,
    access_token: &str,
    mail_id: &str,
    entries: &[EnvelopeAttachment],
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    external_key: Option<&ExternalPgpKey>,
    owner: Option<[u8; 16]>,
    timeout: Option<std::time::Duration>,
    raw_rows_allowed: bool,
    unlisted_open_row: &mut bool,
) -> std::result::Result<Vec<CachedAttachment>, AttachmentFetchError> {
    let resp = client
        .list_attachments_for_mail(access_token, mail_id, timeout)
        .await
        .map_err(classify_api_error)?;
    let rows = rows_of_message(resp.attachments, mail_id);
    if rows.is_empty() {
        return Err(AttachmentFetchError::Permanent(
            "server returned no attachment rows".to_string(),
        ));
    }
    let entries: Vec<EnvelopeAttachment> = entries.to_vec();
    let passphrase = Zeroizing::new(passphrase.to_vec());
    let identity_key = identity_key.map(str::to_string);
    let previous_keys = Zeroizing::new(previous_keys.to_vec());
    let external_key = external_key.cloned();
    let (list, found) = tokio::task::spawn_blocking(move || {
        let list = crate::crypto::login_salt_guard::with_owner(owner, || {
            decrypt_listed_rows(
                &rows,
                &entries,
                &passphrase,
                identity_key.as_deref(),
                &previous_keys,
                external_key.as_ref(),
                raw_rows_allowed,
            )
        });
        let found = list.as_ref().is_ok_and(|list| has_unsealed_delivery(&rows, &entries, list));
        (list, found)
    })
    .await
    .map_err(|e| AttachmentFetchError::Content(format!("attachment decrypt task: {}", e)))?;
    *unlisted_open_row = found;
    list
}

fn has_unsealed_delivery(
    rows: &[crate::api_client::AttachmentResponse],
    entries: &[EnvelopeAttachment],
    delivered: &[CachedAttachment],
) -> bool {
    !entries.iter().any(|e| e.from_manifest)
        && delivered.iter().any(|part| {
            rows.iter()
                .find(|row| row.seq_num as i64 == part.seq)
                .is_some_and(anyone_could_write_row)
        })
}

fn anyone_could_write_row(row: &crate::api_client::AttachmentResponse) -> bool {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let decoded = |value: &str| STANDARD.decode(value.trim()).unwrap_or_default();
    let is_unkeyed = |nonce: &[u8]| nonce.len() == 12 && nonce.iter().all(|byte| *byte == 0);
    if is_unkeyed(&decoded(&row.data_nonce)) {
        return true;
    }
    is_unkeyed(&decoded(&row.meta_nonce))
        && serde_json::from_slice::<serde_json::Value>(&decoded(&row.encrypted_meta)).is_ok_and(|meta| {
            let text = |name: &str| meta.get(name).and_then(|v| v.as_str());
            text("session_key").is_some_and(|key| {
                key.is_empty() || (text("filename").is_some() && text("content_type").is_some())
            })
        })
}

fn rows_of_message(
    mut rows: Vec<crate::api_client::AttachmentResponse>,
    mail_id: &str,
) -> Vec<crate::api_client::AttachmentResponse> {
    let listed = rows.len();
    rows.retain(|row| row.mail_item_id.eq_ignore_ascii_case(mail_id));
    if rows.len() < listed {
        tracing::warn!("skipping {} attachment rows of another message", listed - rows.len());
    }
    rows
}

fn decrypt_listed_rows(
    rows: &[crate::api_client::AttachmentResponse],
    entries: &[EnvelopeAttachment],
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    external_key: Option<&ExternalPgpKey>,
    raw_rows_allowed: bool,
) -> std::result::Result<Vec<CachedAttachment>, AttachmentFetchError> {
    let envelope_has_keys = entries.iter().any(|e| e.key.is_some());
    let mut out: Vec<CachedAttachment> = Vec::with_capacity(rows.len());
    for (position, row) in rows.iter().enumerate() {
        let seq = row.seq_num as i64;
        if out.iter().any(|a| a.seq == seq) {
            continue;
        }
        let entry = entry_for_row(entries, seq, position).map(key_entry);
        if entry.is_none() && !entries.is_empty() {
            tracing::warn!(
                "attachment row {} is not listed in the message envelope, skipping it",
                seq
            );
            continue;
        }
        let att = decrypt_attachment_with_external_key(
            row,
            entry.as_ref(),
            passphrase,
            identity_key,
            previous_keys,
            external_key,
            raw_rows_allowed && (!envelope_has_keys || entry.as_ref().is_some_and(|e| e.key.is_some())),
        )
        .map_err(classify_decrypt_error)?;
        out.push(CachedAttachment {
            seq: att.seq,
            name: att.filename,
            is_inline: att.is_inline || att.content_id.is_some(),
            content_type: att.content_type,
            content_id: att.content_id,
            size: att.data.len() as i64,
            data: att.data,
        });
    }
    if out.is_empty() {
        return Err(AttachmentFetchError::Permanent(
            "no attachment row is listed in the message envelope".to_string(),
        ));
    }
    if entries.iter().any(|e| e.from_manifest)
        && entries
            .iter()
            .any(|e| e.seq.is_none_or(|seq| !out.iter().any(|a| a.seq == seq)))
    {
        return Err(AttachmentFetchError::Content(
            "a listed attachment has no server row".to_string(),
        ));
    }
    out.sort_by_key(|a| a.seq);
    Ok(out)
}

async fn refresh_attachment_keys(
    client: &ApiClient,
    access_token: &str,
    aster_id: &str,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    folder: &str,
    external_key: Option<&ExternalPgpKey>,
) -> std::result::Result<RefreshedKeys, AttachmentFetchError> {
    let item = client
        .fetch_mail_item(access_token, aster_id)
        .await
        .map_err(classify_api_error)?;
    let external_key_allowed =
        crate::crypto::external_pgp_key::external_key_allowed(folder, Some(&item.item_type));
    let external_key = external_key.filter(|_| external_key_allowed);
    let plaintext = decrypt_envelope_with_external_key(
        &item.encrypted_envelope,
        Some(&item.envelope_nonce),
        passphrase,
        identity_key,
        previous_keys,
        inbound_keys,
        external_key,
    )
    .map_err(|_| AttachmentFetchError::Content("envelope decrypt failed".to_string()))?;
    let parsed: serde_json::Value = serde_json::from_str(&plaintext)
        .map_err(|e| AttachmentFetchError::Content(format!("envelope parse: {}", e)))?;
    let sealed_ratchet = crate::crypto::ratchet::find_ratchet_object(&parsed).is_some();
    Ok(RefreshedKeys {
        entries: parse_envelope_attachments(&parsed),
        sealed_ratchet,
        external_key_allowed,
        none_listed: !sealed_ratchet && envelope_lists_no_attachments(&parsed),
        list_unreadable: !sealed_ratchet && envelope_list_unreadable(&parsed),
    })
}

struct RefreshedKeys {
    entries: Vec<EnvelopeAttachment>,
    sealed_ratchet: bool,
    external_key_allowed: bool,
    none_listed: bool,
    list_unreadable: bool,
}

const ITEM_TYPE_META_KEY: &str = "item_type";

fn cached_item_type(raw_headers: Option<&str>) -> Option<String> {
    raw_headers
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|meta| meta.get(ITEM_TYPE_META_KEY).and_then(|v| v.as_str()).map(str::to_string))
}

fn cached_without_encryption(raw_headers: Option<&str>) -> bool {
    raw_headers
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .is_some_and(|meta| crate::message_render::not_end_to_end_encrypted(&meta))
}

struct BacklogDownload {
    aster_id: String,
    folder: String,
    msg: CachedMessage,
    meta_json: Option<String>,
    result: std::result::Result<Vec<CachedAttachment>, AttachmentFetchError>,
}

#[allow(clippy::too_many_arguments)]
async fn download_backlog_item(
    client: &ApiClient,
    access_token: &str,
    aster_id: String,
    folder: String,
    msg: CachedMessage,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
) -> BacklogDownload {
    let mut entries = cached_attachment_entries(msg.raw_headers.as_deref());
    let mut meta_json = msg.raw_headers.clone();
    let cached_type = cached_item_type(msg.raw_headers.as_deref());
    let mut keys_unconfirmed = false;
    let mut raw_rows_allowed = message_body_opened(msg.body_text.as_deref())
        && !attachment_list_unreadable(msg.raw_headers.as_deref());
    let mut external_key = crate::crypto::external_pgp_key::external_key_for(
        external_key,
        &folder,
        cached_type.as_deref(),
    );
    if cached_without_encryption(msg.raw_headers.as_deref()) {
        return BacklogDownload {
            aster_id,
            folder,
            msg,
            meta_json,
            result: Err(AttachmentFetchError::Permanent(
                "the message was stored without end-to-end encryption".to_string(),
            )),
        };
    }
    if listed_no_attachments(msg.raw_headers.as_deref()) {
        return BacklogDownload {
            aster_id,
            folder,
            msg,
            meta_json,
            result: Ok(Vec::new()),
        };
    }
    if entries.iter().all(|e| e.key.is_none()) {
        match refresh_attachment_keys(
            client,
            access_token,
            &aster_id,
            passphrase,
            identity_key,
            previous_keys,
            inbound_keys,
            &folder,
            external_key,
        )
        .await
        {
            Ok(refreshed) if refreshed.none_listed => {
                let mut map = cached_meta_object(msg.raw_headers.as_deref());
                mark_no_attachments_listed(&mut map);
                return BacklogDownload {
                    aster_id,
                    folder,
                    msg,
                    meta_json: Some(serde_json::Value::Object(map).to_string()),
                    result: Ok(Vec::new()),
                };
            }
            Ok(refreshed) if !refreshed.entries.is_empty() => {
                raw_rows_allowed &= !refreshed.list_unreadable;
                meta_json = Some(merge_attachment_meta(
                    msg.raw_headers.as_deref(),
                    &refreshed.entries,
                    refreshed.sealed_ratchet,
                ));
                entries = refreshed.entries;
                external_key = external_key.filter(|_| refreshed.external_key_allowed);
            }
            Ok(refreshed) => {
                raw_rows_allowed &= !refreshed.list_unreadable;
                if refreshed.sealed_ratchet && entries.is_empty() {
                    meta_json = Some(mark_attachments_unverified(msg.raw_headers.as_deref()));
                }
                external_key = external_key.filter(|_| refreshed.external_key_allowed);
            }
            Err(AttachmentFetchError::Transport(e)) => {
                tracing::debug!("attachment key refresh for {} deferred: {}", aster_id, e);
                return BacklogDownload {
                    aster_id,
                    folder,
                    msg,
                    meta_json,
                    result: Err(AttachmentFetchError::Transport(e)),
                };
            }
            Err(AttachmentFetchError::Permanent(e)) => {
                tracing::debug!("attachment key refresh for {} skipped: {}", aster_id, e);
                raw_rows_allowed = false;
            }
            Err(AttachmentFetchError::Content(e)) => {
                tracing::debug!("attachment key refresh for {} skipped: {}", aster_id, e);
                keys_unconfirmed = raw_rows_allowed;
                raw_rows_allowed = false;
            }
        }
    }
    let mut unlisted_open_row = false;
    let result = fetch_and_decrypt_attachments(
        client,
        access_token,
        &aster_id,
        &entries,
        passphrase,
        identity_key,
        previous_keys,
        external_key,
        inbound_keys.iter().find_map(|key| key.owner),
        Some(crate::api_client::ATTACHMENT_TRANSFER_TIMEOUT),
        raw_rows_allowed,
        &mut unlisted_open_row,
    )
    .await
    .map_err(|e| match e {
        AttachmentFetchError::Permanent(e) if keys_unconfirmed => AttachmentFetchError::Content(e),
        other => other,
    });
    if unlisted_open_row && result.is_ok() {
        meta_json = Some(mark_attachments_unverified(meta_json.as_deref()));
    }
    BacklogDownload {
        aster_id,
        folder,
        msg,
        meta_json,
        result,
    }
}

#[allow(clippy::too_many_arguments)]
async fn backfill_pending_attachments(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
    skip: &HashSet<String>,
) -> Vec<String> {
    use futures_util::StreamExt;

    let mut updated: Vec<String> = Vec::new();
    let mut unavailable: usize = 0;
    let deadline = std::time::Instant::now() + ATTACHMENT_BACKLOG_BUDGET;
    let mut tried: HashSet<String> = HashSet::new();
    let mut stop = false;

    while !stop && tried.len() < ATTACHMENT_BACKLOG_PER_PASS && std::time::Instant::now() < deadline
    {
        let limit = (skip.len() + tried.len() + ATTACHMENT_BACKLOG_BATCH) as i64;
        let backlog = match db.list_attachment_backlog(limit) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("attachment backlog query failed: {}", e);
                break;
            }
        };
        let mut batch: Vec<(String, String, CachedMessage)> = Vec::new();
        for (aster_id, folder) in backlog {
            if batch.len() >= ATTACHMENT_BACKLOG_BATCH {
                break;
            }
            if skip.contains(&aster_id) || !tried.insert(aster_id.clone()) {
                continue;
            }
            let Ok(Some(msg)) = db.get_cached_message(&aster_id) else {
                continue;
            };
            batch.push((aster_id, folder, msg));
        }
        if batch.is_empty() {
            break;
        }

        let halted = std::sync::atomic::AtomicBool::new(false);
        let mut downloads = futures_util::stream::iter(batch)
            .take_while(|_| {
                let go_on = !halted.load(std::sync::atomic::Ordering::Relaxed)
                    && std::time::Instant::now() < deadline;
                std::future::ready(go_on)
            })
            .enumerate()
            .map(|(position, (aster_id, folder, msg))| async move {
                let download = download_backlog_item(
                    client,
                    access_token,
                    aster_id,
                    folder,
                    msg,
                    passphrase,
                    identity_key,
                    previous_keys,
                    inbound_keys,
                    external_key,
                )
                .await;
                (position, download)
            })
            .buffer_unordered(ATTACHMENT_BACKLOG_CONCURRENCY);

        let mut deferred: Option<(usize, String)> = None;
        while let Some((position, download)) = downloads.next().await {
            let BacklogDownload {
                aster_id,
                folder,
                msg,
                meta_json,
                result,
            } = download;
            match result {
                Ok(list) => {
                    match store_backlog_download(db, &msg, meta_json.as_deref(), &list) {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::debug!("attachment list for {} changed during download, discarding it", aster_id);
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!("attachment store for {} failed: {}", aster_id, e);
                            continue;
                        }
                    }
                    if msg.imap_uid > 0 {
                        let _ = db.remove_uid_mapping(msg.imap_uid as i64, &folder);
                    }
                    let _ = db.assign_uid_if_missing(&folder, &aster_id);
                    tracing::info!(
                        "attachments for {} stored ({} part(s))",
                        aster_id,
                        list.len()
                    );
                    updated.push(aster_id);
                }
                Err(AttachmentFetchError::Transport(e)) => {
                    tracing::debug!("attachment download for {} deferred: {}", aster_id, e);
                    if !matches!(&deferred, Some((first, _)) if *first <= position) {
                        deferred = Some((position, aster_id));
                    }
                    halted.store(true, std::sync::atomic::Ordering::Relaxed);
                    stop = true;
                }
                Err(AttachmentFetchError::Permanent(e)) => {
                    fail_pending_download(db, &msg);
                    tracing::debug!("attachment download for {} unavailable: {}", aster_id, e);
                    unavailable += 1;
                    updated.push(aster_id);
                }
                Err(AttachmentFetchError::Content(e)) => {
                    let attempts = db.bump_attachment_attempts(&aster_id).unwrap_or(0);
                    tracing::debug!(
                        "attachment download for {} failed (attempt {}): {}",
                        aster_id,
                        attempts,
                        e
                    );
                    if attempts >= ATTACHMENT_MAX_ATTEMPTS {
                        fail_pending_download(db, &msg);
                        unavailable += 1;
                        updated.push(aster_id);
                    }
                }
            }
        }
        if let Some((_, aster_id)) = deferred {
            let _ = db.bump_attachment_attempts(&aster_id);
        }
    }
    if unavailable > 0 {
        tracing::info!(
            "{} message(s) have attachments this device cannot read; they will not be retried",
            unavailable
        );
    }
    updated
}

fn add_cached_attachment_note(db: &Database, cached: &CachedMessage) -> bool {
    let aster_id = cached.aster_id.as_str();
    let meta = mark_attachments_unverified(cached.raw_headers.as_deref());
    if let Err(e) = db.set_cached_raw_headers(aster_id, &meta) {
        tracing::warn!("attachment note for {} failed: {}", aster_id, e);
        return false;
    }
    if cached.imap_uid > 0 {
        if let Err(e) = db.remove_uid_mapping(cached.imap_uid as i64, &cached.folder) {
            tracing::warn!("uid of {} could not be retired: {}", aster_id, e);
            return false;
        }
    }
    if let Err(e) = db.assign_uid_if_missing(&cached.folder, aster_id) {
        tracing::warn!("uid of {} could not be reassigned: {}", aster_id, e);
        return false;
    }
    true
}

async fn recheck_attachment_notes(db: &Database, client: &ApiClient, access_token: &str) -> Vec<String> {
    let mut updated: Vec<String> = Vec::new();
    let queued = match db.queued_note_rechecks(ATTACHMENT_BACKLOG_PER_PASS as i64) {
        Ok(queued) => queued,
        Err(e) => {
            tracing::warn!("attachment note queue query failed: {}", e);
            return updated;
        }
    };
    for aster_id in queued {
        let msg = match db.get_cached_message(&aster_id) {
            Ok(Some(msg))
                if msg.attachments_state == ATTACHMENTS_STORED
                    && !crate::message_render::attachments_unverified(&serde_json::Value::Object(
                        cached_meta_object(msg.raw_headers.as_deref()),
                    )) =>
            {
                msg
            }
            Ok(_) => {
                let _ = db.drop_note_recheck(&aster_id);
                continue;
            }
            Err(_) => {
                let _ = db.defer_note_recheck(&aster_id);
                continue;
            }
        };
        let listed = client
            .list_attachments_for_mail(access_token, &aster_id, None)
            .await
            .map_err(classify_api_error);
        match listed {
            Ok(resp) => {
                let rows = rows_of_message(resp.attachments, &aster_id);
                let entries = cached_attachment_entries(msg.raw_headers.as_deref());
                let Ok(parts) = db.get_message_attachments(&aster_id) else {
                    let _ = db.defer_note_recheck(&aster_id);
                    continue;
                };
                if has_unsealed_delivery(&rows, &entries, &parts) {
                    if !add_cached_attachment_note(db, &msg) {
                        let _ = db.defer_note_recheck(&aster_id);
                        continue;
                    }
                    updated.push(aster_id.clone());
                }
                let _ = db.drop_note_recheck(&aster_id);
            }
            Err(AttachmentFetchError::Transport(e)) => {
                tracing::debug!("attachment note check for {} deferred: {}", aster_id, e);
                let _ = db.defer_note_recheck(&aster_id);
                break;
            }
            Err(AttachmentFetchError::Permanent(_)) => {
                let _ = db.drop_note_recheck(&aster_id);
            }
            Err(AttachmentFetchError::Content(e)) => {
                tracing::debug!("attachment note check for {} failed: {}", aster_id, e);
                let _ = db.defer_note_recheck(&aster_id);
            }
        }
    }
    updated
}

fn attachment_meta_json(attachments: &[EnvelopeAttachment]) -> serde_json::Value {
    serde_json::Value::Array(
        attachments
            .iter()
            .map(|a| {
                let mut map = serde_json::Map::new();
                if let Some(seq) = a.seq {
                    map.insert("seq".to_string(), serde_json::json!(seq));
                }
                map.insert("name".to_string(), serde_json::json!(attachment_display_name(a)));
                map.insert("type".to_string(), serde_json::json!(a.content_type));
                if let Some(size) = a.size {
                    map.insert("size".to_string(), serde_json::json!(size));
                }
                if let Some(cid) = &a.content_id {
                    map.insert("cid".to_string(), serde_json::json!(cid));
                }
                if let Some(key) = &a.key {
                    map.insert("key".to_string(), serde_json::json!(key));
                }
                if let Some(sha256) = &a.sha256 {
                    map.insert("sha256".to_string(), serde_json::json!(sha256));
                }
                if let Some(is_inline) = a.is_inline {
                    map.insert("inline".to_string(), serde_json::json!(is_inline));
                }
                if a.from_manifest {
                    map.insert("listed".to_string(), serde_json::json!(true));
                }
                serde_json::Value::Object(map)
            })
            .collect(),
    )
}

fn normalize_date_rfc3339(s: &str) -> String {
    let trimmed = s.trim();
    if chrono::DateTime::parse_from_rfc3339(trimmed).is_ok() {
        return trimmed.to_string();
    }
    match crate::imap::server::parse_datetime_lenient(trimmed) {
        Some(d) => d.to_rfc3339(),
        None => trimmed.to_string(),
    }
}

fn extract_from_field(v: &serde_json::Value) -> Option<String> {
    let from = v.get("from")?;
    if let Some(s) = from.as_str() {
        return Some(s.to_string());
    }
    let email = from.get("email").and_then(|x| x.as_str()).unwrap_or("");
    let name = from.get("name").and_then(|x| x.as_str()).unwrap_or("");
    let mailbox = crate::address::format_mailbox(name, email);
    if mailbox.is_empty() {
        None
    } else {
        Some(mailbox)
    }
}

fn extract_recipients(v: &serde_json::Value, key: &str) -> Option<String> {
    let arr = v.get(key)?.as_array()?;
    let mut parts = Vec::new();
    for r in arr {
        if let Some(s) = r.as_str() {
            parts.push(s.to_string());
        } else {
            let email = r.get("email").and_then(|x| x.as_str()).unwrap_or("");
            let name = r.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let mailbox = crate::address::format_mailbox(name, email);
            if !mailbox.is_empty() {
                parts.push(mailbox);
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CacheOutcome {
    was_new: bool,
    flags_changed: bool,
    inbound_decrypt_failed: bool,
    decrypt_failed: bool,
}

const FAILED_ENVELOPE_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const FAILED_ENVELOPE_MAX: usize = 5000;
const FAILED_ENVELOPE_TAIL: usize = 32;

static FAILED_ENVELOPES: OnceLock<StdMutex<HashMap<String, std::time::Instant>>> = OnceLock::new();

fn failed_envelopes() -> &'static StdMutex<HashMap<String, std::time::Instant>> {
    FAILED_ENVELOPES.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn envelope_key_fingerprint(
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
) -> String {
    use sha2::{Digest, Sha256};
    static SALT: OnceLock<[u8; 32]> = OnceLock::new();
    let salt = SALT.get_or_init(|| {
        use rand_core::RngCore;
        let mut bytes = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut bytes);
        bytes
    });
    let mut hasher = Sha256::new();
    hasher.update(salt);
    let mut part = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    };
    part(passphrase);
    part(identity_key.unwrap_or("").as_bytes());
    for key in previous_keys {
        part(key.as_bytes());
    }
    for candidate in inbound_keys {
        part(&candidate.ecdh_secret_d);
        part(candidate.pq_decap_key.as_deref().unwrap_or(&[]));
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn failed_envelope_key(fingerprint: &str, item: &MailItem) -> String {
    let envelope = item.encrypted_envelope.as_str();
    let mut tail_start = envelope.len().saturating_sub(FAILED_ENVELOPE_TAIL);
    while !envelope.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "{}|{}|{}|{}|{}",
        fingerprint,
        item.id,
        item.envelope_nonce,
        envelope.len(),
        &envelope[tail_start..]
    )
}

fn failed_recently(
    failures: &StdMutex<HashMap<String, std::time::Instant>>,
    key: &str,
    now: std::time::Instant,
) -> bool {
    let Ok(mut map) = failures.lock() else {
        return false;
    };
    match map.get(key) {
        Some(expires_at) if *expires_at > now => true,
        Some(_) => {
            map.remove(key);
            false
        }
        None => false,
    }
}

fn remember_failure(
    failures: &StdMutex<HashMap<String, std::time::Instant>>,
    key: String,
    now: std::time::Instant,
) {
    let Ok(mut map) = failures.lock() else {
        return;
    };
    if map.len() >= FAILED_ENVELOPE_MAX && !map.contains_key(&key) {
        map.retain(|_, expires_at| *expires_at > now);
        while map.len() >= FAILED_ENVELOPE_MAX {
            let Some(oldest) = map
                .iter()
                .min_by_key(|(_, expires_at)| **expires_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&oldest);
        }
    }
    map.insert(key, now + FAILED_ENVELOPE_TTL);
}

fn reconcile_server_flags(db: &Database, item: &MailItem) -> bool {
    if item.is_read.is_none() && item.is_starred.is_none() {
        return false;
    }
    let current = match db.get_message_flags_by_id(&item.id) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut new_flags = server_flags(current, item);
    if let Ok(pending) = db.pending_flag_values(&[item.id.as_str()]) {
        if let Some(pending) = pending.get(&item.id) {
            new_flags = with_pending_flags(new_flags, pending);
        }
    }
    if new_flags == current {
        return false;
    }
    db.set_message_flags_by_id(&item.id, new_flags).is_ok()
}

fn with_pending_flags(flags: i64, pending: &[(i64, bool)]) -> i64 {
    pending.iter().fold(flags, |flags, (bit, value)| {
        if *value {
            flags | bit
        } else {
            flags & !bit
        }
    })
}

fn server_flags(current: i64, item: &MailItem) -> i64 {
    let mut new_flags = current;
    if let Some(read) = item.is_read {
        if read {
            new_flags |= 1;
        } else {
            new_flags &= !1;
        }
    }
    if let Some(starred) = item.is_starred {
        if starred {
            new_flags |= 4;
        } else {
            new_flags &= !4;
        }
    }
    new_flags
}

enum CachedShortcut {
    Unchanged,
    FlagsOnly(i64),
}

fn cached_shortcut(
    state: Option<&CachedSyncState>,
    folder: &str,
    item: &MailItem,
) -> Option<CachedShortcut> {
    if !is_valid_item_id(&item.id) {
        return None;
    }
    let state = state?;
    if !state.body_cached
        || state.folder != folder
        || !state.uid_folders.iter().any(|f| f == folder)
    {
        return None;
    }
    let meta = state
        .raw_headers
        .as_deref()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    if let Some(serde_json::Value::Object(meta)) = meta {
        if !meta.contains_key(ADDRESS_META_VERSION_KEY) && !meta.contains_key("draft_api") {
            return None;
        }
        if sender_verdict_outdated(&meta) {
            return None;
        }
    }
    let new_flags = server_flags(state.flags, item);
    if new_flags == state.flags {
        Some(CachedShortcut::Unchanged)
    } else {
        Some(CachedShortcut::FlagsOnly(new_flags))
    }
}

fn learn_server_thread(db: &Database, state: Option<&CachedSyncState>, item: &MailItem) -> bool {
    let Some(token) = item.thread_token.as_deref().and_then(crate::threading::usable_server_thread) else {
        return false;
    };
    let Some(raw) = state.and_then(|state| state.raw_headers.as_deref()) else {
        return false;
    };
    let Ok(serde_json::Value::Object(meta)) = serde_json::from_str(raw) else {
        return false;
    };
    let known = meta.get(crate::threading::SERVER_THREAD_META_KEY).and_then(|v| v.as_str());
    if known.map(str::trim) == Some(token) {
        return false;
    }
    db.note_server_thread(&item.id, token).unwrap_or_else(|error| {
        tracing::warn!("a conversation could not be updated: {error}");
        false
    })
}

struct PreparedMessage {
    subject: Option<String>,
    sender: Option<String>,
    recipients: Option<String>,
    date: Option<String>,
    body_text: Option<String>,
    plain_text: Option<String>,
    is_html: bool,
    message_id: Option<String>,
    in_reply_to: Option<String>,
    references: Option<String>,
    addresses: EnvelopeAddresses,
    unsubscribe: UnsubscribeHeaders,
    attachments: Vec<EnvelopeAttachment>,
    expected_attachments: usize,
    unencrypted: bool,
    sender_unverified: bool,
    own_copy: bool,
    sealed_ratchet: bool,
    attachments_unlisted: bool,
    external_key_allowed: bool,
    none_listed: bool,
    list_unreadable: bool,
    decrypted_parts: Vec<CachedAttachment>,
}

enum Prepared {
    Done(CacheOutcome),
    Ready(PreparedMessage),
}

pub(crate) const RATCHET_PLACEHOLDER: &str = "[Aster Bridge can't open this end-to-end encrypted message yet. \
    Bridge tries again automatically, including after you update it. \
    You can also open it in the Aster web or mobile app.]";
pub(crate) const EARLIER_RATCHET_PLACEHOLDER: &str = "[This message is end-to-end encrypted with Aster's double-ratchet protocol. \
     Open it in the Aster web or mobile app to decrypt.]";

pub(crate) fn is_ratchet_placeholder(body: &str) -> bool {
    body == RATCHET_PLACEHOLDER || body == EARLIER_RATCHET_PLACEHOLDER
}

#[allow(clippy::too_many_arguments)]
fn prepare_mail_item(
    db: &Database,
    folder: &str,
    item: &MailItem,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
) -> Prepared {
    let external_key_allowed = crate::crypto::external_pgp_key::external_key_allowed(folder, Some(&item.item_type));
    let external_key = external_key.filter(|_| external_key_allowed);
    if !is_valid_item_id(&item.id) {
        tracing::warn!("rejecting message with invalid id format");
        return Prepared::Done(CacheOutcome::default());
    }

    if db.is_server_echo(&item.id) {
        if folder == "inbox" {
            return Prepared::Done(CacheOutcome::default());
        }
        let _ = db.forget_server_echo(&item.id);
    }

    if db.body_cached(&item.id) {
        let _ = db.set_folder_if_changed(&item.id, folder);
        let _ = db.assign_uid_if_missing(folder, &item.id);
        let addresses_added = backfill_cached_addresses(
            db,
            folder,
            item,
            passphrase,
            identity_key,
            previous_keys,
            inbound_keys,
            external_key,
        );
        let sender_cleared = rejudge_cached_sender(
            db,
            folder,
            item,
            passphrase,
            identity_key,
            previous_keys,
            inbound_keys,
            external_key,
        );
        let flags_changed = reconcile_server_flags(db, item);
        return Prepared::Done(CacheOutcome {
            was_new: false,
            flags_changed: flags_changed || addresses_added || sender_cleared,
            inbound_decrypt_failed: false,
            decrypt_failed: false,
        });
    }

    match db.replay_check_and_record(&item.id, &replay_marker(item)) {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("rejecting envelope nonce mismatch (replay/rollback)");
            return Prepared::Done(CacheOutcome::default());
        }
        Err(err) => {
            tracing::warn!(error = %err, "envelope nonce check unavailable, item deferred");
            return Prepared::Done(CacheOutcome::default());
        }
    }

    let mut fingerprint = envelope_key_fingerprint(passphrase, identity_key, previous_keys, inbound_keys);
    if crate::crypto::envelope::is_storage_key_envelope_nonce(&item.envelope_nonce) {
        fingerprint.push_str(&format!(
            ":{}",
            crate::crypto::envelope::storage_envelope_keys_generation()
        ));
    }
    if let Some(external) = external_key {
        fingerprint.push(':');
        fingerprint.push_str(external.fingerprint());
    }
    let failure_key = failed_envelope_key(&fingerprint, item);
    if failed_recently(failed_envelopes(), &failure_key, std::time::Instant::now()) {
        return Prepared::Done(CacheOutcome {
            inbound_decrypt_failed: crate::crypto::inbound::is_inbound_payload(
                &item.encrypted_envelope,
                &item.envelope_nonce,
            ),
            decrypt_failed: true,
            ..CacheOutcome::default()
        });
    }

    let plaintext_result = decrypt_envelope_noting_origin_with_external_key(
        &item.encrypted_envelope,
        Some(&item.envelope_nonce),
        passphrase,
        identity_key,
        previous_keys,
        inbound_keys,
        external_key,
    );

    let (plaintext, origin) = match plaintext_result {
        Ok(opened) => opened,
        Err(_) => {
            let inbound = crate::crypto::inbound::is_inbound_payload(
                &item.encrypted_envelope,
                &item.envelope_nonce,
            );
            if inbound {
                if inbound_keys.is_empty() {
                    tracing::error!(
                        "encrypted mail received but no inbound keys are loaded; sign in again to restore them"
                    );
                } else {
                    tracing::warn!("inbound envelope decrypt failed; item left uncached for retry");
                }
            } else {
                tracing::debug!("envelope decrypt skipped");
            }
            remember_failure(failed_envelopes(), failure_key, std::time::Instant::now());
            return Prepared::Done(CacheOutcome {
                inbound_decrypt_failed: inbound,
                decrypt_failed: true,
                ..CacheOutcome::default()
            });
        }
    };
    let origin_kind = Some(origin);
    let unencrypted = false;

    let parsed: serde_json::Value = match serde_json::from_str(&plaintext) {
        Ok(v) => v,
        Err(_) => serde_json::Value::Null,
    };

    let is_ratchet_envelope = crate::crypto::ratchet::find_ratchet_object(&parsed).is_some();

    let sender_address = envelope_sender_address(&parsed);
    let authenticated = origin_kind.is_some_and(crate::crypto::envelope::EnvelopeOrigin::authenticated);

    let subject = json_str(&parsed, "subject");
    let sender = extract_from_field(&parsed);
    let recipients = extract_recipients(&parsed, "to");
    let date = json_str(&parsed, "date")
        .map(|d| normalize_date_rfc3339(&d))
        .or_else(|| Some(normalize_date_rfc3339(&item.created_at)));
    let (mut body_text, mut is_html) = envelope_body(&parsed);
    if is_ratchet_envelope {
        body_text = Some(RATCHET_PLACEHOLDER.to_string());
        is_html = false;
    }
    let mut plain_text = envelope_plain_text(&parsed);
    let mut decrypted_parts = Vec::new();
    let opened = body_text
        .as_deref()
        .filter(|body| !is_ratchet_envelope && crate::crypto::pgp_mime::is_armored_message(body))
        .and_then(|armored| {
            crate::crypto::pgp_mime::open_armored_body(armored, identity_key, previous_keys, passphrase, external_key)
        });
    let sender_unverified =
        !is_ratchet_envelope && sender_needs_notice(db, origin, &sender_address, opened.as_ref());
    let own_signed = !origin.authenticated()
        && opened.as_ref().is_some_and(|opened| own_signature_confirms(db, &sender_address, opened));
    if let Some(opened) = opened {
        plain_text = opened.text.clone();
        let (body, html) = opened_body(db, &sender_address, &opened);
        body_text = Some(body);
        is_html = html;
        if !unencrypted {
            decrypted_parts = opened.attachments;
        }
    }
    let (attachments, mut expected_attachments) = envelope_files(item, &parsed, decrypted_parts.len());
    let none_listed = !unencrypted && !is_ratchet_envelope && envelope_lists_no_attachments(&parsed);
    if none_listed {
        expected_attachments = decrypted_parts.len();
    }
    let attachments_unlisted = attachments_need_a_listing(origin_kind, &attachments, expected_attachments)
        || (own_signed && files_outside_signature(&attachments, expected_attachments, decrypted_parts.len()));
    let plain_text = plain_text.filter(|text| is_html && crate::message_render::is_usable_plain_text(text));
    if let Some(body) = body_text.as_mut() {
        limit_cached_body(body);
    }
    let message_id = json_str(&parsed, "message_id")
        .or_else(|| json_str(&parsed, "messageId"))
        .or_else(|| envelope_header(&parsed, "message-id"));
    let in_reply_to = json_str(&parsed, "in_reply_to")
        .or_else(|| envelope_header(&parsed, "in-reply-to"));
    let references = json_str(&parsed, "references")
        .or_else(|| envelope_header(&parsed, "references"));
    let addresses = EnvelopeAddresses::from_envelope(&parsed);
    let unsubscribe = UnsubscribeHeaders::from_envelope(&parsed);
    Prepared::Ready(PreparedMessage {
        subject,
        sender,
        recipients,
        date,
        body_text,
        plain_text,
        is_html,
        message_id,
        in_reply_to,
        references,
        addresses,
        unsubscribe,
        attachments,
        expected_attachments,
        unencrypted,
        sender_unverified,
        own_copy: authenticated
            && !is_ratchet_envelope
            && !has_transit_headers(&parsed)
            && json_str(&parsed, "source").is_none(),
        sealed_ratchet: is_ratchet_envelope,
        attachments_unlisted,
        external_key_allowed,
        none_listed,
        list_unreadable: !unencrypted && !is_ratchet_envelope && envelope_list_unreadable(&parsed),
        decrypted_parts,
    })
}

fn attachments_need_a_listing(
    origin: Option<crate::crypto::envelope::EnvelopeOrigin>,
    listed: &[EnvelopeAttachment],
    expected: usize,
) -> bool {
    origin == Some(crate::crypto::envelope::EnvelopeOrigin::SelfAuthored)
        && (expected > listed.len() || !listed.iter().all(slot_bound_to_content))
}

fn slot_bound_to_content(listed: &EnvelopeAttachment) -> bool {
    listed.seq.is_some() && (listed.sha256.is_some() || listed.key.is_some())
}

fn commit_mail_item(
    db: &Database,
    folder: &str,
    item: &MailItem,
    prepared: PreparedMessage,
    downloaded: Option<Vec<CachedAttachment>>,
) -> CacheOutcome {
    commit_prepared(db, folder, item, prepared, downloaded, false)
}

fn commit_history_item(
    db: &Database,
    folder: &str,
    item: &MailItem,
    prepared: PreparedMessage,
) -> CacheOutcome {
    commit_prepared(db, folder, item, prepared, None, true)
}

fn on_demand_parts(entries: &[EnvelopeAttachment], count: usize) -> Vec<CachedAttachment> {
    let mut used: HashSet<i64> = HashSet::new();
    let mut parts: Vec<CachedAttachment> = Vec::new();
    for (position, entry) in entries.iter().enumerate() {
        let seq = entry.seq.unwrap_or(position as i64);
        if !used.insert(seq) {
            continue;
        }
        parts.push(CachedAttachment {
            seq,
            name: attachment_display_name(entry),
            content_type: entry.content_type.clone(),
            content_id: entry.content_id.clone(),
            is_inline: entry.is_inline.unwrap_or(false) || entry.content_id.is_some(),
            size: entry.size.unwrap_or(0),
            data: Vec::new(),
        });
    }
    let mut next = 0i64;
    while parts.len() < count {
        while used.contains(&next) {
            next += 1;
        }
        used.insert(next);
        parts.push(CachedAttachment {
            seq: next,
            name: ATTACHMENT_PLACEHOLDER_NAME.to_string(),
            content_type: DEFAULT_ATTACHMENT_CONTENT_TYPE.to_string(),
            content_id: None,
            is_inline: false,
            size: 0,
            data: Vec::new(),
        });
    }
    parts.sort_by_key(|a| a.seq);
    parts
}

fn listed_placeholder(entry: &EnvelopeAttachment) -> bool {
    crate::crypto::pgp_mime::is_placeholder_part(
        entry.filename.as_deref().unwrap_or_default(),
        &entry.content_type,
        entry.size.unwrap_or(0),
    )
}

fn stored_placeholder(part: &CachedAttachment) -> bool {
    let size = if part.data.is_empty() {
        part.size
    } else {
        part.data.len() as i64
    };
    crate::crypto::pgp_mime::is_placeholder_part(&part.name, &part.content_type, size)
}

fn merge_decrypted_parts(
    downloaded: Option<Vec<CachedAttachment>>,
    local: Vec<CachedAttachment>,
    server_count: usize,
) -> (Option<Vec<CachedAttachment>>, usize) {
    if local.is_empty() {
        return (downloaded, server_count);
    }
    let added = local.len();
    let downloaded = downloaded.map(|mut list| {
        list.retain(|part| !stored_placeholder(part));
        list
    });
    match downloaded {
        Some(mut list) if !list.is_empty() => {
            let next = list.iter().map(|a| a.seq).max().unwrap_or(-1) + 1;
            list.extend(local.into_iter().enumerate().map(|(offset, mut part)| {
                part.seq = next + offset as i64;
                part
            }));
            (Some(list), server_count + added)
        }
        _ if server_count == 0 => (Some(local), added),
        other => (other, server_count),
    }
}

fn replace_whole_data_url(body: &str, url: &str, replacement: &str) -> Option<String> {
    let mut out = String::new();
    let mut last = 0usize;
    for (start, _) in body.match_indices(url) {
        let end = start + url.len();
        if body[end..].starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')) {
            continue;
        }
        out.push_str(&body[last..start]);
        out.push_str(replacement);
        last = end;
    }
    if last == 0 {
        return None;
    }
    out.push_str(&body[last..]);
    Some(out)
}

fn point_data_urls_at_parts(body: &mut String, parts: &mut [CachedAttachment]) -> bool {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let mut changed = false;
    for part in parts.iter_mut() {
        let cid = part
            .content_id
            .as_deref()
            .map(crate::message_render::clean_content_id)
            .unwrap_or_default();
        if cid.is_empty()
            || cid.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            || part.data.is_empty()
            || !part.content_type.to_ascii_lowercase().starts_with("image/")
        {
            continue;
        }
        let url = format!("data:{};base64,{}", part.content_type, STANDARD.encode(&part.data));
        if let Some(rewritten) = replace_whole_data_url(body, &url, &format!("cid:{}", cid)) {
            *body = rewritten;
            part.is_inline = true;
            changed = true;
        }
    }
    changed
}

fn embed_images_in_body(
    db: &Database,
    aster_id: &str,
    prepared: &mut PreparedMessage,
    downloaded: &mut Option<Vec<CachedAttachment>>,
) {
    if !prepared.is_html || prepared.unencrypted {
        return;
    }
    let Some(body) = prepared.body_text.as_mut() else {
        return;
    };
    match downloaded {
        Some(list) if !list.is_empty() => {
            point_data_urls_at_parts(body, list);
        }
        _ => {
            if !body.contains("data:image/") {
                return;
            }
            let mut stored = db.get_message_attachments(aster_id).unwrap_or_default();
            if point_data_urls_at_parts(body, &mut stored) {
                *downloaded = Some(stored);
            }
        }
    }
}

const TRANSIT_HEADERS: [&str; 8] = [
    "received",
    "return-path",
    "delivered-to",
    "authentication-results",
    "list-id",
    "list-post",
    "list-unsubscribe",
    "mailing-list",
];

fn has_transit_headers(envelope: &serde_json::Value) -> bool {
    TRANSIT_HEADERS.iter().any(|name| envelope_header(envelope, name).is_some())
}

fn may_echo_own_send(db: &Database, folder: &str, prepared: &PreparedMessage) -> bool {
    if folder != "inbox" || !prepared.own_copy || prepared.sender_unverified {
        return false;
    }
    let Some(scope) = db.aster_sender_scope() else {
        return false;
    };
    if prepared.message_id.as_deref().is_none_or(|id| id.trim().is_empty()) {
        return false;
    }
    let senders = crate::threading::addresses_in(prepared.sender.as_deref().unwrap_or(""));
    if senders.is_empty() || !senders.iter().all(|sender| scope.is_own_address(sender)) {
        return false;
    }
    let mut recipients = crate::threading::addresses_in(prepared.recipients.as_deref().unwrap_or(""));
    recipients.extend(crate::threading::addresses_in(prepared.addresses.cc.as_deref().unwrap_or("")));
    recipients.extend(crate::threading::addresses_in(prepared.addresses.bcc.as_deref().unwrap_or("")));
    !recipients.is_empty() && !recipients.iter().any(|recipient| scope.is_own_address(recipient))
}

fn commit_prepared(
    db: &Database,
    folder: &str,
    item: &MailItem,
    mut prepared: PreparedMessage,
    downloaded: Option<Vec<CachedAttachment>>,
    on_demand: bool,
) -> CacheOutcome {
    if may_echo_own_send(db, folder, &prepared) {
        let recorded = db.note_server_echo(
            &item.id,
            prepared.message_id.as_deref().unwrap_or_default(),
            prepared.subject.as_deref(),
            prepared.recipients.as_deref(),
            prepared.date.as_deref(),
        );
        match recorded {
            Ok(true) => return CacheOutcome::default(),
            Ok(false) => {}
            Err(e) => tracing::warn!("echo of a sent mail not recorded for {}: {}", item.id, e),
        }
    }
    let local_parts = std::mem::take(&mut prepared.decrypted_parts);
    let (mut downloaded, attachment_count) =
        merge_decrypted_parts(downloaded, local_parts, prepared.expected_attachments);
    embed_images_in_body(db, &item.id, &mut prepared, &mut downloaded);
    let size = prepared
        .body_text
        .as_ref()
        .map(|b| b.len() as i64)
        .unwrap_or(0);
    let mut raw_headers_map = serde_json::Map::new();
    raw_headers_map.insert("is_html".to_string(), serde_json::json!(prepared.is_html));
    raw_headers_map.insert(ITEM_TYPE_META_KEY.to_string(), serde_json::json!(item.item_type));
    raw_headers_map.insert(
        "message_id".to_string(),
        serde_json::json!(prepared.message_id),
    );
    raw_headers_map.insert(
        "attachment_count".to_string(),
        serde_json::json!(attachment_count),
    );
    if let Some(ref value) = prepared.in_reply_to {
        raw_headers_map.insert("in_reply_to".to_string(), serde_json::json!(value));
    }
    if let Some(ref value) = prepared.references {
        raw_headers_map.insert("references".to_string(), serde_json::json!(value));
    }
    if let Some(token) = item.thread_token.as_deref().filter(|token| !token.is_empty()) {
        raw_headers_map.insert(
            crate::threading::SERVER_THREAD_META_KEY.to_string(),
            serde_json::json!(token),
        );
    }
    prepared.addresses.write_to(&mut raw_headers_map);
    prepared.unsubscribe.write_to(&mut raw_headers_map);
    if prepared.unencrypted {
        raw_headers_map.insert(
            crate::message_render::NOT_END_TO_END_ENCRYPTED_FLAG.to_string(),
            serde_json::json!(true),
        );
    }
    if prepared.sender_unverified {
        raw_headers_map.insert("sender_unverified".to_string(), serde_json::json!(true));
        if db.aster_sender_scope().is_some() {
            raw_headers_map.insert(SENDER_META_VERSION_KEY.to_string(), serde_json::json!(SENDER_META_VERSION));
        }
    }
    if prepared.none_listed {
        raw_headers_map.insert(NO_ATTACHMENTS_LISTED_META_KEY.to_string(), serde_json::json!(true));
    }
    if prepared.list_unreadable {
        raw_headers_map.insert(ATTACHMENT_LIST_UNREADABLE_META_KEY.to_string(), serde_json::json!(true));
    }
    if !prepared.attachments.is_empty() {
        raw_headers_map.insert(
            "attachments".to_string(),
            attachment_meta_json(&prepared.attachments),
        );
    }
    let mut raw_headers_meta = serde_json::Value::Object(raw_headers_map);
    if prepared.attachments_unlisted
        || (prepared.sealed_ratchet
            && (crate::message_render::has_listed_attachments(&raw_headers_meta) || prepared.expected_attachments > 0))
    {
        raw_headers_meta[crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG] = serde_json::json!(true);
    }
    if let Some(plain_text) = prepared.plain_text.as_ref() {
        if !crate::message_render::trust_notice(&raw_headers_meta).is_empty() {
            raw_headers_meta[crate::message_render::PLAIN_TEXT_META_KEY] = serde_json::json!(plain_text);
        }
    }
    let raw_headers_meta = raw_headers_meta.to_string();
    let bare_message_id = prepared
        .message_id
        .as_deref()
        .and_then(|m| crate::smtp::reply_thread::message_ids(m).into_iter().next());

    let was_new = match db.upsert_cached_message(
        &item.id,
        folder,
        prepared.subject.as_deref(),
        prepared.sender.as_deref(),
        prepared.recipients.as_deref(),
        prepared.date.as_deref(),
        size,
        prepared.body_text.as_deref(),
        Some(&raw_headers_meta),
    ) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("cache upsert failed for {}: {}", item.id, e);
            return CacheOutcome::default();
        }
    };
    if bare_message_id.is_some() {
        if let Err(e) = db.update_message_thread_and_msgid(&item.id, None, bare_message_id.as_deref()) {
            tracing::warn!("message id index failed for {}: {}", item.id, e);
        }
    }
    if was_new && folder == "sent" {
        if let Err(e) = db.adopt_server_echo_for(&item.id) {
            tracing::warn!("message id of the server's copy not adopted for {}: {}", item.id, e);
        }
    }
    let stored = match downloaded {
        Some(list) if !list.is_empty() && !prepared.unencrypted => {
            let snapshot = db.get_cached_message(&item.id).ok().flatten().and_then(|m| m.raw_headers);
            match store_downloaded_attachments(db, &item.id, snapshot.as_deref(), &list) {
                Ok(true) => true,
                Ok(false) => {
                    tracing::debug!("attachment files for {} do not match its list, downloading them later", item.id);
                    false
                }
                Err(e) => {
                    tracing::warn!("attachment store for {} failed: {}", item.id, e);
                    false
                }
            }
        }
        _ => false,
    };
    if !stored
        && attachment_count > 0
        && !crate::db::attachment_parts_known(db.attachments_state(&item.id).unwrap_or(ATTACHMENTS_NONE))
    {
        if prepared.unencrypted {
            let _ = db.set_attachments_state(&item.id, ATTACHMENTS_FAILED);
        } else {
            let parts = on_demand.then(|| on_demand_parts(&prepared.attachments, attachment_count));
            let deferred = parts.is_some_and(|parts| db.store_on_demand_attachments(&item.id, &parts).is_ok());
            if !deferred {
                let _ = db.set_attachments_state(&item.id, ATTACHMENTS_PENDING);
            }
        }
    }
    if let Err(e) = db.assign_uid_if_missing(folder, &item.id) {
        tracing::warn!("uid assign failed for {}: {}", item.id, e);
    }
    let flags_changed = reconcile_server_flags(db, item);
    CacheOutcome {
        was_new,
        flags_changed: flags_changed && !was_new,
        inbound_decrypt_failed: false,
        decrypt_failed: false,
    }
}

pub(crate) fn cache_mail_item(
    db: &Database,
    folder: &str,
    item: &MailItem,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
) -> CacheOutcome {
    cache_mail_item_with_external_key(db, folder, item, passphrase, identity_key, previous_keys, inbound_keys, None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cache_mail_item_with_external_key(
    db: &Database,
    folder: &str,
    item: &MailItem,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
) -> CacheOutcome {
    match prepare_mail_item(db, folder, item, passphrase, identity_key, previous_keys, inbound_keys, external_key) {
        Prepared::Done(outcome) => outcome,
        Prepared::Ready(prepared) => commit_mail_item(db, folder, item, prepared, None),
    }
}

#[allow(clippy::too_many_arguments)]
fn cache_history_item(
    db: &Database,
    folder: &str,
    item: &MailItem,
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
) -> CacheOutcome {
    match prepare_mail_item(db, folder, item, passphrase, identity_key, previous_keys, inbound_keys, external_key) {
        Prepared::Done(outcome) => outcome,
        Prepared::Ready(prepared) => commit_history_item(db, folder, item, prepared),
    }
}

pub fn cache_web_draft(
    db: &Database,
    draft_id: &str,
    content: &crate::crypto::draft::DraftContent,
    our_email: &str,
    date: &str,
    version: i64,
    reply_to_id: Option<&str>,
) -> bool {
    let recipients = if content.to_recipients.is_empty() {
        None
    } else {
        Some(content.to_recipients.join(", "))
    };
    let cc = content.cc_recipients.join(", ");
    let bcc = content.bcc_recipients.join(", ");
    let attachments = draft_cached_attachments(content);
    let meta = serde_json::json!({
        "is_html": true,
        "message_id": serde_json::Value::Null,
        "draft_api": true,
        "draft_version": version,
        "cc": cc,
        "bcc": bcc,
        "attachment_count": attachments.len(),
        "reply_to_id": reply_to_id,
    })
    .to_string();
    let subject = if content.subject.is_empty() {
        None
    } else {
        Some(content.subject.as_str())
    };
    let body = content.message.as_str();
    let was_new = db
        .upsert_cached_message(
            draft_id,
            "drafts",
            subject,
            Some(our_email),
            recipients.as_deref(),
            Some(date),
            body.len() as i64,
            Some(body),
            Some(&meta),
        )
        .unwrap_or(false);
    match db.replace_message_attachments(draft_id, &attachments) {
        Ok(()) => {
            let state = if attachments.is_empty() {
                ATTACHMENTS_NONE
            } else {
                ATTACHMENTS_STORED
            };
            if let Err(e) = db.set_attachments_state(draft_id, state) {
                tracing::warn!("draft attachment state failed for {}: {}", draft_id, e);
            }
        }
        Err(e) => tracing::warn!("draft attachment store failed for {}: {}", draft_id, e),
    }
    if let Err(e) = db.assign_uid_if_missing("drafts", draft_id) {
        tracing::warn!("draft uid assign failed for {}: {}", draft_id, e);
    }
    match db.get_message_flags_by_id(draft_id) {
        Ok(f) if f & 16 == 0 => {
            let _ = db.set_message_flags_by_id(draft_id, f | 1 | 16);
        }
        Err(_) => {
            let _ = db.set_message_flags_by_id(draft_id, 1 | 16);
        }
        _ => {}
    }
    was_new
}

fn draft_cached_attachments(content: &crate::crypto::draft::DraftContent) -> Vec<CachedAttachment> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    content
        .attachments
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|a| {
            let data = STANDARD.decode(a.data_base64.trim()).ok()?;
            if data.is_empty() {
                return None;
            }
            let content_id = a.content_id.clone().filter(|c| !c.is_empty());
            Some((a, content_id, data))
        })
        .enumerate()
        .map(|(seq, (a, content_id, data))| CachedAttachment {
            seq: seq as i64,
            name: if a.name.is_empty() {
                format!("attachment-{}", seq + 1)
            } else {
                a.name.clone()
            },
            content_type: crate::crypto::attachment::normalize_content_type(Some(&a.mime_type)),
            is_inline: content_id.is_some(),
            content_id,
            size: data.len() as i64,
            data,
        })
        .collect()
}

const DRAFT_RECHECK_KEY: &str = "drafts_confirm_recheck";

fn cached_draft_versions(db: &Database) -> std::collections::HashMap<String, i64> {
    db.list_cached_message_meta("drafts")
        .unwrap_or_default()
        .into_iter()
        .filter_map(|m| {
            let meta: serde_json::Value = serde_json::from_str(m.raw_headers.as_deref()?).ok()?;
            if meta.get("draft_api").and_then(|v| v.as_bool()) != Some(true) {
                return None;
            }
            let version = meta.get("draft_version").and_then(|v| v.as_i64()).unwrap_or(-1);
            Some((m.aster_id, version))
        })
        .collect()
}

fn looks_like_html(s: &str) -> bool {
    let trimmed = s.trim_start();
    trimmed.starts_with('<') || (s.contains('<') && s.contains("</"))
}

struct InternalDecryptContext<'a> {
    aliases: &'a [&'a str],
    our_email: &'a str,
    passphrase: &'a [u8],
    identity_key: Option<&'a str>,
    previous_keys: &'a [String],
    ratchet_keys: &'a [crate::crypto::ratchet::RatchetReceiverKeys],
    inbound_keys: &'a [crate::crypto::inbound::InboundKeyCandidate],
    recovery: &'a crate::crypto::ratchet_recovery::RecoveryMaterial,
    sync_keys: &'a [Zeroizing<[u8; 32]>],
    escrow_keys: &'a [Zeroizing<[u8; 32]>],
    client: &'a ApiClient,
    access_token: &'a str,
    db: &'a Database,
    account_id: &'a str,
}

fn envelope_address(value: Option<&serde_json::Value>) -> String {
    let raw = match value {
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(v) => v.get("email").and_then(|e| e.as_str()).unwrap_or(""),
        None => "",
    };
    match (raw.rfind('<'), raw.rfind('>')) {
        (Some(open), Some(close)) if open < close => raw[open + 1..close].trim().to_string(),
        _ => raw.trim().to_string(),
    }
}

fn envelope_sender_address(parsed: &serde_json::Value) -> String {
    envelope_address(parsed.get("from"))
}

fn envelope_recipient_addresses(parsed: &serde_json::Value) -> Vec<String> {
    ["to", "cc", "bcc"]
        .iter()
        .filter_map(|field| parsed.get(*field).and_then(|v| v.as_array()))
        .flatten()
        .map(|v| envelope_address(Some(v)))
        .filter(|address| !address.is_empty())
        .collect()
}

async fn fetch_pq_secrets(
    ctx: &InternalDecryptContext<'_>,
    key_id: i32,
) -> Vec<Zeroizing<Vec<u8>>> {
    let missing = crate::crypto::sender_key_directory::PqSecretMissCache::shared();
    fetch_pq_secrets_in(missing, ctx, key_id).await
}

async fn fetch_pq_secrets_in(
    missing: &crate::crypto::sender_key_directory::PqSecretMissCache,
    ctx: &InternalDecryptContext<'_>,
    key_id: i32,
) -> Vec<Zeroizing<Vec<u8>>> {
    if key_id == crate::crypto::ratchet::PQ_IDENTITY_KEY_ID {
        let mut secrets: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let inbound = ctx.inbound_keys.iter().filter_map(|c| c.pq_decap_key.as_ref());
        let lane = ctx.recovery.lane_candidates.iter().filter_map(|c| c.pq_decap_key.as_ref());
        for secret in inbound.chain(lane) {
            if !secrets.iter().any(|s| s.as_slice() == secret.as_slice()) {
                secrets.push(Zeroizing::new(secret.clone()));
            }
        }
        return secrets;
    }
    let Ok(wire_key_id) = u32::try_from(key_id) else {
        return Vec::new();
    };
    let seal = &ctx.recovery.prekey_seal;
    let legacy_keys: &[Zeroizing<[u8; 32]>] = ctx.sync_keys;
    if !seal.has_key() && legacy_keys.is_empty() {
        return Vec::new();
    }
    let scope = sender_key_scope(ctx);
    if missing.is_missing(&scope, wire_key_id) {
        return Vec::new();
    }
    let resp = match ctx.client.find_pq_secret(ctx.access_token, wire_key_id).await {
        Ok(Some(resp)) => resp,
        Ok(None) => {
            missing.mark_missing(&scope, wire_key_id);
            return Vec::new();
        }
        Err(e) => {
            tracing::debug!("ratchet pq secret {} unavailable: {}", key_id, e);
            return Vec::new();
        }
    };
    if resp.key_id != key_id {
        tracing::warn!("ratchet pq secret came back for a different key id; ignored");
        return Vec::new();
    }
    if let Some(secret) = seal.open(
        crate::crypto::one_time_prekeys::PrekeySealKind::Pq,
        wire_key_id,
        &resp.encrypted_secret,
        &resp.secret_nonce,
    ) {
        return vec![secret];
    }
    for sync_key in legacy_keys {
        if let Ok(secret) = crate::crypto::ratchet::decrypt_pq_secret_for(
            Some(wire_key_id),
            sync_key.as_slice(),
            &resp.encrypted_secret,
            &resp.secret_nonce,
        ) {
            return vec![Zeroizing::new(secret)];
        }
    }
    tracing::warn!("ratchet pq secret {} did not open with any storage key", key_id);
    Vec::new()
}

struct OpenedBootstrap {
    plaintext: String,
    account_keys: bool,
    account_bound: bool,
}

fn open_with_sets(
    account: &[crate::crypto::ratchet::RatchetReceiverKeys],
    derived: &[crate::crypto::ratchet::RatchetReceiverKeys],
    msg: &crate::crypto::ratchet::RatchetMessage,
) -> BootstrapOpening {
    crate::crypto::ratchet::single_opening(
        [(account, true), (derived, false)],
        |(sets, account_keys)| {
            let opened = crate::crypto::ratchet::decrypt_with_every_key_set(sets, msg)?;
            Ok(opened.map(|plaintext| OpenedBootstrap {
                plaintext,
                account_keys,
                account_bound: false,
            }))
        },
        same_opened_text,
    )
}

type BootstrapOpening = std::result::Result<Option<OpenedBootstrap>, crate::crypto::ratchet::AmbiguousOpening>;

fn same_opened_text(first: &OpenedBootstrap, next: &OpenedBootstrap) -> bool {
    first.plaintext == next.plaintext
}

enum BootstrapOutcome {
    Opened(OpenedBootstrap),
    Sealed,
    SenderKeyUnverified,
    Ambiguous,
}

impl From<BootstrapOpening> for BootstrapOutcome {
    fn from(opening: BootstrapOpening) -> Self {
        match opening {
            Ok(Some(opened)) => Self::Opened(opened),
            Ok(None) => Self::Sealed,
            Err(crate::crypto::ratchet::AmbiguousOpening) => Self::Ambiguous,
        }
    }
}

fn fingerprint_bytes(fingerprint: &str) -> Option<Vec<u8>> {
    crate::crypto::ratchet::decode_fingerprint_hex(&fingerprint.trim().to_lowercase())
}

async fn sender_owner_fingerprint(ctx: &InternalDecryptContext<'_>, sender_email: &str) -> Option<Vec<u8>> {
    let Ok(pin) = sender_pin(ctx, sender_email) else {
        return None;
    };
    if let Some(pin) = pin {
        if pin.flagged {
            return None;
        }
        if !pin.owner_fingerprint.is_empty() {
            return fingerprint_bytes(&pin.owner_fingerprint);
        }
    }
    let address = sender_email.trim().to_lowercase();
    let username = crate::crypto::internal_send::key_lookup_username(&address)?;
    match ctx.client.get_recipient_public_key(ctx.access_token, &username, &address).await {
        Ok(published) => crate::crypto::recipient_trust::key_fingerprint(published.as_deref())
            .as_deref()
            .and_then(fingerprint_bytes),
        Err(e) => {
            tracing::debug!("sender owner key lookup failed: {}", e);
            None
        }
    }
}

fn own_owner_fingerprints(ctx: &InternalDecryptContext<'_>) -> Vec<Vec<u8>> {
    let mut fingerprints: Vec<Vec<u8>> = Vec::new();
    for armored in ctx.identity_key.into_iter().chain(ctx.previous_keys.iter().map(String::as_str)) {
        let Some(fingerprint) = aster_crypto::import_secret_key(armored)
            .ok()
            .and_then(|pair| fingerprint_bytes(&pair.fingerprint()))
        else {
            continue;
        };
        if !fingerprints.contains(&fingerprint) {
            fingerprints.push(fingerprint);
        }
    }
    fingerprints
}

async fn own_pq_identities(ctx: &InternalDecryptContext<'_>, address: &str) -> Vec<Vec<u8>> {
    let mut secrets = fetch_pq_secrets(ctx, crate::crypto::ratchet::PQ_IDENTITY_KEY_ID).await;
    secrets.extend(ctx.recovery.address_keys.pq_secrets(address));
    let mut publics: Vec<Vec<u8>> = Vec::new();
    for secret in &secrets {
        if let Some(public) = crate::crypto::ratchet::ml_kem_public_from_secret(secret) {
            if !publics.iter().any(|known| known.as_slice() == public) {
                publics.push(public.to_vec());
            }
        }
    }
    publics
}

fn account_bound_candidates(
    initiator: &[u8],
    responders: &[Vec<u8>],
    pq_identities: &[Vec<u8>],
) -> Vec<crate::crypto::ratchet::HandshakeBinding> {
    let pq_targets: Vec<Option<Vec<u8>>> = if pq_identities.is_empty() {
        vec![None]
    } else {
        pq_identities.iter().cloned().map(Some).collect()
    };
    responders
        .iter()
        .flat_map(|responder| {
            pq_targets.iter().map(move |pq| crate::crypto::ratchet::HandshakeBinding {
                initiator_fingerprint: initiator.to_vec(),
                responder_fingerprint: responder.clone(),
                responder_pq_identity: pq.clone(),
            })
        })
        .collect()
}

async fn open_account_bound(
    ctx: &InternalDecryptContext<'_>,
    msg: &mut crate::crypto::ratchet::RatchetMessage,
    address: &str,
    sender_email: &str,
) -> BootstrapOutcome {
    let claimed = msg
        .initiator_fingerprint_hex
        .as_deref()
        .and_then(crate::crypto::ratchet::decode_fingerprint_hex);
    let initiator = sender_owner_fingerprint(ctx, sender_email).await;
    let (Some(claimed), Some(initiator)) = (claimed, initiator) else {
        return BootstrapOutcome::SenderKeyUnverified;
    };
    if claimed != initiator {
        return BootstrapOutcome::SenderKeyUnverified;
    }
    open_bound_to_sender(ctx, msg, address, &initiator).await
}

async fn open_bound_to_sender(
    ctx: &InternalDecryptContext<'_>,
    msg: &mut crate::crypto::ratchet::RatchetMessage,
    address: &str,
    initiator: &[u8],
) -> BootstrapOutcome {
    let responders = own_owner_fingerprints(ctx);
    let pq_identities = own_pq_identities(ctx, address).await;
    let bindings = account_bound_candidates(initiator, &responders, &pq_identities);
    let pq_secrets = bootstrap_pq_secrets(ctx, msg.pq_key_id, address).await;
    let opened = crate::crypto::ratchet::single_opening(
        bindings,
        |binding| {
            msg.binding = Some(binding);
            open_bootstrap(ctx, msg, address, pq_secrets.as_deref())
        },
        same_opened_text,
    );
    msg.binding = None;
    opened
        .map(|opened| {
            opened.map(|opened| OpenedBootstrap {
                account_bound: true,
                ..opened
            })
        })
        .into()
}

async fn try_bootstrap(
    ctx: &InternalDecryptContext<'_>,
    ratchet_obj: &serde_json::Value,
    entry: &serde_json::Value,
    address: &str,
    sender_email: &str,
    consume_one_time: bool,
) -> BootstrapOutcome {
    if ctx.ratchet_keys.is_empty() {
        return BootstrapOutcome::Sealed;
    }
    let Some(mut msg) = crate::crypto::ratchet::parse_recipient_entry(ratchet_obj, entry) else {
        return BootstrapOutcome::Sealed;
    };
    if msg.x3dh_version != Some(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND) {
        return try_bootstrap_unbound(ctx, msg, address, consume_one_time).await;
    }
    let Some(one_time_key_id) = msg.opk_id else {
        return open_account_bound(ctx, &mut msg, address, sender_email).await;
    };
    let Some(one_time_secret) = crate::crypto::one_time_prekeys::load_one_time_secret(
        ctx.client,
        ctx.access_token,
        ctx.our_email,
        &ctx.recovery.prekey_seal,
        ctx.sync_keys,
        one_time_key_id,
    )
    .await
    else {
        return BootstrapOutcome::Sealed;
    };
    msg.opk_secret = Some(one_time_secret.to_vec());
    let outcome = open_account_bound(ctx, &mut msg, address, sender_email).await;
    if let Some(mut s) = msg.opk_secret.take() {
        s.zeroize();
    }
    if consume_one_time && matches!(outcome, BootstrapOutcome::Opened(_)) {
        crate::crypto::one_time_prekeys::consume_one_time_secret(
            ctx.client,
            ctx.access_token,
            ctx.our_email,
            ctx.passphrase,
            one_time_key_id,
        )
        .await;
    }
    outcome
}

async fn try_bootstrap_unbound(
    ctx: &InternalDecryptContext<'_>,
    mut msg: crate::crypto::ratchet::RatchetMessage,
    address: &str,
    consume_one_time: bool,
) -> BootstrapOutcome {
    if msg.x3dh_version != Some(crate::crypto::ratchet::X3DH_VERSION_ONE_TIME_BOUND) {
        let pq_secrets = bootstrap_pq_secrets(ctx, msg.pq_key_id, address).await;
        return open_bootstrap(ctx, &mut msg, address, pq_secrets.as_deref()).into();
    }
    let Some(one_time_key_id) = msg.opk_id else {
        return BootstrapOutcome::Sealed;
    };
    let Some(one_time_secret) = crate::crypto::one_time_prekeys::load_one_time_secret(
        ctx.client,
        ctx.access_token,
        ctx.our_email,
        &ctx.recovery.prekey_seal,
        ctx.sync_keys,
        one_time_key_id,
    )
    .await
    else {
        return BootstrapOutcome::Sealed;
    };
    let pq_secrets = bootstrap_pq_secrets(ctx, msg.pq_key_id, address).await;
    msg.opk_secret = Some(one_time_secret.to_vec());
    let outcome = BootstrapOutcome::from(open_bootstrap(ctx, &mut msg, address, pq_secrets.as_deref()));
    if let Some(mut s) = msg.opk_secret.take() {
        s.zeroize();
    }
    if consume_one_time && matches!(outcome, BootstrapOutcome::Opened(_)) {
        crate::crypto::one_time_prekeys::consume_one_time_secret(
            ctx.client,
            ctx.access_token,
            ctx.our_email,
            ctx.passphrase,
            one_time_key_id,
        )
        .await;
    }
    outcome
}

async fn bootstrap_pq_secrets(
    ctx: &InternalDecryptContext<'_>,
    key_id: Option<i32>,
    address: &str,
) -> Option<Vec<Zeroizing<Vec<u8>>>> {
    let key_id = key_id?;
    let mut secrets = fetch_pq_secrets(ctx, key_id).await;
    if key_id == crate::crypto::ratchet::PQ_IDENTITY_KEY_ID {
        for secret in ctx.recovery.address_keys.pq_secrets(address) {
            if !secrets.iter().any(|s| s.as_slice() == secret.as_slice()) {
                secrets.push(secret);
            }
        }
    }
    Some(secrets)
}

fn open_bootstrap(
    ctx: &InternalDecryptContext<'_>,
    msg: &mut crate::crypto::ratchet::RatchetMessage,
    address: &str,
    pq_secrets: Option<&[Zeroizing<Vec<u8>>]>,
) -> BootstrapOpening {
    let mut derived = ctx.recovery.address_keys.receiver_key_sets(address);
    let opened = match pq_secrets {
        None => open_with_sets(ctx.ratchet_keys, &derived, &*msg),
        Some(secrets) => crate::crypto::ratchet::single_opening(
            secrets,
            |secret| {
                msg.pq_secret = Some(secret.to_vec());
                let opened = open_with_sets(ctx.ratchet_keys, &derived, &*msg);
                if let Some(mut s) = msg.pq_secret.take() {
                    s.zeroize();
                }
                opened
            },
            same_opened_text,
        ),
    };
    for set in derived.iter_mut() {
        set.zeroize();
    }
    opened
}

enum BoundEscrowLookup {
    Absent,
    Opened(crate::crypto::ratchet_recovery::BoundEscrow),
    Refused,
    Failed,
}

async fn try_bound_escrow(ctx: &InternalDecryptContext<'_>, dedupe_key: &str) -> BoundEscrowLookup {
    use crate::crypto::ratchet_recovery as recovery;
    if !ctx.escrow_keys.is_empty() {
        let row_key = recovery::bound_escrow_key(dedupe_key);
        let found = read_escrow_row(ctx, dedupe_key, &row_key, ctx.escrow_keys, recovery::open_bound_escrow_entry).await;
        if !matches!(found, BoundEscrowLookup::Absent) {
            return found;
        }
    }
    let identity_keys = ctx.recovery.identity_escrow_keys();
    if identity_keys.is_empty() {
        return BoundEscrowLookup::Absent;
    }
    let row_key = recovery::identity_escrow_row_id(dedupe_key);
    read_escrow_row(ctx, dedupe_key, &row_key, &identity_keys, recovery::open_identity_escrow_entry).await
}

fn has_no_copy_keys(ctx: &InternalDecryptContext<'_>) -> bool {
    ctx.escrow_keys.is_empty() && ctx.recovery.identity_escrow_keys().is_empty()
}

type OpenEscrowRow =
    fn(&[Zeroizing<[u8; 32]>], &str, &str, &str) -> Option<crate::crypto::ratchet_recovery::BoundEscrow>;

async fn read_escrow_row(
    ctx: &InternalDecryptContext<'_>,
    dedupe_key: &str,
    row_key: &str,
    keys: &[Zeroizing<[u8; 32]>],
    open: OpenEscrowRow,
) -> BoundEscrowLookup {
    let entry = match ctx.client.get_escrow_plaintext(ctx.access_token, row_key).await {
        Ok(Some(entry)) if entry.message_id == row_key => entry,
        Ok(Some(_)) => {
            tracing::warn!("bound ratchet escrow returned an entry for a different message; ignored");
            return BoundEscrowLookup::Refused;
        }
        Ok(None) => return BoundEscrowLookup::Absent,
        Err(e) => {
            tracing::debug!("bound ratchet escrow lookup failed: {}", e);
            return BoundEscrowLookup::Failed;
        }
    };
    match open(
        keys,
        dedupe_key,
        &entry.encrypted_plaintext,
        &entry.plaintext_nonce,
    ) {
        Some(bound) => BoundEscrowLookup::Opened(bound),
        None => {
            tracing::warn!("bound ratchet escrow entry could not be opened; the older escrow copy is not used");
            BoundEscrowLookup::Refused
        }
    }
}

async fn try_escrow(
    ctx: &InternalDecryptContext<'_>,
    dedupe_key: &str,
    sender: &str,
    conversation_ids: &[String],
) -> Option<(String, bool, bool)> {
    if has_no_copy_keys(ctx) {
        return None;
    }
    use sha2::Digest;
    let item = dedupe_key.split(':').next()?;
    if ctx.account_id.is_empty() || !crate::crypto::ratchet_recovery::valid_escrow_message_id(item) {
        return None;
    }
    let digest: [u8; 32] = sha2::Sha256::digest(item.as_bytes()).into();
    match try_bound_escrow(ctx, dedupe_key).await {
        BoundEscrowLookup::Opened(bound) => {
            if !bound.matches(sender, conversation_ids) {
                tracing::warn!("ratchet escrow entry belongs to another conversation; ignored");
                return None;
            }
            ctx.db.remember_bound_copy(ctx.account_id, &digest).ok()?;
            let unconfirmed = bound.unconfirmed();
            let account_bound = bound.exempts_floor();
            return Some((bound.plaintext, unconfirmed, account_bound));
        }
        BoundEscrowLookup::Refused | BoundEscrowLookup::Failed => return None,
        BoundEscrowLookup::Absent => {}
    }
    if ctx.db.has_bound_copy(ctx.account_id, &digest).ok()? {
        return None;
    }
    let entry = match ctx.client.get_escrow_plaintext(ctx.access_token, dedupe_key).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return None,
        Err(e) => {
            tracing::debug!("ratchet escrow lookup failed: {}", e);
            return None;
        }
    };
    if entry.message_id != dedupe_key {
        tracing::warn!("ratchet escrow returned an entry for a different message; ignored");
        return None;
    }
    let plaintext = crate::crypto::ratchet_recovery::decrypt_escrow_entry(
        ctx.escrow_keys,
        dedupe_key,
        &entry.encrypted_plaintext,
        &entry.plaintext_nonce,
    )?;
    if ctx.db.has_bound_copy(ctx.account_id, &digest).ok()? {
        return None;
    }
    Some((plaintext, true, false))
}

enum BoundCopy {
    Matches { unconfirmed: bool, account_bound: bool },
    Absent,
    Unread,
    Unusable,
}

async fn bound_copy_verdict(
    ctx: &InternalDecryptContext<'_>,
    dedupe_key: &str,
    sender: &str,
    conversation_ids: &[String],
    opened_text: &str,
) -> BoundCopy {
    use sha2::Digest;
    let item = dedupe_key.split(':').next().unwrap_or("");
    if has_no_copy_keys(ctx)
        || ctx.account_id.is_empty()
        || !crate::crypto::ratchet_recovery::valid_escrow_message_id(item)
    {
        return BoundCopy::Unusable;
    }
    let bound = match try_bound_escrow(ctx, dedupe_key).await {
        BoundEscrowLookup::Opened(bound) => bound,
        BoundEscrowLookup::Absent => return BoundCopy::Absent,
        BoundEscrowLookup::Failed => return BoundCopy::Unread,
        BoundEscrowLookup::Refused => return BoundCopy::Unusable,
    };
    if !bound.matches(sender, conversation_ids) {
        tracing::warn!("ratchet escrow entry belongs to another conversation; ignored");
        return BoundCopy::Unusable;
    }
    let digest: [u8; 32] = sha2::Sha256::digest(item.as_bytes()).into();
    if ctx.db.remember_bound_copy(ctx.account_id, &digest).is_err() || bound.plaintext != opened_text {
        return BoundCopy::Unusable;
    }
    BoundCopy::Matches { unconfirmed: bound.unconfirmed(), account_bound: bound.exempts_floor() }
}

fn escrow_conversations(our_email: &str, attempt_address: &str, sender_email: &str) -> Vec<String> {
    let mut ids = vec![crate::crypto::ratchet_recovery::conversation_id(attempt_address, sender_email)];
    let ours = crate::crypto::ratchet_recovery::conversation_id(our_email, sender_email);
    if !ids.contains(&ours) {
        ids.push(ours);
    }
    ids
}

fn unsealed_bundle(plaintext: &str, sender_unverified: bool) -> crate::crypto::ratchet_recovery::SubjectBundle {
    let mut bundle = crate::crypto::ratchet_recovery::extract_subject_bundle(plaintext);
    bundle.sender_unverified = sender_unverified;
    bundle
}

const OPENINGS_KEPT: usize = 50_000;

fn recovery_copy_key(entry: &serde_json::Value) -> Option<[u8; 32]> {
    use crate::crypto::ratchet::b64_decode;
    use sha2::Digest;

    let nonce = b64_decode(entry.get("nonce")?.as_str()?).ok()?;
    if nonce.len() != 12 {
        return None;
    }
    let ciphertext = b64_decode(entry.get("ciphertext")?.as_str()?).ok()?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(nonce);
    hasher.update(ciphertext);
    Some(hasher.finalize().into())
}

fn opening_record_key(ratchet_obj: &serde_json::Value, entry: &serde_json::Value) -> Option<String> {
    use sha2::Digest;

    let message = crate::crypto::ratchet::parse_recipient_entry(ratchet_obj, entry)
        .filter(crate::crypto::ratchet::has_canonical_opening_keys)?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"aster-bridge-opening-v3");
    for part in [
        &message.sender_identity_public,
        &message.ephemeral_public,
        &message.header_dh_public,
        &message.nonce,
        &message.ciphertext,
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    Some(hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpeningStanding {
    Trusted,
    DisplayOnly,
    Reused,
}

fn judge_opening(
    device: Option<&crate::db::OpeningOwner>,
    shared: crate::crypto::opening_records::RecordedOwner,
    aster_id: &str,
    unknown_history: bool,
) -> OpeningStanding {
    use crate::crypto::opening_records::RecordedOwner;

    let device_owner = device.map(|owner| owner.aster_id == aster_id);
    match (shared, device_owner) {
        (RecordedOwner::Conflicting, _) | (RecordedOwner::Unknown, Some(false)) => OpeningStanding::Reused,
        (RecordedOwner::Unknown, _) => OpeningStanding::DisplayOnly,
        (RecordedOwner::Other, Some(false)) | (RecordedOwner::Absent, Some(false)) => OpeningStanding::Reused,
        (RecordedOwner::Other, _) | (RecordedOwner::Same, Some(false)) => OpeningStanding::DisplayOnly,
        (RecordedOwner::Same, _) => OpeningStanding::Trusted,
        (RecordedOwner::Absent, Some(true)) if device.is_some_and(|owner| owner.unrecorded) => {
            OpeningStanding::DisplayOnly
        }
        (RecordedOwner::Absent, Some(true)) => OpeningStanding::Trusted,
        (RecordedOwner::Absent, None) if unknown_history => OpeningStanding::DisplayOnly,
        (RecordedOwner::Absent, None) => OpeningStanding::Trusted,
    }
}

fn mirrored_entries(entry: &serde_json::Value) -> Vec<serde_json::Value> {
    use crate::crypto::ratchet::{b64_decode, mirrored_point};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let mirrored = |value: Option<&serde_json::Value>| {
        let point = b64_decode(value?.as_str()?).ok()?;
        mirrored_point(&point).map(|point| serde_json::json!(STANDARD.encode(point)))
    };
    let ephemeral = mirrored(entry.get("ephemeral_key"));
    let dh_public = mirrored(entry.get("header").and_then(|header| header.get("dh_public")));
    let (Some(ephemeral), Some(dh_public)) = (ephemeral, dh_public) else {
        return Vec::new();
    };
    [(true, false), (false, true), (true, true)]
        .into_iter()
        .map(|(swap_ephemeral, swap_dh_public)| {
            let mut mirror = entry.clone();
            if swap_ephemeral {
                mirror["ephemeral_key"] = ephemeral.clone();
            }
            if swap_dh_public {
                mirror["header"]["dh_public"] = dh_public.clone();
            }
            mirror
        })
        .collect()
}

fn mirrored_standing(
    ctx: &InternalDecryptContext<'_>,
    ratchet_obj: &serde_json::Value,
    entry: &serde_json::Value,
    sender_email: &str,
    aster_id: &str,
) -> Result<Option<OpeningStanding>, String> {
    use crate::crypto::opening_records::{opening_keys, RecordedOwner};

    let mut standing = None;
    for mirror in mirrored_entries(entry) {
        if let Some(record_key) = opening_record_key(ratchet_obj, &mirror) {
            let owner = ctx.db.opening_owner(ctx.account_id, &record_key, aster_id)?.owner;
            if owner.is_some_and(|owner| owner.aster_id != aster_id) {
                return Ok(Some(OpeningStanding::Reused));
            }
        }
        let shared = opening_keys(ratchet_obj, &mirror)
            .map(|keys| ctx.recovery.opening_records.owner(sender_email, &keys, aster_id));
        if matches!(shared, Some(RecordedOwner::Other | RecordedOwner::Conflicting)) {
            standing = Some(OpeningStanding::DisplayOnly);
        }
    }
    Ok(standing)
}

fn opening_standing(
    ctx: &InternalDecryptContext<'_>,
    ratchet_obj: &serde_json::Value,
    entry: &serde_json::Value,
    sender_email: &str,
    aster_id: &str,
    claim: bool,
) -> OpeningStanding {
    use crate::crypto::opening_records::RecordedOwner;

    let Some(record_key) = opening_record_key(ratchet_obj, entry) else {
        return OpeningStanding::DisplayOnly;
    };
    let shared = crate::crypto::opening_records::opening_keys(ratchet_obj, entry)
        .map_or(RecordedOwner::Absent, |keys| ctx.recovery.opening_records.owner(sender_email, &keys, aster_id));
    let mirrored = ctx.db.opening_owner(ctx.account_id, &record_key, aster_id).and_then(|lookup| {
        if shared == RecordedOwner::Same || lookup.owner.is_some_and(|owner| owner.aster_id == aster_id) {
            return Ok(None);
        }
        mirrored_standing(ctx, ratchet_obj, entry, sender_email, aster_id)
    });
    match mirrored {
        Ok(None) => {}
        Ok(Some(standing)) => return standing,
        Err(e) => {
            tracing::warn!("opening history could not be read: {}", e);
            return OpeningStanding::DisplayOnly;
        }
    }
    let device = if claim {
        ctx.db
            .claim_opening(ctx.account_id, &record_key, aster_id, shared == RecordedOwner::Same)
            .map(|owner| (Some(owner), false))
    } else {
        ctx.db
            .opening_owner(ctx.account_id, &record_key, aster_id)
            .map(|lookup| (lookup.owner, lookup.unknown_history))
    };
    match device {
        Ok((device, unknown_history)) => judge_opening(device.as_ref(), shared, aster_id, unknown_history),
        Err(e) => {
            tracing::warn!("opening could not be recorded: {}", e);
            OpeningStanding::DisplayOnly
        }
    }
}

fn replay_marker(item: &MailItem) -> String {
    use sha2::Digest;

    if !item.envelope_nonce.is_empty() {
        return item.envelope_nonce.clone();
    }
    let digest = sha2::Sha256::digest(item.encrypted_envelope.as_bytes());
    let marker: String = digest[..16].iter().map(|b| format!("{:02x}", b)).collect();
    format!("sealed:{}", marker)
}

fn sender_pin(
    ctx: &InternalDecryptContext<'_>,
    sender_email: &str,
) -> Result<Option<crate::crypto::recipient_trust::RecipientPin>, ()> {
    match crate::crypto::recipient_trust::read_recipient_pin(ctx.db, ctx.account_id, sender_email) {
        Ok(read) => Ok(read.pin),
        Err(e) => {
            tracing::warn!("sender pin lookup failed: {}", e);
            Err(())
        }
    }
}

fn claims_account_bound(recipient: &serde_json::Value) -> bool {
    recipient
        .get("x3dh_v")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|version| version >= u64::from(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND))
}

fn may_request_keys_for_check(ctx: &InternalDecryptContext<'_>, aster_id: &str) -> bool {
    if !ctx.recovery.prekey_seal.has_key() && ctx.sync_keys.is_empty() {
        return false;
    }
    ctx.db.claim_sender_key_check(ctx.account_id, aster_id).unwrap_or_else(|e| {
        tracing::warn!("sender key check could not be recorded: {}", e);
        false
    })
}

async fn note_other_sender_owner(
    ctx: &InternalDecryptContext<'_>,
    aster_id: &str,
    ratchet_obj: &serde_json::Value,
    attempt: &crate::crypto::ratchet_recovery::RecipientAttempt<'_>,
    sender_email: &str,
    sender_identity: &str,
) {
    use crate::crypto::recipient_trust::{names_another_account_key, note_other_account_key};

    let Ok(Some(pin)) = sender_pin(ctx, sender_email) else {
        return;
    };
    let Some(claimed) = attempt.data.get("ifp").and_then(serde_json::Value::as_str) else {
        return;
    };
    if !is_bootstrap_entry(attempt.data) || !names_another_account_key(&pin, sender_identity, claimed) {
        return;
    }
    let (Some(mut msg), Some(initiator)) =
        (crate::crypto::ratchet::parse_recipient_entry(ratchet_obj, attempt.data), fingerprint_bytes(claimed))
    else {
        return;
    };
    if msg.x3dh_version != Some(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND) {
        return;
    }
    let held = msg
        .opk_id
        .and_then(|key_id| crate::crypto::one_time_prekeys::held_one_time_secret(ctx.our_email, key_id));
    let needs_request = (msg.opk_id.is_some() && held.is_none())
        || msg.pq_key_id.is_some_and(|key_id| key_id != crate::crypto::ratchet::PQ_IDENTITY_KEY_ID);
    if needs_request && !may_request_keys_for_check(ctx, aster_id) {
        return;
    }
    if let Some(one_time_key_id) = msg.opk_id {
        let secret = match held {
            Some(secret) => Some(secret),
            None => {
                crate::crypto::one_time_prekeys::load_one_time_secret(
                    ctx.client,
                    ctx.access_token,
                    ctx.our_email,
                    &ctx.recovery.prekey_seal,
                    ctx.sync_keys,
                    one_time_key_id,
                )
                .await
            }
        };
        let Some(secret) = secret else {
            return;
        };
        msg.opk_secret = Some(secret.to_vec());
    }
    let outcome = open_bound_to_sender(ctx, &mut msg, &attempt.address, &initiator).await;
    if let Some(mut secret) = msg.opk_secret.take() {
        secret.zeroize();
    }
    let BootstrapOutcome::Opened(mut opened) = outcome else {
        return;
    };
    let sent_at = crate::crypto::ratchet_recovery::extract_subject_bundle(&opened.plaintext)
        .details
        .and_then(|details| chrono::DateTime::parse_from_rfc3339(&details.sent_at).ok())
        .map(|sent_at| sent_at.timestamp());
    opened.plaintext.zeroize();
    let Some(sent_at) = sent_at else {
        return;
    };
    if let Err(e) = note_other_account_key(
        ctx.db,
        ctx.account_id,
        sender_email,
        sender_identity,
        claimed,
        sent_at,
        chrono::Utc::now().timestamp(),
    ) {
        tracing::warn!("sender account key change could not be saved: {}", e);
    }
}

async fn account_bound_sender_owner(
    ctx: &InternalDecryptContext<'_>,
    recipient: &serde_json::Value,
    sender_email: &str,
) -> Option<bool> {
    let Some(claimed) = recipient.get("ifp").and_then(serde_json::Value::as_str).and_then(fingerprint_bytes) else {
        return Some(false);
    };
    sender_owner_fingerprint(ctx, sender_email).await.map(|owner| owner == claimed)
}

const ACCOUNT_UNBOUND_OPENINGS_KEPT: usize = 256;

fn account_bound_scope(ctx: &InternalDecryptContext<'_>, sender_email: &str) -> Option<(String, String)> {
    let address = crate::crypto::recipient_trust::canonical_pin_address(ctx.our_email);
    if address.is_empty() {
        return None;
    }
    Some((crate::crypto::recipient_trust::pin_id(ctx.account_id, sender_email), address))
}

fn is_bootstrap_entry(entry: &serde_json::Value) -> bool {
    entry.get("ephemeral_key").and_then(|v| v.as_str()).is_some()
        && entry
            .get("header")
            .and_then(|header| header.get("message_number"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            == 0
}

fn derived_for_primary(ctx: &InternalDecryptContext<'_>, address: &str) -> bool {
    let primary = crate::crypto::address_identity::canonical_address_form(ctx.our_email);
    !primary.is_empty() && primary == crate::crypto::address_identity::canonical_address_form(address)
}

fn item_received_at_us(item: &MailItem) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(item.created_at.trim())
        .ok()
        .map(|at| at.timestamp_micros())
}

fn opened_after_account_bound_floor(
    ctx: &InternalDecryptContext<'_>,
    sender_email: &str,
    received_at_us: Option<i64>,
) -> bool {
    let Some((pin_id, _)) = account_bound_scope(ctx, sender_email) else {
        return true;
    };
    match ctx.db.earliest_account_bound_floor(&pin_id) {
        Ok(Some(floor_at)) if floor_at > 0 => received_at_us.is_none_or(|received_at_us| received_at_us > floor_at),
        Ok(_) => false,
        Err(e) => {
            tracing::warn!("account bound floor lookup failed: {}", e);
            true
        }
    }
}

fn remember_account_bound_sender(
    ctx: &InternalDecryptContext<'_>,
    sender_email: &str,
    received_at_us: Option<i64>,
) {
    let Some((pin_id, address)) = account_bound_scope(ctx, sender_email) else {
        return;
    };
    let Some(received_at_us) = received_at_us.filter(|at| *at > 0) else {
        return;
    };
    if let Err(e) = ctx.db.record_account_bound_floor(&pin_id, &address, received_at_us) {
        tracing::warn!("account bound floor could not be recorded: {}", e);
        return;
    }
    sweep_account_unbound_openings(ctx.db);
}

static ACCOUNT_UNBOUND_SWEEP: StdMutex<()> = StdMutex::new(());

fn sweep_account_unbound_openings(db: &Database) {
    let _guard = ACCOUNT_UNBOUND_SWEEP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let openings = match db.account_unbound_openings_past_floor() {
        Ok(openings) => openings,
        Err(e) => {
            tracing::warn!("cached unbound openings could not be listed: {}", e);
            return;
        }
    };
    for (pin_id, opened_under, aster_id) in openings {
        let cached = match db.get_cached_message(&aster_id) {
            Ok(Some(cached)) => cached,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!("cached message {} could not be read: {}", aster_id, e);
                continue;
            }
        };
        if !hold_cached_sender(db, &cached) {
            continue;
        }
        if let Err(e) = db.forget_account_unbound_opening(&pin_id, &opened_under, &aster_id) {
            tracing::warn!("unbound opening {} could not be cleared: {}", aster_id, e);
        }
    }
}

fn remember_account_unbound_opening(
    ctx: &InternalDecryptContext<'_>,
    sender_email: &str,
    aster_id: &str,
    received_at_us: Option<i64>,
) -> bool {
    let Some((pin_id, address)) = account_bound_scope(ctx, sender_email) else {
        return false;
    };
    let evicted = match ctx.db.note_account_unbound_opening(
        &pin_id,
        &address,
        aster_id,
        received_at_us.unwrap_or(i64::MAX),
        ACCOUNT_UNBOUND_OPENINGS_KEPT,
    ) {
        Ok(evicted) => evicted,
        Err(e) => {
            tracing::warn!("unbound opening could not be recorded: {}", e);
            return true;
        }
    };
    let mut dropped_self = false;
    for evicted_id in evicted {
        if evicted_id == aster_id {
            dropped_self = true;
        }
        match ctx.db.get_cached_message(&evicted_id) {
            Ok(Some(cached)) => {
                hold_cached_sender(ctx.db, &cached);
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("cached message {} could not be read: {}", evicted_id, e),
        }
    }
    dropped_self
}

fn hold_cached_sender(db: &Database, cached: &crate::db::CachedMessage) -> bool {
    let meta = meta_map_of(cached).map(serde_json::Value::Object);
    let held = meta.as_ref().is_some_and(crate::db::meta_sender_held);
    if held {
        return true;
    }
    let renumber = !cached.body_text.as_deref().is_some_and(is_ratchet_placeholder)
        && !meta.as_ref().is_some_and(crate::message_render::sender_unverified);
    mark_cached_sender_unverified(db, cached, renumber)
}

fn mark_cached_sender_unverified(db: &Database, cached: &crate::db::CachedMessage, renumber: bool) -> bool {
    let aster_id = cached.aster_id.as_str();
    let mut meta = meta_map_of(cached).unwrap_or_default();
    crate::db::hold_sender_meta(&mut meta);
    if let Err(e) = db.set_cached_raw_headers(aster_id, &serde_json::Value::Object(meta).to_string()) {
        tracing::warn!("marking {} unverified failed: {}", aster_id, e);
        return false;
    }
    if !renumber {
        return true;
    }
    if cached.imap_uid > 0 {
        if let Err(e) = db.remove_uid_mapping(cached.imap_uid as i64, &cached.folder) {
            tracing::warn!("uid of {} could not be retired: {}", aster_id, e);
            return false;
        }
    }
    if let Err(e) = db.assign_uid_if_missing(&cached.folder, aster_id) {
        tracing::warn!("uid of {} could not be reassigned: {}", aster_id, e);
        return false;
    }
    true
}

fn note_changed_sender_identity(ctx: &InternalDecryptContext<'_>, sender_email: &str, sender_identity: &str) {
    if let Err(e) = crate::crypto::recipient_trust::note_sender_identity(
        ctx.db,
        ctx.account_id,
        sender_email,
        sender_identity,
    ) {
        tracing::warn!("sender key change could not be saved: {}", e);
    }
}

fn bootstrap_sender_verified(
    pin: Option<&crate::crypto::recipient_trust::RecipientPin>,
    sender_identity: &str,
    published: bool,
) -> bool {
    published && crate::crypto::recipient_trust::pin_vouches_for_identity(pin, sender_identity)
}

struct PublishedSenderKeys<'a> {
    client: &'a ApiClient,
    access_token: &'a str,
    username: String,
}

impl crate::crypto::sender_key_directory::SenderKeySource for PublishedSenderKeys<'_> {
    async fn current_key(
        &self,
        email: &str,
    ) -> std::result::Result<Option<String>, crate::crypto::sender_key_directory::LookupFailure> {
        self.client
            .lookup_ratchet_identity_key(self.access_token, &self.username, email)
            .await
    }

    async fn history(
        &self,
        email: &str,
    ) -> std::result::Result<
        Vec<crate::crypto::sender_key_retirement::IdentityHistoryEntry>,
        crate::crypto::sender_key_directory::LookupFailure,
    > {
        self.client
            .lookup_ratchet_identity_history(self.access_token, &self.username, email)
            .await
    }
}

fn sender_key_scope(ctx: &InternalDecryptContext<'_>) -> String {
    format!("{}|{}", ctx.client.base_url(), ctx.account_id)
}

async fn sender_key_standing(
    ctx: &InternalDecryptContext<'_>,
    sender_email: &str,
    sender_identity: &str,
    received_at_us: Option<i64>,
) -> crate::crypto::sender_key_retirement::SenderKeyStanding {
    let directory = crate::crypto::sender_key_directory::SenderKeyDirectory::shared();
    sender_key_standing_in(directory, ctx, sender_email, sender_identity, received_at_us).await
}

async fn sender_key_standing_in(
    directory: &crate::crypto::sender_key_directory::SenderKeyDirectory,
    ctx: &InternalDecryptContext<'_>,
    sender_email: &str,
    sender_identity: &str,
    received_at_us: Option<i64>,
) -> crate::crypto::sender_key_retirement::SenderKeyStanding {
    use crate::crypto::sender_key_retirement::SenderKeyStanding;
    let address = sender_email.trim().to_lowercase();
    let Some(username) = crate::crypto::internal_send::key_lookup_username(&address) else {
        return SenderKeyStanding::Unavailable;
    };
    if sender_identity.is_empty() {
        return SenderKeyStanding::Unavailable;
    }
    let source = PublishedSenderKeys {
        client: ctx.client,
        access_token: ctx.access_token,
        username,
    };
    directory
        .standing(&sender_key_scope(ctx), &address, sender_identity, received_at_us, &source)
        .await
}

async fn sender_key_dated_from_requirement(
    ctx: &InternalDecryptContext<'_>,
    sender_email: &str,
    sender_identity: &str,
    received_at_us: Option<i64>,
) -> bool {
    let address = sender_email.trim().to_lowercase();
    let Some(username) = crate::crypto::internal_send::key_lookup_username(&address) else {
        return false;
    };
    if sender_identity.is_empty() {
        return false;
    }
    sender_key_standing(ctx, sender_email, sender_identity, received_at_us).await;
    let source = PublishedSenderKeys {
        client: ctx.client,
        access_token: ctx.access_token,
        username,
    };
    let first_published = crate::crypto::sender_key_directory::SenderKeyDirectory::shared()
        .first_published_us(&sender_key_scope(ctx), &address, sender_identity, &source)
        .await;
    crate::crypto::key_commitment::is_dated_from_requirement(first_published)
}

async fn open_keyed_copy(
    ctx: &InternalDecryptContext<'_>,
    recipient: &serde_json::Value,
    conversation: &str,
    sender_identity: &str,
    key_sets: [(&[crate::crypto::ratchet_recovery::LaneCandidate], bool); 2],
) -> Option<(String, bool)> {
    let (rid, lane_key_id) = crate::crypto::recovery_lane_bound::keyed_target(recipient)?;
    let (candidate, account_keys) = key_sets.into_iter().find_map(|(candidates, account_keys)| {
        candidates
            .iter()
            .find(|candidate| candidate.identity_public == rid)
            .map(|candidate| (candidate, account_keys))
    })?;
    let lane_key = crate::crypto::lane_key::own_lane_key(
        ctx.recovery,
        ctx.client,
        ctx.access_token,
        ctx.passphrase,
        candidate,
        lane_key_id,
    )
    .await?;
    let encoded = crate::crypto::recovery_lane_bound::open_keyed(
        recipient,
        conversation,
        sender_identity,
        candidate,
        &lane_key,
    )?;
    use base64::Engine as _;
    let message_key = Zeroizing::new(
        base64::engine::general_purpose::STANDARD.decode(encoded.as_str()).ok()?,
    );
    crate::crypto::ratchet_recovery::decrypt_with_message_key(recipient, &message_key)
        .map(|plaintext| (plaintext, account_keys))
}

struct LaneOpening<'a> {
    item_id: &'a str,
    recipient: &'a serde_json::Value,
    conversation: &'a str,
    sender_email: &'a str,
    sender_identity: &'a str,
}

fn lane_proof_holds(
    opening: &LaneOpening<'_>,
    key_sets: [(&[crate::crypto::ratchet_recovery::LaneCandidate], bool); 2],
) -> bool {
    let recipient = opening.recipient;
    let present = |pointer: &str| {
        recipient.pointer(pointer).and_then(serde_json::Value::as_str).is_some_and(|text| !text.is_empty())
    };
    let header_bound = recipient
        .pointer("/header/v")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|version| version >= 2);
    header_bound
        && present("/kc")
        && present("/recovery/kem_ct")
        && (crate::crypto::recovery_lane_bound::is_keyed(recipient)
            || key_sets.iter().flat_map(|(candidates, _)| candidates.iter()).any(|candidate| {
                crate::crypto::recovery_lane_bound::has_transcript_proof(
                    recipient,
                    opening.conversation,
                    opening.sender_identity,
                    candidate,
                )
            }))
}

fn is_own_identity(ctx: &InternalDecryptContext<'_>, address: &str, sender_identity: &str) -> bool {
    use base64::Engine as _;
    let decode = |key: &str| base64::engine::general_purpose::STANDARD.decode(key).ok();
    let Some(sender) = decode(sender_identity) else {
        return true;
    };
    let mut derived: Vec<_> = [ctx.our_email, address]
        .into_iter()
        .chain(ctx.aliases.iter().copied())
        .flat_map(|own| ctx.recovery.address_keys.lane_candidates(own))
        .collect();
    let own = ctx
        .recovery
        .lane_candidates
        .iter()
        .chain(derived.iter())
        .any(|candidate| decode(&candidate.identity_public).as_ref() == Some(&sender));
    for candidate in derived.iter_mut() {
        candidate.zeroize();
    }
    own
}

fn claim_lane_sender(ctx: &InternalDecryptContext<'_>, opening: &LaneOpening<'_>, vouched: bool) -> bool {
    use crate::crypto::lane_replay;

    let recipient = opening.recipient;
    let snonce = recipient.pointer("/recovery/snonce").and_then(serde_json::Value::as_str);
    let sent_at = recipient.pointer("/recovery/t").and_then(serde_json::Value::as_u64);
    let identity = crate::crypto::ratchet_recovery::escrow_dedupe_key(opening.item_id, recipient);
    let (Some(snonce), Some(sent_at), Some(identity)) = (snonce, sent_at, identity) else {
        return false;
    };
    let Some(key) = lane_replay::replay_key(opening.conversation, snonce) else {
        return false;
    };
    let message = lane_replay::replay_message(&identity);
    let sighting = lane_replay::Sighting {
        sender: opening.sender_email,
        key: &key,
        message: &message,
        sent_at,
        vouched,
    };
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let claimed = ctx.db.claim_lane_sender(ctx.account_id, |stored| {
        lane_replay::claim(stored, &ctx.recovery.lane_replay, &sighting, now_ms)
    });
    match claimed {
        Ok(freshness) => freshness == lane_replay::Freshness::Fresh,
        Err(e) => {
            tracing::warn!("lane sender history could not be recorded: {}", e);
            false
        }
    }
}

async fn lane_sender_confirmed(
    ctx: &InternalDecryptContext<'_>,
    opening: &LaneOpening<'_>,
    received_at_us: Option<i64>,
) -> bool {
    let pinned = sender_pin(ctx, opening.sender_email).is_ok_and(|pin| {
        crate::crypto::recipient_trust::pin_vouches_for_identity(pin.as_ref(), opening.sender_identity)
    });
    if !claim_lane_sender(ctx, opening, pinned) || !pinned {
        return false;
    }
    let in_session = match opening.recipient.get("ephemeral_key") {
        None | Some(serde_json::Value::Null) => true,
        Some(value) => value.as_str() == Some(""),
    };
    in_session
        && sender_key_standing(ctx, opening.sender_email, opening.sender_identity, received_at_us)
            .await
            .confirms()
}

fn has_seen_bound_copy(ctx: &InternalDecryptContext<'_>, item_id: &str) -> bool {
    use sha2::Digest;
    let digest: [u8; 32] = sha2::Sha256::digest(item_id.as_bytes()).into();
    ctx.db.has_bound_copy(ctx.account_id, &digest).unwrap_or(true)
}

async fn try_decrypt_internal_mail(
    item: &MailItem,
    ctx: &InternalDecryptContext<'_>,
) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
    let plaintext_env = decrypt_envelope_with_previous_keys(
        &item.encrypted_envelope,
        Some(&item.envelope_nonce),
        ctx.passphrase,
        ctx.identity_key,
        ctx.previous_keys,
        ctx.inbound_keys,
    )
    .ok()?;

    let parsed: serde_json::Value = serde_json::from_str(&plaintext_env).ok()?;
    let ratchet_obj = crate::crypto::ratchet::find_ratchet_object(&parsed)?;
    if crate::crypto::ratchet::has_case_duplicate_recipients(&ratchet_obj) {
        tracing::warn!("ratchet message {} names one recipient more than once", item.id);
        return None;
    }
    let sender_email = envelope_sender_address(&parsed);
    let sender_identity = ratchet_obj
        .get("sender_identity_key")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let mut attempts =
        crate::crypto::ratchet_recovery::recipient_attempts(&ratchet_obj, ctx.our_email, ctx.aliases);
    let mut opened: Option<String> = None;
    let mut sender_unverified = false;
    let mut sender_held = false;
    let mut recheck_due = false;
    let mut opened_account_bound = false;
    let mut opened_with_account_keys = false;
    let mut opened_unbound_escrow = false;
    let mut trusted_bound_opening = false;
    let mut opened_for_owner: Option<&str> = None;
    let mut opened_uncommitted = false;
    let received_at_us = item_received_at_us(item);
    let mut failed_steps: Vec<&str> = Vec::new();
    let mut bound_owner_unknown = false;
    let mut opening_reused = false;
    let mut remaining = crate::crypto::ratchet_recovery::remaining_recipient_attempts(
        &ratchet_obj,
        ctx.our_email,
        ctx.aliases,
        &ctx.recovery.address_keys,
        &attempts,
        &sender_email,
    );
    let addressed_elsewhere = attempts.is_empty();
    if addressed_elsewhere {
        std::mem::swap(&mut attempts, &mut remaining);
    }
    for attempt in &attempts {
        if !claims_account_bound(attempt.data) {
            continue;
        }
        match account_bound_sender_owner(ctx, attempt.data, &sender_email).await {
            Some(true) => {}
            None if !is_bootstrap_entry(attempt.data) => bound_owner_unknown = true,
            _ => {
                tracing::warn!(
                    "ratchet message {} is account bound and its sender account key could not be verified",
                    item.id
                );
                note_other_sender_owner(ctx, &item.id, &ratchet_obj, attempt, &sender_email, sender_identity).await;
                return None;
            }
        }
    }
    for (index, attempt) in attempts.iter().chain(remaining.iter()).enumerate() {
        let further_address = index >= attempts.len();
        if further_address || opening_reused {
            if !opening_reused || !is_bootstrap_entry(attempt.data) {
                continue;
            }
            if claims_account_bound(attempt.data)
                && account_bound_sender_owner(ctx, attempt.data, &sender_email).await != Some(true)
            {
                continue;
            }
        }
        let account_bound = claims_account_bound(attempt.data);
        let uncommitted = crate::crypto::key_commitment::is_missing_when_required(attempt.data.get("kc"));
        let refused = uncommitted
            && match received_at_us {
                Some(received) => crate::crypto::key_commitment::is_dated_from_requirement(Some(received)),
                None => sender_key_dated_from_requirement(ctx, &sender_email, sender_identity, None).await,
            };
        if refused {
            failed_steps.push("key_commitment");
        }
        if !refused && attempt.data.get("ephemeral_key").and_then(|v| v.as_str()).is_some() {
            let ahead = opening_standing(ctx, &ratchet_obj, attempt.data, &sender_email, &item.id, false);
            let consume_one_time = ahead == OpeningStanding::Trusted;
            match try_bootstrap(ctx, &ratchet_obj, attempt.data, &attempt.address, &sender_email, consume_one_time).await {
                BootstrapOutcome::Opened(bootstrap) => {
                    let opening =
                        opening_standing(ctx, &ratchet_obj, attempt.data, &sender_email, &item.id, true);
                    if opening == OpeningStanding::Reused {
                        tracing::warn!(
                            "ratchet message {} carries an opening already read under another message",
                            item.id
                        );
                        opening_reused = true;
                        failed_steps.push("opening_reused");
                        continue;
                    }
                    opened_with_account_keys = bootstrap.account_keys || derived_for_primary(ctx, &attempt.address);
                    let standing = sender_key_standing(ctx, &sender_email, sender_identity, received_at_us).await;
                    let retired_sender_key = standing.is_retired();
                    let published = standing.confirms();
                    let pin_unverified = match sender_pin(ctx, &sender_email) {
                        Ok(pin) => !bootstrap_sender_verified(pin.as_ref(), sender_identity, published),
                        Err(()) => true,
                    };
                    if pin_unverified && published && !retired_sender_key {
                        note_changed_sender_identity(ctx, &sender_email, sender_identity);
                    }
                    sender_unverified = opening != OpeningStanding::Trusted || pin_unverified;
                    opened_account_bound = bootstrap.account_bound && account_bound;
                    trusted_bound_opening = opened_account_bound && !retired_sender_key && !sender_unverified;
                    opened_for_owner = attempt.data.get("ifp").and_then(serde_json::Value::as_str);
                    opened = Some(bootstrap.plaintext);
                    opened_uncommitted = uncommitted;
                    break;
                }
                BootstrapOutcome::SenderKeyUnverified => {
                    tracing::warn!(
                        "ratchet message {} is account bound and its sender account key could not be verified",
                        item.id
                    );
                    return None;
                }
                BootstrapOutcome::Ambiguous => {
                    tracing::warn!("ratchet message {} does not open to one text; left sealed", item.id);
                    return None;
                }
                BootstrapOutcome::Sealed => failed_steps.push("bootstrap"),
            }
        }
        if opening_reused {
            continue;
        }
        if !refused && !sender_identity.is_empty() && attempt.data.get("recovery").is_some() {
            let conversation =
                crate::crypto::ratchet_recovery::conversation_id(&attempt.address, &sender_email);
            let mut derived = ctx.recovery.address_keys.lane_candidates(&attempt.address);
            let key_sets = [(ctx.recovery.lane_candidates.as_slice(), true), (derived.as_slice(), false)];
            let lane = if crate::crypto::recovery_lane_bound::is_keyed(attempt.data) {
                Ok(open_keyed_copy(ctx, attempt.data, &conversation, sender_identity, key_sets).await)
            } else {
                crate::crypto::ratchet::single_opening(
                    key_sets,
                    |(candidates, account_keys)| {
                        let opened = crate::crypto::ratchet_recovery::decrypt_via_every_recovery_lane(
                            attempt.data,
                            &conversation,
                            sender_identity,
                            candidates,
                        )?;
                        Ok(opened.map(|plaintext| (plaintext, account_keys)))
                    },
                    |first, next| first.0 == next.0,
                )
            };
            let opening = LaneOpening {
                item_id: &item.id,
                recipient: attempt.data,
                conversation: &conversation,
                sender_email: &sender_email,
                sender_identity,
            };
            let proven = matches!(lane, Ok(Some(_))) && lane_proof_holds(&opening, key_sets);
            for candidate in derived.iter_mut() {
                candidate.zeroize();
            }
            let Ok(lane) = lane else {
                tracing::warn!("ratchet message {} does not open to one text; left sealed", item.id);
                return None;
            };
            if let Some((plaintext, account_keys)) = lane {
                let accepted = recovery_copy_key(attempt.data)
                    .is_some_and(|key| matches!(ctx.db.claim_recovery_copy(ctx.account_id, &key, &item.id), Ok(true)));
                if !accepted {
                    opening_reused = true;
                    failed_steps.push("recovery_copy_history");
                    continue;
                }
                let verdict = match crate::crypto::ratchet_recovery::escrow_dedupe_key(&item.id, attempt.data) {
                    Some(dedupe_key) => {
                        let conversations = escrow_conversations(ctx.our_email, &attempt.address, &sender_email);
                        bound_copy_verdict(ctx, &dedupe_key, &sender_email, &conversations, &plaintext).await
                    }
                    None => BoundCopy::Unusable,
                };
                let confirmed = proven
                    && lane_sender_confirmed(ctx, &opening, received_at_us).await
                    && !addressed_elsewhere
                    && !further_address
                    && !is_own_identity(ctx, &attempt.address, sender_identity);
                opened = Some(plaintext);
                opened_uncommitted = uncommitted;
                match verdict {
                    BoundCopy::Matches { unconfirmed, account_bound } => {
                        sender_unverified = unconfirmed;
                        opened_unbound_escrow = !account_bound;
                    }
                    BoundCopy::Absent if confirmed && !has_seen_bound_copy(ctx, &item.id) => {
                        opened_unbound_escrow = true;
                    }
                    missing => {
                        recheck_due = matches!(missing, BoundCopy::Absent | BoundCopy::Unread);
                        sender_unverified = true;
                        opened_with_account_keys =
                            account_keys || derived_for_primary(ctx, &attempt.address);
                    }
                }
                break;
            }
            failed_steps.push("recovery_lane");
        }
        if let Some(dedupe_key) = crate::crypto::ratchet_recovery::escrow_dedupe_key(&item.id, attempt.data) {
            let conversations = escrow_conversations(ctx.our_email, &attempt.address, &sender_email);
            if let Some((plaintext, unverified, escrow_bound)) =
                try_escrow(ctx, &dedupe_key, &sender_email, &conversations).await
            {
                opened = Some(plaintext);
                opened_uncommitted = uncommitted;
                sender_unverified = unverified;
                opened_unbound_escrow = !escrow_bound;
                break;
            }
            failed_steps.push("escrow");
        }
    }
    if opened.is_none() && attempts.is_empty() && crate::crypto::ratchet_recovery::valid_escrow_message_id(&item.id) {
        let conversations: Vec<String> = std::iter::once(ctx.our_email.to_string())
            .chain(envelope_recipient_addresses(&parsed).into_iter()
                .filter(|address| ctx.aliases.iter().any(|alias| alias.eq_ignore_ascii_case(address))))
            .map(|address| crate::crypto::ratchet_recovery::conversation_id(&address, &sender_email))
            .collect();
        if let Some((plaintext, unverified, escrow_bound)) =
            try_escrow(ctx, &item.id, &sender_email, &conversations).await
        {
            opened = Some(plaintext);
            opened_uncommitted = crate::crypto::key_commitment::is_key_commitment_required();
            sender_unverified = unverified;
            opened_unbound_escrow = !escrow_bound;
        }
        failed_steps.push("no_recipient_entry");
    }
    if opened.is_some() {
        if bound_owner_unknown || opened_uncommitted {
            sender_unverified = true;
            trusted_bound_opening = false;
        }
        if opened_account_bound {
            if trusted_bound_opening {
                remember_account_bound_sender(ctx, &sender_email, received_at_us);
                if let Some(Err(e)) = opened_for_owner.map(|owner| {
                    crate::crypto::recipient_trust::note_same_account_key(
                        ctx.db,
                        ctx.account_id,
                        &sender_email,
                        sender_identity,
                        owner,
                    )
                }) {
                    tracing::warn!("sender account key could not be saved: {}", e);
                }
            }
        } else if opened_with_account_keys || opened_unbound_escrow {
            if opened_after_account_bound_floor(ctx, &sender_email, received_at_us) {
                sender_unverified = true;
                sender_held = true;
            } else if !sender_unverified && remember_account_unbound_opening(ctx, &sender_email, &item.id, received_at_us) {
                sender_unverified = true;
                sender_held = true;
            }
        }
    }
    match opened {
        Some(plaintext) => {
            let mut bundle = unsealed_bundle(&plaintext, sender_unverified);
            bundle.sender_held = sender_held;
            bundle.sender_recheck_due = recheck_due && sender_unverified && !sender_held;
            Some(bundle)
        }
        None => {
            tracing::debug!(
                "ratchet message {} still sealed after: {}",
                item.id,
                failed_steps.join(", ")
            );
            None
        }
    }
}

const SEALED_RETRY_BATCH: usize = 40;
const SEALED_RETRY_SCAN_LIMIT: usize = 2000;
const SEALED_RETRY_BASE_SECS: u64 = 300;
const SEALED_RETRY_MAX_SECS: u64 = 6 * 60 * 60;
const SEALED_RETRY_TRACKED_CAP: usize = 100_000;

static SEALED_RETRY: OnceLock<StdMutex<HashMap<String, (u32, std::time::Instant)>>> = OnceLock::new();

fn sealed_retry_state() -> &'static StdMutex<HashMap<String, (u32, std::time::Instant)>> {
    SEALED_RETRY.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn sealed_retry_delay(attempts: u32) -> std::time::Duration {
    let factor = 1u64.checked_shl(attempts.saturating_sub(1).min(16)).unwrap_or(u64::MAX);
    std::time::Duration::from_secs(SEALED_RETRY_BASE_SECS.saturating_mul(factor).min(SEALED_RETRY_MAX_SECS))
}

fn sealed_retry_due(aster_id: &str, now: std::time::Instant) -> bool {
    let Ok(state) = sealed_retry_state().lock() else {
        return false;
    };
    state.get(aster_id).is_none_or(|(_, next)| now >= *next)
}

fn sealed_retry_attempts(aster_id: &str) -> u32 {
    let Ok(state) = sealed_retry_state().lock() else {
        return 0;
    };
    state.get(aster_id).map_or(0, |(attempts, _)| *attempts)
}

fn note_sealed_retry(aster_id: &str, now: std::time::Instant) {
    let Ok(mut state) = sealed_retry_state().lock() else {
        return;
    };
    if state.len() >= SEALED_RETRY_TRACKED_CAP && !state.contains_key(aster_id) {
        state.retain(|_, (_, next)| *next > now);
        if state.len() >= SEALED_RETRY_TRACKED_CAP {
            return;
        }
    }
    let entry = state.entry(aster_id.to_string()).or_insert((0, now));
    entry.0 = entry.0.saturating_add(1);
    entry.1 = now + sealed_retry_delay(entry.0);
}

fn clear_sealed_retry(aster_id: &str) {
    if let Ok(mut state) = sealed_retry_state().lock() {
        state.remove(aster_id);
    }
}

const IDENTITY_REFRESH_GAP: std::time::Duration = std::time::Duration::from_secs(600);
const IDENTITY_REFRESH_GAP_FOR_NEW_MAIL: std::time::Duration = std::time::Duration::from_secs(60);

static SEEN_ADDRESSES: OnceLock<StdMutex<HashMap<uuid::Uuid, HashSet<String>>>> = OnceLock::new();

fn is_newly_sealed(aster_id: &str) -> bool {
    let Ok(state) = sealed_retry_state().lock() else {
        return false;
    };
    state.get(aster_id).is_none_or(|(attempts, _)| *attempts <= 1)
}

fn sealed_ids(db: &Database) -> Vec<String> {
    db.list_sealed_ids(SEALED_RETRY_SCAN_LIMIT).unwrap_or_default()
}

async fn refresh_addresses_if_due(session: &Arc<RwLock<Session>>, client: &Arc<ApiClient>, db: &Database) {
    let has_new_sealed_mail = sealed_ids(db).iter().any(|id| is_valid_item_id(id) && is_newly_sealed(id));
    let gap = match has_new_sealed_mail {
        true => IDENTITY_REFRESH_GAP_FOR_NEW_MAIL,
        false => IDENTITY_REFRESH_GAP,
    };
    crate::auth::session::refresh_send_identities_if_older_than(session, client, gap).await;
}

fn has_new_address(user_id: uuid::Uuid, addresses: &[&str]) -> bool {
    let now: HashSet<String> = addresses.iter().map(|address| address.to_lowercase()).collect();
    let state = SEEN_ADDRESSES.get_or_init(|| StdMutex::new(HashMap::new()));
    let Ok(mut seen) = state.lock() else {
        return false;
    };
    let is_new = seen.get(&user_id).is_some_and(|before| !now.is_subset(before));
    seen.insert(user_id, now);
    is_new
}

fn db_body_is_placeholder(db: &Database, aster_id: &str) -> bool {
    matches!(
        db.get_cached_message(aster_id),
        Ok(Some(ref m)) if m.body_text.as_deref().is_some_and(is_ratchet_placeholder)
    )
}

fn stored_attachment_matches(stored: &CachedAttachment, listed: &EnvelopeAttachment) -> bool {
    let Some(expected) = listed.sha256.as_deref() else {
        return false;
    };
    listed.size.is_none_or(|size| size == stored.data.len() as i64)
        && expected.eq_ignore_ascii_case(&crate::crypto::attachment::sha256_hex(&stored.data))
}

fn relabeled_attachment(stored: &CachedAttachment, listed: &EnvelopeAttachment) -> CachedAttachment {
    CachedAttachment {
        seq: stored.seq,
        name: listed.filename.clone().unwrap_or_else(|| {
            crate::crypto::attachment::placeholder_filename(stored.seq, &listed.content_type)
        }),
        content_type: listed.content_type.clone(),
        content_id: listed.content_id.clone(),
        is_inline: listed.is_inline.unwrap_or(false) || listed.content_id.is_some(),
        size: stored.data.len() as i64,
        data: stored.data.clone(),
    }
}

fn reconcile_listed_attachments(db: &Database, aster_id: &str, listed: &[EnvelopeAttachment]) {
    if db.attachments_state(aster_id).ok() == Some(crate::db::ATTACHMENTS_ON_DEMAND) {
        let parts = on_demand_parts(listed, listed.len());
        if let Err(e) = db.store_on_demand_attachments(aster_id, &parts) {
            tracing::warn!("attachment relabel for {} failed: {}", aster_id, e);
            let _ = db.drop_attachment_parts(aster_id, ATTACHMENTS_PENDING);
        }
        return;
    }
    let stored = db.get_message_attachments(aster_id).unwrap_or_default();
    let verified: Option<Vec<CachedAttachment>> = if stored.len() == listed.len() {
        listed
            .iter()
            .map(|entry| {
                stored
                    .iter()
                    .find(|s| Some(s.seq) == entry.seq)
                    .filter(|s| stored_attachment_matches(s, entry))
                    .map(|s| relabeled_attachment(s, entry))
            })
            .collect()
    } else {
        None
    };
    match verified {
        Some(list) => {
            if let Err(e) = db.replace_message_attachments(aster_id, &list) {
                tracing::warn!("attachment relabel for {} failed: {}", aster_id, e);
            }
        }
        None => {
            if !stored.is_empty() {
                tracing::warn!(
                    "stored attachments for {} do not match the sender's list; downloading them again",
                    aster_id
                );
            }
            if let Err(e) = db.drop_attachment_parts(aster_id, ATTACHMENTS_PENDING) {
                tracing::warn!("attachment reset for {} failed: {}", aster_id, e);
            }
        }
    }
}

fn store_unsealed_message(
    db: &Database,
    aster_id: &str,
    bundle: &crate::crypto::ratchet_recovery::SubjectBundle,
) -> bool {
    let mut meta_map = cached_meta_map(db, aster_id).unwrap_or_default();
    let held = bundle.sender_held
        || meta_map.get(crate::db::SENDER_HELD_META_KEY).and_then(serde_json::Value::as_bool).unwrap_or(false);
    let sender_unverified = bundle.sender_unverified || held;
    let sealed_list = bundle
        .attachment_manifest
        .as_deref()
        .and_then(parse_attachment_manifest);
    let none_listed = sealed_list.as_ref().is_some_and(|l| l.is_empty());
    if bundle.attachment_manifest.is_some() && sealed_list.is_none() {
        meta_map.insert(ATTACHMENT_LIST_UNREADABLE_META_KEY.to_string(), serde_json::json!(true));
    }
    let listed = sealed_list.unwrap_or_default();
    if !listed.is_empty() {
        meta_map.insert(
            "attachment_count".to_string(),
            serde_json::json!(listed.len()),
        );
        meta_map.insert("attachments".to_string(), attachment_meta_json(&listed));
        meta_map.remove(NO_ATTACHMENTS_LISTED_META_KEY);
        meta_map.remove(ATTACHMENT_LIST_UNREADABLE_META_KEY);
    }
    if none_listed {
        mark_no_attachments_listed(&mut meta_map);
    }
    meta_map.insert(
        "is_html".to_string(),
        serde_json::json!(looks_like_html(&bundle.body)),
    );
    meta_map.remove(crate::message_render::PLAIN_TEXT_META_KEY);
    meta_map
        .entry("message_id".to_string())
        .or_insert(serde_json::Value::Null);
    if held {
        crate::db::hold_sender_meta(&mut meta_map);
    } else if sender_unverified {
        meta_map.insert("sender_unverified".to_string(), serde_json::json!(true));
    } else {
        meta_map.remove("sender_unverified");
        meta_map.remove("reply_to");
    }
    if bundle.sender_recheck_due && sender_unverified && !held {
        if !meta_map.contains_key(SENDER_RECHECK_META_KEY) {
            meta_map.insert(SENDER_RECHECK_META_KEY.to_string(), serde_json::json!(unix_seconds()));
            note_sender_recheck(aster_id, std::time::Instant::now());
        }
    } else {
        meta_map.remove(SENDER_RECHECK_META_KEY);
    }
    let details = bundle.details.as_ref().filter(|_| !sender_unverified);
    if let Some(details) = details {
        match details.cc_text() {
            Some(cc) => meta_map.insert("cc".to_string(), serde_json::json!(cc)),
            None => meta_map.remove("cc"),
        };
        meta_map.insert(SEALED_DETAILS_META_KEY.to_string(), serde_json::json!(true));
    }
    let flag = crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG;
    let mut meta = serde_json::Value::Object(meta_map);
    let unlisted_parts = listed.is_empty()
        && !none_listed
        && (crate::message_render::has_listed_attachments(&meta)
            || db.get_message_attachments(aster_id).is_ok_and(|stored| !stored.is_empty()));
    if unlisted_parts {
        meta[flag] = serde_json::json!(true);
    } else if let Some(map) = meta.as_object_mut() {
        map.remove(flag);
    }
    let meta = meta.to_string();
    let first_opening = db_body_is_placeholder(db, aster_id);
    if let Err(e) = db.update_opened_body(aster_id, &bundle.body, &meta) {
        tracing::warn!("storing decrypted ratchet body for {} failed: {}", aster_id, e);
        return false;
    }
    if let Some(details) = details {
        let served_sender = db
            .get_cached_message(aster_id)
            .ok()
            .flatten()
            .and_then(|cached| cached.sender);
        if let Err(e) = db.update_cached_addressing(
            aster_id,
            details.sender_text(served_sender.as_deref()).as_deref(),
            details.to_text().as_deref(),
            &normalize_date_rfc3339(&details.sent_at),
        ) {
            tracing::warn!("storing message details for {} failed: {}", aster_id, e);
        }
    }
    if none_listed {
        if let Err(e) = db.drop_attachment_parts(aster_id, ATTACHMENTS_NONE) {
            tracing::warn!("attachment reset for {} failed: {}", aster_id, e);
        }
    } else if !listed.is_empty() {
        reconcile_listed_attachments(db, aster_id, &listed);
    } else if first_opening
        && !attachment_list_unreadable(Some(&meta))
        && db.attachments_state(aster_id).ok() == Some(ATTACHMENTS_FAILED)
    {
        requeue_attachments(db, aster_id);
    }
    if let Some(subject) = bundle
        .subject
        .as_deref()
        .filter(|s| !sender_unverified || !s.trim().is_empty())
    {
        if let Err(e) = db.update_cached_subject(aster_id, subject) {
            tracing::warn!("storing decrypted ratchet subject for {} failed: {}", aster_id, e);
        }
    }
    clear_sealed_retry(aster_id);
    true
}

const BUNDLE_REPAIR_BATCH: usize = 200;

static BUNDLE_REPAIR_SKIPPED: OnceLock<StdMutex<HashSet<String>>> = OnceLock::new();

fn repair_cached_bundles(db: &Database) -> Vec<String> {
    let marker = crate::crypto::ratchet_recovery::SUBJECT_BUNDLE_MARKER;
    let skipped = BUNDLE_REPAIR_SKIPPED.get_or_init(|| StdMutex::new(HashSet::new()));
    let skip_count = skipped.lock().map(|s| s.len()).unwrap_or(0);
    let rows = match db.list_bodies_starting_with(marker, BUNDLE_REPAIR_BATCH + skip_count) {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("listing cached subject bundles failed: {}", e);
            return Vec::new();
        }
    };
    let mut repaired = Vec::new();
    for (aster_id, body) in rows {
        if skipped.lock().map(|s| s.contains(&aster_id)).unwrap_or(true) {
            continue;
        }
        let Ok(Some(cached)) = db.get_cached_message(&aster_id) else {
            continue;
        };
        let mut bundle = crate::crypto::ratchet_recovery::extract_subject_bundle(&body);
        if bundle.subject.is_none() && body.contains(['\r', '\n']) {
            let escaped = body.replace('\r', "\\r").replace('\n', "\\n");
            let repaired = crate::crypto::ratchet_recovery::extract_subject_bundle(&escaped);
            bundle.subject = repaired.subject;
            bundle.body = repaired.body;
        }
        bundle.details = None;
        bundle.sender_unverified = meta_map_of(&cached)
            .is_some_and(|meta| crate::message_render::sender_unverified(&serde_json::Value::Object(meta)));
        bundle.sender_recheck_due = meta_map_of(&cached)
            .is_some_and(|meta| meta.contains_key(SENDER_RECHECK_META_KEY));
        let sealed_subject = cached.subject.as_deref().is_none_or(|s| s.trim().is_empty());
        if bundle.subject.is_none() || !sealed_subject {
            if let Ok(mut s) = skipped.lock() {
                s.insert(aster_id);
            }
            continue;
        }
        if !store_unsealed_message(db, &aster_id, &bundle) {
            continue;
        }
        if cached.imap_uid > 0 {
            let _ = db.remove_uid_mapping(cached.imap_uid as i64, &cached.folder);
        }
        let _ = db.assign_uid_if_missing(&cached.folder, &aster_id);
        repaired.push(aster_id);
        if repaired.len() >= BUNDLE_REPAIR_BATCH {
            break;
        }
    }
    if !repaired.is_empty() {
        tracing::info!("unwrapped {} cached message(s) stored by an older version", repaired.len());
    }
    repaired
}

fn shows_the_envelope_sender(
    shown: Option<&str>,
    item: &MailItem,
    ctx: &InternalDecryptContext<'_>,
) -> bool {
    let Ok(plaintext) = decrypt_envelope_with_previous_keys(
        &item.encrypted_envelope,
        Some(&item.envelope_nonce),
        ctx.passphrase,
        ctx.identity_key,
        ctx.previous_keys,
        ctx.inbound_keys,
    ) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&plaintext) else {
        return false;
    };
    let shown = crate::threading::addresses_in(shown.unwrap_or(""));
    shown.len() == 1
        && shown == crate::threading::addresses_in(extract_from_field(&parsed).as_deref().unwrap_or(""))
        && shown[0] == envelope_sender_address(&parsed).to_ascii_lowercase()
}

fn store_reopened_message(
    db: &Database,
    cached: &CachedMessage,
    item: &MailItem,
    ctx: &InternalDecryptContext<'_>,
    mut bundle: crate::crypto::ratchet_recovery::SubjectBundle,
) -> bool {
    if !shows_the_envelope_sender(cached.sender.as_deref(), item, ctx) {
        bundle.sender_unverified = true;
    }
    store_unsealed_message(db, &cached.aster_id, &bundle)
}

async fn retry_sealed_messages(
    db: &Database,
    ctx: &InternalDecryptContext<'_>,
) -> Vec<String> {
    let mut unsealed = repair_cached_bundles(db);
    let now = std::time::Instant::now();
    let ids = match db.list_sealed_ids(usize::MAX) {
        Ok(ids) => ids,
        Err(e) => {
            tracing::warn!("listing sealed ratchet messages failed: {}", e);
            return Vec::new();
        }
    };
    let mut due: Vec<String> = ids
        .into_iter()
        .filter(|id| is_valid_item_id(id) && sealed_retry_due(id, now))
        .collect();
    due.sort_by_cached_key(|id| sealed_retry_attempts(id));
    due.truncate(SEALED_RETRY_BATCH);
    for aster_id in due {
        let item = match ctx.client.fetch_mail_item(ctx.access_token, &aster_id).await {
            Ok(item) => item,
            Err(e) => {
                tracing::debug!("sealed message {} refetch failed: {}", aster_id, e);
                note_sealed_retry(&aster_id, now);
                continue;
            }
        };
        if item.id != aster_id {
            note_sealed_retry(&aster_id, now);
            continue;
        }
        let Some(bundle) = try_decrypt_internal_mail(&item, ctx).await else {
            note_sealed_retry(&aster_id, now);
            continue;
        };
        let Ok(Some(cached)) = db.get_cached_message(&aster_id) else {
            continue;
        };
        if !store_reopened_message(db, &cached, &item, ctx, bundle) {
            continue;
        }
        if cached.imap_uid > 0 {
            let _ = db.remove_uid_mapping(cached.imap_uid as i64, &cached.folder);
        }
        let _ = db.assign_uid_if_missing(&cached.folder, &aster_id);
        unsealed.push(aster_id);
    }
    if !unsealed.is_empty() {
        tracing::info!("decrypted {} previously sealed message(s)", unsealed.len());
    }
    unsealed
}

const SENDER_RECHECK_MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;

static SENDER_RECHECK: OnceLock<StdMutex<HashMap<String, (u32, std::time::Instant)>>> = OnceLock::new();

fn sender_recheck_state() -> &'static StdMutex<HashMap<String, (u32, std::time::Instant)>> {
    SENDER_RECHECK.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn sender_recheck_due(aster_id: &str, now: std::time::Instant) -> bool {
    let Ok(state) = sender_recheck_state().lock() else {
        return false;
    };
    state.get(aster_id).is_none_or(|(_, next)| now >= *next)
}

fn note_sender_recheck(aster_id: &str, now: std::time::Instant) {
    let Ok(mut state) = sender_recheck_state().lock() else {
        return;
    };
    if state.len() >= SEALED_RETRY_TRACKED_CAP && !state.contains_key(aster_id) {
        state.retain(|_, (_, next)| *next > now);
        if state.len() >= SEALED_RETRY_TRACKED_CAP {
            return;
        }
    }
    let entry = state.entry(aster_id.to_string()).or_insert((0, now));
    entry.0 = entry.0.saturating_add(1);
    entry.1 = now + sealed_retry_delay(entry.0);
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn drop_sender_recheck(db: &Database, aster_id: &str) {
    if let Err(e) = db.remove_meta_key(aster_id, SENDER_RECHECK_META_KEY) {
        tracing::warn!("clearing a sender recheck for {} failed: {}", aster_id, e);
    }
}

async fn recheck_flagged_senders(
    db: &Database,
    ctx: &InternalDecryptContext<'_>,
) -> Vec<String> {
    let ids = match db.list_ids_with_meta_key(SENDER_RECHECK_META_KEY, SEALED_RETRY_SCAN_LIMIT) {
        Ok(ids) => ids,
        Err(e) => {
            tracing::warn!("listing messages with a pending sender recheck failed: {}", e);
            return Vec::new();
        }
    };
    let now = std::time::Instant::now();
    let due: Vec<String> = ids
        .into_iter()
        .filter(|id| is_valid_item_id(id) && sender_recheck_due(id, now))
        .take(SEALED_RETRY_BATCH)
        .collect();
    let mut cleared = Vec::new();
    for aster_id in due {
        let Some(since) = cached_meta_map(db, &aster_id)
            .and_then(|meta| meta.get(SENDER_RECHECK_META_KEY).and_then(serde_json::Value::as_u64))
        else {
            continue;
        };
        if unix_seconds().saturating_sub(since) >= SENDER_RECHECK_MAX_AGE_SECS {
            drop_sender_recheck(db, &aster_id);
            continue;
        }
        let item = match ctx.client.fetch_mail_item(ctx.access_token, &aster_id).await {
            Ok(item) if item.id == aster_id => item,
            Ok(_) => {
                note_sender_recheck(&aster_id, now);
                continue;
            }
            Err(e) => {
                note_sender_recheck(&aster_id, now);
                if is_rate_limit_message(&e.to_string()) {
                    break;
                }
                continue;
            }
        };
        let Some(bundle) = try_decrypt_internal_mail(&item, ctx).await else {
            note_sender_recheck(&aster_id, now);
            continue;
        };
        if bundle.sender_recheck_due {
            note_sender_recheck(&aster_id, now);
            continue;
        }
        let Ok(Some(cached)) = db.get_cached_message(&aster_id) else {
            continue;
        };
        let held = meta_map_of(&cached)
            .is_some_and(|meta| crate::db::meta_sender_held(&serde_json::Value::Object(meta)));
        let same_text = cached.body_text.as_deref()
            == Some(crate::db::strip_c0_controls(&bundle.body).as_str());
        let same_sender = shows_the_envelope_sender(cached.sender.as_deref(), &item, ctx);
        if bundle.sender_unverified || bundle.sender_held || held || !same_text || !same_sender {
            drop_sender_recheck(db, &aster_id);
            continue;
        }
        if !store_unsealed_message(db, &aster_id, &bundle) {
            continue;
        }
        if cached.imap_uid > 0 {
            let _ = db.remove_uid_mapping(cached.imap_uid as i64, &cached.folder);
        }
        let _ = db.assign_uid_if_missing(&cached.folder, &aster_id);
        cleared.push(aster_id);
    }
    cleared
}

const INBOUND_HEAL_COOLDOWN_SECS: u64 = 300;
const INBOUND_HEAL_RETRY_CAP: usize = 500;

static INBOUND_HEAL_LAST: OnceLock<StdMutex<Option<std::time::Instant>>> = OnceLock::new();

fn take_heal_permit(
    state: &StdMutex<Option<std::time::Instant>>,
    now: std::time::Instant,
) -> bool {
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    let allowed = guard.is_none_or(|t| {
        now.duration_since(t) >= std::time::Duration::from_secs(INBOUND_HEAL_COOLDOWN_SECS)
    });
    if allowed {
        *guard = Some(now);
    }
    allowed
}

const EXTERNAL_KEY_REFRESH_SECS: u64 = 600;

static EXTERNAL_KEY_REFRESH_LAST: OnceLock<StdMutex<HashMap<uuid::Uuid, std::time::Instant>>> =
    OnceLock::new();

fn take_external_key_refresh_permit(
    state: &StdMutex<HashMap<uuid::Uuid, std::time::Instant>>,
    user_id: uuid::Uuid,
    now: std::time::Instant,
) -> bool {
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    let allowed = guard.get(&user_id).is_none_or(|t| {
        now.duration_since(*t) >= std::time::Duration::from_secs(EXTERNAL_KEY_REFRESH_SECS)
    });
    if allowed {
        guard.insert(user_id, now);
    }
    allowed
}

async fn refresh_external_key_if_due(session: &Arc<RwLock<Session>>, client: &Arc<ApiClient>) {
    let user_id = session.read().await.user_id;
    let state = EXTERNAL_KEY_REFRESH_LAST.get_or_init(|| StdMutex::new(HashMap::new()));
    if !take_external_key_refresh_permit(state, user_id, std::time::Instant::now()) {
        return;
    }
    if let Err(e) = crate::auth::session::refresh_external_pgp_key(session, client).await {
        tracing::debug!("external PGP key refresh failed: {}", e);
    }
}

async fn heal_inbound_keys(session: &Arc<RwLock<Session>>, client: &Arc<ApiClient>) -> bool {
    let state = INBOUND_HEAL_LAST.get_or_init(|| StdMutex::new(None));
    if !take_heal_permit(state, std::time::Instant::now()) {
        return false;
    }
    let old_keys = { session.read().await.inbound_keys.clone() };
    let Ok(data_dir) = crate::config::data_dir() else {
        return false;
    };
    let identity = match crate::auth::device_identity::get_or_create_identity(&data_dir) {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!("inbound key heal skipped, no device identity: {}", e);
            return false;
        }
    };
    let Some(device_id) = identity.device_id else {
        return false;
    };
    if let Err(e) = crate::auth::session::reload_vault_keys(
        session,
        device_id,
        &identity.ed25519_signing_key,
        client,
    )
    .await
    {
        tracing::warn!("inbound key heal vault reload failed: {}", e);
        return false;
    }
    let changed = {
        let s = session.read().await;
        !crate::auth::session::inbound_keys_equal(&old_keys, &s.inbound_keys)
    };
    if changed {
        tracing::info!("inbound key heal: vault delivered updated keys");
    } else {
        tracing::info!("inbound key heal: vault keys unchanged");
    }
    changed
}

fn retry_failed_inbound_items(
    db: &Database,
    failed: &[(String, MailItem)],
    passphrase: &[u8],
    identity_key: Option<&str>,
    previous_keys: &[String],
    inbound_keys: &[crate::crypto::inbound::InboundKeyCandidate],
    external_key: Option<&ExternalPgpKey>,
    listed_since: std::time::Instant,
) -> (Vec<String>, Vec<String>) {
    let mut new_ids = Vec::new();
    let mut updated_ids = Vec::new();
    for (folder, item) in failed {
        let Some(outcome) = db.unless_listing_predates_append(&item.id, folder, listed_since, || {
            cache_mail_item_with_external_key(
                db,
                folder,
                item,
                passphrase,
                identity_key,
                previous_keys,
                inbound_keys,
                external_key,
            )
        }) else {
            continue;
        };
        if outcome.was_new {
            new_ids.push(item.id.clone());
        } else if outcome.flags_changed {
            updated_ids.push(item.id.clone());
        }
    }
    (new_ids, updated_ids)
}

const CUSTOM_FOLDER_PAGE: i64 = 100;
const CUSTOM_FOLDER_MAX_ITEMS: usize = 2000;
const SYSTEM_FOLDER_MAX_ITEMS: usize = 2000;
const CAPPED_PRUNE_CHECKS_PER_PASS: usize = 50;

fn parse_cached_date(date: Option<&str>) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(date?).ok()
}

fn capped_prune_candidates(
    local: &[(String, String, Option<String>)],
    seen: &HashSet<String>,
    capped_listings: &[Vec<String>],
) -> Vec<String> {
    let dates: HashMap<&str, chrono::DateTime<chrono::FixedOffset>> = local
        .iter()
        .filter_map(|(id, _, date)| Some((id.as_str(), parse_cached_date(date.as_deref())?)))
        .collect();
    let mut floor = None;
    for listing in capped_listings {
        let Some(oldest) = listing.iter().filter_map(|id| dates.get(id.as_str())).min() else {
            return Vec::new();
        };
        floor = floor.max(Some(*oldest));
    }
    let Some(floor) = floor else {
        return Vec::new();
    };
    local
        .iter()
        .filter(|(id, folder, _)| folder != "drafts" && !seen.contains(id))
        .filter(|(id, _, _)| dates.get(id.as_str()).is_some_and(|d| *d >= floor))
        .map(|(id, _, _)| id.clone())
        .collect()
}

async fn confirm_gone_on_server(
    client: &ApiClient,
    access_token: &str,
    candidates: &[String],
) -> Vec<String> {
    confirm_gone(candidates, |id| async move {
        client.fetch_mail_item(access_token, &id).await.map(|_| ())
    })
    .await
}

async fn confirm_drafts_gone(
    client: &ApiClient,
    access_token: &str,
    candidates: &[String],
) -> Vec<String> {
    confirm_gone(candidates, |id| async move {
        client.check_draft_exists(access_token, &id).await
    })
    .await
}

async fn confirm_gone<F, Fut>(candidates: &[String], check: F) -> Vec<String>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<(), BridgeError>>,
{
    let mut gone = Vec::new();
    for id in candidates
        .iter()
        .filter(|id| is_valid_item_id(id))
        .take(CAPPED_PRUNE_CHECKS_PER_PASS)
    {
        match check(id.clone()).await {
            Ok(()) => {}
            Err(BridgeError::Api(ref msg))
                if api_status_code(msg).is_some_and(is_permanent_status) =>
            {
                gone.push(id.clone())
            }
            Err(e) => {
                tracing::debug!("sync: stopped checking for deleted messages: {}", e);
                break;
            }
        }
    }
    gone
}

fn is_custom_folder_definition(def: &crate::api_client::FolderDefinition) -> bool {
    !def.is_system
        && !def.is_password_protected
        && matches!(def.folder_type.as_deref(), None | Some("custom") | Some("folder"))
}

pub(crate) fn folders_from_definitions(
    defs: &[crate::api_client::FolderDefinition],
    identity_key: &str,
    previous_keys: &[String],
) -> Vec<crate::db::CustomFolder> {
    defs.iter()
        .filter(|d| is_custom_folder_definition(d) && !d.label_token.is_empty())
        .filter_map(|d| {
            let name = crate::crypto::folder::decrypt_folder_name(
                &d.encrypted_name,
                &d.name_nonce,
                identity_key,
                previous_keys,
            )?;
            Some(crate::db::CustomFolder {
                label_token: d.label_token.clone(),
                server_id: d.id.clone(),
                name,
                parent_token: d.parent_token.clone().filter(|p| !p.is_empty()),
                sort_order: d.sort_order as i64,
                created_at: d.created_at.clone(),
            })
        })
        .collect()
}

pub(crate) fn record_mailbox_diff(
    db: &Database,
    before: &[crate::db::CustomFolder],
    after: &[crate::db::CustomFolder],
) -> bool {
    let rows = |folders: &[crate::db::CustomFolder]| -> HashMap<String, (String, Option<String>, i32)> {
        crate::folders::jmap_rows(&crate::folders::build_tree(folders))
            .into_iter()
            .map(|r| (r.id, (r.name, r.parent_id, r.sort_order)))
            .collect()
    };
    let old = rows(before);
    let new = rows(after);
    let created: Vec<&str> = new.keys().filter(|k| !old.contains_key(*k)).map(|k| k.as_str()).collect();
    let destroyed: Vec<&str> = old.keys().filter(|k| !new.contains_key(*k)).map(|k| k.as_str()).collect();
    let updated: Vec<&str> = new
        .iter()
        .filter(|(k, v)| old.get(*k).is_some_and(|o| o != *v))
        .map(|(k, _)| k.as_str())
        .collect();
    if !created.is_empty() {
        let _ = db.jmap_record_sync_batch("Mailbox", &created);
    }
    if !updated.is_empty() {
        let _ = db.jmap_record_updated_batch("Mailbox", &updated);
    }
    if !destroyed.is_empty() {
        let _ = db.jmap_record_destroyed_batch("Mailbox", &destroyed);
    }
    !(created.is_empty() && updated.is_empty() && destroyed.is_empty())
}

fn remove_mail_in_locked_folders(
    db: &Database,
    defs: &[crate::api_client::FolderDefinition],
) -> Result<Vec<String>, String> {
    let mut removed = Vec::new();
    for def in defs.iter().filter(|def| def.is_password_protected && !def.label_token.is_empty()) {
        for id in db.message_ids_in_folder(&crate::folders::folder_label(&def.label_token))? {
            db.delete_message_by_aster_id(&id)?;
            removed.push(id);
        }
    }
    Ok(removed)
}

async fn sync_custom_folders(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: Option<&str>,
    previous_keys: &[String],
    removed: &mut Vec<String>,
) -> Result<bool, String> {
    let Some(identity_key) = identity_key else {
        return Ok(false);
    };
    let defs = client
        .list_folders(access_token)
        .await
        .map_err(|e| format!("failed to sync folders: {}", e))?;
    removed.extend(remove_mail_in_locked_folders(db, &defs)?);
    let folders = folders_from_definitions(&defs, identity_key, previous_keys);
    let before = db.list_custom_folders()?;
    if !db.replace_custom_folders(&folders)? {
        return Ok(false);
    }
    let after = db.list_custom_folders()?;
    Ok(record_mailbox_diff(db, &before, &after))
}

const TAG_LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

async fn sync_custom_tags(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: Option<&str>,
    previous_keys: &[String],
) -> Result<Vec<String>, String> {
    let Some(identity_key) = identity_key else {
        return Ok(Vec::new());
    };
    let _guard = db.tag_lock.lock().await;
    let defs = tokio::time::timeout(TAG_LIST_TIMEOUT, client.list_tags(access_token))
        .await
        .map_err(|_| "failed to sync labels: timed out".to_string())?
        .map_err(|e| format!("failed to sync labels: {}", e))?;
    let tags = crate::tags::tags_from_definitions(&defs, identity_key, previous_keys);
    let before = db.list_custom_tags()?;
    let mut affected: Vec<String> = Vec::new();
    for old in &before {
        let keyword_now = tags
            .iter()
            .find(|tag| tag.tag_token == old.tag_token)
            .map(|tag| &tag.keyword);
        if keyword_now != Some(&old.keyword) {
            affected.extend(db.messages_with_tag(&old.tag_token)?);
        }
    }
    let slots_before = db.builtin_tag_slots()?;
    db.replace_custom_tags(&tags)?;
    let slots_after = db.builtin_tag_slots()?;
    for (old, new) in slots_before.iter().zip(slots_after.iter()) {
        if old != new {
            for token in old.iter().chain(new.iter()) {
                affected.extend(db.messages_with_tag(token)?);
            }
        }
    }
    Ok(affected)
}

fn server_tags_differ(
    item: &MailItem,
    known: &HashSet<String>,
    cached: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let mut wanted: Vec<String> = item
        .tag_tokens
        .as_ref()?
        .iter()
        .filter(|token| known.contains(*token))
        .cloned()
        .collect();
    wanted.sort();
    wanted.dedup();
    let current = cached.get(&item.id).map(|tokens| tokens.as_slice()).unwrap_or(&[]);
    (current != wanted.as_slice()).then_some(wanted)
}

struct LabelSync<'a> {
    writes_at_start: u64,
    known: &'a HashSet<String>,
    cached: &'a HashMap<String, Vec<String>>,
}

impl LabelSync<'_> {
    fn store(&self, db: &Database, item: &MailItem, is_new: bool) -> Result<bool, String> {
        let is_settled = db.tag_writes.load(std::sync::atomic::Ordering::SeqCst) == self.writes_at_start;
        if !is_new && !is_settled {
            return Ok(false);
        }
        let Some(wanted) = server_tags_differ(item, self.known, self.cached) else {
            return Ok(false);
        };
        let stored = db.set_message_tags(&item.id, &wanted);
        if is_new {
            return stored;
        }
        Ok(stored.unwrap_or(false))
    }
}

fn custom_folder_of(item: &MailItem, known: &HashSet<String>) -> Option<String> {
    item.labels
        .as_ref()?
        .iter()
        .find(|l| known.contains(&l.token))
        .map(|l| crate::folders::folder_label(&l.token))
}

fn target_folder(system_label: &str, item: &MailItem, known: &HashSet<String>) -> String {
    if matches!(system_label, "sent" | "archive") {
        if let Some(label) = custom_folder_of(item, known) {
            return label;
        }
    }
    if system_label == "archive" && item.item_type == "sent" {
        return "sent".to_string();
    }
    system_label.to_string()
}

struct FolderPage {
    label: String,
    raw_ids: Vec<String>,
    items: Vec<MailItem>,
    total: usize,
    has_more: bool,
    next_cursor: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn list_folder_page(
    client: &ApiClient,
    access_token: &str,
    system_query: Option<&FolderQuery>,
    custom_folder: Option<&crate::db::CustomFolder>,
    cursor: Option<&str>,
    offset: i64,
    seen_ids: &HashSet<String>,
    include_envelope: bool,
) -> Result<FolderPage, BridgeError> {
    match (system_query, custom_folder) {
        (Some(folder_query), _) => {
            let mut q = folder_query.query.clone();
            q.cursor = cursor.map(str::to_string);
            client
                .list_mail_with(access_token, &q, include_envelope)
                .await
                .map(|resp| FolderPage {
                    label: folder_query.label.to_string(),
                    raw_ids: resp.items.iter().map(|i| i.id.clone()).collect(),
                    total: resp.total.max(0) as usize,
                    has_more: resp.has_more,
                    next_cursor: resp.next_cursor,
                    items: resp.items,
                })
        }
        (None, Some(folder)) => client
            .list_folder_mail_with(access_token, &folder.label_token, CUSTOM_FOLDER_PAGE, offset, include_envelope)
            .await
            .map(|resp| {
                let fetched = resp.items.len();
                FolderPage {
                    label: crate::folders::folder_label(&folder.label_token),
                    raw_ids: resp.items.iter().map(|i| i.id.clone()).collect(),
                    total: resp.total.max(0) as usize,
                    has_more: resp.has_more && fetched > 0,
                    next_cursor: (resp.has_more && fetched > 0).then(String::new),
                    items: resp
                        .items
                        .into_iter()
                        .filter(|i| i.is_spam != Some(true) && !seen_ids.contains(&i.id))
                        .collect(),
                }
            }),
        (None, None) => Ok(FolderPage {
            label: String::new(),
            raw_ids: Vec::new(),
            items: Vec::new(),
            total: 0,
            has_more: false,
            next_cursor: None,
        }),
    }
}

fn page_needs_envelopes(
    db: &Database,
    page: &FolderPage,
    custom: bool,
    known_tokens: &HashSet<String>,
) -> bool {
    let ids: Vec<&str> = page.items.iter().map(|i| i.id.as_str()).collect();
    let mut id_counts: HashMap<&str, usize> = HashMap::new();
    for id in &ids {
        *id_counts.entry(id).or_default() += 1;
    }
    let Ok(snapshot) = db.cached_sync_states(&ids) else {
        return true;
    };
    page.items.iter().any(|item| {
        let folder = if custom {
            page.label.clone()
        } else {
            target_folder(&page.label, item, known_tokens)
        };
        id_counts.get(item.id.as_str()) != Some(&1)
            || cached_shortcut(snapshot.get(&item.id), &folder, item).is_none()
    })
}

pub(crate) fn note_system_messages(db: &Database, items: &[MailItem]) {
    let ids: Vec<&str> = items
        .iter()
        .filter(|item| item.is_system_message() && is_valid_item_id(&item.id))
        .map(|item| item.id.as_str())
        .collect();
    if ids.is_empty() {
        return;
    }
    if let Err(e) = db.mark_system_messages(&ids) {
        tracing::warn!("sync: could not record message origin: {}", e);
    }
}

const MESSAGE_ID_BACKFILL_KEY: &str = "message_id_backfill_v1";

fn backfill_missing_message_ids(db: &Database) {
    if matches!(db.get_sync_state(MESSAGE_ID_BACKFILL_KEY), Ok(Some(_))) {
        return;
    }
    match db.recache_messages_without_message_id() {
        Ok(count) => {
            if count > 0 {
                tracing::info!("sync: re-caching {} messages to recover message ids", count);
            }
            let _ = db.set_sync_state(MESSAGE_ID_BACKFILL_KEY, "done");
        }
        Err(e) => tracing::warn!("message id backfill failed: {}", e),
    }
}

async fn run_sync_pass(
    session: &Arc<RwLock<Session>>,
    client: &Arc<ApiClient>,
    db: &Arc<Database>,
    jmap_broadcaster: Option<&broadcast::Sender<StateChange>>,
    deep: bool,
) -> Result<(), String> {
    let sync_pass = db.begin_sync_pass();
    let pass_started = sync_pass.started();
    crate::imap::server::retry_pending_flag_pushes(db, client, session).await;
    let mut any_inserted = false;
    let mut last_err: Option<String> = None;
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut updated_ids: Vec<String> = Vec::new();
    let mut all_folders_complete = true;
    let mut capped_listings: Vec<Vec<String>> = Vec::new();
    let mut capped_only = true;
    let mut failed_inbound: Vec<(String, MailItem)> = Vec::new();
    let mut mailboxes_changed = false;
    let mut inline_downloads = 0usize;
    let mut attachments_handled: HashSet<String> = HashSet::new();
    let mut rate_limited = false;
    let indexing_history = history::is_enabled(db);
    let mut listing_totals: Vec<(String, usize)> = Vec::new();

    refresh_addresses_if_due(session, client, db).await;
    let (access_token, user_id, passphrase, identity_key, previous_keys, our_email, ratchet_keys, inbound_keys, recovery, identities) = {
        let s = session.read().await;
        crate::crypto::internal_send::note_aster_sender_scope(db, &s);
        (
            s.access_token.clone(),
            s.user_id,
            Zeroizing::new(s.vault_passphrase.clone()),
            s.identity_key.clone(),
            s.previous_keys.clone(),
            s.email.clone(),
            s.ratchet_keys.clone(),
            s.inbound_keys.clone(),
            s.ratchet_recovery.clone(),
            s.send_identities.clone(),
        )
    };
    let account_id = user_id.to_string();
    refresh_external_key_if_due(session, client).await;
    let external_key = session.read().await.external_pgp_key.clone();
    let sync_keys = recovery.sync_keys();
    let escrow_keys = recovery.escrow_keys();
    let aliases = identities.iter().filter(|identity| identity.enabled)
        .map(|identity| identity.address.as_str()).collect::<Vec<_>>();
    let ratchet_ctx = InternalDecryptContext {
        aliases: &aliases,
        our_email: &our_email,
        passphrase: &passphrase,
        identity_key: identity_key.as_deref(),
        previous_keys: &previous_keys,
        ratchet_keys: &ratchet_keys,
        inbound_keys: &inbound_keys,
        recovery: &recovery,
        sync_keys: &sync_keys,
        escrow_keys: &escrow_keys,
        client,
        access_token: &access_token,
        db,
        account_id: &account_id,
    };

    backfill_missing_message_ids(db);
    sweep_account_unbound_openings(db);
    if has_new_address(user_id, &aliases) {
        sealed_ids(db).iter().for_each(|id| clear_sealed_retry(id));
    }

    updated_ids.extend(retry_sealed_messages(db, &ratchet_ctx).await);
    updated_ids.extend(recheck_flagged_senders(db, &ratchet_ctx).await);

    let mut destroyed_ids: Vec<String> = Vec::new();
    match sync_custom_folders(
        db,
        client,
        &access_token,
        identity_key.as_deref(),
        &previous_keys,
        &mut destroyed_ids,
    )
    .await
    {
        Ok(changed) => mailboxes_changed = changed,
        Err(msg) => {
            rate_limited = is_rate_limit_message(&msg);
            if !rate_limited {
                tracing::warn!("{}", msg);
            }
            last_err = Some(msg);
            all_folders_complete = false;
        }
    }
    let custom_folders = db.list_custom_folders().unwrap_or_default();
    let known_tokens: HashSet<String> = custom_folders.iter().map(|f| f.label_token.clone()).collect();

    if !rate_limited {
        match sync_custom_tags(db, client, &access_token, identity_key.as_deref(), &previous_keys).await {
            Ok(affected) => {
                updated_ids.extend(affected);
                updated_ids.extend(
                    crate::tag_ops::migrate_local_keywords(db, client, &access_token, identity_key.as_deref())
                        .await,
                );
            }
            Err(msg) if is_rate_limit_message(&msg) => rate_limited = true,
            Err(msg) => tracing::warn!("{}", msg),
        }
    }
    let tag_writes_at_start = db.tag_writes.load(std::sync::atomic::Ordering::SeqCst);
    let known_tags: HashSet<String> = db
        .list_custom_tags()
        .unwrap_or_default()
        .into_iter()
        .map(|tag| tag.tag_token)
        .collect();

    let queries = build_folder_queries();
    let total_folders = queries.len() + custom_folders.len();
    for folder_idx in 0..total_folders {
        if rate_limited {
            all_folders_complete = false;
            break;
        }
        let system_query = queries.get(folder_idx);
        let custom_folder = folder_idx
            .checked_sub(queries.len())
            .and_then(|i| custom_folders.get(i));
        let progress_label = match (system_query, custom_folder) {
            (Some(q), _) => q.label,
            _ => "folders",
        };
        emit_sync_progress(progress_label, folder_idx, total_folders, 0, 0);
        let mut cursor: Option<String> = None;
        let mut offset: i64 = 0;
        let mut total_fetched = 0usize;
        let mut listed_ids: Vec<String> = Vec::new();
        let max_per_folder = if custom_folder.is_some() {
            CUSTOM_FOLDER_MAX_ITEMS
        } else {
            SYSTEM_FOLDER_MAX_ITEMS
        };
        loop {
            if system_query.is_none() && custom_folder.is_none() {
                break;
            }
            let mut listed_at = std::time::Instant::now();
            let mut page = list_folder_page(
                client,
                &access_token,
                system_query,
                custom_folder,
                cursor.as_deref(),
                offset,
                &seen_ids,
                false,
            )
            .await;
            if page.as_ref().is_ok_and(|light| {
                page_needs_envelopes(db, light, custom_folder.is_some(), &known_tokens)
            }) {
                listed_at = std::time::Instant::now();
                page = list_folder_page(
                    client,
                    &access_token,
                    system_query,
                    custom_folder,
                    cursor.as_deref(),
                    offset,
                    &seen_ids,
                    true,
                )
                .await;
            }
            match page {
                Ok(resp) => {
                    let folder_total = resp.total.min(max_per_folder);
                    if indexing_history {
                        if total_fetched == 0 {
                            listing_totals.push((resp.label.clone(), resp.total));
                        }
                        history::stamp_listed(db, &resp.label, &resp.raw_ids);
                    }
                    tracing::debug!(
                        "Synced {} page - {} items (total: {}, has_more: {})",
                        progress_label,
                        resp.items.len(),
                        resp.total,
                        resp.has_more
                    );
                    let mut new_ids: Vec<String> = Vec::new();
                    let page_ids: Vec<&str> = resp.items.iter().map(|i| i.id.as_str()).collect();
                    let mut id_counts: HashMap<&str, usize> = HashMap::new();
                    for id in &page_ids {
                        *id_counts.entry(id).or_default() += 1;
                    }
                    let snapshot = db.cached_sync_states(&page_ids);
                    let knows_cached = snapshot.is_ok();
                    let snapshot = snapshot.unwrap_or_default();
                    let owned_ids: Vec<String> = page_ids.iter().map(|id| id.to_string()).collect();
                    let tag_snapshot = db.message_tags(&owned_ids).unwrap_or_default();
                    let labels = LabelSync {
                        writes_at_start: tag_writes_at_start,
                        known: &known_tags,
                        cached: &tag_snapshot,
                    };
                    let mut flag_updates: Vec<(&MailItem, i64, i64)> = Vec::new();
                    note_system_messages(db, &resp.items);
                    for item in &resp.items {
                        seen_ids.insert(item.id.clone());
                        listed_ids.push(item.id.clone());
                        if is_valid_item_id(&item.id) {
                            let is_cached = snapshot.contains_key(&item.id);
                            match labels.store(db, item, knows_cached && !is_cached) {
                                Ok(changed) if changed && is_cached => updated_ids.push(item.id.clone()),
                                Ok(_) => {}
                                Err(error) => {
                                    tracing::warn!("labels of a new message could not be stored: {error}");
                                    continue;
                                }
                            }
                        }
                        let item_folder = if custom_folder.is_some() {
                            resp.label.clone()
                        } else {
                            target_folder(&resp.label, item, &known_tokens)
                        };
                        if indexing_history {
                            if let Some(moved_from) = snapshot.get(&item.id).map(|s| &s.folder).filter(|f| **f != item_folder) {
                                let _ = db.forget_listing_member(moved_from, &item.id);
                            }
                        }
                        if id_counts.get(item.id.as_str()) == Some(&1) {
                            let state = snapshot.get(&item.id);
                            learn_server_thread(db, state, item);
                            match cached_shortcut(state, &item_folder, item) {
                                Some(CachedShortcut::Unchanged) => continue,
                                Some(CachedShortcut::FlagsOnly(flags)) => {
                                    flag_updates.push((item, state.map_or(0, |s| s.flags), flags));
                                    continue;
                                }
                                None => {}
                            }
                        }
                        let flags_held;
                        let item = if db.flags_set_since(&item.id, listed_at) {
                            flags_held = MailItem { is_read: None, is_starred: None, ..item.clone() };
                            &flags_held
                        } else {
                            item
                        };
                        let Some(prepared) =
                            db.unless_listing_predates_append(&item.id, &item_folder, listed_at, || {
                                prepare_mail_item(
                                    db,
                                    &item_folder,
                                    item,
                                    &passphrase,
                                    identity_key.as_deref(),
                                    &previous_keys,
                                    &inbound_keys,
                                    external_key.as_ref(),
                                )
                            })
                        else {
                            continue;
                        };
                        let outcome = match prepared {
                            Prepared::Done(outcome) => outcome,
                            Prepared::Ready(mut prepared) => {
                                let mut downloaded: Option<Vec<CachedAttachment>> = None;
                                let mut content_failed = false;
                                let mut permanently_unavailable = false;
                                let mut unlisted_open_row = false;
                                if prepared.expected_attachments > 0
                                    && !prepared.unencrypted
                                    && inline_downloads < ATTACHMENT_INLINE_DOWNLOADS_PER_PASS
                                {
                                    inline_downloads += 1;
                                    attachments_handled.insert(item.id.clone());
                                    match fetch_and_decrypt_attachments(
                                        client,
                                        &access_token,
                                        &item.id,
                                        &prepared.attachments,
                                        &passphrase,
                                        identity_key.as_deref(),
                                        &previous_keys,
                                        external_key.as_ref().filter(|_| prepared.external_key_allowed),
                                        inbound_keys.iter().find_map(|key| key.owner),
                                        None,
                                        !prepared.sealed_ratchet
                                            && !prepared.list_unreadable
                                            && message_body_opened(prepared.body_text.as_deref()),
                                        &mut unlisted_open_row,
                                    )
                                    .await
                                    {
                                        Ok(list) => downloaded = Some(list),
                                        Err(AttachmentFetchError::Transport(e)) => {
                                            tracing::debug!(
                                                "attachment download for {} deferred: {}",
                                                item.id,
                                                e
                                            );
                                        }
                                        Err(AttachmentFetchError::Permanent(e)) => {
                                            tracing::debug!(
                                                "attachment download for {} unavailable: {}",
                                                item.id,
                                                e
                                            );
                                            permanently_unavailable = true;
                                        }
                                        Err(AttachmentFetchError::Content(e)) => {
                                            tracing::debug!(
                                                "attachment download for {} failed: {}",
                                                item.id,
                                                e
                                            );
                                            content_failed = true;
                                        }
                                    }
                                }
                                prepared.attachments_unlisted |= unlisted_open_row && downloaded.is_some();
                                let Some(outcome) = db.unless_listing_predates_append(
                                    &item.id,
                                    &item_folder,
                                    listed_at,
                                    || commit_mail_item(db, &item_folder, item, prepared, downloaded),
                                ) else {
                                    continue;
                                };
                                if permanently_unavailable {
                                    let _ =
                                        db.set_attachments_state(&item.id, ATTACHMENTS_FAILED);
                                } else if content_failed {
                                    let _ = db.bump_attachment_attempts(&item.id);
                                }
                                outcome
                            }
                        };
                        if outcome.flags_changed {
                            updated_ids.push(item.id.clone());
                        }
                        if outcome.inbound_decrypt_failed
                            && failed_inbound.len() < INBOUND_HEAL_RETRY_CAP
                        {
                            failed_inbound.push((item_folder.clone(), item.clone()));
                        }
                        if outcome.was_new {
                            new_ids.push(item.id.clone());
                            if db_body_is_placeholder(db, &item.id) {
                                if let Some(bundle) =
                                    try_decrypt_internal_mail(item, &ratchet_ctx).await
                                {
                                    if let Ok(Some(cached)) = db.get_cached_message(&item.id) {
                                        store_reopened_message(db, &cached, item, &ratchet_ctx, bundle);
                                    }
                                } else {
                                    note_sealed_retry(&item.id, std::time::Instant::now());
                                }
                            }
                        }
                    }
                    let flag_update_ids: Vec<&str> =
                        flag_updates.iter().map(|(item, _, _)| item.id.as_str()).collect();
                    if let Ok(pending) = db.pending_flag_values(&flag_update_ids) {
                        for (item, _, flags) in flag_updates.iter_mut() {
                            if let Some(pending) = pending.get(&item.id) {
                                *flags = with_pending_flags(*flags, pending);
                            }
                        }
                    }
                    flag_updates.retain(|(item, expected, flags)| {
                        expected != flags && !db.flags_set_since(&item.id, listed_at)
                    });
                    let writes: Vec<(String, i64, i64)> = flag_updates
                        .iter()
                        .map(|(item, expected, flags)| (item.id.clone(), *expected, *flags))
                        .collect();
                    let stale: HashSet<String> = match db.set_message_flags_if_unchanged(&writes) {
                        Ok(stale) => stale.into_iter().collect(),
                        Err(_) => writes.into_iter().map(|(id, _, _)| id).collect(),
                    };
                    for (item, _, _) in &flag_updates {
                        if !stale.contains(&item.id)
                            || (!db.flags_set_since(&item.id, listed_at) && reconcile_server_flags(db, item))
                        {
                            updated_ids.push(item.id.clone());
                        }
                    }
                    if !new_ids.is_empty() {
                        any_inserted = true;
                        let id_refs: Vec<&str> = new_ids.iter().map(|s| s.as_str()).collect();
                        let _ = db.jmap_record_sync_batch("Email", &id_refs);
                    }
                    total_fetched += resp.items.len();
                    emit_sync_progress(
                        progress_label,
                        folder_idx,
                        total_folders,
                        total_fetched.min(folder_total),
                        folder_total,
                    );
                    let page_all_cached = !resp.items.is_empty() && new_ids.is_empty();
                    let reached_end = !resp.has_more || resp.next_cursor.is_none();
                    let capped = total_fetched >= max_per_folder
                        || (custom_folder.is_some() && offset + CUSTOM_FOLDER_PAGE >= CUSTOM_FOLDER_MAX_ITEMS as i64);
                    let done_with_folder =
                        reached_end || capped || (!deep && page_all_cached);
                    if done_with_folder {
                        if !reached_end {
                            all_folders_complete = false;
                            if capped {
                                capped_listings.push(std::mem::take(&mut listed_ids));
                            } else {
                                capped_only = false;
                            }
                        }
                        break;
                    }
                    cursor = resp.next_cursor;
                    offset += CUSTOM_FOLDER_PAGE;
                }
                Err(e) => {
                    let msg = format!("failed to sync {}: {}", progress_label, e);
                    rate_limited = is_rate_limit_message(&msg);
                    if !rate_limited {
                        tracing::warn!("{}", msg);
                    }
                    last_err = Some(msg);
                    all_folders_complete = false;
                    break;
                }
            }
        }
    }

    if !failed_inbound.is_empty() {
        tracing::warn!(
            "sync: {} inbound item(s) failed to decrypt; attempting key heal",
            failed_inbound.len()
        );
        if heal_inbound_keys(session, client).await {
            let (fresh_identity_key, fresh_previous_keys, fresh_inbound_keys, fresh_external_key) = {
                let s = session.read().await;
                (
                    s.identity_key.clone(),
                    s.previous_keys.clone(),
                    s.inbound_keys.clone(),
                    s.external_pgp_key.clone(),
                )
            };
            let (healed_new, healed_updated) = retry_failed_inbound_items(
                db,
                &failed_inbound,
                &passphrase,
                fresh_identity_key.as_deref(),
                &fresh_previous_keys,
                &fresh_inbound_keys,
                fresh_external_key.as_ref(),
                pass_started,
            );
            if !healed_new.is_empty() {
                tracing::info!(
                    "sync: inbound key heal recovered {} item(s)",
                    healed_new.len()
                );
                any_inserted = true;
                let id_refs: Vec<&str> = healed_new.iter().map(|s| s.as_str()).collect();
                let _ = db.jmap_record_sync_batch("Email", &id_refs);
            }
            updated_ids.extend(healed_updated);
        }
    }

    if !rate_limited {
        let backfilled = backfill_pending_attachments(
            db,
            client,
            &access_token,
            &passphrase,
            identity_key.as_deref(),
            &previous_keys,
            &inbound_keys,
            external_key.as_ref(),
            &attachments_handled,
        )
        .await;
        updated_ids.extend(backfilled);
        updated_ids.extend(recheck_attachment_notes(db, client, &access_token).await);

        let unsealed = retry_sealed_messages(db, &ratchet_ctx).await;
        updated_ids.extend(unsealed);
        updated_ids.extend(recheck_flagged_senders(db, &ratchet_ctx).await);
    }
    sweep_account_unbound_openings(db);
    if last_err.is_none() && capped_only && !rate_limited {
        if let Err(e) = db.settle_openings(&account_id) {
            tracing::warn!("openings could not be settled: {}", e);
        }
    }
    if let Err(e) = db.prune_openings(&account_id, OPENINGS_KEPT) {
        tracing::warn!("openings could not be pruned: {}", e);
    }

    let account_keys = session.read().await.account_keys.clone();
    let mut unlisted_web_drafts: Vec<String> = Vec::new();
    let mut drafts_paged = false;
    match identity_key.as_deref().filter(|_| !rate_limited) {
        Some(ik) => {
            let existing_versions = cached_draft_versions(db);
            let recheck_cached = db.get_sync_state(DRAFT_RECHECK_KEY).ok().flatten().is_none();
            let mut drafts_listed = false;
            let mut cursor: Option<String> = None;
            let mut fetched = 0usize;
            let mut new_ids: Vec<String> = Vec::new();
            loop {
                match client.list_drafts(&access_token, 100, cursor.as_deref()).await {
                    Ok(resp) => {
                        for d in &resp.items {
                            if !is_valid_item_id(&d.id) {
                                continue;
                            }
                            seen_ids.insert(d.id.clone());
                            let unchanged = existing_versions.get(&d.id) == Some(&d.version);
                            if unchanged && !recheck_cached {
                                continue;
                            }
                            let draft_keys = crate::crypto::draft::DraftKeys {
                                identity_key: ik,
                                previous_keys: &previous_keys,
                                account_keys: &account_keys,
                                passphrase: &passphrase,
                            };
                            let content = match crate::crypto::draft::decrypt_draft_content_with_keys(
                                &d.encrypted_content,
                                &d.content_nonce,
                                &draft_keys,
                            ) {
                                Ok(c) => c,
                                Err(BridgeError::DraftUnconfirmed) => {
                                    if existing_versions.contains_key(&d.id)
                                        && db.unless_appended_since(&d.id, pass_started, || {
                                            db.delete_message_by_aster_id(&d.id).is_ok()
                                        }) == Some(true)
                                    {
                                        tracing::info!("sync: removed a draft that cannot be confirmed");
                                        destroyed_ids.push(d.id.clone());
                                    }
                                    continue;
                                }
                                Err(_) => {
                                    tracing::debug!("web draft decrypt skipped");
                                    continue;
                                }
                            };
                            if unchanged {
                                continue;
                            }
                            let date = normalize_date_rfc3339(&d.updated_at);
                            let was_new =
                                cache_web_draft(db, &d.id, &content, &our_email, &date, d.version, d.reply_to_id.as_deref());
                            if was_new {
                                new_ids.push(d.id.clone());
                            } else {
                                updated_ids.push(d.id.clone());
                            }
                        }
                        fetched += resp.items.len();
                        let reached_end = !resp.has_more || resp.next_cursor.is_none();
                        if reached_end || fetched >= 1000 {
                            if !reached_end {
                                all_folders_complete = false;
                                capped_only = false;
                            }
                            drafts_listed = reached_end;
                            break;
                        }
                        cursor = resp.next_cursor;
                        drafts_paged = true;
                    }
                    Err(e) => {
                        let msg = format!("failed to sync web drafts: {}", e);
                        rate_limited = is_rate_limit_message(&msg);
                        if !rate_limited {
                            tracing::warn!("{}", msg);
                        }
                        last_err = Some(msg);
                        all_folders_complete = false;
                        break;
                    }
                }
            }
            if !new_ids.is_empty() {
                any_inserted = true;
                let id_refs: Vec<&str> = new_ids.iter().map(|s| s.as_str()).collect();
                let _ = db.jmap_record_sync_batch("Email", &id_refs);
            }
            if drafts_listed {
                if let Err(e) = db.set_sync_state(DRAFT_RECHECK_KEY, "1") {
                    tracing::warn!("draft recheck state not saved: {}", e);
                }
                unlisted_web_drafts = existing_versions
                    .into_keys()
                    .filter(|id| !seen_ids.contains(id))
                    .collect();
            }
        }
        None => {
            for id in cached_draft_versions(db).keys() {
                seen_ids.insert(id.clone());
            }
        }
    }

    let web_drafts_gone = if !deep || unlisted_web_drafts.is_empty() {
        Vec::new()
    } else if drafts_paged {
        confirm_drafts_gone(client, &access_token, &unlisted_web_drafts).await
    } else {
        unlisted_web_drafts.clone()
    };
    let unlisted_web_drafts: HashSet<String> = unlisted_web_drafts.into_iter().collect();

    if deep && all_folders_complete && last_err.is_none() {
        if let Ok(local) = db.list_all_cached_id_folder_dates() {
            for (id, folder, _) in local {
                if !seen_ids.contains(&id)
                    && !unlisted_web_drafts.contains(&id)
                    && db.unless_appended_since(&id, pass_started, || {
                        db.delete_message_by_aster_id(&id).is_ok()
                    }) == Some(true)
                {
                        tracing::info!("sync: pruned {} from {} (gone on server)", id, folder);
                        destroyed_ids.push(id);
                    }
            }
        }
    } else if deep && last_err.is_none() && capped_only && !capped_listings.is_empty() {
        if let Ok(local) = db.list_all_cached_id_folder_dates() {
            let candidates = capped_prune_candidates(&local, &seen_ids, &capped_listings);
            for id in confirm_gone_on_server(client, &access_token, &candidates).await {
                if db.delete_message_by_aster_id(&id).is_ok() {
                    tracing::info!("sync: pruned {} (gone on server)", id);
                    destroyed_ids.push(id);
                }
            }
        }
    }
    for id in web_drafts_gone {
        if db.unless_appended_since(&id, pass_started, || db.delete_message_by_aster_id(&id).is_ok())
            == Some(true)
        {
            tracing::info!("sync: pruned draft {} (gone on server)", id);
            destroyed_ids.push(id);
        }
    }
    if !destroyed_ids.is_empty() {
        let refs: Vec<&str> = destroyed_ids.iter().map(|s| s.as_str()).collect();
        let _ = db.jmap_record_destroyed_batch("Email", &refs);
    }
    if indexing_history && deep && last_err.is_none() {
        for (label, total) in &listing_totals {
            history::note_listing_total(db, label, *total);
        }
    }
    if !updated_ids.is_empty() {
        let refs: Vec<&str> = updated_ids.iter().map(|s| s.as_str()).collect();
        let _ = db.jmap_record_updated_batch("Email", &refs);
    }

    if any_inserted || mailboxes_changed || !destroyed_ids.is_empty() || !updated_ids.is_empty() {
        let email_state = db.jmap_state_get("Email").unwrap_or(0);
        let mailbox_state = db.jmap_state_bump("Mailbox").unwrap_or(0);
        let thread_state = db.jmap_state_bump("Thread").unwrap_or(0);
        if let Some(tx) = jmap_broadcaster {
            let mut changed = HashMap::new();
            changed.insert("Email".to_string(), email_state.to_string());
            changed.insert("Mailbox".to_string(), mailbox_state.to_string());
            changed.insert("Thread".to_string(), thread_state.to_string());
            let _ = tx.send(StateChange { changed });
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = db.set_sync_state("last_sync_ts", &now.to_string());

    if rate_limited {
        tracing::warn!(
            "sync: the server is limiting requests for this account, so sync pauses for {} seconds",
            RATE_LIMIT_PAUSE.as_secs()
        );
        last_err = Some(RATE_LIMIT_MESSAGE.to_string());
    }

    emit_sync_done(last_err.is_some());

    match last_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

const PLAN_CHECK_INTERVAL: u32 = 20;

fn migrate_legacy_dates(db: &Arc<Database>) {
    let rows = match db.list_non_rfc3339_dates() {
        Ok(r) if !r.is_empty() => r,
        _ => return,
    };
    let mut fixed = 0usize;
    for (id, date) in rows {
        let normalized = normalize_date_rfc3339(&date);
        if normalized != date && db.set_message_date(&id, &normalized).is_ok() {
            fixed += 1;
        }
    }
    if fixed > 0 {
        tracing::info!("sync: normalized {} legacy cached date(s)", fixed);
    }
}

async fn report_envelope_capability(session: &Arc<RwLock<Session>>, client: &Arc<ApiClient>) {
    let Ok(data_dir) = crate::config::data_dir() else {
        return;
    };
    let (access_token, user_id, identity_public, one_time_keys_readable, recovery, passphrase) = {
        let guard = session.read().await;
        (
            guard.access_token.to_string(),
            guard.user_id.to_string(),
            guard.ratchet_identity_public.clone(),
            !guard.ratchet_keys.is_empty() && !guard.ratchet_recovery.sync_keys().is_empty(),
            guard.ratchet_recovery.clone(),
            zeroize::Zeroizing::new(guard.vault_passphrase.clone()),
        )
    };
    let recovery_lane_version =
        crate::crypto::lane_key::readable_lane_version(&recovery, client, &access_token, &passphrase).await;
    crate::crypto::envelope_capability::report_if_due(
        client,
        &access_token,
        &user_id,
        identity_public.as_deref(),
        one_time_keys_readable,
        recovery_lane_version,
        &data_dir,
    )
    .await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollExit {
    AccessRevoked,
    TriggerClosed,
}

#[derive(Debug, Clone, Copy)]
pub struct PollTuning {
    pub interval: std::time::Duration,
    pub plan_check_every: u32,
    pub full_history: bool,
}

impl PollTuning {
    pub fn from_interval_secs(poll_interval_secs: Option<u64>) -> Self {
        let secs = poll_interval_secs.filter(|&v| v >= 5).unwrap_or(POLL_INTERVAL_SECS);
        Self {
            interval: std::time::Duration::from_secs(secs),
            plan_check_every: PLAN_CHECK_INTERVAL,
            full_history: false,
        }
    }
}

pub async fn run_poll_loop(
    session: Arc<RwLock<Session>>,
    client: Arc<ApiClient>,
    db: Arc<Database>,
    jmap_broadcaster: Option<broadcast::Sender<StateChange>>,
    trigger_rx: SyncTriggerRx,
    poll_interval_secs: Option<u64>,
) -> PollExit {
    run_poll_loop_tuned(
        session,
        client,
        db,
        jmap_broadcaster,
        trigger_rx,
        PollTuning::from_interval_secs(poll_interval_secs),
    )
    .await
}

pub async fn run_poll_loop_tuned(
    session: Arc<RwLock<Session>>,
    client: Arc<ApiClient>,
    db: Arc<Database>,
    jmap_broadcaster: Option<broadcast::Sender<StateChange>>,
    mut trigger_rx: SyncTriggerRx,
    tuning: PollTuning,
) -> PollExit {
    migrate_legacy_dates(&db);
    let trimmed = history::apply_mode(&db, tuning.full_history);
    if !trimmed.is_empty() {
        let refs: Vec<&str> = trimmed.iter().map(String::as_str).collect();
        let _ = db.jmap_record_destroyed_batch("Email", &refs);
        history::broadcast(&db, jmap_broadcaster.as_ref());
    }
    let mut history_pacer = history::Pacer::new();
    report_envelope_capability(&session, &client).await;
    let interval_dur = tuning.interval;
    let plan_check_every = tuning.plan_check_every.max(1);
    let mut interval = tokio::time::interval(interval_dur);
    let mut last_tick = tokio::time::Instant::now();
    let mut sync_count: u32 = 0;
    let mut last_deep_at: Option<tokio::time::Instant> = None;
    let mut last_triggered_at: Option<tokio::time::Instant> = None;
    let mut last_triggered_result: Result<(), String> = Ok(());
    let mut paused_until: Option<tokio::time::Instant> = None;
    let deep_due = |last: &Option<tokio::time::Instant>| {
        last.is_none_or(|t| {
            t.elapsed() >= std::time::Duration::from_secs(DEEP_SYNC_INTERVAL_SECS)
        })
    };

    loop {
        let history_at = history_pacer.next_at();
        tokio::select! {
            biased;
            _ = interval.tick() => {
                let now = tokio::time::Instant::now();
                let elapsed = now.duration_since(last_tick);
                last_tick = now;
                if elapsed > interval_dur * 3 {
                    tracing::info!("sync: detected sleep/wake gap ({:.0}s); running immediate sync pass", elapsed.as_secs_f64());
                    crate::auth::session::request_token_refresh();
                }
                if crate::auth::session::session_rejected() {
                    tracing::debug!("sync: skipping the scheduled pass until sign-in succeeds");
                    continue;
                }
                if sync_is_paused(paused_until, now) {
                    tracing::debug!("sync: skipping the scheduled pass while the server limits requests");
                    continue;
                }
                sync_count += 1;
                if sync_count.is_multiple_of(plan_check_every)
                    && !check_plan_access(&session, &client).await {
                        tracing::warn!("sync: bridge access revoked - stopping poll loop");
                        emit_bridge_access_revoked();
                        return PollExit::AccessRevoked;
                    }
                let deep = deep_due(&last_deep_at);
                let result = run_sync_pass(&session, &client, &db, jmap_broadcaster.as_ref(), deep).await;
                crate::account_state::observe(&result);
                paused_until = pause_after(&result, tokio::time::Instant::now());
                if result.is_ok() {
                    history_pacer.open();
                }
                if deep && result.is_ok() {
                    last_deep_at = Some(tokio::time::Instant::now());
                    report_envelope_capability(&session, &client).await;
                }
                if let Err(ref e) = result {
                    if e.contains("plan_upgrade_required") {
                        tracing::warn!("sync: plan_upgrade_required from server - stopping poll loop");
                        emit_bridge_access_revoked();
                        return PollExit::AccessRevoked;
                    }
                }
            }
            maybe_trigger = trigger_rx.recv() => {
                let Some(trigger) = maybe_trigger else { return PollExit::TriggerClosed; };
                let mut waiting = vec![trigger.done];
                while let Ok(queued) = trigger_rx.try_recv() {
                    waiting.push(queued.done);
                }
                let cooling = last_triggered_at
                    .is_some_and(|at| at.elapsed() < TRIGGER_COOLDOWN);
                if cooling || sync_is_paused(paused_until, tokio::time::Instant::now()) {
                    let replay = last_triggered_result.clone();
                    for done in waiting {
                        let _ = done.send(replay.clone());
                    }
                    continue;
                }
                last_triggered_at = Some(tokio::time::Instant::now());
                last_tick = tokio::time::Instant::now();
                let deep = deep_due(&last_deep_at);
                let result = run_sync_pass(&session, &client, &db, jmap_broadcaster.as_ref(), deep).await;
                crate::account_state::observe(&result);
                paused_until = pause_after(&result, tokio::time::Instant::now());
                if result.is_ok() {
                    history_pacer.open();
                }
                if deep && result.is_ok() {
                    last_deep_at = Some(tokio::time::Instant::now());
                }
                if let Err(ref e) = result {
                    if e.contains("plan_upgrade_required") {
                        tracing::warn!("sync: plan_upgrade_required from server - stopping poll loop");
                        emit_bridge_access_revoked();
                        for done in waiting {
                            let _ = done.send(Err(e.clone()));
                        }
                        return PollExit::AccessRevoked;
                    }
                }
                last_triggered_result = result.clone();
                interval.reset();
                for done in waiting {
                    let _ = done.send(result.clone());
                }
            }
            _ = tokio::time::sleep_until(history_at), if tuning.full_history && history_pacer.is_open() => {
                if crate::auth::session::session_rejected()
                    || sync_is_paused(paused_until, tokio::time::Instant::now())
                {
                    history_pacer.defer();
                    continue;
                }
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let outcome = history::step(&session, &client, &db, now_secs).await;
                if let Some(until) = history_pacer.finish(outcome, &db, jmap_broadcaster.as_ref()) {
                    paused_until = Some(until);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    mod message_copy_formats;

    fn temp_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        db.settle_openings("account-1").unwrap();
        (dir, db)
    }

    fn unencrypted_item(id: &str, envelope: &serde_json::Value) -> MailItem {
        let mut item = item_with_envelope(id, envelope);
        item.encrypted_envelope = STANDARD.encode(envelope.to_string());
        item.envelope_nonce = String::new();
        item
    }

    fn labeled_item(id: &str) -> MailItem {
        let mut item = unencrypted_item(id, &serde_json::json!({"subject": "s"}));
        item.tag_tokens = Some(vec!["private".to_string()]);
        item
    }

    fn labels_after_a_change_elsewhere(db: &Database, is_new: bool) -> Result<bool, String> {
        let known = HashSet::from(["private".to_string()]);
        let labels = LabelSync {
            writes_at_start: db.tag_writes.load(std::sync::atomic::Ordering::SeqCst),
            known: &known,
            cached: &HashMap::new(),
        };
        db.tag_writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        labels.store(db, &labeled_item("m1"), is_new)
    }

    #[test]
    fn a_new_message_gets_its_labels_while_other_labels_change() {
        let (_dir, db) = temp_db();
        assert_eq!(labels_after_a_change_elsewhere(&db, true), Ok(true));
        assert_eq!(db.message_tags(&["m1".to_string()]).unwrap()["m1"], ["private"]);
    }

    #[test]
    fn a_known_message_keeps_its_labels_while_labels_change() {
        let (_dir, db) = temp_db();
        assert_eq!(labels_after_a_change_elsewhere(&db, false), Ok(false));
        assert!(db.message_tags(&["m1".to_string()]).unwrap().is_empty());
    }

    #[test]
    fn a_new_message_whose_labels_cannot_be_kept_is_reported() {
        let (_dir, db) = temp_db();
        db.with_conn(|conn| conn.execute("DROP TABLE message_tag", [])).unwrap();
        assert!(labels_after_a_change_elsewhere(&db, true).is_err());
    }

    #[test]
    fn plaintext_is_never_cached_as_inbound_mail() {
        let (_dir, db) = temp_db();
        let envelope = serde_json::json!({
            "subject": "legacy",
            "body_text": "b",
            "attachment_keys": [{"seq": 0, "key": "AAAA", "filename": "a.pdf"}],
            "attachment_manifest": [{"seq": 0, "key": "AAAA", "filename": "a.pdf"}],
        });
        let mut item = unencrypted_item("legacy", &envelope);
        item.has_attachments = Some(true);
        item.attachment_count = Some(1);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).decrypt_failed);
        assert!(db.get_cached_message("legacy").unwrap().is_none());

        let sealed = item_with_envelope("sealed", &serde_json::json!({"subject": "s", "body_text": "b"}));
        assert!(cache_mail_item(&db, "inbox", &sealed, b"pass", IK, &[], &[]).was_new);
        let sealed_raw = db.get_cached_message("sealed").unwrap().unwrap().raw_headers;
        assert!(!cached_without_encryption(sealed_raw.as_deref()));
    }

    #[test]
    fn an_unencrypted_envelope_cannot_carry_a_sealed_body() {
        let (_dir, db) = temp_db();
        let envelope = serde_json::json!({
            "subject": "forged",
            "body_text": serde_json::json!({"type": "double_ratchet_v2", "recipients": {}}).to_string(),
        });
        let item = unencrypted_item("forged", &envelope);
        assert!(!cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        assert!(db.get_cached_message("forged").unwrap().is_none());
    }

    #[test]
    fn a_sealed_envelope_without_a_nonce_is_still_recorded_for_replay() {
        let mut item = item_with_envelope("m", &serde_json::json!({"subject": "s"}));
        item.envelope_nonce = String::new();
        let first = replay_marker(&item);
        assert!(first.starts_with("sealed:"));
        item.encrypted_envelope.push('A');
        assert_ne!(first, replay_marker(&item));
    }

    #[test]
    fn idle_http_connections_outlive_the_poll_interval() {
        assert!(crate::tls_pinning::POOL_IDLE_TIMEOUT.as_secs() > POLL_INTERVAL_SECS);
    }

    const IK: Option<&str> = Some(crate::crypto::envelope::FIXTURE_IDENTITY_KEY);

    fn sealed(json: &serde_json::Value) -> (String, String) {
        crate::crypto::envelope::sealed_fixture(&json.to_string())
    }

    #[test]
    fn only_internal_system_items_are_remembered_as_system_messages() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[3u8; 32]).unwrap();
        let body = serde_json::json!({"subject": "Hello"});
        let mut system = item_with_envelope("sys-p", &body);
        system.system_origin = true;
        system.is_external = false;
        let mut imitation = item_with_envelope("ext-p", &body);
        imitation.system_origin = true;
        imitation.is_external = true;
        let ordinary = item_with_envelope("plain-p", &body);

        note_system_messages(&db, &[system, imitation, ordinary]);

        assert!(db.is_system_message("sys-p"));
        assert!(!db.is_system_message("ext-p"));
        assert!(!db.is_system_message("plain-p"));
    }

    #[test]
    fn an_envelope_that_lists_no_attachments_never_queues_server_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[3u8; 32]).unwrap();
        let envelope = serde_json::json!({
            "subject": "s",
            "body_text": "b",
            "attachment_keys": [{"seq": 0, "key": "c2VydmVy", "filename": "added.pdf"}],
            "attachment_manifest": [],
        });
        let mut item = item_with_envelope("listed-none", &envelope);
        item.has_attachments = Some(true);
        item.attachment_count = Some(1);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("listed-none").unwrap().unwrap();
        let raw = cached.raw_headers.as_deref().unwrap();
        let meta: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(meta["attachment_count"], 0);
        assert!(meta.get("attachments").is_none());
        assert_eq!(meta["no_attachments_listed"], true);
        assert_eq!(db.attachments_state("listed-none").unwrap(), ATTACHMENTS_NONE);
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());

        let mut legacy = item_with_envelope("keys-only", &serde_json::json!({
            "subject": "s",
            "body_text": "b",
            "attachment_keys": [{"seq": 0, "key": "c2VydmVy", "filename": "kept.pdf"}],
        }));
        legacy.has_attachments = Some(true);
        legacy.attachment_count = Some(1);
        assert!(cache_mail_item(&db, "inbox", &legacy, b"pass", IK, &[], &[]).was_new);
        assert_eq!(db.attachments_state("keys-only").unwrap(), ATTACHMENTS_PENDING);
    }

    fn item_with_envelope(id: &str, json: &serde_json::Value) -> MailItem {
        let (encrypted_envelope, envelope_nonce) = sealed(json);
        MailItem {
            id: id.to_string(),
            item_type: "received".to_string(),
            encrypted_envelope,
            envelope_nonce,
            ephemeral_key: None,
            ephemeral_pq_key: None,
            sender_sealed: None,
            folder_token: "tok".to_string(),
            is_external: false,
            system_origin: false,
            thread_token: None,
            thread_message_count: None,
            created_at: "2026-06-14T00:00:00Z".to_string(),
            encrypted_metadata: None,
            metadata_nonce: None,
            metadata_version: None,
            scheduled_at: None,
            send_status: None,
            message_ts: None,
            snoozed_until: None,
            expires_at: None,
            expiry_type: None,
            is_spam: None,
            is_read: None,
            is_starred: None,
            has_attachments: None,
            attachment_count: None,
            labels: None,
            tag_tokens: None,
        }
    }

    fn matches_transport(e: &AttachmentFetchError) -> bool {
        matches!(e, AttachmentFetchError::Transport(_))
    }

    fn matches_permanent(e: &AttachmentFetchError) -> bool {
        matches!(e, AttachmentFetchError::Permanent(_))
    }

    fn matches_content(e: &AttachmentFetchError) -> bool {
        matches!(e, AttachmentFetchError::Content(_))
    }

    #[test]
    fn api_status_code_reads_the_leading_status() {
        assert_eq!(api_status_code("503 Service Unavailable: busy"), Some(503));
        assert_eq!(api_status_code("404:"), Some(404));
        assert_eq!(api_status_code("no status here"), None);
    }

    #[test]
    fn server_failures_are_transient_not_permanent() {
        for message in ["500 Internal Server Error: x", "429 Too Many Requests: x", "408:"] {
            let classified = classify_api_error(BridgeError::Api(message.to_string()));
            assert!(matches_transport(&classified), "{} should defer", message);
        }
    }

    #[test]
    fn missing_rows_and_bad_requests_are_classified_apart() {
        assert!(matches_permanent(&classify_api_error(BridgeError::Api(
            "404 Not Found: gone".to_string()
        ))));
        assert!(matches_content(&classify_api_error(BridgeError::Api(
            "400 Bad Request: nope".to_string()
        ))));
    }

    #[test]
    fn crypto_failures_are_permanent() {
        assert!(matches_permanent(&classify_decrypt_error(
            BridgeError::Crypto("attachment key unavailable".to_string())
        )));
        assert!(matches_permanent(&classify_api_error(BridgeError::Crypto(
            "attachment key unavailable".to_string()
        ))));
        assert!(matches_content(&classify_decrypt_error(
            BridgeError::Database("locked".to_string())
        )));
    }

    #[test]
    fn an_explicit_zero_count_skips_the_attachment_request() {
        let json = serde_json::json!({"subject": "hi"});
        let mut item = item_with_envelope("mail-flagged", &json);
        item.has_attachments = Some(true);
        item.attachment_count = Some(0);
        assert_eq!(expected_attachment_count(&item, &[]), 0);
        item.attachment_count = None;
        assert_eq!(expected_attachment_count(&item, &[]), 1);
        item.attachment_count = Some(3);
        assert_eq!(expected_attachment_count(&item, &[]), 3);
    }

    #[test]
    fn a_permanent_failure_leaves_the_backlog_at_once() {
        let (_dir, db) = temp_db();
        db.upsert_cached_message(
            "mail-permanent",
            "inbox",
            Some("subject"),
            None,
            None,
            None,
            4,
            Some("body"),
            None,
        )
        .unwrap();
        db.set_attachments_state("mail-permanent", ATTACHMENTS_PENDING)
            .unwrap();
        assert_eq!(db.list_attachment_backlog(10).unwrap().len(), 1);
        db.set_attachments_state("mail-permanent", ATTACHMENTS_FAILED)
            .unwrap();
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());
    }

    #[test]
    fn a_retryable_failure_gives_up_after_the_attempt_cap() {
        let (_dir, db) = temp_db();
        db.upsert_cached_message(
            "mail-retry",
            "inbox",
            Some("subject"),
            None,
            None,
            None,
            4,
            Some("body"),
            None,
        )
        .unwrap();
        db.set_attachments_state("mail-retry", ATTACHMENTS_PENDING)
            .unwrap();
        let mut attempts = 0;
        while attempts < ATTACHMENT_MAX_ATTEMPTS {
            attempts = db.bump_attachment_attempts("mail-retry").unwrap();
            assert!(attempts <= ATTACHMENT_MAX_ATTEMPTS);
        }
        assert_eq!(attempts, ATTACHMENT_MAX_ATTEMPTS);
        db.set_attachments_state("mail-retry", ATTACHMENTS_FAILED)
            .unwrap();
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failing_download_moves_behind_the_rest_of_the_backlog() {
        let (_dir, db) = temp_db();
        for id in ["mail-a", "mail-b"] {
            db.upsert_cached_message(
                id,
                "inbox",
                Some("subject"),
                None,
                None,
                None,
                4,
                Some("body"),
                None,
            )
            .unwrap();
            db.set_attachments_state(id, ATTACHMENTS_PENDING).unwrap();
        }
        let base = spawn_mock_list_server(Vec::new()).await;
        let client = ApiClient::new_with_base_url(&base);

        let first = db.list_attachment_backlog(10).unwrap()[0].0.clone();
        let updated = backfill_pending_attachments(
            &db,
            &client,
            "tok",
            b"pass",
            IK,
            &[],
            &[],
            None,
            &HashSet::new(),
        )
        .await;

        assert!(updated.is_empty());
        let backlog = db.list_attachment_backlog(10).unwrap();
        assert_eq!(backlog.len(), 2);
        assert_ne!(backlog[0].0, first, "the failing message must not stay at the head");
    }

    #[test]
    fn is_valid_item_id_accepts_safe_ids() {
        assert!(is_valid_item_id("abc-123_DEF"));
        assert!(is_valid_item_id("a"));
        assert!(is_valid_item_id(&"x".repeat(128)));
    }

    #[test]
    fn is_valid_item_id_rejects_bad_ids() {
        assert!(!is_valid_item_id(""));
        assert!(!is_valid_item_id(&"x".repeat(129)));
        assert!(!is_valid_item_id("has space"));
        assert!(!is_valid_item_id("has/slash"));
        assert!(!is_valid_item_id("semi;colon"));
        assert!(!is_valid_item_id("dot.dot"));
    }

    #[test]
    fn json_str_extracts_string_fields_only() {
        let v = serde_json::json!({"a": "hello", "b": 5, "c": null});
        assert_eq!(json_str(&v, "a"), Some("hello".to_string()));
        assert_eq!(json_str(&v, "b"), None);
        assert_eq!(json_str(&v, "c"), None);
        assert_eq!(json_str(&v, "missing"), None);
    }

    #[test]
    fn extract_from_field_handles_string_form() {
        let v = serde_json::json!({"from": "alice@example.com"});
        assert_eq!(extract_from_field(&v), Some("alice@example.com".to_string()));
    }

    #[test]
    fn extract_from_field_handles_name_and_email_object() {
        let v = serde_json::json!({"from": {"name": "Alice", "email": "alice@example.com"}});
        assert_eq!(
            extract_from_field(&v),
            Some("Alice <alice@example.com>".to_string())
        );
    }

    #[test]
    fn extract_from_field_email_only_object() {
        let v = serde_json::json!({"from": {"email": "bob@example.com"}});
        assert_eq!(extract_from_field(&v), Some("bob@example.com".to_string()));
    }

    #[test]
    fn extract_from_field_none_when_absent_or_empty() {
        assert_eq!(extract_from_field(&serde_json::json!({})), None);
        assert_eq!(
            extract_from_field(&serde_json::json!({"from": {"name": "", "email": ""}})),
            None
        );
    }

    #[test]
    fn extract_recipients_joins_mixed_forms() {
        let v = serde_json::json!({
            "to": [
                "raw@example.com",
                {"name": "Carol", "email": "carol@example.com"},
                {"email": "dave@example.com"}
            ]
        });
        assert_eq!(
            extract_recipients(&v, "to"),
            Some("raw@example.com, Carol <carol@example.com>, dave@example.com".to_string())
        );
    }

    #[test]
    fn display_names_with_commas_stay_a_single_address() {
        let v = serde_json::json!({
            "from": {"name": "Doe, John", "email": "john@example.com"},
            "to": [
                {"name": "Roe, Jane", "email": "jane@example.com"},
                {"name": "Carol", "email": "carol@example.com"}
            ]
        });
        let from = extract_from_field(&v).unwrap();
        assert_eq!(from, "\"Doe, John\" <john@example.com>");
        assert_eq!(crate::address::split_address_list(&from).len(), 1);
        assert_eq!(
            crate::address::parse_mailbox(&from),
            ("Doe, John".to_string(), "john@example.com".to_string())
        );
        let to = extract_recipients(&v, "to").unwrap();
        assert_eq!(to, "\"Roe, Jane\" <jane@example.com>, Carol <carol@example.com>");
        assert_eq!(crate::address::split_address_list(&to).len(), 2);
    }

    #[test]
    fn extract_recipients_none_for_empty_or_missing() {
        assert_eq!(extract_recipients(&serde_json::json!({"to": []}), "to"), None);
        assert_eq!(extract_recipients(&serde_json::json!({}), "to"), None);
    }

    #[test]
    fn archived_sent_mail_stays_in_sent() {
        let mut item = item_with_envelope("sent-archived", &serde_json::json!({}));
        item.item_type = "sent".to_string();
        let known = HashSet::new();
        assert_eq!(target_folder("archive", &item, &known), "sent");
        assert_eq!(target_folder("sent", &item, &known), "sent");
    }

    #[test]
    fn archived_received_mail_goes_to_archive() {
        let item = item_with_envelope("received-archived", &serde_json::json!({}));
        assert_eq!(target_folder("archive", &item, &HashSet::new()), "archive");
    }

    #[test]
    fn archived_sent_mail_in_a_custom_folder_stays_there() {
        let mut item = item_with_envelope("sent-filed", &serde_json::json!({}));
        item.item_type = "sent".to_string();
        item.labels = Some(vec![crate::api_client::MailItemLabel {
            token: "projects".to_string(),
        }]);
        let known: HashSet<String> = ["projects".to_string()].into_iter().collect();
        let expected = crate::folders::folder_label("projects");
        assert_eq!(target_folder("archive", &item, &known), expected);
        assert_eq!(target_folder("sent", &item, &known), expected);
    }

    #[test]
    fn build_folder_queries_covers_all_six_folders() {
        let queries = build_folder_queries();
        let labels: Vec<&str> = queries.iter().map(|q| q.label).collect();
        assert_eq!(labels, vec!["inbox", "sent", "drafts", "trash", "spam", "archive"]);

        let inbox = &queries[0].query;
        assert_eq!(inbox.item_type.as_deref(), Some("received"));
        assert_eq!(inbox.is_trashed, None);

        let trash = &queries[3].query;
        assert_eq!(trash.is_trashed, Some(true));
        assert_eq!(trash.item_type, None);

        let spam = &queries[4].query;
        assert_eq!(spam.is_spam, Some(true));

        let archive = &queries[5].query;
        assert_eq!(archive.is_archived, Some(true));
    }

    #[test]
    fn cache_mail_item_rejects_invalid_id() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "x", "body_text": "y"});
        let mut item = item_with_envelope("good", &json);
        item.id = "bad id".to_string();
        assert!(!cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        assert!(db.get_cached_message("bad id").unwrap().is_none());
    }

    #[test]
    fn cache_mail_item_inserts_new_message_and_maps_fields() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({
            "subject": "Hello",
            "from": {"name": "Alice", "email": "alice@example.com"},
            "to": ["bob@example.com"],
            "date": "Wed, 21 May 2026 10:00:00 +0000",
            "body_html": "<p>hi</p>",
            "message_id": "mid-1@test"
        });
        let item = item_with_envelope("msg-new", &json);
        let was_new = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new;
        assert!(was_new);

        let cached = db.get_cached_message("msg-new").unwrap().unwrap();
        assert_eq!(cached.folder, "inbox");
        assert_eq!(cached.subject.as_deref(), Some("Hello"));
        assert_eq!(cached.sender.as_deref(), Some("Alice <alice@example.com>"));
        assert_eq!(cached.recipients.as_deref(), Some("bob@example.com"));
        assert_eq!(cached.date.as_deref(), Some("2026-05-21T10:00:00+00:00"));
        assert_eq!(cached.body_text.as_deref(), Some("<p>hi</p>"));
        assert!(cached.imap_uid >= 1);
        let raw = cached.raw_headers.unwrap();
        assert!(raw.contains("\"is_html\":true"));
        assert!(raw.contains("mid-1@test"));
    }

    #[test]
    fn mail_between_aster_accounts_is_threaded_by_the_servers_conversation() {
        for original_first in [true, false] {
            let (_dir, db) = temp_db();
            let item = |id: &str, subject: &str, token: Option<&str>| {
                let mut item = item_with_envelope(
                    id,
                    &serde_json::json!({
                        "subject": subject,
                        "from": {"name": "A", "email": "a@aster.me"},
                        "to": ["b@astermail.org"],
                        "date": "Wed, 21 May 2026 10:00:00 +0000",
                        "body_text": "hi",
                    }),
                );
                item.thread_token = token.map(str::to_string);
                item
            };
            let original = item("orig", "Lunch on Friday", Some("Tok+A=="));
            let reply = item("reply", "Re: Lunch on Friday", Some("Tok+A=="));
            let others = [
                item("other_subject", "Budget", Some("Tok+A==")),
                item("other_case", "Lunch on Friday", Some("tok+a==")),
                item("empty", "Lunch on Friday", Some("")),
                item("none", "Lunch on Friday", None),
            ];
            let first = if original_first { [&original, &reply] } else { [&reply, &original] };
            for item in first.into_iter().chain(&others) {
                assert!(cache_mail_item(&db, "inbox", item, b"pass", IK, &[], &[]).was_new);
            }
            let thread = |id: &str| {
                let msg = db.get_cached_message(id).unwrap().unwrap();
                msg.thread_id.unwrap_or(msg.aster_id)
            };
            assert_eq!(thread("orig"), thread("reply"), "original first: {}", original_first);
            for other in &others {
                assert_eq!(thread(&other.id), other.id);
            }
        }
    }

    #[test]
    fn a_reply_joins_the_sent_mail_it_answers_by_the_servers_conversation() {
        let mut wrong = Vec::new();
        for (name, reply_first, token_later) in
            [("sent first", false, false), ("reply first", true, false), ("token later", false, true), ("both", true, true)]
        {
            let (_dir, db) = temp_db();
            let item = |id: &str, kind: &str, subject: &str, from: &str, to: &str| {
                let mut item = item_with_envelope(
                    id,
                    &serde_json::json!({
                        "subject": subject,
                        "from": {"name": "", "email": from},
                        "to": [to],
                        "date": "Wed, 21 May 2026 10:00:00 +0000",
                        "body_text": "hi",
                    }),
                );
                item.item_type = kind.to_string();
                item.thread_token = Some("Tok+A==".to_string());
                item
            };
            let sent = item("sent", "sent", "Lunch", "a@aster.me", "b@astermail.org");
            let reply = item("reply", "received", "Re: Lunch", "b@astermail.org", "a@aster.me");
            let store = |folder: &str, item: &MailItem| {
                cache_mail_item(&db, folder, item, b"pass", IK, &[], &[]);
                db.assign_uid_if_missing(folder, &item.id).unwrap();
            };
            if reply_first {
                store("inbox", &reply);
            }
            if token_later {
                store("sent", &MailItem { thread_token: None, ..sent.clone() });
            } else {
                store("sent", &sent);
            }
            if !reply_first {
                store("inbox", &reply);
            }
            if token_later {
                let state = |db: &Database| db.cached_sync_states(&["sent"]).unwrap().remove("sent");
                if !learn_server_thread(&db, state(&db).as_ref(), &sent) {
                    wrong.push(format!("{name}: skipped"));
                }
                if learn_server_thread(&db, state(&db).as_ref(), &sent) {
                    wrong.push(format!("{name}: repeated"));
                }
            }
            let thread = |id: &str| {
                let msg = db.get_cached_message(id).unwrap().unwrap();
                msg.thread_id.unwrap_or(msg.aster_id)
            };
            if thread("sent") != thread("reply") {
                wrong.push(format!("{name}: apart"));
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    #[test]
    fn an_opened_reply_joins_the_conversation_it_belongs_to() {
        let mut wrong = Vec::new();
        for (name, order, opened, subject, together) in [
            ("sent first", vec!["sent", "one"], vec!["one"], "Re: Lunch", true),
            ("reply first", vec!["one", "sent"], vec!["one"], "Re: Lunch", true),
            ("two replies", vec!["sent", "one", "two"], vec!["one"], "Re: Lunch", true),
            ("second opened", vec!["sent", "one", "two"], vec!["two"], "Re: Lunch", true),
            ("opened twice", vec!["sent", "one"], vec!["one", "one"], "Re: Lunch", true),
            ("another subject", vec!["sent", "one"], vec!["one"], "Budget", false),
        ] {
            let (_dir, db) = temp_db();
            for id in &order {
                let (folder, envelope) = if *id == "sent" {
                    ("sent", serde_json::json!({"subject": "Lunch", "body_text": "hi"}))
                } else {
                    ("inbox", serde_json::json!({"type": "double_ratchet_v2", "body_text": "sealed"}))
                };
                let mut item = item_with_envelope(id, &envelope);
                item.thread_token = Some("Tok+A==".to_string());
                assert!(cache_mail_item(&db, folder, &item, b"pass", IK, &[], &[]).was_new);
            }
            for id in opened {
                let bundle = crate::crypto::ratchet_recovery::SubjectBundle {
                    subject: Some(subject.to_string()),
                    body: "opened".to_string(),
                    sender_unverified: false,
                    sender_held: false,
                    sender_recheck_due: false,
                    attachment_manifest: None,
                    details: None,
                };
                assert!(store_unsealed_message(&db, id, &bundle));
            }
            let thread = |id: &str| {
                let msg = db.get_cached_message(id).unwrap().unwrap();
                msg.thread_id.unwrap_or(msg.aster_id)
            };
            for id in &order {
                if (thread(id) == thread("sent")) != (together || *id == "sent") {
                    wrong.push(format!("{name}: {id}"));
                }
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    #[test]
    fn cache_mail_item_gives_a_reply_and_its_original_one_thread_in_either_order() {
        let envelope = |subject: &str, message_id: &str, chain: Option<&str>| {
            let mut json = serde_json::json!({
                "subject": subject,
                "from": {"name": "GitHub", "email": "notifications@github.com"},
                "to": ["bob@example.com"],
                "date": "Wed, 21 May 2026 10:00:00 +0000",
                "body_text": "hi",
                "message_id": message_id,
            });
            if let Some(chain) = chain {
                json["in_reply_to"] = serde_json::json!(chain);
                json["references"] = serde_json::json!(chain);
            }
            json
        };
        for original_first in [true, false] {
            let (_dir, db) = temp_db();
            let original = item_with_envelope("orig", &envelope("[Org/repo] Add x", "<org/repo/pull/3@github.com>", None));
            let reply = item_with_envelope(
                "reply",
                &envelope("Re: [Org/repo] Add x", "<org/repo/pull/3/c9@github.com>", Some("<org/repo/pull/3@github.com>")),
            );
            let lone = item_with_envelope(
                "lone",
                &serde_json::json!({
                    "subject": "no ids",
                    "from": {"name": "A", "email": "a@example.com"},
                    "to": ["bob@example.com"],
                    "date": "Wed, 21 May 2026 10:00:00 +0000",
                    "body_text": "x",
                }),
            );
            let order = if original_first { [&original, &reply, &lone] } else { [&reply, &original, &lone] };
            for item in order {
                assert!(cache_mail_item(&db, "inbox", item, b"pass", IK, &[], &[]).was_new);
            }
            let thread = |id: &str| {
                let msg = db.get_cached_message(id).unwrap().unwrap();
                msg.thread_id.unwrap_or(msg.aster_id)
            };
            let first = if original_first { "orig" } else { "reply" };
            assert_eq!(thread("orig"), first, "original first: {}", original_first);
            assert_eq!(thread("reply"), first, "original first: {}", original_first);
            assert_eq!(thread("lone"), "lone");
        }
    }

    #[test]
    fn a_conversation_with_a_correspondent_stays_one_thread_though_sent_copies_lack_the_ids_they_went_out_under() {
        let me = "alice@example.test";
        let them = "bob@example.test";
        let sent_copy = |subject: &str, at: &str, chain: Option<&str>| {
            let mut json = serde_json::json!({
                "subject": subject,
                "from": {"name": "", "email": me},
                "to": [{"name": "", "email": them}],
                "date": at,
                "body_text": "hi",
            });
            if let Some(chain) = chain {
                json["in_reply_to"] = serde_json::json!(chain);
                json["references"] = serde_json::json!(chain);
            }
            json
        };
        let reply = |at: &str, message_id: &str, in_reply_to: &str, references: &str| {
            serde_json::json!({
                "subject": "Re: Project question",
                "from": {"name": "Bob", "email": them},
                "to": [me],
                "date": at,
                "body_text": "hello",
                "message_id": message_id,
                "in_reply_to": in_reply_to,
                "references": references,
            })
        };
        let (_dir, db) = temp_db();
        let chain_two = "<sent-1-id@example.test> <reply-1@mail.test>";
        let chain_three = "<sent-1-id@example.test> <reply-1@mail.test> <sent-2-id@example.test> <reply-2@mail.test>";
        let conversation = [
            ("sent", "s1", sent_copy("Project question", "2026-03-02T09:00:00Z", None)),
            ("inbox", "r1", reply("2026-03-02T09:30:00Z", "<reply-1@mail.test>", "<sent-1-id@example.test>", "<sent-1-id@example.test>")),
            ("sent", "s2", sent_copy("Re: Project question", "2026-03-02T10:00:00Z", Some(chain_two))),
            (
                "inbox",
                "r2",
                reply("2026-03-02T10:30:00Z", "<reply-2@mail.test>", "<sent-2-id@example.test>", "<sent-1-id@example.test> <reply-1@mail.test> <sent-2-id@example.test>"),
            ),
            ("sent", "s3", sent_copy("Re: Project question", "2026-03-02T18:00:00Z", Some(chain_three))),
        ];
        for (folder, id, envelope) in &conversation {
            let item = item_with_envelope(id, envelope);
            assert!(cache_mail_item(&db, folder, &item, b"pass", IK, &[], &[]).was_new, "{}", id);
        }
        let thread = |id: &str| {
            let msg = db.get_cached_message(id).unwrap().unwrap();
            msg.thread_id.unwrap_or(msg.aster_id)
        };
        for (_, id, _) in &conversation {
            assert_eq!(thread(id), "s1", "{} should be in the conversation's thread", id);
        }
    }

    fn own_scope(db: &Database) {
        db.set_aster_sender_scope(crate::crypto::internal_send::AsterSenderScope {
            account_id: "account-1".to_string(),
            own_addresses: vec!["alice@example.test".to_string(), "alias@mail.test".to_string()],
            ..Default::default()
        });
    }

    fn outgoing(from: &str, to: &str, message_id: Option<&str>, at: &str) -> serde_json::Value {
        let mut json = serde_json::json!({
            "subject": "Project question",
            "from": {"name": "", "email": from},
            "to": [{"name": "", "email": to}],
            "date": at,
            "body_text": "hi",
        });
        if let Some(id) = message_id {
            json["message_id"] = serde_json::json!(id);
        }
        json
    }

    fn cached_in(db: &Database, folder: &str) -> Vec<String> {
        db.list_cached_messages(folder).unwrap().into_iter().map(|m| m.aster_id).collect()
    }

    #[test]
    fn the_servers_copy_of_a_sent_mail_is_not_listed_and_the_sent_copy_takes_its_message_id() {
        let reply = serde_json::json!({
            "subject": "Re: Project question",
            "from": {"name": "Bob", "email": "bob@example.test"},
            "to": ["alice@example.test"],
            "date": "2026-03-02T09:30:00Z",
            "body_text": "hello",
            "message_id": "<reply-1@mail.test>",
            "in_reply_to": "<server-id-1@example.test>",
            "references": "<server-id-1@example.test>",
        });
        for echo_first in [false, true] {
            let (_dir, db) = temp_db();
            own_scope(&db);
            let sent = item_with_envelope("sent-1", &outgoing("alice@example.test", "bob@example.test", None, "2026-03-02T09:00:00Z"));
            let echo = item_with_envelope(
                "echo-1",
                &outgoing("alice@example.test", "bob@example.test", Some("<server-id-1@example.test>"), "2026-03-02T09:00:03Z"),
            );
            let order = if echo_first { [("inbox", &echo), ("sent", &sent)] } else { [("sent", &sent), ("inbox", &echo)] };
            for (folder, item) in order {
                cache_mail_item(&db, folder, item, b"pass", IK, &[], &[]);
            }
            assert!(cached_in(&db, "inbox").is_empty(), "echo first: {}", echo_first);
            assert_eq!(cached_in(&db, "sent"), vec!["sent-1".to_string()], "echo first: {}", echo_first);

            let seen_again = cache_mail_item(&db, "inbox", &echo, b"pass", IK, &[], &[]);
            assert!(!seen_again.was_new && !seen_again.decrypt_failed);
            assert!(cached_in(&db, "inbox").is_empty());

            let reply = item_with_envelope("reply-1", &reply);
            assert!(cache_mail_item(&db, "inbox", &reply, b"pass", IK, &[], &[]).was_new);
            let thread = |id: &str| {
                let msg = db.get_cached_message(id).unwrap().unwrap();
                msg.thread_id.unwrap_or(msg.aster_id)
            };
            assert_eq!(thread("reply-1"), thread("sent-1"), "echo first: {}", echo_first);
            assert!(cached_in(&db, "sent").len() == 1);
            let raw = crate::message_render::render(&db.get_cached_message("sent-1").unwrap().unwrap(), &[], true);
            assert!(raw.text.contains("Message-ID: <server-id-1@example.test>"), "echo first: {}", echo_first);
        }
    }

    fn hidden_echo(db: &Database) -> (MailItem, MailItem) {
        own_scope(db);
        let sent = item_with_envelope("sent-1", &outgoing("alice@example.test", "bob@example.test", None, "2026-03-02T09:00:00Z"));
        let echo = item_with_envelope(
            "echo-1",
            &outgoing("alice@example.test", "bob@example.test", Some("<server-id-1@example.test>"), "2026-03-02T09:00:03Z"),
        );
        assert!(cache_mail_item(db, "sent", &sent, b"pass", IK, &[], &[]).was_new);
        for _ in 0..3 {
            assert!(!cache_mail_item(db, "inbox", &echo, b"pass", IK, &[], &[]).was_new);
            assert!(!cache_mail_item(db, "sent", &sent, b"pass", IK, &[], &[]).was_new);
            assert!(cached_in(db, "inbox").is_empty());
        }
        assert!(db.is_server_echo("echo-1"));
        (sent, echo)
    }

    #[test]
    fn imported_mail_is_listed_beside_its_sent_copy_on_every_sync() {
        for source in ["eml", "mbox"] {
            for sent_first in [true, false] {
                let (_dir, db) = temp_db();
                own_scope(&db);
                let sent = item_with_envelope("sent-1", &outgoing("alice@example.test", "bob@example.test", None, "2026-03-02T09:00:00Z"));
                let mut envelope = outgoing("alice@example.test", "bob@example.test", Some("<server-id-1@example.test>"), "2026-03-02T09:00:00Z");
                envelope["source"] = serde_json::json!(source);
                let imported = item_with_envelope("imported-1", &envelope);
                let order = if sent_first { [("sent", &sent), ("inbox", &imported)] } else { [("inbox", &imported), ("sent", &sent)] };
                for (folder, item) in order {
                    assert!(cache_mail_item(&db, folder, item, b"pass", IK, &[], &[]).was_new, "{source} {folder}");
                }
                for _ in 0..2 {
                    for (folder, item) in order {
                        cache_mail_item(&db, folder, item, b"pass", IK, &[], &[]);
                    }
                    assert_eq!(cached_in(&db, "inbox"), vec!["imported-1".to_string()], "{source} {sent_first}");
                    assert_eq!(cached_in(&db, "sent"), vec!["sent-1".to_string()], "{source} {sent_first}");
                }
                assert!(!db.is_server_echo("imported-1"));
            }
        }
    }

    #[test]
    fn an_echo_is_listed_once_its_sent_mail_is_gone_and_hidden_again_if_it_returns() {
        let (_dir, db) = temp_db();
        let (sent, echo) = hidden_echo(&db);
        db.delete_message_by_aster_id("sent-1").unwrap();
        assert!(cache_mail_item(&db, "inbox", &echo, b"pass", IK, &[], &[]).was_new);
        assert_eq!(cached_in(&db, "inbox"), vec!["echo-1".to_string()]);

        assert!(cache_mail_item(&db, "sent", &sent, b"pass", IK, &[], &[]).was_new);
        cache_mail_item(&db, "inbox", &echo, b"pass", IK, &[], &[]);
        assert!(cached_in(&db, "inbox").is_empty());
    }

    #[test]
    fn an_echo_moved_out_of_the_inbox_is_listed_there_and_stays_listed_when_moved_back() {
        for folder in ["archive", "trash", "folder:tok_a"] {
            let (_dir, db) = temp_db();
            let (sent, echo) = hidden_echo(&db);
            assert!(cache_mail_item(&db, folder, &echo, b"pass", IK, &[], &[]).was_new, "{folder}");
            assert_eq!(cached_in(&db, folder), vec!["echo-1".to_string()]);

            for _ in 0..2 {
                cache_mail_item(&db, "inbox", &echo, b"pass", IK, &[], &[]);
                cache_mail_item(&db, "sent", &sent, b"pass", IK, &[], &[]);
                assert_eq!(cached_in(&db, "inbox"), vec!["echo-1".to_string()], "{folder}");
                assert_eq!(cached_in(&db, "sent"), vec!["sent-1".to_string()], "{folder}");
            }
        }
    }

    #[test]
    fn mail_from_the_account_to_itself_or_from_someone_else_is_still_listed() {
        let (_dir, db) = temp_db();
        own_scope(&db);
        let cases = [
            ("to-self", outgoing("alice@example.test", "alice@example.test", Some("<a@example.test>"), "2026-03-02T09:00:03Z")),
            ("from-other", outgoing("bob@example.test", "alice@example.test", Some("<b@example.test>"), "2026-03-02T09:00:03Z")),
            ("without-id", outgoing("alice@example.test", "bob@example.test", None, "2026-03-02T09:00:03Z")),
        ];
        for (id, envelope) in &cases {
            let item = item_with_envelope(id, envelope);
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new, "{}", id);
        }
        assert_eq!(cached_in(&db, "inbox").len(), 3);
    }

    #[test]
    fn a_send_under_an_alias_is_recognised_and_nothing_is_skipped_before_the_account_is_known() {
        let alias_echo = item_with_envelope(
            "echo-alias",
            &outgoing("alias@mail.test", "bob@example.test", Some("<alias-id@mail.test>"), "2026-03-02T09:00:03Z"),
        );
        let (_dir, db) = temp_db();
        assert!(cache_mail_item(&db, "inbox", &alias_echo, b"pass", IK, &[], &[]).was_new);

        let (_dir, db) = temp_db();
        own_scope(&db);
        let sent = item_with_envelope("sent-alias", &outgoing("alias@mail.test", "bob@example.test", None, "2026-03-02T09:00:00Z"));
        assert!(cache_mail_item(&db, "sent", &sent, b"pass", IK, &[], &[]).was_new);
        assert!(!cache_mail_item(&db, "inbox", &alias_echo, b"pass", IK, &[], &[]).was_new);
        assert!(cached_in(&db, "inbox").is_empty());
        assert!(db.is_server_echo("echo-alias"));
    }

    #[test]
    fn a_copy_is_listed_until_its_sent_mail_arrives() {
        let (_dir, db) = temp_db();
        own_scope(&db);
        let echo = item_with_envelope(
            "echo-1",
            &outgoing("alice@example.test", "bob@example.test", Some("<server-id-1@example.test>"), "2026-03-02T09:00:03Z"),
        );
        assert!(cache_mail_item(&db, "inbox", &echo, b"pass", IK, &[], &[]).was_new);
        assert_eq!(cached_in(&db, "inbox"), vec!["echo-1".to_string()]);
        assert!(!db.is_server_echo("echo-1"));

        let other = item_with_envelope("sent-other", &outgoing("alice@example.test", "carol@example.test", None, "2026-03-02T09:00:01Z"));
        assert!(cache_mail_item(&db, "sent", &other, b"pass", IK, &[], &[]).was_new);
        assert_eq!(cached_in(&db, "inbox"), vec!["echo-1".to_string()]);

        let sent = item_with_envelope("sent-1", &outgoing("alice@example.test", "bob@example.test", None, "2026-03-02T09:00:00Z"));
        assert!(cache_mail_item(&db, "sent", &sent, b"pass", IK, &[], &[]).was_new);
        assert!(cached_in(&db, "inbox").is_empty());
        assert!(db.is_server_echo("echo-1"));
    }

    #[test]
    fn delivered_mail_under_an_own_address_is_listed_beside_its_sent_copy() {
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let at = "2026-03-02T09:00:03Z";
        let mut list_copy = outgoing("alice@example.test", "list@lists.test", Some("<list@example.test>"), at);
        list_copy["raw_headers"] = serde_json::json!([{"name": "List-Id", "value": "<list.lists.test>"}]);
        let cases = [
            ("list-copy", "list@lists.test", list_copy),
            ("own-from", "bob@example.test", outgoing("alice@example.test", "bob@example.test", Some("<own@example.test>"), at)),
            ("bcc-self", "bob@example.test", outgoing("alice@example.test", "bob@example.test", Some("<bcc@example.test>"), at)),
            ("other-alias", "unlisted@mail.test", outgoing("alice@example.test", "unlisted@mail.test", Some("<alias@example.test>"), at)),
        ];
        for (id, to, envelope) in &cases {
            for sent_first in [true, false] {
                let (_dir, db) = temp_db();
                own_scope(&db);
                let sent = item_with_envelope("sent-1", &outgoing("alice@example.test", to, None, "2026-03-02T09:00:00Z"));
                let delivered = inbound_item(id, envelope, &recipient);
                let order = if sent_first {
                    [("sent", &sent), ("inbox", &delivered)]
                } else {
                    [("inbox", &delivered), ("sent", &sent)]
                };
                for (folder, item) in order {
                    assert!(cache_mail_item(&db, folder, item, b"pass", IK, &[], &keys).was_new, "{id}");
                }
                assert_eq!(cached_in(&db, "inbox"), vec![id.to_string()], "{id}");
                assert!(!db.is_server_echo(id), "{id}");
                assert!(cached_meta(&db, "sent-1")["message_id"].is_null(), "{id}");
            }
        }
    }

    #[test]
    fn stored_mail_that_travelled_through_a_list_is_listed() {
        for header in ["Received", "List-Id"] {
            let (_dir, db) = temp_db();
            own_scope(&db);
            let sent = item_with_envelope("sent-1", &outgoing("alice@example.test", "list@lists.test", None, "2026-03-02T09:00:00Z"));
            assert!(cache_mail_item(&db, "sent", &sent, b"pass", IK, &[], &[]).was_new);
            let mut copy = outgoing("alice@example.test", "list@lists.test", Some("<list@example.test>"), "2026-03-02T09:00:03Z");
            copy["raw_headers"] = serde_json::json!([{"name": header, "value": "lists.test"}]);
            let copy = item_with_envelope("list-copy", &copy);
            assert!(cache_mail_item(&db, "inbox", &copy, b"pass", IK, &[], &[]).was_new, "{header}");
            assert_eq!(cached_in(&db, "inbox"), vec!["list-copy".to_string()], "{header}");
        }
    }

    #[test]
    fn recaching_a_message_keeps_its_thread_id() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({
            "subject": "Re: x", "from": {"name": "A", "email": "a@example.com"}, "to": ["b@example.com"],
            "date": "Wed, 21 May 2026 10:00:00 +0000", "body_text": "hi",
            "message_id": "<r@x.test>", "references": "<root@x.test>",
        });
        let item = item_with_envelope("r1", &json);
        cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        let other = item_with_envelope(
            "r0",
            &serde_json::json!({
                "subject": "x", "from": {"name": "A", "email": "a@example.com"}, "to": ["b@example.com"],
                "date": "Wed, 21 May 2026 10:00:00 +0000", "body_text": "hi", "message_id": "<root@x.test>",
            }),
        );
        cache_mail_item(&db, "inbox", &other, b"pass", IK, &[], &[]);
        assert_eq!(db.get_cached_message("r1").unwrap().unwrap().thread_id, None);
        db.with_conn(|c| c.execute("UPDATE message_cache SET body_cached = 0", [])).unwrap();
        cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert_eq!(db.get_cached_message("r1").unwrap().unwrap().thread_id, None);
        assert_eq!(db.get_cached_message("r0").unwrap().unwrap().thread_id.as_deref(), Some("r1"));
    }

    #[test]
    fn cache_mail_item_keeps_cc_bcc_and_reply_to() {
        let (_dir, db) = temp_db();
        // The web app's envelope: recipients as {name, email} objects.
        let json = serde_json::json!({
            "subject": "Plans",
            "from": {"name": "Alice", "email": "alice@example.com"},
            "to": [{"name": "Bob", "email": "bob@example.com"}],
            "cc": [{"name": "Carol", "email": "carol@example.com"}, {"name": "", "email": "dan@example.com"}],
            "bcc": [{"name": "", "email": "erin@example.com"}],
            "date": "Wed, 21 May 2026 10:00:00 +0000",
            "body_text": "hi",
            "raw_headers": [{"name": "Reply-To", "value": "Team <team@example.com>"}]
        });
        let item = item_with_envelope("msg-cc", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let meta: serde_json::Value =
            serde_json::from_str(&db.get_cached_message("msg-cc").unwrap().unwrap().raw_headers.unwrap()).unwrap();
        assert_eq!(meta["cc"], "Carol <carol@example.com>, dan@example.com");
        assert_eq!(meta["bcc"], "erin@example.com");
        assert_eq!(meta["reply_to"], "Team <team@example.com>");
    }

    #[test]
    fn cache_mail_item_reads_imported_string_recipients() {
        let (_dir, db) = temp_db();
        // Imported mail: recipients as plain strings, reply_to as a string.
        let json = serde_json::json!({
            "subject": "Invoice",
            "from": "shop@example.com",
            "to": ["me@example.com"],
            "cc": ["accounts@example.com"],
            "reply_to": "billing@example.com",
            "body_text": "attached"
        });
        let item = item_with_envelope("msg-imported", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let meta: serde_json::Value = serde_json::from_str(
            &db.get_cached_message("msg-imported").unwrap().unwrap().raw_headers.unwrap(),
        )
        .unwrap();
        assert_eq!(meta["cc"], "accounts@example.com");
        assert_eq!(meta["reply_to"], "billing@example.com");
        assert!(meta.get("bcc").is_none());
    }

    #[test]
    fn cache_mail_item_prefers_plain_body_when_no_html() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "plain words"});
        let item = item_with_envelope("msg-plain", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("msg-plain").unwrap().unwrap();
        assert_eq!(cached.body_text.as_deref(), Some("plain words"));
        let raw = cached.raw_headers.unwrap();
        assert!(raw.contains("\"is_html\":false"));
    }

    #[test]
    fn cache_mail_item_replaces_ratchet_body_with_placeholder() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({
            "type": "double_ratchet_v2",
            "subject": "secret",
            "body_text": "ciphertext-blob"
        });
        let item = item_with_envelope("msg-ratchet", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("msg-ratchet").unwrap().unwrap();
        let body = cached.body_text.unwrap();
        assert!(body.contains("end-to-end encrypted"));
        assert!(!body.contains("ciphertext-blob"));
    }

    #[test]
    fn cache_mail_item_keeps_attachments_from_an_encrypted_multipart_body() {
        use crate::crypto::pgp_mime::fixtures::*;
        let (_dir, db) = temp_db();
        let key = aster_crypto::generate_keypair("throwaway test key", "test-key@example.invalid").unwrap();
        let secret = key.to_armored().unwrap();
        let big = big_payload(2 * 1024 * 1024);
        let armored = aster_crypto::encrypt_message(&forwarded_tree(&big), &[&key.public_key()]).unwrap();
        let json = serde_json::json!({
            "subject": "Forwarded report",
            "body_text": String::from_utf8(armored).unwrap()
        });
        let item = item_with_envelope("msg-pgp-mime", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[secret], &[]).was_new);

        let cached = db.get_cached_message("msg-pgp-mime").unwrap().unwrap();
        let body = cached.body_text.clone().unwrap();
        assert!(body.contains("See the attached report."));
        assert!(!body.contains("BEGIN PGP MESSAGE"));
        let raw = cached.raw_headers.clone().unwrap();
        assert!(raw.contains("\"is_html\":true"));
        assert!(raw.contains("\"attachment_count\":4"));

        let stored = db.get_message_attachments("msg-pgp-mime").unwrap();
        let names: Vec<&str> = stored.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"report.pdf"));
        assert!(names.contains(&NOTES_NAME));
        assert!(names.contains(&REPORT_NAME));
        let report = stored.iter().find(|a| a.name == REPORT_NAME).unwrap();
        assert_eq!(
            crate::crypto::attachment::sha256_hex(&report.data),
            crate::crypto::attachment::sha256_hex(&big)
        );

        let rendered = crate::message_render::render(&cached, &stored, true);
        assert!(rendered.text.contains("multipart/mixed"));
        assert!(rendered.text.contains("report.pdf"));
        assert!(rendered.text.contains("Content-ID: <chart@forward>"));
        assert!(!rendered.text.contains("BEGIN PGP MESSAGE"));
    }

    fn pgp_mime_item_with_outer_rows(id: &str) -> (MailItem, String) {
        use crate::crypto::pgp_mime::fixtures::*;
        let key = aster_crypto::generate_keypair("throwaway test key", "test-key@example.invalid")
            .unwrap();
        let secret = key.to_armored().unwrap();
        let armored = aster_crypto::encrypt_and_sign_with_passphrase(
            &signed_mixed_tree(),
            &[&key.public_key()],
            &key,
            "",
        )
        .unwrap();
        let fake_key = STANDARD.encode([7u8; 32]);
        let json = serde_json::json!({
            "subject": "Invoice",
            "body_text": String::from_utf8(armored).unwrap(),
            "attachment_keys": [
                {"seq": 0, "filename": "version.txt", "content_type": "application/pgp-encrypted", "size": 10, "key": fake_key},
                {"seq": 1, "filename": "encrypted.asc", "content_type": "application/octet-stream", "size": 4096, "key": fake_key}
            ]
        });
        let mut item = item_with_envelope(id, &json);
        item.has_attachments = Some(true);
        item.attachment_count = Some(2);
        (item, secret)
    }

    fn outer_rows_downloaded() -> Vec<CachedAttachment> {
        vec![
            CachedAttachment {
                seq: 0,
                name: "version.txt".to_string(),
                content_type: "application/pgp-encrypted".to_string(),
                content_id: None,
                is_inline: false,
                size: 10,
                data: b"Version: 1".to_vec(),
            },
            CachedAttachment {
                seq: 1,
                name: "encrypted.asc".to_string(),
                content_type: "application/octet-stream".to_string(),
                content_id: None,
                is_inline: false,
                size: 27,
                data: b"-----BEGIN PGP MESSAGE-----".to_vec(),
            },
        ]
    }

    fn assert_only_inner_files(db: &Database, id: &str) {
        use crate::crypto::pgp_mime::fixtures::*;
        let stored = db.get_message_attachments(id).unwrap();
        let names: Vec<&str> = stored.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names.len(), 2, "stored parts: {names:?}");
        assert!(!names.contains(&"version.txt"), "stored parts: {names:?}");
        assert!(!names.contains(&"encrypted.asc"), "stored parts: {names:?}");
        let pdf = stored
            .iter()
            .find(|a| a.name == SIGNED_PDF_NAME)
            .expect("pdf stored");
        assert_eq!(pdf.content_type, "application/pdf");
        assert_eq!(pdf.data, PDF);
        let png = stored
            .iter()
            .find(|a| a.name == SIGNED_PNG_NAME)
            .expect("png stored");
        assert_eq!(png.content_type, "image/png");
        assert_eq!(png.data, PNG);
        let mut seqs: Vec<i64> = stored.iter().map(|a| a.seq).collect();
        seqs.dedup();
        assert_eq!(seqs.len(), 2);
        assert_eq!(db.attachments_state(id).unwrap(), ATTACHMENTS_STORED);
        assert!(db
            .list_attachment_backlog(100)
            .unwrap()
            .iter()
            .all(|(aster_id, _)| aster_id != id));

        let cached = db.get_cached_message(id).unwrap().unwrap();
        assert!(cached
            .body_text
            .clone()
            .unwrap()
            .contains("Invoice and scan attached."));
        let raw = cached.raw_headers.clone().unwrap();
        assert!(raw.contains("\"attachment_count\":2"), "{raw}");
        assert!(!raw.contains("version.txt"), "{raw}");
        assert!(!raw.contains("encrypted.asc"), "{raw}");
        let rendered = crate::message_render::render(&cached, &stored, true);
        assert!(rendered.text.contains(SIGNED_PDF_NAME));
        assert!(rendered.text.contains(SIGNED_PNG_NAME));
        assert!(!rendered.text.contains("version.txt"));
        assert!(!rendered.text.contains("encrypted.asc"));
    }

    #[test]
    fn pgp_mime_inner_files_replace_downloaded_outer_rows() {
        let (_dir, db) = temp_db();
        let (item, secret) = pgp_mime_item_with_outer_rows("msg-pgp-mime-live");
        let secrets = [secret];
        let Prepared::Ready(prepared) =
            prepare_mail_item(&db, "inbox", &item, b"pass", IK, &secrets, &[], None)
        else {
            panic!("message was not prepared");
        };
        assert!(
            commit_mail_item(&db, "inbox", &item, prepared, Some(outer_rows_downloaded())).was_new
        );
        assert_only_inner_files(&db, "msg-pgp-mime-live");
    }

    #[test]
    fn pgp_mime_inner_files_stored_when_outer_rows_are_not_downloaded() {
        let (_dir, db) = temp_db();
        let (item, secret) = pgp_mime_item_with_outer_rows("msg-pgp-mime-cache");
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[secret], &[]).was_new);
        assert_only_inner_files(&db, "msg-pgp-mime-cache");
    }

    #[test]
    fn pgp_mime_inner_files_stored_from_history_sync() {
        let (_dir, db) = temp_db();
        let (item, secret) = pgp_mime_item_with_outer_rows("msg-pgp-mime-history");
        assert!(cache_history_item(&db, "inbox", &item, b"pass", IK, &[secret], &[], None).was_new);
        assert_only_inner_files(&db, "msg-pgp-mime-history");
    }

    #[test]
    fn pgp_mime_inner_files_keep_a_genuine_server_part() {
        let local = vec![CachedAttachment {
            seq: 0,
            name: "invoice.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            content_id: None,
            is_inline: false,
            size: 3,
            data: b"pdf".to_vec(),
        }];
        let mut downloaded = outer_rows_downloaded();
        downloaded.push(CachedAttachment {
            seq: 2,
            name: "extra.txt".to_string(),
            content_type: "text/plain".to_string(),
            content_id: None,
            is_inline: false,
            size: 5,
            data: b"extra".to_vec(),
        });
        let (merged, count) = merge_decrypted_parts(Some(downloaded), local, 1);
        let merged = merged.unwrap();
        let names: Vec<(&str, i64)> = merged.iter().map(|a| (a.name.as_str(), a.seq)).collect();
        assert_eq!(names, vec![("extra.txt", 2), ("invoice.pdf", 3)]);
        assert_eq!(count, 2);
    }

    #[test]
    fn cache_mail_item_leaves_an_unreadable_armored_body_as_is() {
        let (_dir, db) = temp_db();
        let theirs = aster_crypto::generate_keypair("other test key", "other-key@example.invalid").unwrap();
        let armored = aster_crypto::encrypt_message(b"hi", &[&theirs.public_key()]).unwrap();
        let armored = String::from_utf8(armored).unwrap();
        let json = serde_json::json!({"subject": "s", "body_text": armored});
        let item = item_with_envelope("msg-pgp-other", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("msg-pgp-other").unwrap().unwrap();
        assert!(cached.body_text.unwrap().contains("BEGIN PGP MESSAGE"));
        assert!(db.get_message_attachments("msg-pgp-other").unwrap().is_empty());
    }

    #[test]
    fn cache_mail_item_skips_already_body_cached_and_reconciles_folder() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let item = item_with_envelope("msg-move", &json);

        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let first = db.get_cached_message("msg-move").unwrap().unwrap();
        assert_eq!(first.folder, "inbox");
        let inbox_uid = first.imap_uid;

        let was_new = cache_mail_item(&db, "archive", &item, b"pass", IK, &[], &[]).was_new;
        assert!(!was_new, "already-body-cached item must not count as new");

        let moved = db.get_cached_message("msg-move").unwrap().unwrap();
        assert_eq!(moved.folder, "archive", "folder must be reconciled on early return");
        assert!(moved.imap_uid >= 1);
        let _ = inbox_uid;
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 0);
        assert_eq!(db.count_cached_messages("archive").unwrap(), 1);
    }

    #[test]
    fn cache_mail_item_same_folder_reentry_is_noop_skip() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let item = item_with_envelope("msg-dedup", &json);

        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        assert!(!cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 1);
    }

    #[test]
    fn cache_mail_item_skips_on_undecryptable_envelope() {
        let (_dir, db) = temp_db();
        let mut item = item_with_envelope("msg-bad-env", &serde_json::json!({"subject": "x"}));
        item.encrypted_envelope = "!!!not-base64!!!".to_string();
        assert!(!cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        assert!(db.get_cached_message("msg-bad-env").unwrap().is_none());
    }

    #[test]
    fn cache_mail_item_truncates_oversized_body() {
        let (_dir, db) = temp_db();
        let big = "a".repeat(6 * 1024 * 1024);
        let json = serde_json::json!({"subject": "s", "body_text": big});
        let item = item_with_envelope("msg-big", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("msg-big").unwrap().unwrap();
        let body = cached.body_text.unwrap();
        assert!(body.len() < 6 * 1024 * 1024);
        assert!(body.ends_with("[truncated]"));
    }

    #[test]
    fn cache_mail_item_records_envelope_nonce_and_survives_re_encryption() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let nonce_pbkdf2 = STANDARD.encode([0x01u8]);

        let mut first = item_with_envelope("msg-replay", &json);
        first.envelope_nonce = nonce_pbkdf2.clone();
        let _ = cache_mail_item(&db, "inbox", &first, b"pass", IK, &[], &[]);
        assert!(
            db.replay_check_and_record("msg-replay", &nonce_pbkdf2).unwrap(),
            "same nonce must be accepted"
        );
        assert!(
            db.replay_check_and_record("msg-replay", &STANDARD.encode([0x02u8])).unwrap(),
            "a server-side re-encryption rotates the nonce and must not lock the item out"
        );
    }

    #[test]
    fn cache_mail_item_still_caches_an_item_whose_nonce_rotated_before_first_decrypt() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "rotated", "body_text": "b"});

        let mut undecryptable = item_with_envelope("msg-rotate", &json);
        undecryptable.envelope_nonce = STANDARD.encode([0x09u8]);
        undecryptable.encrypted_envelope = STANDARD.encode(b"not decryptable");
        let first = cache_mail_item(&db, "inbox", &undecryptable, b"pass", IK, &[], &[]);
        assert!(!first.was_new, "an undecryptable item must not be cached");
        assert!(!db.body_cached("msg-rotate"));

        let re_encrypted = item_with_envelope("msg-rotate", &json);
        assert!(
            cache_mail_item(&db, "inbox", &re_encrypted, b"pass", IK, &[], &[]).was_new,
            "the re-encrypted copy must still be accepted after the nonce changed"
        );
        assert!(db.body_cached("msg-rotate"));
    }

    #[test]
    fn cache_mail_item_leaves_inbound_mail_uncached_when_no_inbound_keys_are_loaded() {
        let (_dir, db) = temp_db();
        let mut item = item_with_envelope("msg-no-keys", &serde_json::json!({"subject": "s"}));
        let mut envelope = vec![crate::crypto::inbound::INBOUND_ECDH_MARKER];
        envelope.extend_from_slice(&[0x04u8; 96]);
        item.encrypted_envelope = STANDARD.encode(&envelope);
        item.envelope_nonce = STANDARD.encode([0x01u8; 12]);

        assert!(
            crate::crypto::inbound::is_inbound_payload(
                &item.encrypted_envelope,
                &item.envelope_nonce
            ),
            "the fixture must be recognized as inbound so the no-keys branch is reached"
        );

        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);

        assert!(!outcome.was_new, "inbound mail must not be cached without keys");
        assert!(
            !db.body_cached("msg-no-keys"),
            "no blank body may be written when the inbound keys are missing"
        );
    }

    fn inbound_candidate(sk: &p256::SecretKey) -> crate::crypto::inbound::InboundKeyCandidate {
        crate::crypto::inbound::InboundKeyCandidate {
            ecdh_secret_d: sk.to_bytes().to_vec(),
            pq_decap_key: None,
            owner: None,
        }
    }

    fn encrypt_inbound_ecdh(
        plaintext: &[u8],
        recipient: &p256::SecretKey,
        nonce_bytes: &[u8; 12],
    ) -> Vec<u8> {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use hkdf::Hkdf;
        use p256::elliptic_curve::sec1::ToSec1Point;
        use sha2::Sha256;
        let recipient_pub = recipient.public_key().to_sec1_point(false);
        let ephemeral = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let eph_pub = ephemeral.public_key().to_sec1_point(false);
        let shared_x = crate::crypto::ratchet::ecdh_p256(
            ephemeral.to_bytes().as_slice(),
            recipient_pub.as_bytes(),
        )
        .unwrap();
        let hk = Hkdf::<Sha256>::new(None, &shared_x);
        let mut key = [0u8; 32];
        hk.expand(b"aster-inbound-v1", &mut key).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(plaintext, 6);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(nonce_bytes), compressed.as_slice())
            .unwrap();
        let mut out = vec![crate::crypto::inbound::INBOUND_ECDH_MARKER];
        out.extend_from_slice(eph_pub.as_bytes());
        out.extend_from_slice(&ciphertext);
        out
    }

    fn inbound_item(id: &str, json: &serde_json::Value, recipient: &p256::SecretKey) -> MailItem {
        let nonce = [7u8; 12];
        let payload = encrypt_inbound_ecdh(json.to_string().as_bytes(), recipient, &nonce);
        let mut item = item_with_envelope(id, json);
        item.encrypted_envelope = STANDARD.encode(&payload);
        item.envelope_nonce = STANDARD.encode(nonce);
        item
    }

    #[test]
    fn heal_cooldown_prevents_repeated_refreshes() {
        let state = StdMutex::new(None);
        let start = std::time::Instant::now();
        let secs = std::time::Duration::from_secs;
        assert!(take_heal_permit(&state, start));
        assert!(!take_heal_permit(&state, start + secs(1)));
        assert!(!take_heal_permit(&state, start + secs(299)));
        assert!(take_heal_permit(&state, start + secs(300)));
        assert!(!take_heal_permit(&state, start + secs(301)));
    }

    #[test]
    fn external_key_refresh_runs_once_per_window_for_each_account() {
        let state = StdMutex::new(HashMap::new());
        let start = std::time::Instant::now();
        let secs = std::time::Duration::from_secs;
        let first = uuid::Uuid::new_v4();
        let second = uuid::Uuid::new_v4();
        assert!(take_external_key_refresh_permit(&state, first, start));
        assert!(!take_external_key_refresh_permit(&state, first, start + secs(1)));
        assert!(take_external_key_refresh_permit(&state, second, start + secs(1)));
        assert!(!take_external_key_refresh_permit(&state, first, start + secs(599)));
        assert!(take_external_key_refresh_permit(&state, first, start + secs(600)));
        assert!(!take_external_key_refresh_permit(&state, second, start + secs(600)));
    }

    #[test]
    fn failed_inbound_item_is_flagged_and_recovers_after_key_refresh() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let wrong = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let json = serde_json::json!({"subject": "sealed", "body_text": "inbound body"});
        let item = inbound_item("msg-heal", &json, &recipient);

        let stale_keys = [inbound_candidate(&wrong)];
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &stale_keys);
        assert!(!outcome.was_new);
        assert!(outcome.inbound_decrypt_failed);
        assert!(!db.body_cached("msg-heal"));

        let fresh_keys = [inbound_candidate(&recipient)];
        let failed = vec![("inbox".to_string(), item.clone())];
        let (new_ids, updated_ids) =
            retry_failed_inbound_items(&db, &failed, b"pass", IK, &[], &fresh_keys, None, std::time::Instant::now());
        assert_eq!(new_ids, vec!["msg-heal".to_string()]);
        assert!(updated_ids.is_empty());
        let cached = db.get_cached_message("msg-heal").unwrap().unwrap();
        assert_eq!(cached.subject.as_deref(), Some("sealed"));
        assert_eq!(cached.body_text.as_deref(), Some("inbound body"));
    }

    #[test]
    fn a_healed_item_listed_before_an_append_does_not_refile_the_message() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let json = serde_json::json!({"subject": "sealed", "body_text": "inbound body"});
        let item = inbound_item("msg-appended", &json, &recipient);
        let keys = [inbound_candidate(&recipient)];
        let listed_at = std::time::Instant::now();

        assert!(cache_mail_item(&db, "archive", &item, b"pass", IK, &[], &keys).was_new);
        let uid = db.get_cached_message("msg-appended").unwrap().unwrap().imap_uid;
        db.pin_appended("msg-appended", "archive");

        let failed = vec![("inbox".to_string(), item.clone())];
        let (new_ids, updated_ids) =
            retry_failed_inbound_items(&db, &failed, b"pass", IK, &[], &keys, None, listed_at);
        assert!(new_ids.is_empty());
        assert!(updated_ids.is_empty());
        let cached = db.get_cached_message("msg-appended").unwrap().unwrap();
        assert_eq!(cached.folder, "archive");
        assert_eq!(cached.imap_uid, uid);
        assert!(db.list_cached_messages("inbox").unwrap().is_empty());

        retry_failed_inbound_items(
            &db,
            &failed,
            b"pass",
            IK,
            &[],
            &keys,
            None,
            std::time::Instant::now(),
        );
        let cached = db.get_cached_message("msg-appended").unwrap().unwrap();
        assert_eq!(cached.folder, "inbox");
    }

    #[test]
    fn unrecoverable_inbound_item_stays_uncached_after_retry() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let wrong = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let json = serde_json::json!({"subject": "sealed"});
        let item = inbound_item("msg-unhealable", &json, &recipient);

        let stale_keys = [inbound_candidate(&wrong)];
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &stale_keys);
        assert!(outcome.inbound_decrypt_failed);

        let failed = vec![("inbox".to_string(), item)];
        let (new_ids, updated_ids) =
            retry_failed_inbound_items(&db, &failed, b"pass", IK, &[], &stale_keys, None, std::time::Instant::now());
        assert!(new_ids.is_empty());
        assert!(updated_ids.is_empty());
        assert!(!db.body_cached("msg-unhealable"));
    }

    fn identity_sealed_item(id: &str, json: &serde_json::Value, identity_key: &str) -> MailItem {
        let (data, nonce) = loop {
            let sealed = crate::crypto::envelope::encrypt_identity_key_envelope_with_version(
                &json.to_string(),
                identity_key,
                crate::crypto::envelope::ENVELOPE_VERSION_IMPORT,
            )
            .unwrap();
            if !crate::crypto::inbound::is_inbound_payload(&sealed.0, &sealed.1) {
                break sealed;
            }
        };
        let mut item = item_with_envelope(id, json);
        item.encrypted_envelope = data;
        item.envelope_nonce = nonce;
        item
    }

    #[test]
    fn undecryptable_item_is_not_retried_until_the_keys_change() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "imported", "body_text": "old mail"});
        let item = identity_sealed_item("msg-memo", &json, "older-identity");

        let first = cache_mail_item(&db, "archive", &item, b"pass", Some("current-identity"), &[], &[]);
        assert!(first.decrypt_failed);
        assert!(!first.was_new);
        let key = failed_envelope_key(
            &envelope_key_fingerprint(b"pass", Some("current-identity"), &[], &[]),
            &item,
        );
        assert!(failed_recently(failed_envelopes(), &key, std::time::Instant::now()));

        let again = cache_mail_item(&db, "archive", &item, b"pass", Some("current-identity"), &[], &[]);
        assert!(again.decrypt_failed);
        assert!(!again.inbound_decrypt_failed);
        assert!(!again.was_new);
        assert!(!db.body_cached("msg-memo"));

        let previous = vec!["older-identity".to_string()];
        let healed = cache_mail_item(&db, "archive", &item, b"pass", Some("current-identity"), &previous, &[]);
        assert!(healed.was_new);
        let cached = db.get_cached_message("msg-memo").unwrap().unwrap();
        assert_eq!(cached.subject.as_deref(), Some("imported"));
    }

    #[test]
    fn failed_envelope_memo_expires_and_stays_bounded() {
        let failures = StdMutex::new(HashMap::new());
        let start = std::time::Instant::now();
        remember_failure(&failures, "a".to_string(), start);
        assert!(failed_recently(&failures, "a", start + std::time::Duration::from_secs(60)));
        assert!(!failed_recently(&failures, "a", start + FAILED_ENVELOPE_TTL));
        assert!(!failed_recently(&failures, "a", start));
        assert!(!failed_recently(&failures, "b", start));

        for i in 0..FAILED_ENVELOPE_MAX + 10 {
            remember_failure(&failures, format!("k{}", i), start + std::time::Duration::from_millis(i as u64));
        }
        let map = failures.lock().unwrap();
        assert_eq!(map.len(), FAILED_ENVELOPE_MAX);
        assert!(!map.contains_key("k0"));
        assert!(map.contains_key(&format!("k{}", FAILED_ENVELOPE_MAX + 9)));
    }

    #[test]
    fn key_fingerprint_changes_with_any_key() {
        let base = envelope_key_fingerprint(b"pass", Some("ik"), &[], &[]);
        assert_eq!(base, envelope_key_fingerprint(b"pass", Some("ik"), &[], &[]));
        assert_ne!(base, envelope_key_fingerprint(b"other", Some("ik"), &[], &[]));
        assert_ne!(base, envelope_key_fingerprint(b"pass", Some("ik2"), &[], &[]));
        assert_ne!(base, envelope_key_fingerprint(b"pass", Some("ik"), &["old".to_string()], &[]));
        assert_ne!(
            envelope_key_fingerprint(b"pass", Some("ab"), &["c".to_string()], &[]),
            envelope_key_fingerprint(b"pass", Some("a"), &["bc".to_string()], &[])
        );
    }

    #[test]
    fn successful_decrypt_does_not_flag_inbound_failure() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let json = serde_json::json!({"subject": "ok", "body_text": "b"});
        let item = inbound_item("msg-inbound-ok", &json, &recipient);
        let keys = [inbound_candidate(&recipient)];
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &keys);
        assert!(outcome.was_new);
        assert!(!outcome.inbound_decrypt_failed);
    }

    fn cached_meta(db: &Database, id: &str) -> serde_json::Value {
        let raw = db.get_cached_message(id).unwrap().unwrap().raw_headers.unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    #[test]
    fn inbound_mail_claiming_an_aster_sender_is_marked_unverified() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let cases = [
            ("in-aster", serde_json::json!({"from": "Bob <bob@astermail.org>", "body_text": "b"}), true),
            ("in-aster-obj", serde_json::json!({"from": {"name": "Bob", "email": "BOB@aster.cx"}, "body_text": "b"}), true),
            ("in-outside", serde_json::json!({"from": "carol@example.com", "body_text": "b"}), false),
            ("in-system", serde_json::json!({"from": "Aster Mail <no-reply@astermail.org>", "body_text": "b"}), false),
            ("in-system-obj", serde_json::json!({"from": {"name": "Aster", "email": "Updates@Aster.cx"}, "body_text": "b"}), false),
        ];
        for (id, json, expected) in cases {
            let item = inbound_item(id, &json, &recipient);
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &keys).was_new);
            assert_eq!(crate::message_render::sender_unverified(&cached_meta(&db, id)), expected, "{id}");
        }

        hosted_scope(&db);
        let owner = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        let cases = [
            ("un-outside", serde_json::json!({"from": "Carol <carol@example.com>", "body_text": "b"}), false),
            ("un-outside-obj", serde_json::json!({"from": {"name": "Carol", "email": "carol@example.com"}, "body_text": "b"}), false),
            ("un-aster", serde_json::json!({"from": "Bob <bob@astermail.org>", "body_text": "b"}), true),
            ("un-system", serde_json::json!({"from": "Aster Mail <no-reply@astermail.org>", "body_text": "b"}), true),
            ("un-custom", serde_json::json!({"from": "colleague@mydomain.example", "body_text": "b"}), true),
            ("un-pinned", serde_json::json!({"from": "dana@hosted.example", "body_text": "b"}), true),
            ("un-empty", serde_json::json!({"from": "", "body_text": "b"}), true),
            ("un-missing", serde_json::json!({"body_text": "b"}), true),
            ("un-unparsable", serde_json::json!({"from": "broken > <order", "body_text": "b"}), true),
        ];
        for (id, json, expected) in cases {
            let item = pgp_item(id, aster_crypto::encrypt_message(json.to_string().as_bytes(), &[&owner.public_key()]).unwrap());
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &[]).was_new, "{id}");
            assert_eq!(crate::message_render::sender_unverified(&cached_meta(&db, id)), expected, "{id}");
        }
    }

    fn hosted_scope(db: &Database) {
        db.set_aster_sender_scope(crate::crypto::internal_send::AsterSenderScope {
            account_id: "account-1".to_string(),
            custom_domains: vec!["mydomain.example".to_string()],
            ..Default::default()
        });
        db.recipient_pin_put(
            &crate::crypto::recipient_trust::pin_id("account-1", "dana@hosted.example"),
            &crate::crypto::recipient_trust::RecipientPin { hosted: true, ..Default::default() },
        )
        .unwrap();
    }

    #[test]
    fn outside_html_mail_is_shown_as_html() {
        let (_dir, db) = temp_db();
        hosted_scope(&db);
        let owner = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        let json = serde_json::json!({"from": "carol@example.com", "subject": "s", "body_html": "<p>hello</p>"});
        let item = pgp_item("html-outside", aster_crypto::encrypt_message(json.to_string().as_bytes(), &[&owner.public_key()]).unwrap());
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &[]).was_new);
        let cached = db.get_cached_message("html-outside").unwrap().unwrap();
        let rendered = crate::message_render::render_text(&cached, &[]);
        assert!(rendered.contains("text/html"), "{rendered}");
        assert!(crate::message_render::trust_notice(&cached_meta(&db, "html-outside")).is_empty());
    }

    #[test]
    fn notice_text_comes_from_the_plain_part_of_a_synced_message() {
        let (_dir, db) = temp_db();
        hosted_scope(&db);
        let owner = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        for (id, text, expected) in [
            ("with-plain", Some("own words"), "own words"),
            ("html-only", None, "hello (https://b.example)"),
        ] {
            let mut json = serde_json::json!({
                "from": "carol@astermail.org",
                "subject": "s",
                "body_html": "<style>p{}</style><p><a href=\"https://b.example\">hello</a></p>",
            });
            if let Some(text) = text {
                json["body_text"] = serde_json::json!(text);
            }
            let sealed = aster_crypto::encrypt_message(json.to_string().as_bytes(), &[&owner.public_key()]).unwrap();
            assert!(cache_mail_item(&db, "inbox", &pgp_item(id, sealed), b"pass", Some(&owner_armored), &[], &[]).was_new);
            let notice = crate::message_render::trust_notice(&cached_meta(&db, id));
            assert!(!notice.is_empty(), "{id}");
            let cached = db.get_cached_message(id).unwrap().unwrap();
            let rendered = crate::message_render::render(&cached, &[], true);
            assert_eq!(rendered.body(), format!("{notice}{expected}"), "{id}");
        }
    }

    #[test]
    fn encrypted_bodies_from_outside_senders_are_shown_without_a_notice() {
        let (_dir, db) = temp_db();
        hosted_scope(&db);
        let owner = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let inner = aster_crypto::encrypt_message(b"Content-Type: text/plain\r\n\r\nhello\r\n", &[&owner.public_key()]).unwrap();
        let inner = String::from_utf8(inner).unwrap();
        for (id, from, expected) in [
            ("inner-outside", "carol@example.com", false),
            ("inner-aster", "bob@astermail.org", true),
            ("inner-system", "no-reply@astermail.org", true),
            ("inner-pinned", "dana@hosted.example", true),
        ] {
            let json = serde_json::json!({"from": from, "subject": "s", "body_text": inner.clone()});
            let item = inbound_item(id, &json, &recipient);
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &keys).was_new, "{id}");
            let body = db.get_cached_message(id).unwrap().unwrap().body_text.unwrap();
            assert!(body.contains("hello"), "{id}");
            assert_eq!(crate::message_render::sender_unverified(&cached_meta(&db, id)), expected, "{id}");
        }
    }

    #[test]
    fn a_cached_notice_is_checked_again_once() {
        let (_dir, db) = temp_db();
        let owner = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        let sealed = |id: &str, from: &str| {
            let json = serde_json::json!({"from": from, "subject": "s", "body_html": "<p>hello</p>"});
            pgp_item(id, aster_crypto::encrypt_message(json.to_string().as_bytes(), &[&owner.public_key()]).unwrap())
        };
        let list = |item: &MailItem| cache_mail_item(&db, "inbox", item, b"pass", Some(&owner_armored), &[], &[]);
        let shortcut = |item: &MailItem| {
            let states = db.cached_sync_states(&[item.id.as_str()]).unwrap();
            cached_shortcut(states.get(&item.id), "inbox", item).is_some()
        };

        let outside = sealed("again-outside", "carol@example.com");
        let aster = sealed("again-aster", "bob@astermail.org");
        let held = sealed("again-held", "erin@example.com");
        let replaced = sealed("again-replaced", "bob@astermail.org");
        for item in [&outside, &aster, &held, &replaced] {
            assert!(list(item).was_new);
            assert!(crate::message_render::sender_unverified(&cached_meta(&db, &item.id)));
            assert!(!shortcut(item), "{}", item.id);
        }
        let mut held_meta = cached_meta(&db, "again-held");
        held_meta[crate::db::SENDER_HELD_META_KEY] = serde_json::json!(true);
        db.set_cached_raw_headers("again-held", &held_meta.to_string()).unwrap();
        assert!(!list(&outside).flags_changed);

        hosted_scope(&db);
        let old_uid = db.get_cached_message("again-outside").unwrap().unwrap().imap_uid;
        assert!(list(&outside).flags_changed);
        let cleared = db.get_cached_message("again-outside").unwrap().unwrap();
        assert!(!crate::message_render::sender_unverified(&cached_meta(&db, "again-outside")));
        assert_eq!(cleared.body_text.as_deref(), Some("<p>hello</p>"));
        assert_ne!(cleared.imap_uid, old_uid);
        assert!(shortcut(&outside));
        assert!(!list(&outside).flags_changed);

        assert!(!list(&aster).flags_changed);
        assert!(!list(&held).flags_changed);
        assert!(!list(&sealed("again-replaced", "carol@example.com")).flags_changed);
        for item in [&aster, &held, &replaced] {
            assert!(crate::message_render::sender_unverified(&cached_meta(&db, &item.id)), "{}", item.id);
            assert!(shortcut(item), "{}", item.id);
        }
    }

    fn ratchet_envelope(from: &str, item_id_dh: &str) -> serde_json::Value {
        let ratchet = serde_json::json!({
            "type": "double_ratchet_v2",
            "recipients": {"me@astermail.org": {"header": {"dh_public": item_id_dh, "message_number": 3}}},
        });
        serde_json::json!({"from": from, "subject": "s", "body_text": ratchet.to_string()})
    }

    #[test]
    fn inbound_sealed_ratchet_mail_is_judged_by_the_ratchet_layer() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        for (id, from) in [("r-aster", "bob@astermail.org"), ("r-outside", "carol@example.com")] {
            let item = inbound_item(id, &ratchet_envelope(from, "BDh=="), &recipient);
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &keys).was_new);
            assert!(!crate::message_render::sender_unverified(&cached_meta(&db, id)), "{id}");
        }
        let bundle = |sender_unverified| crate::crypto::ratchet_recovery::SubjectBundle {
            subject: None,
            body: "hi".to_string(),
            sender_unverified,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: None,
            details: None,
        };
        assert!(store_unsealed_message(&db, "r-aster", &bundle(true)));
        assert!(crate::message_render::sender_unverified(&cached_meta(&db, "r-aster")));
        assert!(store_unsealed_message(&db, "r-aster", &bundle(false)));
        assert!(!crate::message_render::sender_unverified(&cached_meta(&db, "r-aster")));
    }

    #[test]
    fn sealed_fields_replace_every_server_supplied_field() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let mut served = ratchet_envelope("Server Name <bob@astermail.org>", "BDh==");
        served["subject"] = serde_json::json!("Server subject");
        served["to"] = serde_json::json!([{"name": "Wrong", "email": "wrong@astermail.org"}]);
        served["cc"] = serde_json::json!([{"name": "Extra", "email": "extra@astermail.org"}]);
        served["raw_headers"] = serde_json::json!([{"name": "Reply-To", "value": "Thief <thief@example.com>"}]);
        served["attachment_keys"] = serde_json::json!([{"seq": 0, "key": "c2VydmVy", "filename": "swap.exe"}]);
        for id in ["sealed-fields", "unverified-fields"] {
            let item = inbound_item(id, &served, &recipient);
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &keys).was_new);
            assert_eq!(cached_meta(&db, id)["reply_to"], "Thief <thief@example.com>");
        }
        let details = crate::crypto::sealed_details::build_sealed_details(
            "Bob Real",
            &["me@astermail.org".to_string()],
            &[],
            "2026-11-12T10:15:00.000Z",
        );
        let sealed = |sender_unverified| crate::crypto::ratchet_recovery::SubjectBundle {
            subject: Some(String::new()),
            body: "real body".to_string(),
            sender_unverified,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: None,
            details: Some(details.clone()),
        };
        assert!(store_unsealed_message(&db, "sealed-fields", &sealed(false)));
        let cached = db.get_cached_message("sealed-fields").unwrap().unwrap();
        let meta = cached_meta(&db, "sealed-fields");
        assert_eq!(cached.subject.as_deref(), Some(""));
        assert_eq!(cached.sender.as_deref(), Some("Bob Real <bob@astermail.org>"));
        assert_eq!(cached.recipients.as_deref(), Some("me@astermail.org"));
        assert!(cached.date.as_deref().unwrap_or_default().starts_with("2026-11-12T10:15:00"));
        assert!(meta.get("reply_to").is_none());
        assert!(meta.get("cc").is_none());
        assert!(crate::message_render::attachments_unverified(&meta));
        let rendered = crate::message_render::render_text(&cached, &[]);
        assert!(!rendered.contains("thief@example.com"));
        assert!(!rendered.contains("Server subject"));
        assert!(!rendered.contains("Server Name"));
        assert!(rendered.contains(crate::message_render::ATTACHMENTS_UNVERIFIED_NOTE));

        assert!(store_unsealed_message(&db, "unverified-fields", &sealed(true)));
        let cached = db.get_cached_message("unverified-fields").unwrap().unwrap();
        let meta = cached_meta(&db, "unverified-fields");
        assert!(crate::message_render::sender_unverified(&meta));
        assert!(meta.get(crate::crypto::sealed_details::SEALED_DETAILS_META_KEY).is_none());
        assert_eq!(cached.subject.as_deref(), Some("Server subject"));
        let rendered = crate::message_render::render_text(&cached, &[]);
        assert!(rendered.contains(crate::message_render::SENDER_UNVERIFIED_NOTE));
    }

    #[test]
    fn a_sealed_ratchet_message_with_listed_attachments_is_flagged_at_cache_time() {
        let (_dir, db) = temp_db();
        let keys = serde_json::json!([{"seq": 0, "key": "c2VydmVy", "filename": "invoice.pdf"}]);
        let mut sealed = ratchet_envelope("bob@astermail.org", "BDh==");
        sealed["attachment_keys"] = keys.clone();
        let plain = serde_json::json!({"from": "bob@astermail.org", "body_text": "b", "attachment_keys": keys});
        let bare = ratchet_envelope("bob@astermail.org", "BDh==");
        for (id, json) in [("sealed-att", &sealed), ("plain-att", &plain), ("sealed-bare", &bare)] {
            assert!(cache_mail_item(&db, "inbox", &item_with_envelope(id, json), b"pass", IK, &[], &[]).was_new);
        }
        let flagged = |id: &str| crate::message_render::attachments_unverified(&cached_meta(&db, id));
        assert!(flagged("sealed-att"));
        assert!(!flagged("plain-att"));
        assert!(!flagged("sealed-bare"));
    }

    #[test]
    fn locally_stored_attachments_clear_only_the_unverified_flag() {
        let (_dir, db) = temp_db();
        let keys = serde_json::json!([{"seq": 0, "key": "c2VydmVy", "filename": "invoice.pdf"}]);
        let mut sealed = ratchet_envelope("bob@astermail.org", "BDh==");
        sealed["attachment_keys"] = keys.clone();
        let plain = serde_json::json!({"from": "bob@astermail.org", "body_text": "b"});
        for (id, json) in [("local-att", &sealed), ("local-plain", &plain)] {
            assert!(cache_mail_item(&db, "inbox", &item_with_envelope(id, json), b"pass", IK, &[], &[]).was_new);
        }
        let before = cached_meta(&db, "local-att");
        assert!(crate::message_render::attachments_unverified(&before));
        let plain_before = cached_meta(&db, "local-plain");

        trust_local_attachments(&db, "local-att").unwrap();
        trust_local_attachments(&db, "local-plain").unwrap();
        trust_local_attachments(&db, "missing").unwrap();

        let mut expected = before.clone();
        expected
            .as_object_mut()
            .unwrap()
            .remove(crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG);
        let after = cached_meta(&db, "local-att");
        assert!(!crate::message_render::attachments_unverified(&after));
        assert_eq!(after, expected);
        assert_eq!(cached_meta(&db, "local-plain"), plain_before);
        assert!(db.get_cached_message("missing").unwrap().is_none());
    }

    #[test]
    fn server_declared_attachments_on_an_own_message_without_a_listing_are_flagged() {
        let (_dir, db) = temp_db();
        let bare = serde_json::json!({"from": "me@astermail.org", "body_text": "b"});
        let mut declared = item_with_envelope("own-declared", &bare);
        declared.has_attachments = Some(true);
        declared.attachment_count = Some(1);
        let keys = serde_json::json!([{"seq": 0, "key": "c2VydmVy", "filename": "notes.txt"}]);
        let listed_json = serde_json::json!({"from": "me@astermail.org", "body_text": "b", "attachment_keys": keys});
        let mut listed = item_with_envelope("own-listed", &listed_json);
        listed.has_attachments = Some(true);
        listed.attachment_count = Some(1);
        let plain = item_with_envelope("own-plain", &bare);
        for item in [&declared, &listed, &plain] {
            assert!(cache_mail_item(&db, "sent", item, b"pass", IK, &[], &[]).was_new);
        }
        let flagged = |id: &str| crate::message_render::attachments_unverified(&cached_meta(&db, id));
        assert!(flagged("own-declared"));
        assert!(!flagged("own-listed"));
        assert!(!flagged("own-plain"));
    }

    #[test]
    fn an_own_message_whose_listed_attachment_is_not_bound_to_its_slot_is_flagged() {
        let (_dir, db) = temp_db();
        let cases = [
            ("own-keyed", serde_json::json!([{"seq": 0, "key": "c2VydmVy", "filename": "notes.txt"}]), false),
            ("own-unkeyed", serde_json::json!([{"seq": 0, "filename": "notes.txt"}]), true),
            ("own-unplaced", serde_json::json!([{"key": "c2VydmVy", "filename": "notes.txt"}]), true),
            (
                "own-mixed",
                serde_json::json!([
                    {"seq": 0, "key": "c2VydmVy", "filename": "a.txt"},
                    {"seq": 1, "filename": "b.txt"}
                ]),
                true,
            ),
        ];
        for (id, keys, _) in &cases {
            let count = keys.as_array().unwrap().len() as i16;
            let envelope = serde_json::json!({"from": "me@astermail.org", "body_text": "b", "attachment_keys": keys});
            let mut item = item_with_envelope(id, &envelope);
            item.has_attachments = Some(true);
            item.attachment_count = Some(count);
            assert!(cache_mail_item(&db, "sent", &item, b"pass", IK, &[], &[]).was_new);
        }
        for (id, _, expected) in &cases {
            let flagged = crate::message_render::attachments_unverified(&cached_meta(&db, id));
            assert_eq!(flagged, *expected, "{id}");
        }
    }

    #[tokio::test]
    async fn an_escrow_opened_body_is_always_marked_sender_unverified() {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use axum::{extract::Path, response::IntoResponse, routing::get, Json, Router};

        let key = Zeroizing::new([7u8; 32]);
        let nonce = [1u8; 12];
        let dedupe = "alice-item:BAli==:3";
        let aad = crate::crypto::ratchet_recovery::escrow_aad_v2(dedupe);
        let sealed_body = Aes256Gcm::new_from_slice(key.as_slice())
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: b"from alice".as_slice(), aad: &aad })
            .unwrap();
        let sealed_b64 = STANDARD.encode(sealed_body);
        let nonce_b64 = STANDARD.encode(nonce);
        let app = Router::new().route(
            "/crypto/v1/ratchet/plaintext/:key",
            get(move |Path(k): Path<String>| {
                let entry = serde_json::json!({
                    "message_id": k,
                    "encrypted_plaintext": sealed_b64,
                    "plaintext_nonce": nonce_b64,
                });
                async move {
                    if k.starts_with("v3:") {
                        axum::http::StatusCode::NOT_FOUND.into_response()
                    } else {
                        Json(entry).into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));

        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let inbound_keys = [inbound_candidate(&recipient)];
        let forged = inbound_item("alice-item", &ratchet_envelope("bob@astermail.org", "BAli=="), &recipient);
        assert!(cache_mail_item(&db, "inbox", &forged, b"pass", IK, &[], &inbound_keys).was_new);

        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        let escrow_keys = vec![key];
        let (_pin_dir, pin_db) = temp_db();
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &[],
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &escrow_keys,
            client: &client,
            access_token: "tok",
            db: &pin_db,
            account_id: "account-1",
        };
        let bundle = try_decrypt_internal_mail(&forged, &ctx).await.unwrap();
        assert_eq!(bundle.body, "from alice");
        assert!(bundle.sender_unverified);
        assert!(store_unsealed_message(&db, "alice-item", &bundle));
        assert!(crate::message_render::sender_unverified(&cached_meta(&db, "alice-item")));

        let moved = inbound_item("bob-item", &ratchet_envelope("bob@astermail.org", "BAli=="), &recipient);
        assert!(try_decrypt_internal_mail(&moved, &ctx).await.is_none());
    }

    async fn escrow_entries_client(entries: std::collections::HashMap<String, String>, nonce_b64: String) -> ApiClient {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::{extract::Path, routing::get, Json, Router};

        let app = Router::new().route(
            "/crypto/v1/ratchet/plaintext/:key",
            get(move |Path(k): Path<String>| {
                let found = entries.get(&k).cloned();
                let nonce_b64 = nonce_b64.clone();
                async move {
                    match found {
                        Some(sealed) => Json(serde_json::json!({
                            "message_id": k,
                            "encrypted_plaintext": sealed,
                            "plaintext_nonce": nonce_b64,
                        }))
                        .into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))
    }

    #[tokio::test]
    async fn a_conversation_bound_escrow_entry_opens_for_its_own_conversation_only() {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

        let key = Zeroizing::new([11u8; 32]);
        let nonce = [4u8; 12];
        let nonce_b64 = STANDARD.encode(nonce);
        let dedupe = "alice-item:BAli==:3";
        let bound_row = format!("v3:{}", dedupe);
        let mut bound_aad = b"aster.escrow.v3\0".to_vec();
        bound_aad.extend_from_slice(dedupe.as_bytes());
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).unwrap();
        let seal = |payload: &[u8], aad: &[u8]| {
            STANDARD.encode(cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: payload, aad }).unwrap())
        };
        let bound_payload = |sender: &str| {
            let conversation = crate::crypto::ratchet_recovery::conversation_id("me@astermail.org", sender);
            format!("{}\nbound body", serde_json::json!({"s": sender, "c": conversation}))
        };

        let own = std::collections::HashMap::from([(
            bound_row.clone(),
            seal(bound_payload("bob@astermail.org").as_bytes(), &bound_aad),
        )]);
        let other = std::collections::HashMap::from([
            (bound_row.clone(), seal(bound_payload("mallory@astermail.org").as_bytes(), &bound_aad)),
            (
                dedupe.to_string(),
                seal(b"swapped body", &crate::crypto::ratchet_recovery::escrow_aad_v2(dedupe)),
            ),
        ]);

        let recipient = p256::SecretKey::from_slice(&[0x21u8; 32]).unwrap();
        let inbound_keys = [inbound_candidate(&recipient)];
        let item = inbound_item("alice-item", &ratchet_envelope("bob@astermail.org", "BAli=="), &recipient);
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        let escrow_keys = vec![key.clone()];
        let mut outcomes = Vec::new();
        let older = ["alice-item", dedupe].into_iter().map(|id| {
            let aad = crate::crypto::ratchet_recovery::escrow_aad_v2(id);
            (id.to_string(), seal(b"older body", &aad))
        }).collect();
        let historical_client = escrow_entries_client(older, nonce_b64.clone()).await;
        for (entries, matching_copy) in [(own, true), (other, false)] {
            let client = escrow_entries_client(entries, nonce_b64.clone()).await;
            let (_pin_dir, pin_db) = temp_db();
            let ctx = InternalDecryptContext {
                aliases: &["alias@astermail.org", "bound@astermail.org"],
                our_email: "me@astermail.org",
                passphrase: b"pass",
                identity_key: IK,
                previous_keys: &[],
                ratchet_keys: &[],
                inbound_keys: &inbound_keys,
                recovery: &recovery,
                sync_keys: &[],
                escrow_keys: &escrow_keys,
                client: &client,
                access_token: "tok",
                db: &pin_db,
                account_id: "account-1",
            };
            outcomes.push(try_decrypt_internal_mail(&item, &ctx).await.map(|bundle| bundle.body));
            let historical = InternalDecryptContext { client: &historical_client, ..ctx };
            for id in [dedupe, "alice-item"] {
                let older = try_escrow(&historical, id, "bob@astermail.org", &[]).await;
                if matching_copy {
                    assert!(older.is_none());
                } else {
                    assert_eq!(older.unwrap().0, "older body");
                }
            }
        }

        assert_eq!(outcomes[0].as_deref(), Some("bound body"), "an entry bound to this conversation must open");
        assert_eq!(outcomes[1], None, "an entry bound to another conversation must not open, nor fall back");
    }

    #[tokio::test]
    async fn an_invalid_bound_escrow_row_is_refused_while_a_lone_legacy_row_still_opens() {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

        let key = Zeroizing::new([13u8; 32]);
        let nonce = [6u8; 12];
        let nonce_b64 = STANDARD.encode(nonce);
        let dedupe = "alice-item:BAli==:3";
        let bound_row = format!("v3:{}", dedupe);
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).unwrap();
        let seal = |payload: &[u8], aad: &[u8]| {
            STANDARD.encode(cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: payload, aad }).unwrap())
        };
        let legacy = seal(b"legacy body", &crate::crypto::ratchet_recovery::escrow_aad_v2(dedupe));
        let damaged = seal(b"not a bound payload", &crate::crypto::ratchet_recovery::escrow_aad_v2(dedupe));

        let invalid_bound = std::collections::HashMap::from([
            (bound_row.clone(), damaged),
            (dedupe.to_string(), legacy.clone()),
        ]);
        let legacy_only = std::collections::HashMap::from([(dedupe.to_string(), legacy)]);

        let recipient = p256::SecretKey::from_slice(&[0x23u8; 32]).unwrap();
        let inbound_keys = [inbound_candidate(&recipient)];
        let item = inbound_item("alice-item", &ratchet_envelope("bob@astermail.org", "BAli=="), &recipient);
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        let escrow_keys = vec![key.clone()];
        let mut outcomes = Vec::new();
        for entries in [invalid_bound, legacy_only] {
            let client = escrow_entries_client(entries, nonce_b64.clone()).await;
            let (_pin_dir, pin_db) = temp_db();
            let ctx = InternalDecryptContext {
                aliases: &["alias@astermail.org", "bound@astermail.org"],
                our_email: "me@astermail.org",
                passphrase: b"pass",
                identity_key: IK,
                previous_keys: &[],
                ratchet_keys: &[],
                inbound_keys: &inbound_keys,
                recovery: &recovery,
                sync_keys: &[],
                escrow_keys: &escrow_keys,
                client: &client,
                access_token: "tok",
                db: &pin_db,
                account_id: "account-1",
            };
            outcomes.push(try_decrypt_internal_mail(&item, &ctx).await.map(|bundle| bundle.body));
        }

        assert_eq!(outcomes[0], None, "a bound row that does not open must not fall back to the older copy");
        assert_eq!(outcomes[1].as_deref(), Some("legacy body"), "a message with only an older copy must still open");
    }

    async fn bound_escrow_outcome(bound_sender: &str, unconfirmed: bool) -> Option<bool> {
        bound_escrow_case(
            ratchet_envelope("bob@astermail.org", "BAli=="),
            "alice-item:BAli==:3",
            "me@astermail.org",
            bound_sender,
            unconfirmed,
        )
        .await
    }

    async fn bound_escrow_case(
        envelope: serde_json::Value,
        dedupe: &str,
        bound_recipient: &str,
        bound_sender: &str,
        unconfirmed: bool,
    ) -> Option<bool> {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use axum::{extract::Path, routing::get, Json, Router};

        let key = Zeroizing::new([9u8; 32]);
        let nonce = [2u8; 12];
        let dedupe = dedupe.to_string();
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).unwrap();
        let conversation = crate::crypto::ratchet_recovery::conversation_id(bound_recipient, "bob@astermail.org");
        let mut header = serde_json::json!({"s": bound_sender, "c": conversation});
        if unconfirmed {
            header["u"] = serde_json::json!(1);
        }
        let bound_payload = format!("{}\nbound body", header);
        let bound = STANDARD.encode(
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: bound_payload.as_bytes(),
                        aad: &crate::crypto::ratchet_recovery::escrow_aad_v3(&dedupe),
                    },
                )
                .unwrap(),
        );
        let legacy = STANDARD.encode(
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: b"legacy body".as_slice(),
                        aad: &crate::crypto::ratchet_recovery::escrow_aad_v2(&dedupe),
                    },
                )
                .unwrap(),
        );
        let nonce_b64 = STANDARD.encode(nonce);
        let app = Router::new().route(
            "/crypto/v1/ratchet/plaintext/:key",
            get(move |Path(k): Path<String>| {
                let sealed = if k.starts_with("v3:") { bound.clone() } else { legacy.clone() };
                let entry = serde_json::json!({
                    "message_id": k,
                    "encrypted_plaintext": sealed,
                    "plaintext_nonce": nonce_b64,
                });
                async move { Json(entry) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let inbound_keys = [inbound_candidate(&recipient)];
        let item = inbound_item("alice-item", &envelope, &recipient);
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        let escrow_keys = vec![key];
        let (_pin_dir, pin_db) = temp_db();
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &[],
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &escrow_keys,
            client: &client,
            access_token: "tok",
            db: &pin_db,
            account_id: "account-1",
        };
        try_decrypt_internal_mail(&item, &ctx).await.map(|bundle| {
            assert_eq!(bundle.body, "bound body");
            bundle.sender_unverified
        })
    }

    async fn reopened_from(first_from: &str, item_id: &str) -> (Option<String>, Option<String>, bool) {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use axum::{extract::Path, routing::get, Json, Router};

        let key = Zeroizing::new([9u8; 32]);
        let nonce = [2u8; 12];
        let dedupe = format!("{item_id}:BAli==:3");
        let header = serde_json::json!({
            "s": "bob@astermail.org",
            "c": crate::crypto::ratchet_recovery::conversation_id("me@astermail.org", "bob@astermail.org"),
        });
        let sealed_copy = STANDARD.encode(
            Aes256Gcm::new_from_slice(key.as_slice())
                .unwrap()
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: format!("{header}\nbound body").as_bytes(),
                        aad: &crate::crypto::ratchet_recovery::escrow_aad_v3(&dedupe),
                    },
                )
                .unwrap(),
        );
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let inbound_keys = [inbound_candidate(&recipient)];
        let first = inbound_item(item_id, &ratchet_envelope(first_from, "BAli=="), &recipient);
        let served = inbound_item(item_id, &ratchet_envelope("bob@astermail.org", "BAli=="), &recipient);
        let stored = serde_json::json!({
            "id": served.id,
            "item_type": served.item_type,
            "encrypted_envelope": served.encrypted_envelope,
            "envelope_nonce": served.envelope_nonce,
            "folder_token": served.folder_token,
            "is_external": false,
            "created_at": served.created_at,
        });
        let nonce_b64 = STANDARD.encode(nonce);
        let app = Router::new()
            .route(
                "/crypto/v1/ratchet/plaintext/:key",
                get(move |Path(k): Path<String>| {
                    let entry = serde_json::json!({
                        "message_id": k,
                        "encrypted_plaintext": sealed_copy,
                        "plaintext_nonce": nonce_b64,
                    });
                    async move { Json(entry) }
                }),
            )
            .route(
                "/bridge/v1/messages/:id",
                get(move || {
                    let stored = stored.clone();
                    async move { Json(stored) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial::default();
        let escrow_keys = vec![key];
        let (_dir, db) = temp_db();
        assert!(cache_mail_item(&db, "inbox", &first, b"pass", IK, &[], &inbound_keys).was_new);
        let ctx = InternalDecryptContext {
            aliases: &[],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &[],
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &escrow_keys,
            client: &client,
            access_token: "tok",
            db: &db,
            account_id: "account-1",
        };
        assert_eq!(retry_sealed_messages(&db, &ctx).await, vec![item_id.to_string()]);
        let cached = db.get_cached_message(item_id).unwrap().unwrap();
        let unverified = crate::message_render::sender_unverified(&cached_meta(&db, item_id));
        (cached.sender, cached.body_text, unverified)
    }

    #[tokio::test]
    async fn a_reopened_message_under_another_shown_sender_is_flagged() {
        for (index, shown) in ["contact@astermail.org", "bob@astermail.org, contact@astermail.org"]
            .into_iter()
            .enumerate()
        {
            let (sender, body, unverified) = reopened_from(shown, &format!("shown-item-{index}")).await;
            assert_eq!(body.as_deref(), Some("bound body"), "{shown}");
            assert_eq!(sender.as_deref(), Some(shown));
            assert!(unverified, "{shown}");
        }
    }

    #[tokio::test]
    async fn a_reopened_message_under_the_same_shown_sender_stays_clean() {
        let (sender, body, unverified) = reopened_from("bob@astermail.org", "shown-item-same").await;
        assert_eq!(body.as_deref(), Some("bound body"));
        assert_eq!(sender.as_deref(), Some("bob@astermail.org"));
        assert!(!unverified);
    }

    #[tokio::test]
    async fn a_bound_escrow_entry_wins_over_the_legacy_row_only_for_its_own_conversation() {
        assert_eq!(bound_escrow_outcome("bob@astermail.org", false).await, Some(false));
        assert_eq!(bound_escrow_outcome("bob@astermail.org", true).await, Some(true));
        assert_eq!(bound_escrow_outcome("carol@astermail.org", false).await, None);
        assert_eq!(bound_escrow_outcome(" Bob@AsterMail.org", false).await, Some(false));
    }

    #[tokio::test]
    async fn a_bound_escrow_entry_for_an_alias_opens_without_a_recipient_entry() {
        let sealed = serde_json::json!({"type": "double_ratchet_v2"});
        let envelope = |to: &str| {
            serde_json::json!({
                "from": "Bob <bob@astermail.org>",
                "to": [{"email": to, "name": "Me"}],
                "subject": "s",
                "body_text": sealed.to_string(),
            })
        };
        let opened = bound_escrow_case(
            envelope("alias@astermail.org"),
            "alice-item",
            "alias@astermail.org",
            "bob@astermail.org",
            false,
        )
        .await;
        assert_eq!(opened, Some(false));
        let elsewhere = bound_escrow_case(
            envelope("alias@astermail.org"),
            "alice-item",
            "other@astermail.org",
            "bob@astermail.org",
            false,
        )
        .await;
        assert_eq!(elsewhere, None);
    }

    const PREKEY_SEAL_TEST_KEY: [u8; 32] = [0x5au8; 32];

    fn prekey_seal_recovery(seal_key: Option<[u8; 32]>, migrated: bool) -> crate::crypto::ratchet_recovery::RecoveryMaterial {
        let mut vault = serde_json::json!({ "identity_key": "ik" });
        if let Some(key) = seal_key {
            vault["prekey_seal_key"] = serde_json::json!(STANDARD.encode(key));
        }
        if migrated {
            vault["prekey_seal_migrated"] = serde_json::json!(true);
        }
        let vault: crate::crypto::vault::VaultContents = serde_json::from_value(vault).unwrap();
        crate::crypto::ratchet_recovery::RecoveryMaterial::from_vault_with_iterations(&vault, b"pass", 1)
    }

    fn wrap_under_sync_key(
        recovery: &crate::crypto::ratchet_recovery::RecoveryMaterial,
        kind: &str,
        key_id: u32,
        secret: &[u8],
    ) -> (String, String) {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        let sync_key = recovery.sync_keys().into_iter().next().expect("sync key");
        let nonce: [u8; 12] = rand::random();
        let cipher = Aes256Gcm::new_from_slice(sync_key.as_slice()).unwrap();
        let aad = format!("aster-prekey-secret:{}:v1:{}", kind, key_id);
        let wrapped = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: aad.as_bytes() }).unwrap();
        (STANDARD.encode(wrapped), STANDARD.encode(nonce))
    }

    fn seal_under_vault_key(kind: &str, key_id: u32, secret: &[u8]) -> (String, String) {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        let key = crate::crypto::ratchet::hkdf_sha256(&PREKEY_SEAL_TEST_KEY, &[0u8; 32], b"aster-opk-seal-v1", 32).unwrap();
        let aad = format!("aster-opk-seal-v1:{}:{}", kind, key_id);
        let nonce: [u8; 12] = rand::random();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: aad.as_bytes() })
            .unwrap();
        (STANDARD.encode(sealed), STANDARD.encode(nonce))
    }

    async fn prekey_secret_server(echoed_key_id: i32, row: (String, String)) -> ApiClient {
        use axum::routing::{delete, get};
        use axum::{Json, Router};

        let pq_row = row.clone();
        let app = Router::new()
            .route(
                "/crypto/v1/ratchet/pq-secret/:key_id",
                get(move || {
                    let (encrypted_secret, secret_nonce) = pq_row.clone();
                    async move {
                        Json(serde_json::json!({
                            "key_id": echoed_key_id,
                            "encrypted_secret": encrypted_secret,
                            "secret_nonce": secret_nonce,
                        }))
                    }
                }),
            )
            .route(
                "/crypto/v1/keys/ec-prekeys/secret/:key_id",
                get(move || {
                    let (encrypted_secret, secret_nonce) = row.clone();
                    async move {
                        Json(serde_json::json!({
                            "key_id": echoed_key_id,
                            "encrypted_secret": encrypted_secret,
                            "secret_nonce": secret_nonce,
                        }))
                    }
                }),
            )
            .route(
                "/crypto/v1/keys/ec-prekeys/:key_id",
                delete(|| async { Json(serde_json::json!({ "success": true })) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))
    }

    async fn fetch_pq_secret_with(
        recovery: &crate::crypto::ratchet_recovery::RecoveryMaterial,
        client: &ApiClient,
        key_id: i32,
    ) -> Vec<Zeroizing<Vec<u8>>> {
        let sync_keys = recovery.sync_keys();
        let (_pin_dir, pin_db) = temp_db();
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "pq-seal@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &[],
            inbound_keys: &[],
            recovery,
            sync_keys: &sync_keys,
            escrow_keys: &[],
            client,
            access_token: "tok",
            db: &pin_db,
            account_id: "account-1",
        };
        fetch_pq_secrets(&ctx, key_id).await
    }

    #[tokio::test]
    async fn previous_and_current_prekey_records_open_in_their_own_format() {
        let sync = prekey_seal_recovery(None, false);
        let current = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), true);
        let pq = vec![0x20u8; 2400];
        for (index, (reader, sealed)) in [(&sync, false), (&current, false), (&current, true)].into_iter().enumerate() {
            let wrap = |kind: &str, id: u32, bytes: &[u8]| {
                if sealed {
                    seal_under_vault_key(kind, id, bytes)
                } else {
                    wrap_under_sync_key(&sync, kind, id, bytes)
                }
            };
            let client = prekey_secret_server(4163, wrap("pq", 4163, &pq)).await;
            let opened = fetch_pq_secret_with(reader, &client, 4163).await;
            assert_eq!(opened.len(), 1);
            assert_eq!(opened[0].as_slice(), pq.as_slice());
            let account = format!("record-{index}@astermail.org");
            let message = open_one_time_bound_with(reader, &account, |bytes| wrap("ec", 41, bytes)).await;
            assert_eq!(message.as_deref(), Some("hello one time"));
        }
    }

    #[tokio::test]
    async fn prekey_records_without_a_label_do_not_open_during_a_format_change() {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        for migrated in [false, true] {
            let reader = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), migrated);
            let key = reader.sync_keys().into_iter().next().unwrap();
            let cipher = Aes256Gcm::new_from_slice(key.as_slice()).unwrap();
            let wrap = |bytes: &[u8]| {
                let nonce: [u8; 12] = rand::random();
                let encrypted = cipher.encrypt(Nonce::from_slice(&nonce), bytes).unwrap();
                (STANDARD.encode(encrypted), STANDARD.encode(nonce))
            };
            let client = prekey_secret_server(4164, wrap(&[0x22; 2400])).await;
            assert!(fetch_pq_secret_with(&reader, &client, 4164).await.is_empty());
            let account = format!("format-{migrated}@astermail.org");
            assert!(open_one_time_bound_with(&reader, &account, wrap).await.is_none());
        }
    }

    #[tokio::test]
    async fn a_pq_prekey_secret_for_another_key_id_is_not_used() {
        let recovery = prekey_seal_recovery(None, false);
        let secret = vec![0x21u8; 2400];
        let client = prekey_secret_server(4199, wrap_under_sync_key(&recovery, "pq", 4199, &secret)).await;

        assert!(fetch_pq_secret_with(&recovery, &client, 4105).await.is_empty());
    }

    #[tokio::test]
    async fn a_pq_prekey_secret_sealed_under_the_vault_key_opens() {
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), false);
        let secret = vec![0x22u8; 2400];
        let client = prekey_secret_server(4105, seal_under_vault_key("pq", 4105, &secret)).await;

        let opened = fetch_pq_secret_with(&recovery, &client, 4105).await;
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].as_slice(), secret.as_slice());
    }

    #[tokio::test]
    async fn a_pq_prekey_secret_bound_to_its_id_still_opens_after_migration() {
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), true);
        let secret = vec![0x23u8; 2400];
        let client = prekey_secret_server(4105, wrap_under_sync_key(&recovery, "pq", 4105, &secret)).await;

        let opened = fetch_pq_secret_with(&recovery, &client, 4105).await;
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].as_slice(), secret.as_slice());
    }

    #[test]
    fn a_message_is_left_sealed_unless_it_opens_to_one_text() {
        let opened = |text: &str, account_keys: bool| OpenedBootstrap {
            plaintext: text.to_string(),
            account_keys,
            account_bound: false,
        };
        let outcome = |openings: Vec<Option<OpenedBootstrap>>| {
            BootstrapOutcome::from(crate::crypto::ratchet::single_opening(openings, Ok, same_opened_text))
        };

        assert!(matches!(outcome(vec![None]), BootstrapOutcome::Sealed));
        assert!(matches!(
            outcome(vec![Some(opened("a", true)), Some(opened("b", false))]),
            BootstrapOutcome::Ambiguous
        ));
        assert!(matches!(
            outcome(vec![Some(opened("a", true)), None, Some(opened("a", false))]),
            BootstrapOutcome::Opened(OpenedBootstrap { account_keys: true, .. })
        ));
    }

    #[test]
    fn keys_held_by_the_account_and_an_address_open_the_same_message() {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let prekey = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let sender = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [crate::crypto::ratchet::RatchetReceiverKeys {
            identity_secret_d: identity.to_bytes().to_vec(),
            signed_prekey_secret_d: prekey.to_bytes().to_vec(),
            signed_prekey_public: public(&prekey),
        }];
        let message = crate::crypto::ratchet::encrypt_bootstrap_versioned(
            sender.to_bytes().as_slice(),
            &public(&identity),
            &public(&prekey),
            None,
            None,
            crate::crypto::ratchet::X3DH_VERSION_KEY_BOUND,
            "hello",
        )
        .unwrap();

        for (account, derived, account_keys) in [(&keys[..], &keys[..], true), (&keys[..0], &keys[..], false)] {
            let opened = open_with_sets(account, derived, &message).unwrap().unwrap();
            assert_eq!(opened.plaintext, "hello");
            assert_eq!(opened.account_keys, account_keys);
        }
    }

    async fn open_one_time_bound_with(
        recovery: &crate::crypto::ratchet_recovery::RecoveryMaterial,
        account: &str,
        row: impl FnOnce(&[u8]) -> (String, String),
    ) -> Option<String> {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let prekey = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let one_time = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let sender = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let ratchet_keys = vec![crate::crypto::ratchet::RatchetReceiverKeys {
            identity_secret_d: identity.to_bytes().to_vec(),
            signed_prekey_secret_d: prekey.to_bytes().to_vec(),
            signed_prekey_public: public(&prekey),
        }];
        let message = crate::crypto::ratchet::encrypt_bootstrap_one_time_bound(
            sender.to_bytes().as_slice(),
            &public(&identity),
            &public(&prekey),
            None,
            None,
            41,
            &public(&one_time),
            "hello one time",
        )
        .unwrap();
        let envelope = crate::crypto::internal_send::build_envelope(
            &STANDARD.encode(public(&sender)),
            vec![(account.to_string(), crate::crypto::internal_send::recipient_entry(&message))],
        );
        let ratchet_obj: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        let client = prekey_secret_server(41, row(one_time.to_bytes().as_slice())).await;
        let sync_keys = recovery.sync_keys();
        let (_pin_dir, pin_db) = temp_db();
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: account,
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &ratchet_keys,
            inbound_keys: &[],
            recovery,
            sync_keys: &sync_keys,
            escrow_keys: &[],
            client: &client,
            access_token: "tok",
            db: &pin_db,
            account_id: "account-1",
        };
        let entry = ratchet_obj["recipients"][account].clone();
        match try_bootstrap(&ctx, &ratchet_obj, &entry, account, "sender@astermail.org", true).await {
            BootstrapOutcome::Opened(opened) => Some(opened.plaintext),
            _ => None,
        }
    }

    async fn owner_key_server(
        published: Option<String>,
        history: Option<serde_json::Value>,
        current: Option<String>,
    ) -> ApiClient {
        use axum::routing::get;
        use axum::{Json, Router};

        let app = Router::new()
            .route(
                "/crypto/v1/ratchet/identity/:username",
                get(move || {
                    let current = current.clone();
                    async move {
                        match current {
                            Some(key) => (
                                axum::http::StatusCode::OK,
                                Json(serde_json::json!({"user_id": "u", "kem_identity_key": key, "signed_prekey": "spk"})),
                            ),
                            None => (axum::http::StatusCode::NOT_FOUND, Json(serde_json::json!({}))),
                        }
                    }
                }),
            )
            .route(
                "/crypto/v1/ratchet/prekey-bundle/:username/history",
                get(move || {
                    let history = history.clone();
                    async move {
                        match history {
                            Some(body) => (axum::http::StatusCode::OK, Json(body)),
                            None => (axum::http::StatusCode::NOT_FOUND, Json(serde_json::json!({}))),
                        }
                    }
                }),
            )
            .route(
            "/crypto/v1/keys/public/:username",
            get(move || {
                let published = published.clone();
                async move {
                    match published {
                        Some(key) => (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({ "public_key": key, "internal": true })),
                        ),
                        None => (axum::http::StatusCode::NOT_FOUND, Json(serde_json::json!({}))),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))
    }

    #[derive(Clone, Copy, PartialEq)]
    enum SenderTrust {
        Untrusted,
        Pinned,
        Current,
    }

    struct AccountBoundCase {
        published_owner: Option<String>,
        pinned_owner: Option<(String, bool)>,
    }

    struct AccountBoundKeys {
        own: aster_crypto::KeyPair,
        bob: aster_crypto::KeyPair,
        mallory: aster_crypto::KeyPair,
    }

    fn account_bound_keys() -> AccountBoundKeys {
        AccountBoundKeys {
            own: aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap(),
            bob: aster_crypto::generate_keypair("Bob", "bob@astermail.org").unwrap(),
            mallory: aster_crypto::generate_keypair("Mallory", "mallory@astermail.org").unwrap(),
        }
    }

    struct BoundMail {
        text: String,
        claimed: Option<String>,
        owner_saved_at: i64,
    }

    thread_local! {
        static BOUND_MAIL: std::cell::RefCell<Option<BoundMail>> = const { std::cell::RefCell::new(None) };
    }

    fn text_sent_at(sent_at: Option<i64>) -> String {
        let details = sent_at.map(|sent_at| crate::crypto::sealed_details::SealedMessageDetails {
            from_name: "Bob".to_string(),
            to: Vec::new(),
            cc: Vec::new(),
            sent_at: crate::crypto::sealed_details::format_sent_at(chrono::DateTime::from_timestamp(sent_at, 0).unwrap()),
        });
        crate::crypto::ratchet_recovery::wrap_subject_bundle_with_details("s", "hello", None, details.as_ref())
    }

    #[tokio::test]
    async fn a_saved_account_key_waits_for_acceptance_after_mail_that_names_another_one() {
        use crate::crypto::recipient_trust::{
            accept_recipient_key, account_key_standing, read_recipient_pin, AccountKeyStanding, KeyAcceptance,
            OWNER_ORIGIN_CONTRADICTED, OWNER_ORIGIN_UNRECORDED, OWNER_ORIGIN_USER_CONFIRMED,
        };

        let keys = account_bound_keys();
        let other = keys.mallory.public_key_armored().unwrap();
        let now = chrono::Utc::now().timestamp();
        let day = 24 * 60 * 60;
        let cases = [
            ("sent after the key was saved", Some(now), None, SenderTrust::Pinned, false, true),
            ("sent before the key was saved", Some(now - 2 * day), None, SenderTrust::Pinned, false, false),
            ("sent within the clock margin", Some(now - day + 60), None, SenderTrust::Pinned, false, false),
            ("sent in the future", Some(now + day), None, SenderTrust::Pinned, false, false),
            ("no sent time", None, None, SenderTrust::Pinned, false, false),
            ("does not open", Some(now), Some(keys.own.fingerprint()), SenderTrust::Pinned, false, false),
            ("another identity", Some(now), None, SenderTrust::Untrusted, false, false),
            ("already flagged", Some(now), None, SenderTrust::Pinned, true, false),
        ];
        for (name, sent_at, claimed, trust, flagged, expected) in cases {
            let (_dir, db) = temp_db();
            BOUND_MAIL.with(|mail| {
                *mail.borrow_mut() = Some(BoundMail { text: text_sent_at(sent_at), claimed, owner_saved_at: now - day });
            });
            let case = AccountBoundCase {
                published_owner: Some(other.clone()),
                pinned_owner: Some((keys.mallory.fingerprint(), flagged)),
            };
            let opened = open_account_bound_mail_at(&keys, case, &db, false, false, None, None, trust, &[]).await;
            assert!(opened.is_none(), "{name}");

            let pin = read_recipient_pin(&db, "account-1", "bob@astermail.org").unwrap().pin.unwrap();
            assert_eq!(pin.owner_origin == OWNER_ORIGIN_CONTRADICTED, expected, "{name}");
            assert!(pin.owner_fingerprint.eq_ignore_ascii_case(&keys.mallory.fingerprint()), "{name}");
            assert_eq!(pin.owner_saved_at, now - day, "{name}");
            assert!(pin.pending_identity.is_empty(), "{name}");
            if !expected {
                assert_eq!(pin.owner_origin, OWNER_ORIGIN_UNRECORDED, "{name}");
                continue;
            }
            assert_eq!(account_key_standing(Some(&pin), Some(&other)), AccountKeyStanding::Unconfirmed);
            let accepted = accept_recipient_key(&db, "account-1", "bob@astermail.org", Some(&other), &keys.mallory.fingerprint());
            assert!(matches!(accepted, Ok(KeyAcceptance::Accepted { .. })));
            let pin = read_recipient_pin(&db, "account-1", "bob@astermail.org").unwrap().pin.unwrap();
            assert_eq!(pin.owner_origin, OWNER_ORIGIN_USER_CONFIRMED);
            assert!(pin.owner_saved_at >= now);
        }
        BOUND_MAIL.with(|mail| *mail.borrow_mut() = None);
    }

    async fn counted_key_server(
        ec_row: (String, String),
        pq_row: (String, String),
    ) -> (ApiClient, std::sync::Arc<[std::sync::atomic::AtomicUsize; 2]>) {
        use axum::extract::Path;
        use axum::{routing::get, Json, Router};
        use std::sync::atomic::Ordering;

        let counts = std::sync::Arc::new([const { std::sync::atomic::AtomicUsize::new(0) }; 2]);
        let answer = |slot: usize, row: (String, String)| {
            let counts = counts.clone();
            get(move |Path(key_id): Path<i32>| {
                counts[slot].fetch_add(1, Ordering::SeqCst);
                let (encrypted_secret, secret_nonce) = row.clone();
                async move {
                    Json(serde_json::json!({
                        "key_id": key_id,
                        "encrypted_secret": encrypted_secret,
                        "secret_nonce": secret_nonce,
                    }))
                }
            })
        };
        let app = Router::new()
            .route("/crypto/v1/keys/ec-prekeys/secret/:key_id", answer(0, ec_row))
            .route("/crypto/v1/ratchet/pq-secret/:key_id", answer(1, pq_row));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)), counts)
    }

    #[tokio::test]
    async fn checking_the_account_key_of_one_message_requests_its_one_time_keys_once() {
        use crate::crypto::one_time_prekeys::{forget_held_secrets_for_tests, load_one_time_secret};
        use crate::crypto::recipient_trust::{read_recipient_pin, RecipientPin, OWNER_ORIGIN_CONTRADICTED};
        use p256::elliptic_curve::sec1::ToSec1Point;
        use std::sync::atomic::Ordering;

        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Case {
            NeverOpens,
            NeverOpensWithPq,
            Opens,
            OpensWithHeldKey,
            OpensWithHeldKeyOnly,
            SavedKeysUnavailable,
        }

        let keys = account_bound_keys();
        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let secret = <p256::SecretKey as p256::elliptic_curve::Generate>::generate;
        let fingerprint =
            |pair: &aster_crypto::KeyPair| crate::crypto::ratchet::decode_fingerprint_hex(&pair.fingerprint()).unwrap();
        let previous_keys = vec![keys.own.to_armored().unwrap()];
        for (case, requests) in [
            (Case::NeverOpens, [1, 0]),
            (Case::NeverOpensWithPq, [1, 1]),
            (Case::Opens, [1, 0]),
            (Case::OpensWithHeldKey, [0, 0]),
            (Case::OpensWithHeldKeyOnly, [0, 0]),
            (Case::SavedKeysUnavailable, [0, 0]),
        ] {
            let account = format!("check-{case:?}@astermail.org").to_lowercase();
            let (identity, prekey, sender, one_time) = (secret(), secret(), secret(), secret());
            let ratchet_keys = vec![crate::crypto::ratchet::RatchetReceiverKeys {
                identity_secret_d: identity.to_bytes().to_vec(),
                signed_prekey_secret_d: prekey.to_bytes().to_vec(),
                signed_prekey_public: public(&prekey),
            }];
            let now = chrono::Utc::now().timestamp();
            let mut message = crate::crypto::ratchet::seal_account_bound_with_one_time_for_tests(
                &ratchet_keys[0],
                sender.to_bytes().as_slice(),
                crate::crypto::ratchet::HandshakeBinding {
                    initiator_fingerprint: fingerprint(&keys.bob),
                    responder_fingerprint: fingerprint(&keys.own),
                    responder_pq_identity: None,
                },
                &keys.bob.fingerprint(),
                &text_sent_at(Some(now)),
                Some((51, one_time.to_bytes().as_slice())),
            );
            if matches!(case, Case::NeverOpens | Case::NeverOpensWithPq) {
                message.ciphertext[0] ^= 1;
            }
            if case == Case::NeverOpensWithPq {
                message.pq_key_id = Some(61);
                message.pq_ciphertext = Some(vec![5u8; 1088]);
            }
            let sender_identity = STANDARD.encode(public(&sender));
            let envelope = crate::crypto::internal_send::build_envelope(
                &sender_identity,
                vec![(account.clone(), crate::crypto::internal_send::recipient_entry(&message))],
            );
            let ratchet_obj: serde_json::Value = serde_json::from_str(&envelope).unwrap();
            let has_saved_keys = !matches!(case, Case::SavedKeysUnavailable | Case::OpensWithHeldKeyOnly);
            let recovery = prekey_seal_recovery(has_saved_keys.then_some(PREKEY_SEAL_TEST_KEY), false);
            let (client, counts) = counted_key_server(
                seal_under_vault_key("ec", 51, one_time.to_bytes().as_slice()),
                seal_under_vault_key("pq", 61, &[6u8; 64]),
            )
            .await;
            if matches!(case, Case::OpensWithHeldKey | Case::OpensWithHeldKeyOnly) {
                let loading = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), false);
                let held = load_one_time_secret(&client, "tok", &account, &loading.prekey_seal, &[], 51).await;
                assert!(held.is_some());
                counts[0].store(0, Ordering::SeqCst);
            }

            let dir = tempfile::tempdir().unwrap();
            let mut noted = false;
            for retry in 0..4 {
                let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
                let read = read_recipient_pin(&db, "account-1", "bob@astermail.org").unwrap();
                if read.pin.is_none() {
                    let pin = RecipientPin {
                        owner_fingerprint: keys.mallory.fingerprint(),
                        owner_saved_at: now - 24 * 60 * 60,
                        ..confirmed_pin(&sender_identity)
                    };
                    db.recipient_pin_put(&read.id, &pin).unwrap();
                }
                let ctx = InternalDecryptContext {
                    aliases: &[],
                    our_email: &account,
                    passphrase: b"pass",
                    identity_key: IK,
                    previous_keys: &previous_keys,
                    ratchet_keys: &ratchet_keys,
                    inbound_keys: &[],
                    recovery: &recovery,
                    sync_keys: &[],
                    escrow_keys: &[],
                    client: &client,
                    access_token: "tok",
                    db: &db,
                    account_id: "account-1",
                };
                let attempts = crate::crypto::ratchet_recovery::recipient_attempts(&ratchet_obj, &account, &[]);
                note_other_sender_owner(&ctx, "item-1", &ratchet_obj, &attempts[0], "bob@astermail.org", &sender_identity).await;
                let pin = read_recipient_pin(&db, "account-1", "bob@astermail.org").unwrap().pin.unwrap();
                noted = pin.owner_origin == OWNER_ORIGIN_CONTRADICTED;
                assert_eq!([0, 1].map(|slot| counts[slot].load(Ordering::SeqCst)), requests, "{case:?} retry {retry}");
                forget_held_secrets_for_tests(&account);
            }
            assert_eq!(noted, matches!(case, Case::Opens | Case::OpensWithHeldKey | Case::OpensWithHeldKeyOnly), "{case:?}");
        }
    }

    #[tokio::test]
    async fn trusted_mail_that_names_the_saved_account_key_records_it() {
        use crate::crypto::recipient_trust::{read_recipient_pin, OWNER_ORIGIN_SENDER_CONFIRMED, OWNER_ORIGIN_UNRECORDED};

        let keys = account_bound_keys();
        for (trust, expected) in [
            (SenderTrust::Current, OWNER_ORIGIN_SENDER_CONFIRMED),
            (SenderTrust::Untrusted, OWNER_ORIGIN_UNRECORDED),
        ] {
            let (_dir, db) = temp_db();
            let case = AccountBoundCase { published_owner: None, pinned_owner: Some((keys.bob.fingerprint(), false)) };
            let opened =
                open_account_bound_mail_at(&keys, case, &db, false, false, Some("2026-12-01T00:00:00Z"), None, trust, &[]).await;
            assert!(opened.is_some());
            let pin = read_recipient_pin(&db, "account-1", "bob@astermail.org").unwrap().pin.unwrap();
            assert_eq!(pin.owner_origin, expected);
        }
    }

    async fn open_account_bound_mail(keys: &AccountBoundKeys, case: AccountBoundCase) -> Option<String> {
        let (_pin_dir, pin_db) = temp_db();
        open_account_bound_mail_in(keys, case, &pin_db, false).await.map(|bundle| bundle.body)
    }

    async fn open_account_bound_mail_in(
        keys: &AccountBoundKeys,
        case: AccountBoundCase,
        pin_db: &Database,
        pins_unreadable: bool,
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        open_account_bound_mail_with(keys, case, pin_db, pins_unreadable, false).await
    }

    async fn open_account_bound_mail_with(
        keys: &AccountBoundKeys,
        case: AccountBoundCase,
        pin_db: &Database,
        pins_unreadable: bool,
        derived: bool,
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        open_account_bound_mail_at(keys, case, pin_db, pins_unreadable, derived, None, None, SenderTrust::Untrusted, &[]).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_account_bound_mail_at(
        keys: &AccountBoundKeys,
        case: AccountBoundCase,
        pin_db: &Database,
        pins_unreadable: bool,
        derived: bool,
        created_at: Option<&str>,
        history_for: Option<&dyn Fn(&str) -> serde_json::Value>,
        trust: SenderTrust,
        extra_keys: &[&str],
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        open_account_bound_mail_to(
            "me@astermail.org",
            keys,
            case,
            pin_db,
            pins_unreadable,
            derived,
            created_at,
            history_for,
            trust,
            extra_keys,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_account_bound_mail_to(
        address: &str,
        keys: &AccountBoundKeys,
        case: AccountBoundCase,
        pin_db: &Database,
        pins_unreadable: bool,
        derived: bool,
        created_at: Option<&str>,
        history_for: Option<&dyn Fn(&str) -> serde_json::Value>,
        trust: SenderTrust,
        extra_keys: &[&str],
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let prekey = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let sender = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let history = history_for.map(|history_for| history_for(&STANDARD.encode(public(&sender))));
        let ratchet_keys = vec![crate::crypto::ratchet::RatchetReceiverKeys {
            identity_secret_d: identity.to_bytes().to_vec(),
            signed_prekey_secret_d: prekey.to_bytes().to_vec(),
            signed_prekey_public: public(&prekey),
        }];
        let fingerprint = |pair: &aster_crypto::KeyPair| {
            crate::crypto::ratchet::decode_fingerprint_hex(&pair.fingerprint()).unwrap()
        };
        let address_keys: crate::crypto::address_identity::AddressKeyring = if derived {
            crate::crypto::address_identity::tests::fixed_keyring()
        } else {
            Default::default()
        };
        let target = if derived {
            address_keys.receiver_key_sets(address).remove(0)
        } else {
            ratchet_keys[0].clone()
        };
        let responder_pq_identity = address_keys
            .pq_secrets(address)
            .first()
            .and_then(|secret| crate::crypto::ratchet::ml_kem_public_from_secret(secret))
            .map(|public| public.to_vec());
        let message = crate::crypto::ratchet::seal_account_bound_for_tests(
            &target,
            sender.to_bytes().as_slice(),
            crate::crypto::ratchet::HandshakeBinding {
                initiator_fingerprint: fingerprint(&keys.bob),
                responder_fingerprint: fingerprint(&keys.own),
                responder_pq_identity,
            },
            &keys.bob.fingerprint(),
            &BOUND_MAIL.with(|mail| mail.borrow().as_ref().map_or("hello account bound".to_string(), |mail| mail.text.clone())),
        );
        let mut entry = crate::crypto::internal_send::recipient_entry(&message);
        if let Some(claimed) = BOUND_MAIL.with(|mail| mail.borrow().as_ref().and_then(|mail| mail.claimed.clone())) {
            entry["ifp"] = serde_json::json!(claimed);
        }
        if OMIT_KEY_COMMITMENT.with(|omit| omit.get()) {
            entry.as_object_mut().unwrap().remove("kc");
        }
        let mut entries = vec![(address.to_string(), entry.clone())];
        entries.extend(extra_keys.iter().map(|key| (key.to_string(), entry.clone())));
        let sender_b64 = STANDARD.encode(public(&sender));
        let ratchet = crate::crypto::internal_send::build_envelope(&sender_b64, entries);
        let envelope = serde_json::json!({"from": "bob@astermail.org", "subject": "s", "body_text": ratchet});
        let recipient = p256::SecretKey::from_slice(&[0x23u8; 32]).unwrap();
        let inbound_keys = [inbound_candidate(&recipient)];
        let mut item = inbound_item("bound-item", &envelope, &recipient);
        if let Some(created_at) = created_at {
            item.created_at = created_at.to_string();
        }
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys,
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        if case.pinned_owner.is_some() || trust != SenderTrust::Untrusted {
            let (owner_fingerprint, flagged) = case.pinned_owner.unwrap_or_default();
            let vouched = if trust == SenderTrust::Untrusted {
                Default::default()
            } else {
                confirmed_pin(&sender_b64)
            };
            let read = crate::crypto::recipient_trust::read_recipient_pin(pin_db, "account-1", "bob@astermail.org").unwrap();
            pin_db
                .recipient_pin_put(
                    &read.id,
                    &crate::crypto::recipient_trust::RecipientPin {
                        owner_fingerprint,
                        flagged,
                        owner_saved_at: BOUND_MAIL.with(|mail| mail.borrow().as_ref().map_or(0, |mail| mail.owner_saved_at)),
                        ..vouched
                    },
                )
                .unwrap();
        }
        if pins_unreadable {
            pin_db.with_conn(|conn| conn.execute_batch("DROP TABLE recipient_key_pin")).unwrap();
        }
        let previous_keys = vec![keys.own.to_armored().unwrap()];
        let current = (trust == SenderTrust::Current).then(|| sender_b64.clone());
        let history = history.or_else(|| current.as_deref().map(|key| serde_json::json!({
            "user_id": "u",
            "entries": [history_entry(key, Some("2026-06-01T00:00:00Z"), None)],
            "history_complete": true,
        })));
        let client = owner_key_server(case.published_owner, history, current).await;
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &previous_keys,
            ratchet_keys: &ratchet_keys,
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &[],
            client: &client,
            access_token: "tok",
            db: pin_db,
            account_id: "account-1",
        };
        try_decrypt_internal_mail(&item, &ctx).await
    }

    thread_local! {
        static OMIT_KEY_COMMITMENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn early_key_history(sender: &str) -> serde_json::Value {
        serde_json::json!({
            "user_id": "u",
            "entries": [history_entry(sender, Some("2026-06-01T00:00:00Z"), None)],
            "history_complete": true,
        })
    }

    fn late_key_history(sender: &str) -> serde_json::Value {
        serde_json::json!({
            "user_id": "u",
            "entries": [history_entry(sender, Some("2027-01-15T00:00:00Z"), None)],
            "history_complete": true,
        })
    }

    async fn open_dated_mail(
        committed: bool,
        required: bool,
        created_at: &str,
        history_for: &dyn Fn(&str) -> serde_json::Value,
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        OMIT_KEY_COMMITMENT.with(|omit| omit.set(!committed));
        crate::crypto::key_commitment::require_key_commitment_for_tests(required);
        let opened = open_bound_mail_trusted_as(
            &keys,
            &db,
            Some(created_at),
            Some(history_for),
            SenderTrust::Current,
            &[],
        )
        .await;
        OMIT_KEY_COMMITMENT.with(|omit| omit.set(false));
        crate::crypto::key_commitment::require_key_commitment_for_tests(false);
        opened
    }

    const BEFORE_REQUIREMENT: &str = "2027-01-14T23:59:59Z";
    const FROM_REQUIREMENT: &str = "2027-01-15T00:00:00Z";

    fn unlisted_key_history(_: &str) -> serde_json::Value {
        serde_json::json!({ "user_id": "u", "entries": [], "history_complete": true })
    }

    fn unavailable_key_history(_: &str) -> serde_json::Value {
        serde_json::Value::Null
    }

    const DATED_HISTORIES: [fn(&str) -> serde_json::Value; 4] =
        [early_key_history, late_key_history, unlisted_key_history, unavailable_key_history];

    #[tokio::test]
    async fn the_key_commitment_date_changes_nothing_while_the_switch_is_off() {
        for created_at in [BEFORE_REQUIREMENT, FROM_REQUIREMENT] {
            let opened = open_dated_mail(false, false, created_at, &early_key_history).await.unwrap();
            assert_eq!(opened.body, "hello account bound");
            assert!(!opened.sender_unverified);
        }
    }

    #[tokio::test]
    async fn the_switch_leaves_an_uncommitted_message_received_from_the_cutoff_sealed() {
        for history in DATED_HISTORIES {
            assert!(open_dated_mail(false, true, FROM_REQUIREMENT, &history).await.is_none());
        }
    }

    #[tokio::test]
    async fn the_switch_shows_an_uncommitted_message_received_before_the_cutoff_as_unverified() {
        for history in DATED_HISTORIES {
            let opened = open_dated_mail(false, true, BEFORE_REQUIREMENT, &history).await.unwrap();
            assert_eq!(opened.body, "hello account bound");
            assert!(opened.sender_unverified);
        }
    }

    #[tokio::test]
    async fn without_a_server_time_the_switch_judges_the_key_publish_date() {
        assert!(open_dated_mail(false, true, "", &late_key_history).await.is_none());
        let opened = open_dated_mail(false, true, "", &early_key_history).await.unwrap();
        assert_eq!(opened.body, "hello account bound");
        assert!(opened.sender_unverified);
    }

    #[tokio::test]
    async fn the_switch_opens_a_committed_message_received_from_the_cutoff() {
        let opened = open_dated_mail(true, true, FROM_REQUIREMENT, &early_key_history).await.unwrap();
        assert_eq!(opened.body, "hello account bound");
        assert!(!opened.sender_unverified);
    }

    enum BoundFallback {
        RecoveryLane,
        RepeatedLane,
        Escrow,
    }

    fn put_owner_pin(db: &Database, owner: &str) {
        let read = crate::crypto::recipient_trust::read_recipient_pin(db, "account-1", "bob@astermail.org").unwrap();
        db.recipient_pin_put(
            &read.id,
            &crate::crypto::recipient_trust::RecipientPin { owner_fingerprint: owner.to_string(), ..Default::default() },
        )
        .unwrap();
    }

    struct FallbackOptions<'a> {
        address: &'a str,
        created_at: &'a str,
        escrow_mark: bool,
        bound_neighbor: Option<&'a str>,
        escrow_bound: bool,
        lane_copy: Option<(&'a str, bool)>,
    }

    const FALLBACK_DEFAULTS: FallbackOptions<'static> = FallbackOptions {
        address: "me@astermail.org",
        created_at: "2026-06-14T00:00:00Z",
        escrow_mark: false,
        bound_neighbor: None,
        escrow_bound: false,
        lane_copy: None,
    };

    async fn open_through_fallback(
        keys: &AccountBoundKeys,
        pinned_owner: &str,
        fallback: BoundFallback,
        x3dh_version: Option<u8>,
        db: &Database,
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        open_through_fallback_with(keys, pinned_owner, fallback, x3dh_version, db, FALLBACK_DEFAULTS).await
    }

    async fn open_through_fallback_with(
        keys: &AccountBoundKeys,
        pinned_owner: &str,
        fallback: BoundFallback,
        x3dh_version: Option<u8>,
        db: &Database,
        options: FallbackOptions<'_>,
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use p256::elliptic_curve::sec1::ToSec1Point;

        let lane_identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let lane_public = STANDARD.encode(lane_identity.public_key().to_sec1_point(false).as_bytes());
        let conversation = crate::crypto::ratchet_recovery::conversation_id(options.address, "bob@astermail.org");
        let mut entry = match fallback {
            BoundFallback::RecoveryLane | BoundFallback::RepeatedLane => crate::crypto::ratchet_recovery::seal_lane_recipient_for_tests(
                &lane_public,
                &conversation,
                "bob-identity",
                "lane body",
            ),
            BoundFallback::Escrow => serde_json::json!({"header": {"dh_public": "BAli==", "message_number": 3}}),
        };
        if let Some(version) = x3dh_version {
            entry["x3dh_v"] = serde_json::json!(version);
            entry["ifp"] = serde_json::json!(keys.bob.fingerprint());
        }
        let mut ratchet = serde_json::json!({
            "type": "double_ratchet_v2",
            "sender_identity_key": "bob-identity",
            "recipients": {options.address: entry},
        });
        if let Some(neighbor) = options.bound_neighbor {
            ratchet["recipients"][neighbor] = serde_json::json!({
                "header": {"dh_public": "BAne==", "message_number": 1},
                "x3dh_v": crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND,
                "ifp": keys.bob.fingerprint(),
            });
        }
        let envelope = serde_json::json!({"from": "bob@astermail.org", "subject": "s", "body_text": ratchet.to_string()});
        let recipient = p256::SecretKey::from_slice(&[0x25u8; 32]).unwrap();
        let inbound_keys = [inbound_candidate(&recipient)];
        let mut item = inbound_item("fallback-item", &envelope, &recipient);
        item.created_at = options.created_at.to_string();
        put_owner_pin(db, pinned_owner);

        let key = Zeroizing::new([12u8; 32]);
        let nonce = [4u8; 12];
        let dedupe = "fallback-item:BAli==:3";
        let mut aad = b"aster.escrow.v3\0".to_vec();
        aad.extend_from_slice(dedupe.as_bytes());
        let mut escrow_header = serde_json::json!({"s": "bob@astermail.org", "c": conversation});
        if options.escrow_mark {
            escrow_header["m"] = serde_json::json!(1);
        }
        if options.escrow_bound {
            escrow_header["b"] = serde_json::json!(1);
        }
        let payload = format!("{}\nescrow body", escrow_header);
        let sealed = Aes256Gcm::new_from_slice(key.as_slice())
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: payload.as_bytes(), aad: &aad })
            .unwrap();
        let entries = match fallback {
            BoundFallback::Escrow => {
                std::collections::HashMap::from([(format!("v3:{}", dedupe), STANDARD.encode(sealed))])
            }
            BoundFallback::RecoveryLane | BoundFallback::RepeatedLane => options
                .lane_copy
                .map(|(body, unconfirmed)| {
                    let dedupe = format!("fallback-item:{}:5", STANDARD.encode([4u8; 65]));
                    let mut aad = b"aster.escrow.v3\0".to_vec();
                    aad.extend_from_slice(dedupe.as_bytes());
                    let mut header = serde_json::json!({"s": "bob@astermail.org", "c": conversation});
                    if unconfirmed {
                        header["u"] = serde_json::json!(1);
                    }
                    let payload = format!("{}\n{}", header, body);
                    let sealed = Aes256Gcm::new_from_slice(key.as_slice())
                        .unwrap()
                        .encrypt(Nonce::from_slice(&nonce), Payload { msg: payload.as_bytes(), aad: &aad })
                        .unwrap();
                    (format!("v3:{}", dedupe), STANDARD.encode(sealed))
                })
                .into_iter()
                .collect(),
        };
        let client = escrow_entries_client(entries, STANDARD.encode(nonce)).await;
        let mut recovery = crate::crypto::ratchet_recovery::RecoveryMaterial::default();
        recovery.lane_candidates = vec![crate::crypto::ratchet_recovery::LaneCandidate {
            identity_secret_d: lane_identity.to_bytes().to_vec(),
            identity_public: lane_public,
            pq_decap_key: None,
            pq_identity_public: String::new(),
            address_form: None,
        }];
        let escrow_keys = vec![key];
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &[],
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &escrow_keys,
            client: &client,
            access_token: "tok",
            db,
            account_id: "account-1",
        };
        if matches!(fallback, BoundFallback::RepeatedLane) {
            for _ in 0..2 {
                let original = try_decrypt_internal_mail(&item, &ctx).await.unwrap();
                assert_eq!(original.body, "lane body");
            }
            item.id = "another-item".to_string();
        }
        try_decrypt_internal_mail(&item, &ctx).await
    }

    #[tokio::test]
    async fn a_recovery_copy_is_unmarked_only_when_a_confirmed_copy_holds_the_same_text() {
        let keys = account_bound_keys();
        let cases = [
            (None, true),
            (Some(("lane body", false)), false),
            (Some(("lane body", true)), true),
            (Some(("other body", false)), true),
        ];
        for (lane_copy, marked) in cases {
            let (_dir, db) = temp_db();
            let options = FallbackOptions { lane_copy, ..FALLBACK_DEFAULTS };
            let opened = open_through_fallback_with(
                &keys,
                &keys.bob.fingerprint(),
                BoundFallback::RecoveryLane,
                None,
                &db,
                options,
            )
            .await
            .unwrap();
            assert_eq!(opened.body, "lane body");
            assert_eq!(opened.sender_unverified, marked, "{lane_copy:?}");
        }
    }

    #[tokio::test]
    async fn a_recovery_copy_reopens_only_under_its_original_item() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let repeated =
            open_through_fallback(&keys, &keys.bob.fingerprint(), BoundFallback::RepeatedLane, None, &db).await;
        assert!(repeated.is_none());
    }

    #[tokio::test]
    async fn a_refused_account_bound_message_with_a_recovery_copy_stays_sealed() {
        let keys = account_bound_keys();
        let bound = Some(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND);
        let (_refused_dir, refused_db) = temp_db();
        let refused =
            open_through_fallback(&keys, &keys.mallory.fingerprint(), BoundFallback::RecoveryLane, bound, &refused_db)
                .await;
        assert!(refused.is_none(), "a refused sender opened through the recovery copy");
        let (_verified_dir, verified_db) = temp_db();
        let verified =
            open_through_fallback(&keys, &keys.bob.fingerprint(), BoundFallback::RecoveryLane, bound, &verified_db)
                .await;
        assert_eq!(verified.map(|bundle| bundle.body).as_deref(), Some("lane body"));
        let (_unbound_dir, unbound_db) = temp_db();
        let unbound =
            open_through_fallback(&keys, &keys.mallory.fingerprint(), BoundFallback::RecoveryLane, None, &unbound_db)
                .await;
        assert_eq!(unbound.map(|bundle| bundle.body).as_deref(), Some("lane body"));
    }

    #[tokio::test]
    async fn a_refused_account_bound_message_with_an_escrow_entry_stays_sealed() {
        let keys = account_bound_keys();
        let bound = Some(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND);
        let (_refused_dir, refused_db) = temp_db();
        let refused =
            open_through_fallback(&keys, &keys.mallory.fingerprint(), BoundFallback::Escrow, bound, &refused_db).await;
        assert!(refused.is_none(), "a refused sender opened through the escrow entry");
        let (_verified_dir, verified_db) = temp_db();
        let verified =
            open_through_fallback(&keys, &keys.bob.fingerprint(), BoundFallback::Escrow, bound, &verified_db).await;
        assert_eq!(verified.map(|bundle| bundle.body).as_deref(), Some("escrow body"));
    }

    #[tokio::test]
    async fn an_account_bound_message_stays_sealed_when_the_sender_pin_cannot_be_read() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let opened = open_account_bound_mail_in(
            &keys,
            AccountBoundCase { published_owner: Some(keys.bob.public_key_armored().unwrap()), pinned_owner: None },
            &db,
            true,
        )
        .await;
        assert!(opened.is_none(), "an unreadable pin fell back to the published key");
    }

    const BEFORE_FLOOR: &str = "2026-06-13T23:59:00Z";
    const AFTER_FLOOR: &str = "2026-06-14T00:01:00Z";

    async fn record_bound_floor(keys: &AccountBoundKeys, db: &Database) {
        let bound = open_bound_mail_trusted_as(keys, db, None, None, SenderTrust::Current, &[]).await;
        assert_eq!(bound.map(|bundle| bundle.body).as_deref(), Some("hello account bound"));
    }

    async fn open_bound_mail_trusted_as(
        keys: &AccountBoundKeys,
        db: &Database,
        created_at: Option<&str>,
        history_for: Option<&dyn Fn(&str) -> serde_json::Value>,
        trust: SenderTrust,
        extra_keys: &[&str],
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        open_account_bound_mail_at(
            keys,
            AccountBoundCase { published_owner: Some(keys.bob.public_key_armored().unwrap()), pinned_owner: None },
            db,
            false,
            false,
            created_at,
            history_for,
            trust,
            extra_keys,
        )
        .await
    }

    fn bound_floor(db: &Database) -> Option<i64> {
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        db.earliest_account_bound_floor(&pin_id).unwrap()
    }

    async fn bootstrap_at(db: &Database, address: &str, created_at: &str) -> bool {
        bootstrap_with(db, address, created_at, "bootstrap-item", false).await.sender_unverified
    }

    async fn bootstrap_derived_at(db: &Database, address: &str, created_at: &str) -> bool {
        bootstrap_with(db, address, created_at, "bootstrap-item", true).await.sender_unverified
    }

    async fn bootstrap_with(
        db: &Database,
        address: &str,
        created_at: &str,
        item_id: &str,
        derived: bool,
    ) -> crate::crypto::ratchet_recovery::SubjectBundle {
        let bundle = try_bootstrap_with(db, address, created_at, item_id, derived).await.unwrap();
        assert_eq!(bundle.body, "hello bob");
        bundle
    }

    async fn try_bootstrap_with(
        db: &Database,
        address: &str,
        created_at: &str,
        item_id: &str,
        derived: bool,
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let prekey = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let ratchet_keys = vec![crate::crypto::ratchet::RatchetReceiverKeys {
            identity_secret_d: identity.to_bytes().to_vec(),
            signed_prekey_secret_d: prekey.to_bytes().to_vec(),
            signed_prekey_public: public(&prekey),
        }];
        let address_keys = if derived {
            crate::crypto::address_identity::tests::fixed_keyring()
        } else {
            Default::default()
        };
        let (target_identity, target_prekey) = if derived {
            let set = address_keys.receiver_key_sets(address).remove(0);
            let derived_identity = p256::SecretKey::from_slice(&set.identity_secret_d).unwrap();
            (public(&derived_identity), set.signed_prekey_public.clone())
        } else {
            (public(&identity), public(&prekey))
        };
        let sender = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let sender_b64 = STANDARD.encode(public(&sender));
        let message = crate::crypto::ratchet::encrypt_bootstrap(
            sender.to_bytes().as_slice(),
            &target_identity,
            &target_prekey,
            None,
            None,
            "hello bob",
        )
        .unwrap();
        let sealed = crate::crypto::internal_send::build_envelope(
            &sender_b64,
            vec![(address.to_string(), crate::crypto::internal_send::recipient_entry(&message))],
        );
        let envelope = serde_json::json!({"from": "bob@astermail.org", "subject": "s", "body_text": sealed});
        let inbound = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let inbound_keys = [inbound_candidate(&inbound)];
        let mut item = inbound_item(item_id, &envelope, &inbound);
        item.created_at = created_at.to_string();
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys,
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        db.recipient_pin_put(
            &crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org"),
            &confirmed_pin(&sender_b64),
        )
        .unwrap();
        let client = sender_directory(
            Some(sender_b64.clone()),
            vec![history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), None)],
            false,
        ).await;
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &ratchet_keys,
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &[],
            client: &client,
            access_token: "tok",
            db,
            account_id: "account-1",
        };
        try_decrypt_internal_mail(&item, &ctx).await
    }

    type EntryEdit = fn(&mut serde_json::Value);
    type DbStep = fn(&Database);

    async fn open_opening_items(
        db: &Database,
        with_alias: bool,
        items: &[(&str, EntryEdit)],
    ) -> Vec<Option<crate::crypto::ratchet_recovery::SubjectBundle>> {
        open_opening_items_with(db, with_alias, None, &[], items).await
    }

    async fn open_opening_items_with(
        db: &Database,
        with_alias: bool,
        shared_owner: Option<&str>,
        steps: &[(usize, DbStep)],
        items: &[(&str, EntryEdit)],
    ) -> Vec<Option<crate::crypto::ratchet_recovery::SubjectBundle>> {
        open_opening_items_at(db, with_alias, shared_owner, steps, items, "2026-06-14T00:00:00Z").await
    }

    async fn open_opening_items_at(
        db: &Database,
        with_alias: bool,
        shared_owner: Option<&str>,
        steps: &[(usize, DbStep)],
        items: &[(&str, EntryEdit)],
        created_at: &str,
    ) -> Vec<Option<crate::crypto::ratchet_recovery::SubjectBundle>> {
        open_opening_items_vault(db, with_alias, shared_owner, steps, items, created_at, |_| {}).await
    }

    async fn open_opening_items_vault(
        db: &Database,
        with_alias: bool,
        shared_owner: Option<&str>,
        steps: &[(usize, DbStep)],
        items: &[(&str, EntryEdit)],
        created_at: &str,
        vault: fn(&mut serde_json::Value),
    ) -> Vec<Option<crate::crypto::ratchet_recovery::SubjectBundle>> {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let prekey = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let ratchet_keys = vec![crate::crypto::ratchet::RatchetReceiverKeys {
            identity_secret_d: identity.to_bytes().to_vec(),
            signed_prekey_secret_d: prekey.to_bytes().to_vec(),
            signed_prekey_public: public(&prekey),
        }];
        let address_keys = crate::crypto::address_identity::tests::fixed_keyring();
        let sender = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let sender_b64 = STANDARD.encode(public(&sender));
        let seal = |target_identity: &[u8], target_prekey: &[u8]| {
            let message = crate::crypto::ratchet::encrypt_bootstrap(
                sender.to_bytes().as_slice(),
                target_identity,
                target_prekey,
                None,
                None,
                "hello bob",
            )
            .unwrap();
            crate::crypto::internal_send::recipient_entry(&message)
        };
        let mut entries = vec![("me@astermail.org".to_string(), seal(&public(&identity), &public(&prekey)))];
        if with_alias {
            let set = address_keys.receiver_key_sets("alias@astermail.org").remove(0);
            let alias_identity = p256::SecretKey::from_slice(&set.identity_secret_d).unwrap();
            entries.push(("alias@astermail.org".to_string(), seal(&public(&alias_identity), &set.signed_prekey_public)));
        }
        let sealed: serde_json::Value =
            serde_json::from_str(&crate::crypto::internal_send::build_envelope(&sender_b64, entries)).unwrap();
        let inbound = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let inbound_keys = [inbound_candidate(&inbound)];
        let mut shared = shared_owner.map(|owner| {
            crate::crypto::opening_records::record_value(
                "bob@astermail.org",
                &sealed,
                &sealed["recipients"]["me@astermail.org"],
                owner,
            )
        });
        let mut edited = shared.clone().unwrap_or_else(|| serde_json::json!({}));
        vault(&mut edited);
        if edited.as_object().is_some_and(|map| !map.is_empty()) {
            shared = Some(edited);
        }
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys,
            prekey_seal: Default::default(),
            opening_records: crate::crypto::opening_records::OpeningRecords::from_value(shared.as_ref()),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        db.recipient_pin_put(
            &crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org"),
            &confirmed_pin(&sender_b64),
        )
        .unwrap();
        let client = sender_directory(
            Some(sender_b64.clone()),
            vec![history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), None)],
            false,
        ).await;
        let ctx = InternalDecryptContext {
            our_email: "me@astermail.org",
            aliases: if with_alias { &["alias@astermail.org"] } else { &[] },
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &ratchet_keys,
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &[],
            client: &client,
            access_token: "tok",
            db,
            account_id: "account-1",
        };
        let mut results = Vec::new();
        for (index, (id, edit)) in items.iter().enumerate() {
            for (_, step) in steps.iter().filter(|(at, _)| *at == index) {
                step(db);
            }
            let mut body = sealed.clone();
            edit(&mut body["recipients"]["me@astermail.org"]);
            let envelope =
                serde_json::json!({"from": "bob@astermail.org", "subject": "s", "body_text": body.to_string()});
            let mut item = inbound_item(id, &envelope, &inbound);
            item.created_at = created_at.to_string();
            results.push(try_decrypt_internal_mail(&item, &ctx).await);
        }
        results
    }

    fn unchanged(_: &mut serde_json::Value) {}

    async fn respelled_opening_is_refused(edit: EntryEdit) {
        let (_dir, db) = temp_db();
        let results = open_opening_items(&db, false, &[("first-item", unchanged), ("second-item", edit)]).await;
        assert_eq!(results[0].as_ref().map(|bundle| bundle.body.as_str()), Some("hello bob"));
        assert!(results[1].is_none(), "a respelled copy of a used opening was opened");
    }

    #[tokio::test]
    async fn an_opening_with_padded_key_text_is_still_the_same_opening() {
        respelled_opening_is_refused(|entry| {
            let key = entry["ephemeral_key"].as_str().unwrap().to_string();
            entry["ephemeral_key"] = serde_json::json!(format!(" {}\n", key));
        })
        .await;
    }

    #[tokio::test]
    async fn an_opening_with_a_compressed_ephemeral_key_is_still_the_same_opening() {
        respelled_opening_is_refused(|entry| {
            use p256::elliptic_curve::sec1::ToSec1Point;

            let raw = STANDARD.decode(entry["ephemeral_key"].as_str().unwrap()).unwrap();
            let point = p256::PublicKey::from_sec1_bytes(&raw).unwrap().to_sec1_point(true);
            entry["ephemeral_key"] = serde_json::json!(STANDARD.encode(point.as_bytes()));
        })
        .await;
    }

    fn mirror_ephemeral_key(entry: &mut serde_json::Value) {
        let point = STANDARD.decode(entry["ephemeral_key"].as_str().unwrap()).unwrap();
        let mirrored = crate::crypto::ratchet::mirrored_point(&point).unwrap();
        assert_eq!(mirrored[1..33], point[1..33]);
        assert_ne!(mirrored[33..], point[33..]);
        entry["ephemeral_key"] = serde_json::json!(STANDARD.encode(mirrored));
    }

    #[tokio::test]
    async fn an_opening_with_a_mirrored_ephemeral_key_is_still_the_same_opening() {
        respelled_opening_is_refused(mirror_ephemeral_key).await;
    }

    #[tokio::test]
    async fn a_mirrored_opening_leaves_the_first_item_readable() {
        let (_dir, db) = temp_db();
        let results = open_opening_items(
            &db,
            false,
            &[("first-item", unchanged), ("second-item", mirror_ephemeral_key), ("first-item", unchanged)],
        )
        .await;
        assert!(results[1].is_none());
        let again = results[2].as_ref().unwrap();
        assert_eq!(again.body, "hello bob");
        assert!(!again.sender_unverified);
    }

    #[tokio::test]
    async fn a_mirrored_opening_recorded_by_another_client_is_shown_unverified() {
        let (_dir, db) = temp_db();
        let items: [(&str, EntryEdit); 1] = [("second-item", mirror_ephemeral_key)];
        let results = open_opening_items_with(&db, false, Some("first-item"), &[], &items).await;
        let bundle = results[0].as_ref().unwrap();
        assert_eq!(bundle.body, "hello bob");
        assert!(bundle.sender_unverified);
    }

    #[tokio::test]
    async fn an_opening_with_a_wrapped_message_number_is_still_the_same_opening() {
        respelled_opening_is_refused(|entry| {
            let number = entry["header"]["message_number"].as_u64().unwrap();
            entry["header"]["message_number"] = serde_json::json!(number + (1u64 << 32));
        })
        .await;
    }

    #[tokio::test]
    async fn an_opening_with_unused_extra_fields_is_still_the_same_opening() {
        respelled_opening_is_refused(|entry| {
            entry["pq_ciphertext"] = serde_json::json!("!");
        })
        .await;
    }

    #[tokio::test]
    async fn one_message_to_two_own_addresses_opens_once_per_address() {
        let (_dir, db) = temp_db();
        let results = open_opening_items(
            &db,
            true,
            &[("copy-one", unchanged), ("copy-two", unchanged), ("copy-three", unchanged), ("copy-one", unchanged)],
        )
        .await;
        assert_eq!(results[0].as_ref().map(|bundle| bundle.body.as_str()), Some("hello bob"));
        assert_eq!(results[1].as_ref().map(|bundle| bundle.body.as_str()), Some("hello bob"));
        assert!(results[2].is_none(), "a third item opened a message sent to two addresses");
        assert_eq!(results[3].as_ref().map(|bundle| bundle.body.as_str()), Some("hello bob"));
    }

    fn shown(result: &Option<crate::crypto::ratchet_recovery::SubjectBundle>) -> Option<bool> {
        result.as_ref().map(|bundle| {
            assert_eq!(bundle.body, "hello bob");
            bundle.sender_unverified
        })
    }

    fn sign_out(db: &Database) {
        db.clear_all_user_data().unwrap();
    }

    fn remove_account(db: &Database) {
        db.forget_openings().unwrap();
    }

    fn settle(db: &Database) {
        db.settle_openings("account-1").unwrap();
    }

    fn unversioned_number(number: u64) -> impl Fn(&mut serde_json::Value) {
        move |entry: &mut serde_json::Value| {
            let header = entry["header"].as_object_mut().unwrap();
            header.remove("v");
            header.insert("message_number".to_string(), serde_json::json!(number));
        }
    }

    #[test]
    fn an_unversioned_opening_keeps_one_record_whatever_its_number() {
        let (sealed, mut first) = crate::crypto::opening_records::tests::entry();
        let mut second = first.clone();
        unversioned_number(0)(&mut first);
        unversioned_number(7)(&mut second);
        let key = opening_record_key(&sealed, &first);
        assert!(key.is_some());
        assert_eq!(key, opening_record_key(&sealed, &second));
    }

    #[tokio::test]
    async fn after_a_reset_a_later_server_time_does_not_vouch_for_an_opening() {
        let (_dir, db) = temp_db();
        let results = open_opening_items_at(
            &db,
            false,
            None,
            &[(0, remove_account)],
            &[("first-item", unchanged), ("first-item", unchanged)],
            "2099-01-01T00:00:00Z",
        )
        .await;
        assert_eq!(shown(&results[0]), Some(true));
        assert_eq!(shown(&results[1]), Some(true));
    }

    #[tokio::test]
    async fn a_fresh_cache_shows_openings_unverified_until_settled() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let results = open_opening_items_with(
            &db,
            false,
            None,
            &[(1, settle)],
            &[("first-item", unchanged), ("first-item", unchanged), ("second-item", unchanged)],
        )
        .await;
        assert_eq!(shown(&results[0]), Some(true));
        assert_eq!(shown(&results[1]), Some(true));
        assert_eq!(shown(&results[2]), None);
    }

    fn evicted_floor(vault: &mut serde_json::Value) {
        vault["*"] = serde_json::json!({ "f": 5, "e": [] });
    }

    #[tokio::test]
    async fn an_opening_under_an_evicted_floor_is_never_trusted() {
        let (_dir, db) = temp_db();
        let results = open_opening_items_vault(
            &db,
            false,
            None,
            &[(0, settle)],
            &[("first-item", unchanged), ("first-item", unchanged), ("second-item", unchanged)],
            "2026-06-14T00:00:00Z",
            evicted_floor,
        )
        .await;
        assert_eq!(shown(&results[0]), Some(true));
        assert_eq!(shown(&results[1]), Some(true));
        assert_eq!(shown(&results[2]), None);
    }

    #[test]
    fn an_unknown_shared_record_is_never_trusted() {
        use crate::crypto::opening_records::RecordedOwner;

        let mine = crate::db::OpeningOwner { aster_id: "item-1".to_string(), unrecorded: false };
        let theirs = crate::db::OpeningOwner { aster_id: "item-2".to_string(), unrecorded: false };
        assert_eq!(judge_opening(Some(&mine), RecordedOwner::Unknown, "item-1", false), OpeningStanding::DisplayOnly);
        assert_eq!(judge_opening(None, RecordedOwner::Unknown, "item-1", false), OpeningStanding::DisplayOnly);
        assert_eq!(judge_opening(Some(&theirs), RecordedOwner::Unknown, "item-1", false), OpeningStanding::Reused);
    }

    #[tokio::test]
    async fn an_opening_stays_used_after_sign_out() {
        let (_dir, db) = temp_db();
        let results = open_opening_items_with(
            &db,
            false,
            None,
            &[(1, sign_out)],
            &[("first-item", unchanged), ("second-item", unchanged), ("first-item", unchanged)],
        )
        .await;
        assert_eq!(shown(&results[0]), Some(false));
        assert_eq!(shown(&results[1]), None, "an opening used before sign-out opened under another item");
        assert!(shown(&results[2]).is_some());
    }

    #[tokio::test]
    async fn after_a_reset_an_unrecorded_opening_is_shown_unverified_only() {
        let (_dir, db) = temp_db();
        let results = open_opening_items_with(
            &db,
            false,
            None,
            &[(0, remove_account)],
            &[("first-item", unchanged), ("first-item", unchanged), ("second-item", unchanged)],
        )
        .await;
        assert_eq!(shown(&results[0]), Some(true));
        assert_eq!(shown(&results[1]), Some(true));
        assert_eq!(shown(&results[2]), None);
        let held: i64 = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT (SELECT COUNT(*) FROM account_unbound_opening) + (SELECT COUNT(*) FROM account_bound_floor)",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(held, 0);
    }

    #[tokio::test]
    async fn after_a_reset_the_shared_record_vouches_for_its_owner() {
        let (_dir, db) = temp_db();
        let results = open_opening_items_with(
            &db,
            false,
            Some("first-item"),
            &[(0, remove_account)],
            &[("second-item", unchanged), ("first-item", unchanged)],
        )
        .await;
        assert_eq!(shown(&results[0]), Some(true));
        assert_eq!(shown(&results[1]), Some(true));
        let (_dir, db) = temp_db();
        let results = open_opening_items_with(
            &db,
            false,
            Some("first-item"),
            &[(0, remove_account)],
            &[("first-item", unchanged), ("second-item", unchanged)],
        )
        .await;
        assert_eq!(shown(&results[0]), Some(false));
        assert_eq!(shown(&results[1]), None);
    }

    #[tokio::test]
    async fn when_the_shared_record_names_another_owner_both_show_unverified() {
        let (_dir, db) = temp_db();
        let results = open_opening_items_with(
            &db,
            false,
            Some("second-item"),
            &[],
            &[("first-item", unchanged), ("second-item", unchanged), ("third-item", unchanged)],
        )
        .await;
        assert_eq!(shown(&results[0]), Some(true));
        assert_eq!(shown(&results[1]), Some(true));
        assert_eq!(shown(&results[2]), None);
    }

    #[tokio::test]
    async fn an_opening_that_cannot_be_recorded_still_shows_as_unverified() {
        let (_dir, db) = temp_db();
        db.with_conn(|conn| conn.execute("DROP TABLE opened_bootstrap", [])).unwrap();
        let results = open_opening_items(&db, false, &[("first-item", unchanged)]).await;
        let bundle = results[0].as_ref().expect("the mail was lost");
        assert_eq!(bundle.body, "hello bob");
        assert!(bundle.sender_unverified);
    }

    #[tokio::test]
    async fn an_opening_message_opens_under_one_item_only() {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let (_dir, db) = temp_db();
        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let prekey = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let ratchet_keys = vec![crate::crypto::ratchet::RatchetReceiverKeys {
            identity_secret_d: identity.to_bytes().to_vec(),
            signed_prekey_secret_d: prekey.to_bytes().to_vec(),
            signed_prekey_public: public(&prekey),
        }];
        let sender = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let sender_b64 = STANDARD.encode(public(&sender));
        let message = crate::crypto::ratchet::encrypt_bootstrap(
            sender.to_bytes().as_slice(),
            &public(&identity),
            &public(&prekey),
            None,
            None,
            "hello bob",
        )
        .unwrap();
        let sealed = crate::crypto::internal_send::build_envelope(
            &sender_b64,
            vec![("me@astermail.org".to_string(), crate::crypto::internal_send::recipient_entry(&message))],
        );
        let envelope = serde_json::json!({"from": "bob@astermail.org", "subject": "s", "body_text": sealed});
        let inbound = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let inbound_keys = [inbound_candidate(&inbound)];
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        db.recipient_pin_put(
            &crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org"),
            &confirmed_pin(&sender_b64),
        )
        .unwrap();
        let client = sender_directory(
            Some(sender_b64.clone()),
            vec![history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), None)],
            false,
        ).await;
        let ctx = InternalDecryptContext {
            our_email: "me@astermail.org",
            aliases: &[],
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &ratchet_keys,
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &[],
            client: &client,
            access_token: "tok",
            db: &db,
            account_id: "account-1",
        };
        let mut original = inbound_item("first-item", &envelope, &inbound);
        original.created_at = "2026-06-14T00:00:00Z".to_string();
        let opened = try_decrypt_internal_mail(&original, &ctx).await.unwrap();
        assert_eq!(opened.body, "hello bob");
        assert!(!opened.sender_unverified);
        let again = try_decrypt_internal_mail(&original, &ctx).await.unwrap();
        assert_eq!(again.body, "hello bob");
        let mut copy = inbound_item("second-item", &envelope, &inbound);
        copy.created_at = "2026-07-01T00:00:00Z".to_string();
        assert!(try_decrypt_internal_mail(&copy, &ctx).await.is_none(), "a second item reusing one opening was opened");
        assert_eq!(try_decrypt_internal_mail(&original, &ctx).await.map(|bundle| bundle.body).as_deref(), Some("hello bob"));
    }

    #[tokio::test]
    async fn an_account_bound_opening_records_its_floor_at_the_server_time() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        assert_eq!(bound_floor(&db), None);
        record_bound_floor(&keys, &db).await;
        let expected = chrono::DateTime::parse_from_rfc3339("2026-06-14T00:00:00Z").unwrap().timestamp_micros();
        assert_eq!(bound_floor(&db), Some(expected));
        let mut undated = item_with_envelope("x", &serde_json::json!({}));
        undated.created_at = "not a date".to_string();
        assert_eq!(item_received_at_us(&undated), None);
    }

    #[test]
    fn a_server_time_keeps_its_microseconds() {
        let mut item = item_with_envelope("x", &serde_json::json!({}));
        item.created_at = "2026-06-14T00:00:00.123456+00:00".to_string();
        let first = item_received_at_us(&item).unwrap();
        item.created_at = "2026-06-14T00:00:00.123457+00:00".to_string();
        let second = item_received_at_us(&item).unwrap();
        assert_eq!(second - first, 1);
        assert_eq!(first % 1_000_000, 123_456);
    }

    fn replaced_sender_history(sender: &str) -> serde_json::Value {
        serde_json::json!({
            "user_id": "u",
            "entries": [
                history_entry("bmV3LWtleQ==", Some("2026-06-10T00:00:00Z"), Some("2026-06-20T00:00:00Z")),
                history_entry(sender, Some("2026-06-01T00:00:00Z"), Some("2026-06-09T00:00:00Z")),
            ],
            "history_complete": true,
        })
    }

    async fn open_from_replaced_key(db: &Database, created_at: &str) -> crate::crypto::ratchet_recovery::SubjectBundle {
        let keys = account_bound_keys();
        open_account_bound_mail_at(
            &keys,
            AccountBoundCase { published_owner: Some(keys.bob.public_key_armored().unwrap()), pinned_owner: None },
            db,
            false,
            false,
            Some(created_at),
            Some(&replaced_sender_history),
            SenderTrust::Pinned,
            &[],
        )
        .await
        .unwrap()
    }

    fn unlisted_sender_history(_sender: &str) -> serde_json::Value {
        serde_json::json!({
            "user_id": "u",
            "entries": [history_entry("bmV3LWtleQ==", Some("2026-06-01T00:00:00Z"), Some("2026-06-20T00:00:00Z"))],
            "history_complete": true,
        })
    }

    fn later_sender_history(sender: &str) -> serde_json::Value {
        serde_json::json!({
            "user_id": "u",
            "entries": [history_entry(sender, Some("2026-06-10T00:00:00Z"), Some("2026-06-20T00:00:00Z"))],
            "history_complete": true,
        })
    }

    #[tokio::test]
    async fn an_account_bound_opening_sets_the_floor_only_when_the_sender_key_is_confirmed_and_pinned() {
        let keys = account_bound_keys();
        let expected = chrono::DateTime::parse_from_rfc3339("2026-06-14T00:00:00Z").unwrap().timestamp_micros();
        let (_trusted_dir, trusted_db) = temp_db();
        let trusted = open_bound_mail_trusted_as(&keys, &trusted_db, None, None, SenderTrust::Current, &[]).await.unwrap();
        assert!(!trusted.sender_unverified);
        assert_eq!(bound_floor(&trusted_db), Some(expected));

        let (_unpinned_dir, unpinned_db) = temp_db();
        let unpinned = open_bound_mail_trusted_as(&keys, &unpinned_db, None, None, SenderTrust::Untrusted, &[]).await.unwrap();
        assert_eq!(unpinned.body, "hello account bound");
        assert!(unpinned.sender_unverified);
        assert_eq!(bound_floor(&unpinned_db), None, "an unpinned sender key set the floor");
    }

    #[tokio::test]
    async fn an_account_bound_opening_with_an_unlisted_sender_key_never_sets_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let bundle = open_bound_mail_trusted_as(&keys, &db, None, Some(&unlisted_sender_history), SenderTrust::Pinned, &[])
            .await
            .unwrap();
        assert_eq!(bundle.body, "hello account bound");
        assert!(bundle.sender_unverified, "an unlisted sender key was shown as verified");
        assert_eq!(bound_floor(&db), None, "an unlisted sender key set the floor");
    }

    #[tokio::test]
    async fn an_account_bound_opening_from_before_the_sender_key_was_published_never_sets_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let early = open_bound_mail_trusted_as(
            &keys,
            &db,
            Some("2026-06-09T23:49:59.999999Z"),
            Some(&later_sender_history),
            SenderTrust::Pinned,
            &[],
        )
        .await
        .unwrap();
        assert!(early.sender_unverified, "a message received before the sender key existed was shown as verified");
        assert_eq!(bound_floor(&db), None);
        let opening = open_bound_mail_trusted_as(
            &keys,
            &db,
            Some("2026-06-09T23:50:00Z"),
            Some(&later_sender_history),
            SenderTrust::Pinned,
            &[],
        )
        .await
        .unwrap();
        assert!(!opening.sender_unverified);
        let expected = chrono::DateTime::parse_from_rfc3339("2026-06-09T23:50:00Z").unwrap().timestamp_micros();
        assert_eq!(bound_floor(&db), Some(expected));
    }

    #[tokio::test]
    async fn an_envelope_naming_one_recipient_in_two_cases_is_refused() {
        let keys = account_bound_keys();
        let (_control_dir, control_db) = temp_db();
        let control = open_bound_mail_trusted_as(&keys, &control_db, None, None, SenderTrust::Current, &["alias@astermail.org"]).await;
        assert_eq!(control.map(|bundle| bundle.body).as_deref(), Some("hello account bound"));
        for extra in [
            &["ME@astermail.org"][..],
            &[" me@astermail.org"][..],
            &["alias@astermail.org", "Alias@AsterMail.org"][..],
            &["someone@example.org", "SOMEONE@example.org"][..],
        ] {
            let (_dir, db) = temp_db();
            let opened = open_bound_mail_trusted_as(&keys, &db, None, None, SenderTrust::Current, extra).await;
            assert!(opened.is_none(), "an envelope with case-duplicate recipients {:?} was opened", extra);
            assert_eq!(bound_floor(&db), None);
        }
    }

    #[tokio::test]
    async fn a_floor_recorded_under_a_former_primary_address_still_marks_later_unbound_openings() {
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        let floor = chrono::DateTime::parse_from_rfc3339("2026-06-14T00:00:00Z").unwrap().timestamp_micros();
        let (_dir, db) = temp_db();
        db.record_account_bound_floor(&pin_id, "old@astermail.org", floor).unwrap();
        assert_eq!(bound_floor(&db), Some(floor));
        assert!(
            bootstrap_at(&db, "me@astermail.org", AFTER_FLOOR).await,
            "a primary address change cleared the account-bound floor"
        );
        assert!(!bootstrap_at(&db, "me@astermail.org", BEFORE_FLOOR).await);
        db.record_account_bound_floor(&pin_id, "me@astermail.org", floor + 3_600_000_000).unwrap();
        assert!(bootstrap_at(&db, "me@astermail.org", "2026-06-14T00:30:00Z").await, "the earliest floor of any address was not used");
    }

    #[tokio::test]
    async fn an_unbound_opening_queued_under_a_former_primary_address_is_marked_when_the_floor_is_recorded() {
        let keys = account_bound_keys();
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        let (_dir, db) = temp_db();
        db.upsert_cached_message("old-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let after = chrono::DateTime::parse_from_rfc3339(AFTER_FLOOR).unwrap().timestamp_micros();
        db.note_account_unbound_opening(&pin_id, "old@astermail.org", "old-item", after, 256).unwrap();
        record_bound_floor(&keys, &db).await;
        assert!(cached_unverified(&db, "old-item"), "an opening queued under a former primary address was left verified");
        assert!(db.account_unbound_openings_after_any_address(&pin_id, 0).unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_account_bound_opening_from_a_replaced_key_opens_but_never_sets_the_floor() {
        let (_dir, db) = temp_db();
        let bundle = open_from_replaced_key(&db, "2026-06-14T00:00:00Z").await;
        assert_eq!(bundle.body, "hello account bound");
        assert!(bundle.sender_unverified, "a replaced sender key was shown as verified");
        assert_eq!(bound_floor(&db), None, "a replaced sender key set the floor");
    }

    fn undated_sender_history(sender: &str) -> serde_json::Value {
        serde_json::json!({
            "user_id": "u",
            "entries": [
                history_entry("bmV3LWtleQ==", Some("2026-06-10T00:00:00Z"), Some("2026-06-20T00:00:00Z")),
                history_entry(sender, None, None),
            ],
            "history_complete": true,
        })
    }

    #[tokio::test]
    async fn an_account_bound_opening_from_an_undated_former_key_opens_but_never_sets_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let bundle = open_bound_mail_trusted_as(&keys, &db, None, Some(&undated_sender_history), SenderTrust::Pinned, &[])
            .await
            .unwrap();
        assert_eq!(bundle.body, "hello account bound");
        assert!(bundle.sender_unverified, "an undated former sender key was shown as verified");
        assert_eq!(bound_floor(&db), None, "an undated former sender key set the floor");
    }

    #[tokio::test]
    async fn an_account_bound_opening_from_a_replaced_key_never_lowers_the_floor() {
        let (_dir, db) = temp_db();
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        let later = chrono::DateTime::parse_from_rfc3339("2026-06-15T00:00:00Z").unwrap().timestamp_micros();
        db.record_account_bound_floor(&pin_id, "me@astermail.org", later).unwrap();
        open_from_replaced_key(&db, "2026-06-14T00:00:00Z").await;
        assert_eq!(bound_floor(&db), Some(later));
    }

    #[tokio::test]
    async fn an_account_bound_opening_from_a_history_key_before_it_was_replaced_sets_the_floor() {
        let (_dir, db) = temp_db();
        open_from_replaced_key(&db, "2026-06-08T00:00:00Z").await;
        let expected = chrono::DateTime::parse_from_rfc3339("2026-06-08T00:00:00Z").unwrap().timestamp_micros();
        assert_eq!(bound_floor(&db), Some(expected));
    }

    #[tokio::test]
    async fn an_unbound_message_after_the_account_bound_floor_is_marked_unverified() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let (_fresh_dir, fresh_db) = temp_db();
        assert!(!bootstrap_at(&fresh_db, "me@astermail.org", AFTER_FLOOR).await);
        record_bound_floor(&keys, &db).await;
        assert!(
            bootstrap_at(&db, "me@astermail.org", AFTER_FLOOR).await,
            "an unbound opening after the account-bound floor was shown as verified"
        );
    }

    #[tokio::test]
    async fn an_older_message_read_after_the_floor_is_not_marked() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        record_bound_floor(&keys, &db).await;
        assert!(!bootstrap_at(&db, "me@astermail.org", BEFORE_FLOOR).await);
        assert!(!bootstrap_at(&db, "me@astermail.org", "2026-06-14T00:00:00Z").await);
        assert!(!bootstrap_at(&db, "me@astermail.org", "2026-06-14T00:00:00.000000+00:00").await);
    }

    #[tokio::test]
    async fn an_unbound_message_one_microsecond_after_the_floor_is_marked() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        record_bound_floor(&keys, &db).await;
        assert!(
            bootstrap_at(&db, "me@astermail.org", "2026-06-14T00:00:00.000001Z").await,
            "an unbound opening in the same second but after the floor was shown as verified"
        );
    }

    #[tokio::test]
    async fn an_unbound_message_without_a_server_time_is_unverified_even_without_a_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let (_fresh_dir, fresh_db) = temp_db();
        assert!(bootstrap_at(&fresh_db, "me@astermail.org", "not a date").await);
        record_bound_floor(&keys, &db).await;
        assert!(
            bootstrap_at(&db, "me@astermail.org", "not a date").await,
            "an unbound opening without a server time was shown as verified"
        );
    }

    #[tokio::test]
    async fn an_untimed_unbound_opening_stays_unverified_when_the_floor_is_recorded() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        db.upsert_cached_message("untimed-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let bundle = bootstrap_with(&db, "me@astermail.org", "not a date", "untimed-item", false).await;
        assert!(bundle.sender_unverified);
        assert!(store_unsealed_message(&db, "untimed-item", &bundle));
        record_bound_floor(&keys, &db).await;
        assert!(cached_unverified(&db, "untimed-item"), "a cached untimed unbound opening was left verified");
    }

    #[tokio::test]
    async fn an_unbound_message_is_unverified_when_no_primary_address_is_known() {
        let (_dir, db) = temp_db();
        let client = sender_directory(None, vec![], false).await;
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };
        let ctx = |our_email: &'static str| InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email,
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &[],
            inbound_keys: &[],
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &[],
            client: &client,
            access_token: "tok",
            db: &db,
            account_id: "account-1",
        };
        assert!(opened_after_account_bound_floor(&ctx(""), "bob@astermail.org", Some(1)));
        assert!(!opened_after_account_bound_floor(&ctx("me@astermail.org"), "bob@astermail.org", Some(1)));
    }

    #[tokio::test]
    async fn an_address_scoped_recipient_is_never_marked_from_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        record_bound_floor(&keys, &db).await;
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        db.record_account_bound_floor(&pin_id, "alias@astermail.org", 0).unwrap();
        let (_fresh_dir, fresh_db) = temp_db();
        assert!(!bootstrap_derived_at(&fresh_db, "alias@astermail.org", AFTER_FLOOR).await);
        assert!(!bootstrap_derived_at(&db, "alias@astermail.org", AFTER_FLOOR).await);
    }

    #[tokio::test]
    async fn a_derived_key_opening_for_the_primary_address_is_marked_after_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let (_fresh_dir, fresh_db) = temp_db();
        assert!(!bootstrap_derived_at(&fresh_db, "me@astermail.org", AFTER_FLOOR).await);
        record_bound_floor(&keys, &db).await;
        assert!(
            bootstrap_derived_at(&db, "me@astermail.org", AFTER_FLOOR).await,
            "an unbound opening with the primary address keys escaped the floor"
        );
        assert!(!bootstrap_derived_at(&db, "me@astermail.org", BEFORE_FLOOR).await);
    }

    #[tokio::test]
    async fn an_account_bound_opening_with_the_primary_address_keys_records_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        assert_eq!(bound_floor(&db), None);
        let bound = open_account_bound_mail_at(
            &keys,
            AccountBoundCase { published_owner: Some(keys.bob.public_key_armored().unwrap()), pinned_owner: None },
            &db,
            false,
            true,
            None,
            None,
            SenderTrust::Current,
            &[],
        )
        .await;
        assert_eq!(bound.map(|bundle| bundle.body).as_deref(), Some("hello account bound"));
        let expected = chrono::DateTime::parse_from_rfc3339("2026-06-14T00:00:00Z").unwrap().timestamp_micros();
        assert_eq!(bound_floor(&db), Some(expected));
        assert!(bootstrap_derived_at(&db, "me@astermail.org", AFTER_FLOOR).await);
    }

    #[tokio::test]
    async fn an_account_key_opening_under_another_entry_is_marked_after_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let (_fresh_dir, fresh_db) = temp_db();
        assert!(!bootstrap_at(&fresh_db, "alias@astermail.org", AFTER_FLOOR).await);
        record_bound_floor(&keys, &db).await;
        assert!(
            bootstrap_at(&db, "alias@astermail.org", AFTER_FLOOR).await,
            "an unbound opening with the account keys escaped the floor under an alias entry"
        );
        assert!(try_bootstrap_with(&db, "someone@example.org", AFTER_FLOOR, "other", false)
            .await
            .is_none(), "an unrelated recipient must stay sealed");
    }

    fn cached_unverified(db: &Database, aster_id: &str) -> bool {
        cached_meta_map(db, aster_id)
            .and_then(|meta| meta.get("sender_unverified").and_then(serde_json::Value::as_bool))
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn an_unbound_opening_cached_before_the_floor_is_marked_when_the_floor_is_recorded() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        for (id, created_at) in [("newer-item", AFTER_FLOOR), ("older-item", BEFORE_FLOOR)] {
            db.upsert_cached_message(id, "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
                .unwrap();
            let bundle = bootstrap_with(&db, "me@astermail.org", created_at, id, false).await;
            assert!(!bundle.sender_unverified);
            assert!(store_unsealed_message(&db, id, &bundle));
            assert!(!cached_unverified(&db, id));
        }
        record_bound_floor(&keys, &db).await;
        assert!(cached_unverified(&db, "newer-item"), "a cached unbound opening after the floor was left verified");
        assert!(!cached_unverified(&db, "older-item"));
    }

    fn queued_unbound_openings(db: &Database) -> Vec<String> {
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        db.account_unbound_openings_after(&pin_id, "me@astermail.org", 0).unwrap()
    }

    fn set_cached_size(db: &Database, aster_id: &str, size: &str) {
        db.with_conn(|conn| {
            conn.execute("UPDATE message_cache SET size = ?1 WHERE aster_id = ?2", rusqlite::params![size, aster_id])
        })
        .unwrap();
    }

    #[test]
    fn a_long_queue_of_unbound_openings_keeps_the_newest_and_untimed_ones_for_the_floor() {
        let (_dir, db) = temp_db();
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        let note = |id: &str, at: i64| {
            db.note_account_unbound_opening(&pin_id, "me@astermail.org", id, at, ACCOUNT_UNBOUND_OPENINGS_KEPT)
                .unwrap()
        };
        note("untimed", i64::MAX);
        for index in (1..=300).rev() {
            note(&format!("item-{index}"), 1_000 + index);
        }
        let kept = queued_unbound_openings(&db);
        assert_eq!(kept.len(), 256);
        for id in ["untimed", "item-300", "item-46"] {
            assert!(kept.contains(&id.to_string()), "{id} was dropped");
        }
        assert!(!kept.contains(&"item-45".to_string()));
    }

    #[tokio::test]
    async fn an_unbound_opening_that_cannot_be_marked_stays_queued_for_the_next_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        db.upsert_cached_message("newer-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let bundle = bootstrap_with(&db, "me@astermail.org", AFTER_FLOOR, "newer-item", false).await;
        assert!(store_unsealed_message(&db, "newer-item", &bundle));
        assert_eq!(queued_unbound_openings(&db), vec!["newer-item".to_string()]);
        set_cached_size(&db, "newer-item", "corrupt");
        record_bound_floor(&keys, &db).await;
        assert_eq!(
            queued_unbound_openings(&db),
            vec!["newer-item".to_string()],
            "an unbound opening was dropped before it was marked"
        );
        set_cached_size(&db, "newer-item", "1");
        record_bound_floor(&keys, &db).await;
        assert!(cached_unverified(&db, "newer-item"), "a queued unbound opening was never marked");
        assert!(queued_unbound_openings(&db).is_empty());
    }

    #[tokio::test]
    async fn an_unbound_opening_not_in_the_cache_stays_queued_for_the_next_sweep() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        db.upsert_cached_message("gone-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let bundle = bootstrap_with(&db, "me@astermail.org", AFTER_FLOOR, "gone-item", false).await;
        assert!(store_unsealed_message(&db, "gone-item", &bundle));
        db.with_conn(|conn| conn.execute("DELETE FROM message_cache WHERE aster_id = 'gone-item'", [])).unwrap();
        record_bound_floor(&keys, &db).await;
        assert_eq!(queued_unbound_openings(&db), vec!["gone-item".to_string()]);
    }

    #[tokio::test]
    async fn an_unbound_opening_stored_after_the_floor_landed_is_marked_by_the_next_sweep() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let bundle = bootstrap_with(&db, "me@astermail.org", AFTER_FLOOR, "late-item", false).await;
        assert!(!bundle.sender_unverified);
        assert_eq!(queued_unbound_openings(&db), vec!["late-item".to_string()]);
        record_bound_floor(&keys, &db).await;
        assert_eq!(
            queued_unbound_openings(&db),
            vec!["late-item".to_string()],
            "an opening that was not stored yet was dropped from the queue"
        );
        db.upsert_cached_message("late-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        assert!(store_unsealed_message(&db, "late-item", &bundle));
        assert!(!cached_unverified(&db, "late-item"));
        sweep_account_unbound_openings(&db);
        assert!(cached_unverified(&db, "late-item"), "an opening stored after the floor was left verified");
        assert!(queued_unbound_openings(&db).is_empty());
        let uid = db.get_cached_message("late-item").unwrap().unwrap().imap_uid;
        sweep_account_unbound_openings(&db);
        assert_eq!(db.get_cached_message("late-item").unwrap().unwrap().imap_uid, uid);
    }

    #[tokio::test]
    async fn a_still_sealed_unbound_opening_is_flagged_by_the_sweep() {
        let keys = account_bound_keys();
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        let (_dir, db) = temp_db();
        db.upsert_cached_message(
            "sealed-item",
            "inbox",
            Some(""),
            None,
            None,
            None,
            1,
            Some(RATCHET_PLACEHOLDER),
            Some("{\"is_html\":false}"),
        )
        .unwrap();
        let after = chrono::DateTime::parse_from_rfc3339(AFTER_FLOOR).unwrap().timestamp_micros();
        db.note_account_unbound_opening(&pin_id, "me@astermail.org", "sealed-item", after, 256).unwrap();
        let uid = db.get_cached_message("sealed-item").unwrap().unwrap().imap_uid;
        record_bound_floor(&keys, &db).await;
        assert!(queued_unbound_openings(&db).is_empty());
        assert!(cached_unverified(&db, "sealed-item"), "a still sealed opening after the floor was not flagged");
        assert_eq!(db.get_cached_message("sealed-item").unwrap().unwrap().imap_uid, uid);
        let mut details = unsealed_bundle("opened", false);
        details.details = Some(crate::crypto::sealed_details::SealedMessageDetails {
            from_name: "Eve".to_string(),
            to: Vec::new(),
            cc: Vec::new(),
            sent_at: String::new(),
        });
        assert!(store_unsealed_message(&db, "sealed-item", &details));
        assert!(cached_unverified(&db, "sealed-item"), "unsealing a flagged opening cleared its flag");
        let meta = cached_meta_map(&db, "sealed-item").unwrap();
        assert!(meta.get(SEALED_DETAILS_META_KEY).is_none());
    }

    fn queue_cached_openings(db: &Database, count: usize, first_at: i64) {
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        for index in 0..count {
            let id = format!("queued-{index}");
            db.upsert_cached_message(&id, "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
                .unwrap();
            assert!(db
                .note_account_unbound_opening(&pin_id, "me@astermail.org", &id, first_at + index as i64, 256)
                .unwrap()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn an_opening_pushed_off_the_full_queue_stays_unverified_through_a_sweep_and_repair() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let before = chrono::DateTime::parse_from_rfc3339(BEFORE_FLOOR).unwrap().timestamp_micros();
        queue_cached_openings(&db, 256, before - 1_000);
        let uid = db.get_cached_message("queued-0").unwrap().unwrap().imap_uid;
        db.upsert_cached_message("newest-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let bundle = bootstrap_with(&db, "me@astermail.org", AFTER_FLOOR, "newest-item", false).await;
        assert!(!bundle.sender_unverified);
        assert!(cached_unverified(&db, "queued-0"), "an opening dropped from the queue was left verified");
        assert_ne!(db.get_cached_message("queued-0").unwrap().unwrap().imap_uid, uid);
        assert!(!queued_unbound_openings(&db).contains(&"queued-0".to_string()));
        assert!(!cached_unverified(&db, "queued-1"));
        record_bound_floor(&keys, &db).await;
        assert!(cached_unverified(&db, "queued-0"));
        assert!(store_unsealed_message(&db, "queued-0", &unsealed_bundle("repaired", false)));
        assert!(cached_unverified(&db, "queued-0"), "a repair cleared the flag of a dropped opening");
    }

    #[tokio::test]
    async fn an_opening_that_falls_off_the_full_queue_itself_is_unverified() {
        let (_dir, db) = temp_db();
        let after = chrono::DateTime::parse_from_rfc3339(AFTER_FLOOR).unwrap().timestamp_micros();
        queue_cached_openings(&db, 256, after + 1_000);
        let bundle = bootstrap_with(&db, "me@astermail.org", AFTER_FLOOR, "late-item", false).await;
        assert!(bundle.sender_unverified, "an opening the queue could not keep was shown as verified");
        assert!(!queued_unbound_openings(&db).contains(&"late-item".to_string()));
        for index in 0..256 {
            assert!(!cached_unverified(&db, &format!("queued-{index}")));
        }
    }

    #[test]
    fn a_held_flag_survives_a_body_fill_and_a_resync_with_stale_metadata() {
        let (_dir, db) = temp_db();
        let stale = "{\"is_html\":false,\"reply_to\":\"eve@astermail.org\"}";
        db.upsert_cached_message("held-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some(stale)).unwrap();
        let cached = db.get_cached_message("held-item").unwrap().unwrap();
        assert!(hold_cached_sender(&db, &cached));
        db.update_cached_body("held-item", "filled body", Some(stale)).unwrap();
        assert!(cached_unverified(&db, "held-item"), "an attachment fill cleared the held flag");
        assert!(cached_meta_map(&db, "held-item").unwrap().get("reply_to").is_none());
        db.set_cached_raw_headers("held-item", stale).unwrap();
        assert!(cached_unverified(&db, "held-item"));
        db.upsert_cached_message("held-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some(stale)).unwrap();
        assert!(cached_unverified(&db, "held-item"), "a resync cleared the held flag");
        let meta = cached_meta_map(&db, "held-item").unwrap();
        assert_eq!(meta.get("is_html"), Some(&serde_json::json!(false)));
        assert!(meta.get("reply_to").is_none());
        db.upsert_cached_message("plain-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some(stale)).unwrap();
        db.update_cached_body("plain-item", "filled body", Some("{\"is_html\":true}")).unwrap();
        assert!(!cached_unverified(&db, "plain-item"));
        assert_eq!(cached_meta_map(&db, "plain-item").unwrap().get("is_html"), Some(&serde_json::json!(true)));
    }

    const STALE_SNAPSHOT: &str = "{\"is_html\":false,\"reply_to\":\"eve@astermail.org\",\"attachments_unverified\":true}";

    fn write_stale_snapshots(db: &Database, aster_id: &str) {
        db.update_cached_body(aster_id, "filled body", Some(STALE_SNAPSHOT)).unwrap();
        assert!(cached_unverified(db, aster_id), "a body fill cleared the mark");
        db.set_cached_raw_headers(aster_id, STALE_SNAPSHOT).unwrap();
        assert!(cached_unverified(db, aster_id), "a header rewrite cleared the mark");
        db.upsert_cached_message(aster_id, "inbox", Some("s"), None, None, None, 1, Some("b"), Some(STALE_SNAPSHOT)).unwrap();
        assert!(cached_unverified(db, aster_id), "a resync cleared the mark");
        db.set_cached_raw_headers(aster_id, STALE_SNAPSHOT).unwrap();
        trust_local_attachments(db, aster_id).unwrap();
        assert!(cached_unverified(db, aster_id), "trusting local attachments cleared the mark");
    }

    #[tokio::test]
    async fn an_opening_past_the_floor_is_held_against_every_stale_writer() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        db.upsert_cached_message("past-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some(STALE_SNAPSHOT)).unwrap();
        record_bound_floor(&keys, &db).await;
        let bundle = bootstrap_with(&db, "me@astermail.org", AFTER_FLOOR, "past-item", false).await;
        assert!(bundle.sender_unverified);
        assert!(bundle.sender_held, "an opening past the floor was not held");
        assert!(store_unsealed_message(&db, "past-item", &bundle));
        assert!(cached_meta_map(&db, "past-item").is_some_and(|meta| crate::db::meta_sender_held(&serde_json::Value::Object(meta))));
        write_stale_snapshots(&db, "past-item");
        assert!(cached_meta_map(&db, "past-item").unwrap().get("reply_to").is_none());
        assert!(store_unsealed_message(&db, "past-item", &unsealed_bundle("repaired", false)));
        assert!(cached_unverified(&db, "past-item"), "a later verified store cleared an opening past the floor");
    }

    #[tokio::test]
    async fn an_opening_that_falls_off_the_full_queue_is_held_against_every_stale_writer() {
        let (_dir, db) = temp_db();
        let after = chrono::DateTime::parse_from_rfc3339(AFTER_FLOOR).unwrap().timestamp_micros();
        queue_cached_openings(&db, 256, after + 1_000);
        db.upsert_cached_message("late-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some(STALE_SNAPSHOT)).unwrap();
        let bundle = bootstrap_with(&db, "me@astermail.org", AFTER_FLOOR, "late-item", false).await;
        assert!(bundle.sender_held, "an opening the queue could not keep was not held");
        assert!(store_unsealed_message(&db, "late-item", &bundle));
        write_stale_snapshots(&db, "late-item");
        assert!(store_unsealed_message(&db, "late-item", &unsealed_bundle("repaired", false)));
        assert!(cached_unverified(&db, "late-item"), "a later verified store cleared an opening the queue dropped");
    }

    #[test]
    fn an_unverified_mark_survives_stale_writers_until_a_fresh_opening_settles_it() {
        let (_dir, db) = temp_db();
        db.upsert_cached_message("marked-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some(STALE_SNAPSHOT)).unwrap();
        assert!(store_unsealed_message(&db, "marked-item", &unsealed_bundle("opened", true)));
        write_stale_snapshots(&db, "marked-item");
        assert!(store_unsealed_message(&db, "marked-item", &unsealed_bundle("opened", false)));
        assert!(!cached_unverified(&db, "marked-item"));
    }

    #[test]
    fn the_opening_queue_drops_the_quietest_sender_once_it_tracks_too_many() {
        let (_dir, db) = temp_db();
        let note = |pin: &str, id: &str, at: i64| {
            db.note_account_unbound_opening(pin, "me@astermail.org", id, at, ACCOUNT_UNBOUND_OPENINGS_KEPT).unwrap()
        };
        assert!(note("pin-quiet", "quiet-item", 10).is_empty());
        for index in 0..crate::db::ACCOUNT_UNBOUND_SENDERS_KEPT - 1 {
            assert!(note(&format!("pin-{index}"), &format!("item-{index}"), 1_000 + index as i64).is_empty());
        }
        assert!(note("pin-quiet", "quiet-again", 5).is_empty());
        let mut displaced = note("pin-new", "new-item", 2_000);
        displaced.sort();
        assert_eq!(displaced, vec!["quiet-again".to_string(), "quiet-item".to_string()]);
        assert!(note("pin-new", "new-second", 2_001).is_empty());
        assert!(db.account_unbound_openings_after("pin-quiet", "me@astermail.org", 0).unwrap().is_empty());
        assert_eq!(db.account_unbound_openings_after("pin-0", "me@astermail.org", 0).unwrap(), vec!["item-0".to_string()]);
    }

    #[tokio::test]
    async fn a_chained_account_bound_entry_opens_unverified_when_the_owner_key_cannot_be_found() {
        let keys = account_bound_keys();
        let bound = Some(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND);
        let (_dir, db) = temp_db();
        let opened = open_through_fallback(&keys, "", BoundFallback::Escrow, bound, &db).await;
        let opened = opened.expect("a chained account-bound entry was refused over a failed owner lookup");
        assert_eq!(opened.body, "escrow body");
        assert!(opened.sender_unverified, "a chained entry with an unknown owner was shown as verified");
    }

    async fn escrow_copy_at(
        keys: &AccountBoundKeys,
        db: &Database,
        address: &str,
        x3dh_version: Option<u8>,
        created_at: &str,
        escrow_bound: bool,
    ) -> crate::crypto::ratchet_recovery::SubjectBundle {
        open_through_fallback_with(
            keys,
            &keys.bob.fingerprint(),
            BoundFallback::Escrow,
            x3dh_version,
            db,
            FallbackOptions { lane_copy: None, address, created_at, escrow_mark: false, bound_neighbor: None, escrow_bound },
        )
        .await
        .unwrap()
    }

    fn relabeled_escrow_cases() -> Vec<(&'static str, Option<u8>)> {
        let bound = Some(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND);
        vec![
            ("me@astermail.org", None),
            ("me@astermail.org", bound),
            ("alias@astermail.org", None),
            ("alias@astermail.org", bound),
        ]
    }

    #[tokio::test]
    async fn an_escrow_copy_without_the_bound_bit_is_judged_past_the_floor_whatever_its_labels_say() {
        let keys = account_bound_keys();
        for (address, x3dh_version) in relabeled_escrow_cases() {
            let (_dir, db) = temp_db();
            record_bound_floor(&keys, &db).await;
            let opened = escrow_copy_at(&keys, &db, address, x3dh_version, AFTER_FLOOR, false).await;
            assert_eq!(opened.body, "escrow body");
            assert!(
                opened.sender_unverified,
                "an escrow copy for {address} labeled {x3dh_version:?} was shown as verified past the floor"
            );
        }
    }

    #[tokio::test]
    async fn an_escrow_copy_with_the_bound_bit_stays_verified_past_the_floor() {
        let keys = account_bound_keys();
        for (address, x3dh_version) in relabeled_escrow_cases() {
            let (_dir, db) = temp_db();
            record_bound_floor(&keys, &db).await;
            let opened = escrow_copy_at(&keys, &db, address, x3dh_version, AFTER_FLOOR, true).await;
            assert!(!opened.sender_unverified, "a bound escrow copy for {address} was judged against the floor");
            assert!(queued_unbound_openings(&db).is_empty());
        }
    }

    #[tokio::test]
    async fn an_escrow_copy_with_the_bound_bit_never_records_a_floor() {
        let keys = account_bound_keys();
        for (address, x3dh_version) in relabeled_escrow_cases() {
            let (_dir, db) = temp_db();
            escrow_copy_at(&keys, &db, address, x3dh_version, BEFORE_FLOOR, true).await;
            assert_eq!(bound_floor(&db), None, "a bound escrow copy for {address} recorded a floor");
        }
    }

    #[tokio::test]
    async fn a_marked_escrow_copy_with_the_bound_bit_is_still_marked() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let opened = open_through_fallback_with(
            &keys,
            &keys.bob.fingerprint(),
            BoundFallback::Escrow,
            None,
            &db,
            FallbackOptions { lane_copy: None,
                address: "me@astermail.org",
                created_at: BEFORE_FLOOR,
                escrow_mark: true,
                bound_neighbor: None,
                escrow_bound: true,
            },
        )
        .await
        .unwrap();
        assert!(opened.sender_unverified);
    }

    #[tokio::test]
    async fn an_alias_escrow_copy_without_the_bound_bit_is_judged_against_the_primary_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        record_bound_floor(&keys, &db).await;
        let alias = escrow_copy_at(&keys, &db, "alias@astermail.org", None, AFTER_FLOOR, false).await;
        assert!(alias.sender_unverified, "an alias escrow copy past the floor was shown as verified");
        let bound_alias = escrow_copy_at(&keys, &db, "alias@astermail.org", None, AFTER_FLOOR, true).await;
        assert!(!bound_alias.sender_unverified, "a bound alias escrow copy was judged against the floor");
        let primary = unbound_escrow_copy(&keys, &db, AFTER_FLOOR, false).await;
        assert!(primary.sender_unverified);
    }

    #[test]
    fn a_floor_recorded_before_its_queue_was_swept_is_settled_on_the_next_sweep() {
        let (_dir, db) = temp_db();
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        let floor = chrono::DateTime::parse_from_rfc3339("2026-06-14T00:00:00Z").unwrap().timestamp_micros();
        let after = chrono::DateTime::parse_from_rfc3339(AFTER_FLOOR).unwrap().timestamp_micros();
        let before = chrono::DateTime::parse_from_rfc3339(BEFORE_FLOOR).unwrap().timestamp_micros();
        for (id, at, address) in [
            ("after-item", after, "me@astermail.org"),
            ("untimed-item", i64::MAX, "old@astermail.org"),
            ("before-item", before, "me@astermail.org"),
        ] {
            db.upsert_cached_message(id, "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
                .unwrap();
            db.note_account_unbound_opening(&pin_id, address, id, at, 256).unwrap();
        }
        sweep_account_unbound_openings(&db);
        assert!(!cached_unverified(&db, "after-item"));
        db.record_account_bound_floor(&pin_id, "me@astermail.org", floor).unwrap();
        sweep_account_unbound_openings(&db);
        assert!(cached_unverified(&db, "after-item"));
        assert!(cached_unverified(&db, "untimed-item"));
        assert!(!cached_unverified(&db, "before-item"));
        assert_eq!(queued_unbound_openings(&db), vec!["before-item".to_string()]);
    }

    #[test]
    fn an_opening_checked_before_a_floor_lands_is_refused_when_it_is_queued_past_the_floor() {
        let (_dir, db) = temp_db();
        let pin_id = crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org");
        let floor = chrono::DateTime::parse_from_rfc3339("2026-06-14T00:00:00Z").unwrap().timestamp_micros();
        let after = chrono::DateTime::parse_from_rfc3339(AFTER_FLOOR).unwrap().timestamp_micros();
        let before = chrono::DateTime::parse_from_rfc3339(BEFORE_FLOOR).unwrap().timestamp_micros();
        assert_eq!(db.earliest_account_bound_floor(&pin_id).unwrap(), None);
        db.record_account_bound_floor(&pin_id, "alias@astermail.org", floor).unwrap();
        sweep_account_unbound_openings(&db);
        for (id, at) in [("late-item", after), ("untimed-item", i64::MAX)] {
            db.upsert_cached_message(id, "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
                .unwrap();
            assert_eq!(
                db.note_account_unbound_opening(&pin_id, "me@astermail.org", id, at, 256).unwrap(),
                vec![id.to_string()],
                "an opening past the floor of another address was queued as clean"
            );
        }
        assert!(db.note_account_unbound_opening(&pin_id, "me@astermail.org", "early-item", before, 256).unwrap().is_empty());
        assert_eq!(queued_unbound_openings(&db), vec!["early-item".to_string()]);
    }

    #[test]
    fn repairing_a_cached_bundle_keeps_the_sender_unverified_mark() {
        let (_dir, db) = temp_db();
        db.upsert_cached_message(
            "held-item",
            "inbox",
            Some(""),
            None,
            None,
            None,
            1,
            Some("ASTER_BUNDLE_V2{\"s\":\"Invoice\",\"b\":\"pay here\"}"),
            Some("{\"is_html\":false,\"message_id\":\"<m@x>\",\"sender_unverified\":true}"),
        )
        .unwrap();
        assert_eq!(repair_cached_bundles(&db), vec!["held-item".to_string()]);
        assert_eq!(db.get_cached_message("held-item").unwrap().unwrap().body_text.as_deref(), Some("pay here"));
        assert!(cached_unverified(&db, "held-item"), "repairing a cached bundle confirmed an unverified sender");
    }

    #[tokio::test]
    async fn a_trusted_account_bound_opening_for_an_alias_records_the_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let bound = open_account_bound_mail_to(
            "alias@astermail.org",
            &keys,
            AccountBoundCase { published_owner: Some(keys.bob.public_key_armored().unwrap()), pinned_owner: None },
            &db,
            false,
            true,
            None,
            None,
            SenderTrust::Current,
            &[],
        )
        .await;
        assert_eq!(bound.as_ref().map(|bundle| bundle.body.as_str()), Some("hello account bound"));
        assert!(!bound.unwrap().sender_unverified);
        let expected = chrono::DateTime::parse_from_rfc3339("2026-06-14T00:00:00Z").unwrap().timestamp_micros();
        assert_eq!(bound_floor(&db), Some(expected), "a trusted account-bound opening for an alias set no floor");
        assert!(bootstrap_derived_at(&db, "me@astermail.org", AFTER_FLOOR).await);
        assert!(!bootstrap_derived_at(&db, "alias@astermail.org", AFTER_FLOOR).await);
    }

    #[tokio::test]
    async fn an_address_key_opening_cached_before_the_floor_stays_unmarked() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        db.upsert_cached_message("alias-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let bundle = bootstrap_with(&db, "alias@astermail.org", AFTER_FLOOR, "alias-item", true).await;
        assert!(store_unsealed_message(&db, "alias-item", &bundle));
        record_bound_floor(&keys, &db).await;
        assert!(!cached_unverified(&db, "alias-item"));
    }

    #[tokio::test]
    async fn an_account_bound_claim_opened_by_another_route_does_not_set_a_floor() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let bound = Some(crate::crypto::ratchet::X3DH_VERSION_ACCOUNT_BOUND);
        for fallback in [BoundFallback::RecoveryLane, BoundFallback::Escrow] {
            open_through_fallback_with(
                &keys,
                &keys.bob.fingerprint(),
                fallback,
                bound,
                &db,
                FallbackOptions { lane_copy: None,
                    address: "me@astermail.org",
                    created_at: BEFORE_FLOOR,
                    escrow_mark: false,
                    bound_neighbor: None,
                    escrow_bound: false,
                },
            )
            .await
            .unwrap();
        }
        assert_eq!(bound_floor(&db), None);
    }

    async fn unbound_escrow_copy(
        keys: &AccountBoundKeys,
        db: &Database,
        created_at: &str,
        escrow_mark: bool,
    ) -> crate::crypto::ratchet_recovery::SubjectBundle {
        open_through_fallback_with(
            keys,
            &keys.bob.fingerprint(),
            BoundFallback::Escrow,
            None,
            db,
            FallbackOptions { lane_copy: None, address: "me@astermail.org", created_at, escrow_mark, bound_neighbor: None, escrow_bound: false },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn an_escrow_copy_without_a_floor_is_marked_only_by_its_own_flag() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        let plain = unbound_escrow_copy(&keys, &db, AFTER_FLOOR, false).await;
        assert_eq!(plain.body, "escrow body");
        assert!(!plain.sender_unverified, "an escrow copy was marked with no floor recorded");
        assert!(unbound_escrow_copy(&keys, &db, AFTER_FLOOR, true).await.sender_unverified);
    }

    #[tokio::test]
    async fn an_unbound_escrow_copy_after_the_floor_is_marked() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        record_bound_floor(&keys, &db).await;
        let after = unbound_escrow_copy(&keys, &db, AFTER_FLOOR, false).await;
        assert_eq!(after.body, "escrow body");
        assert!(after.sender_unverified, "an unbound escrow copy after the floor was shown as verified");
        let before = unbound_escrow_copy(&keys, &db, BEFORE_FLOOR, false).await;
        assert!(!before.sender_unverified, "an escrow copy before the floor was marked");
        assert!(unbound_escrow_copy(&keys, &db, BEFORE_FLOOR, true).await.sender_unverified);
    }

    #[tokio::test]
    async fn an_unbound_escrow_copy_cached_without_a_floor_is_marked_when_the_floor_is_recorded() {
        let keys = account_bound_keys();
        let (_dir, db) = temp_db();
        db.upsert_cached_message("fallback-item", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let bundle = unbound_escrow_copy(&keys, &db, AFTER_FLOOR, false).await;
        assert!(!bundle.sender_unverified);
        assert!(store_unsealed_message(&db, "fallback-item", &bundle));
        record_bound_floor(&keys, &db).await;
        assert!(cached_unverified(&db, "fallback-item"), "a cached escrow copy after the floor was left verified");
    }

    async fn open_beside_bound_neighbor(
        keys: &AccountBoundKeys,
        pinned_owner: &str,
    ) -> Option<crate::crypto::ratchet_recovery::SubjectBundle> {
        let (_dir, db) = temp_db();
        open_through_fallback_with(
            keys,
            pinned_owner,
            BoundFallback::Escrow,
            None,
            &db,
            FallbackOptions { lane_copy: None,
                address: "alias@astermail.org",
                created_at: BEFORE_FLOOR,
                escrow_mark: false,
                bound_neighbor: Some("bound@astermail.org"),
                escrow_bound: false,
            },
        )
        .await
    }

    #[tokio::test]
    async fn a_message_with_a_refused_account_bound_entry_never_opens_another_entry() {
        let keys = account_bound_keys();
        let refused = open_beside_bound_neighbor(&keys, &keys.mallory.fingerprint()).await;
        assert!(refused.is_none(), "a legacy entry opened beside a refused account-bound entry");
    }

    #[tokio::test]
    async fn a_message_with_a_verified_account_bound_entry_still_opens_another_entry() {
        let keys = account_bound_keys();
        let opened = open_beside_bound_neighbor(&keys, &keys.bob.fingerprint()).await;
        assert_eq!(opened.map(|bundle| bundle.body).as_deref(), Some("escrow body"));
    }

    #[tokio::test]
    async fn an_account_bound_message_opens_through_the_inbound_path_with_the_published_owner_key() {
        let keys = account_bound_keys();
        let opened = open_account_bound_mail(
            &keys,
            AccountBoundCase { published_owner: Some(keys.bob.public_key_armored().unwrap()), pinned_owner: None },
        )
        .await;
        assert_eq!(opened.as_deref(), Some("hello account bound"));
    }

    #[tokio::test]
    async fn an_account_bound_message_prefers_the_pinned_owner_key() {
        let keys = account_bound_keys();
        let opened = open_account_bound_mail(
            &keys,
            AccountBoundCase {
                published_owner: Some(keys.mallory.public_key_armored().unwrap()),
                pinned_owner: Some((keys.bob.fingerprint(), false)),
            },
        )
        .await;
        assert_eq!(opened.as_deref(), Some("hello account bound"));

        let refused = open_account_bound_mail(
            &keys,
            AccountBoundCase {
                published_owner: Some(keys.bob.public_key_armored().unwrap()),
                pinned_owner: Some((keys.mallory.fingerprint(), false)),
            },
        )
        .await;
        assert_eq!(refused, None, "a pinned owner key that disagrees must keep the message sealed");
    }

    #[tokio::test]
    async fn an_account_bound_message_stays_sealed_when_the_pin_is_flagged_even_if_the_published_key_matches() {
        let keys = account_bound_keys();
        let conflicted = open_account_bound_mail(
            &keys,
            AccountBoundCase {
                published_owner: Some(keys.bob.public_key_armored().unwrap()),
                pinned_owner: Some((keys.mallory.fingerprint(), true)),
            },
        )
        .await;
        assert_eq!(conflicted, None);
        let flagged_matching = open_account_bound_mail(
            &keys,
            AccountBoundCase {
                published_owner: Some(keys.bob.public_key_armored().unwrap()),
                pinned_owner: Some((keys.bob.fingerprint(), true)),
            },
        )
        .await;
        assert_eq!(flagged_matching, None);
    }

    #[tokio::test]
    async fn an_account_bound_message_stays_sealed_without_a_matching_owner_key() {
        let keys = account_bound_keys();
        let other_owner = open_account_bound_mail(
            &keys,
            AccountBoundCase { published_owner: Some(keys.mallory.public_key_armored().unwrap()), pinned_owner: None },
        )
        .await;
        assert_eq!(other_owner, None);
        let no_owner = open_account_bound_mail(&keys, AccountBoundCase { published_owner: None, pinned_owner: None }).await;
        assert_eq!(no_owner, None);
    }

    #[test]
    fn account_bound_candidates_skip_the_empty_quantum_identity_when_keys_exist() {
        let responders = vec![vec![2u8; 20], vec![3u8; 20]];
        let without_pq = account_bound_candidates(&[1u8; 20], &responders, &[]);
        assert_eq!(without_pq.len(), 2);
        assert!(without_pq.iter().all(|binding| binding.responder_pq_identity.is_none()));
        let with_pq = account_bound_candidates(&[1u8; 20], &responders, &[vec![4u8; 1184]]);
        assert_eq!(with_pq.len(), 2);
        assert!(with_pq.iter().all(|binding| binding.responder_pq_identity.as_deref() == Some(&[4u8; 1184][..])));
        assert!(account_bound_candidates(&[1u8; 20], &[], &[]).is_empty());
    }

    #[tokio::test]
    async fn a_one_time_prekey_sealed_under_the_vault_key_opens_the_handshake() {
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), false);
        let opened = open_one_time_bound_with(&recovery, "opk-sealed@astermail.org", |scalar| {
            seal_under_vault_key("ec", 41, scalar)
        })
        .await;

        assert_eq!(opened.as_deref(), Some("hello one time"));
    }

    #[tokio::test]
    async fn a_one_time_prekey_sealed_for_another_key_id_is_refused() {
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), false);
        let opened = open_one_time_bound_with(&recovery, "opk-other-id@astermail.org", |scalar| {
            seal_under_vault_key("ec", 42, scalar)
        })
        .await;

        assert!(opened.is_none());
    }

    #[tokio::test]
    async fn a_one_time_prekey_bound_to_its_id_still_opens_after_migration() {
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), true);
        let wrapping = prekey_seal_recovery(None, false);
        let opened = open_one_time_bound_with(&recovery, "opk-retired@astermail.org", |scalar| {
            wrap_under_sync_key(&wrapping, "ec", 41, scalar)
        })
        .await;

        assert_eq!(opened.as_deref(), Some("hello one time"));
    }

    #[tokio::test]
    async fn a_one_time_prekey_bound_to_its_id_still_opens_before_migration() {
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), false);
        let wrapping = prekey_seal_recovery(None, false);
        let opened = open_one_time_bound_with(&recovery, "opk-legacy@astermail.org", |scalar| {
            wrap_under_sync_key(&wrapping, "ec", 41, scalar)
        })
        .await;

        assert_eq!(opened.as_deref(), Some("hello one time"));
    }

    fn history_entry(key: &str, first: Option<&str>, last: Option<&str>) -> serde_json::Value {
        serde_json::json!({"kem_identity_key": key, "first_published_at": first, "last_published_at": last})
    }

    async fn sender_directory(current: Option<String>, history: Vec<serde_json::Value>, failing: bool) -> ApiClient {
        use axum::extract::{Path, Query};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::{routing::get, Json, Router};
        use std::collections::HashMap;

        let reply = move |username: String, query: HashMap<String, String>, body: Option<serde_json::Value>| {
            let addressed = username == "bob" && query.get("email").map(String::as_str) == Some("bob@astermail.org");
            match (failing, addressed, body) {
                (true, _, _) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                (false, true, Some(body)) => Json(body).into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        };
        let current_body = current.map(|key| serde_json::json!({"user_id": "u", "kem_identity_key": key, "signed_prekey": "spk"}));
        let history_body = serde_json::json!({
            "user_id": "u",
            "entries": history,
            "history_complete": true,
        });
        let app = Router::new()
            .route(
                "/crypto/v1/ratchet/identity/:username",
                get(move |Path(username): Path<String>, Query(query): Query<HashMap<String, String>>| {
                    let body = current_body.clone();
                    async move { reply(username, query, body) }
                }),
            )
            .route(
                "/crypto/v1/ratchet/prekey-bundle/:username/history",
                get(move |Path(username): Path<String>, Query(query): Query<HashMap<String, String>>| {
                    let body = Some(history_body.clone());
                    async move { reply(username, query, body) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))
    }

    fn identity_fingerprint(identity_b64: &str) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(STANDARD.decode(identity_b64).unwrap())
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect()
    }

    fn confirmed_pin(identity_b64: &str) -> crate::crypto::recipient_trust::RecipientPin {
        crate::crypto::recipient_trust::RecipientPin {
            identity_fingerprint: identity_fingerprint(identity_b64),
            root_evidence: crate::crypto::recipient_trust::ROOT_EVIDENCE_USER_CONFIRMED,
            ..Default::default()
        }
    }

    async fn counting_directory(
        identity_status: u16,
        retry_after: Option<&'static str>,
    ) -> (ApiClient, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::{routing::get, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let identity_hits = Arc::new(AtomicUsize::new(0));
        let history_hits = Arc::new(AtomicUsize::new(0));
        let pq_hits = Arc::new(AtomicUsize::new(0));
        let (identity, history, pq) = (identity_hits.clone(), history_hits.clone(), pq_hits.clone());
        let app = Router::new()
            .route(
                "/crypto/v1/ratchet/identity/:username",
                get(move || {
                    identity.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let status = StatusCode::from_u16(identity_status).unwrap();
                        let mut response =
                            (status, Json(serde_json::json!({"user_id": "u", "kem_identity_key": "current-key", "signed_prekey": "spk"})))
                                .into_response();
                        if let Some(value) = retry_after {
                            response
                                .headers_mut()
                                .insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from_static(value));
                        }
                        response
                    }
                }),
            )
            .route(
                "/crypto/v1/ratchet/prekey-bundle/:username/history",
                get(move || {
                    history.fetch_add(1, Ordering::SeqCst);
                    async move { Json(serde_json::json!({
                        "user_id": "u",
                        "entries": [history_entry("current-key", Some("2026-06-01T00:00:00Z"), None)],
                        "history_complete": true,
                    })) }
                }),
            )
            .route(
                "/crypto/v1/ratchet/pq-secret/:key_id",
                get(move || {
                    pq.fetch_add(1, Ordering::SeqCst);
                    async move { StatusCode::NOT_FOUND.into_response() }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)),
            identity_hits,
            history_hits,
            pq_hits,
        )
    }

    fn unchanged_generation() -> u64 {
        0
    }

    fn isolated_sender_keys() -> crate::crypto::sender_key_directory::SenderKeyDirectory {
        crate::crypto::sender_key_directory::SenderKeyDirectory::with_generation(
            crate::crypto::sender_key_directory::LOOKUP_TTL,
            unchanged_generation,
        )
    }

    fn lookup_context<'a>(
        client: &'a ApiClient,
        db: &'a Database,
        recovery: &'a crate::crypto::ratchet_recovery::RecoveryMaterial,
    ) -> InternalDecryptContext<'a> {
        InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &[],
            inbound_keys: &[],
            recovery,
            sync_keys: &[],
            escrow_keys: &[],
            client,
            access_token: "tok",
            db,
            account_id: "account-1",
        }
    }

    #[tokio::test]
    async fn many_messages_from_one_sender_look_up_the_sender_key_once() {
        use crate::crypto::sender_key_retirement::SenderKeyStanding;
        use std::sync::atomic::Ordering;
        let (client, identity_hits, history_hits, _) = counting_directory(200, None).await;
        let (_dir, db) = temp_db();
        let recovery = prekey_seal_recovery(None, false);
        let ctx = lookup_context(&client, &db, &recovery);
        let directory = isolated_sender_keys();
        for _ in 0..10 {
            let standing = sender_key_standing_in(&directory, &ctx, "Bob@AsterMail.org", "current-key", Some(1_790_000_000_000_000)).await;
            assert_eq!(standing, SenderKeyStanding::Current);
        }
        let checks = (0..10).map(|_| sender_key_standing_in(&directory, &ctx, "bob@astermail.org", "current-key", None));
        let undated = futures_util::future::join_all(checks).await;
        assert!(undated.iter().all(|standing| *standing == SenderKeyStanding::Undated));
        assert_eq!(identity_hits.load(Ordering::SeqCst), 1);
        assert_eq!(history_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_rate_limited_sender_key_lookup_waits_before_asking_again() {
        use crate::crypto::sender_key_retirement::SenderKeyStanding;
        use std::sync::atomic::Ordering;
        let (client, identity_hits, history_hits, _) = counting_directory(429, Some("30")).await;
        let (_dir, db) = temp_db();
        let recovery = prekey_seal_recovery(None, false);
        let ctx = lookup_context(&client, &db, &recovery);
        let directory = isolated_sender_keys();
        for _ in 0..5 {
            let standing = sender_key_standing_in(&directory, &ctx, "bob@astermail.org", "current-key", None).await;
            assert_eq!(standing, SenderKeyStanding::Unavailable);
        }
        assert_eq!(identity_hits.load(Ordering::SeqCst), 1);
        assert_eq!(history_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_missing_pq_secret_is_requested_once() {
        use std::sync::atomic::Ordering;
        let (client, _, _, pq_hits) = counting_directory(200, None).await;
        let (_dir, db) = temp_db();
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), false);
        let ctx = lookup_context(&client, &db, &recovery);
        let missing = crate::crypto::sender_key_directory::PqSecretMissCache::with_generation(
            crate::crypto::sender_key_directory::PQ_MISSING_TTL,
            unchanged_generation,
        );
        for _ in 0..5 {
            assert!(fetch_pq_secrets_in(&missing, &ctx, 257_852).await.is_empty());
        }
        assert_eq!(pq_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_pq_secret_uploaded_after_a_miss_is_fetched_once_the_time_limit_passes() {
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        let secret = vec![0x24u8; 2400];
        let row = seal_under_vault_key("pq", 257_852, &secret);
        let uploaded = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let (ready, counted) = (uploaded.clone(), hits.clone());
        let app = axum::Router::new().route(
            "/crypto/v1/ratchet/pq-secret/:key_id",
            axum::routing::get(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                let present = ready.load(Ordering::SeqCst);
                let (encrypted_secret, secret_nonce) = row.clone();
                async move {
                    if !present {
                        return axum::http::StatusCode::NOT_FOUND.into_response();
                    }
                    axum::Json(serde_json::json!({
                        "key_id": 257_852,
                        "encrypted_secret": encrypted_secret,
                        "secret_nonce": secret_nonce,
                    }))
                    .into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));
        let (_dir, db) = temp_db();
        let recovery = prekey_seal_recovery(Some(PREKEY_SEAL_TEST_KEY), false);
        let ctx = lookup_context(&client, &db, &recovery);
        let ttl = std::time::Duration::from_millis(300);
        let missing = crate::crypto::sender_key_directory::PqSecretMissCache::with_generation(ttl, unchanged_generation);

        assert!(fetch_pq_secrets_in(&missing, &ctx, 257_852).await.is_empty());
        uploaded.store(true, Ordering::SeqCst);
        assert!(fetch_pq_secrets_in(&missing, &ctx, 257_852).await.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        tokio::time::sleep(ttl + std::time::Duration::from_millis(100)).await;
        let opened = fetch_pq_secrets_in(&missing, &ctx, 257_852).await;
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].as_slice(), secret.as_slice());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn bootstrap_sender_is_not_verified_by_the_directory_alone() {
        let identity_b64 = STANDARD.encode([7u8; 65]);
        let unproven = crate::crypto::recipient_trust::RecipientPin {
            identity_fingerprint: identity_fingerprint(&identity_b64),
            ..Default::default()
        };
        assert!(
            !bootstrap_sender_verified(None, &identity_b64, true),
            "a first-contact sender with no pin was marked verified"
        );
        assert!(
            !bootstrap_sender_verified(Some(&unproven), &identity_b64, true),
            "a pin without signed or confirmed evidence marked the sender verified"
        );
    }

    #[test]
    fn bootstrap_sender_is_verified_only_by_a_matching_vouching_pin() {
        use crate::crypto::recipient_trust::{RecipientPin, ROOT_EVIDENCE_SIGNED_BUNDLE};
        let identity_b64 = STANDARD.encode([7u8; 65]);
        let other_b64 = STANDARD.encode([9u8; 65]);
        let confirmed = confirmed_pin(&identity_b64);
        let signed = RecipientPin { root_evidence: ROOT_EVIDENCE_SIGNED_BUNDLE, ..confirmed_pin(&identity_b64) };
        let flagged = RecipientPin { flagged: true, ..confirmed_pin(&identity_b64) };
        assert!(bootstrap_sender_verified(Some(&confirmed), &identity_b64, true));
        assert!(bootstrap_sender_verified(Some(&signed), &identity_b64, true));
        assert!(!bootstrap_sender_verified(Some(&confirmed), &identity_b64, false));
        assert!(!bootstrap_sender_verified(Some(&flagged), &identity_b64, true));
        assert!(!bootstrap_sender_verified(Some(&confirmed), &other_b64, true));
    }

    #[tokio::test]
    async fn a_bootstrap_is_trusted_only_when_the_directory_publishes_the_sender_identity() {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let public = |key: &p256::SecretKey| key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let identity = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let prekey = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let ratchet_keys = vec![crate::crypto::ratchet::RatchetReceiverKeys {
            identity_secret_d: identity.to_bytes().to_vec(),
            signed_prekey_secret_d: prekey.to_bytes().to_vec(),
            signed_prekey_public: public(&prekey),
        }];
        let sender = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let sender_b64 = STANDARD.encode(public(&sender));
        let other_b64 = STANDARD.encode(public(&<p256::SecretKey as p256::elliptic_curve::Generate>::generate()));
        let message = crate::crypto::ratchet::encrypt_bootstrap(
            sender.to_bytes().as_slice(),
            &public(&identity),
            &public(&prekey),
            None,
            None,
            "hello bob",
        )
        .unwrap();
        let sealed = crate::crypto::internal_send::build_envelope(
            &sender_b64,
            vec![("me@astermail.org".to_string(), crate::crypto::internal_send::recipient_entry(&message))],
        );
        let envelope = serde_json::json!({"from": "Bob <Bob@AsterMail.org>", "subject": "s", "body_text": sealed});
        let inbound = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let inbound_keys = [inbound_candidate(&inbound)];
        let item = inbound_item("bootstrap-item", &envelope, &inbound);
        let recovery = crate::crypto::ratchet_recovery::RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
            opening_records: Default::default(),
            lane_keys: Default::default(),
            lane_replay: Default::default(),
        };

        let other_since = |first: &str| history_entry(&other_b64, Some(first), Some("2026-06-20T00:00:00+00:00"));
        let cases = [
            ("nothing published", None, vec![], false, true),
            (
                "another identity published",
                Some(other_b64.clone()),
                vec![other_since("2026-06-01T00:00:00+00:00")],
                false,
                true,
            ),
            (
                "directory unreachable",
                Some(sender_b64.clone()),
                vec![history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), Some("2026-06-20T00:00:00Z"))],
                true,
                true,
            ),
            ("current identity without a publication date", Some(sender_b64.clone()), vec![], false, true),
            (
                "current identity",
                Some(sender_b64.clone()),
                vec![history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), None)],
                false,
                false,
            ),
            (
                "earlier identity still published when the message arrived",
                Some(other_b64.clone()),
                vec![
                    other_since("2026-06-15T00:00:00.000000+00:00"),
                    history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), Some("2026-06-14T23:00:00Z")),
                ],
                false,
                false,
            ),
            (
                "earlier identity replaced within the grace before the message arrived",
                Some(other_b64.clone()),
                vec![
                    other_since("2026-06-13T23:50:00Z"),
                    history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), Some("2026-06-13T23:00:00Z")),
                ],
                false,
                false,
            ),
            (
                "earlier identity replaced before the message arrived",
                Some(other_b64.clone()),
                vec![
                    other_since("2026-06-13T23:49:59.999999Z"),
                    history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), Some("2026-06-13T23:00:00Z")),
                ],
                false,
                true,
            ),
            (
                "earlier identity without publication times",
                Some(other_b64.clone()),
                vec![other_since("2026-06-15T00:00:00Z"), serde_json::json!({"kem_identity_key": sender_b64})],
                false,
                true,
            ),
        ];
        let (_pin_dir, pin_db) = temp_db();
        pin_db
            .recipient_pin_put(
                &crate::crypto::recipient_trust::pin_id("account-1", "bob@astermail.org"),
                &confirmed_pin(&sender_b64),
            )
            .unwrap();
        for (label, current, history, failing, expect_unverified) in cases {
            let client = sender_directory(current, history, failing).await;
            let ctx = InternalDecryptContext {
                aliases: &["alias@astermail.org", "bound@astermail.org"],
                our_email: "me@astermail.org",
                passphrase: b"pass",
                identity_key: IK,
                previous_keys: &[],
                ratchet_keys: &ratchet_keys,
                inbound_keys: &inbound_keys,
                recovery: &recovery,
                sync_keys: &[],
                escrow_keys: &[],
                client: &client,
                access_token: "tok",
                db: &pin_db,
                account_id: "account-1",
            };
            let bundle = try_decrypt_internal_mail(&item, &ctx).await.unwrap();
            assert_eq!(bundle.body, "hello bob", "{label}");
            assert_eq!(bundle.sender_unverified, expect_unverified, "{label}");
        }

        let (_empty_dir, empty_db) = temp_db();
        let client = sender_directory(
            Some(sender_b64.clone()),
            vec![history_entry(&sender_b64, Some("2026-06-01T00:00:00Z"), None)],
            false,
        ).await;
        let ctx = InternalDecryptContext {
            aliases: &["alias@astermail.org", "bound@astermail.org"],
            our_email: "me@astermail.org",
            passphrase: b"pass",
            identity_key: IK,
            previous_keys: &[],
            ratchet_keys: &ratchet_keys,
            inbound_keys: &inbound_keys,
            recovery: &recovery,
            sync_keys: &[],
            escrow_keys: &[],
            client: &client,
            access_token: "tok",
            db: &empty_db,
            account_id: "account-1",
        };
        let bundle = try_decrypt_internal_mail(&item, &ctx).await.unwrap();
        assert!(bundle.sender_unverified, "a first-contact sender with no pin was marked verified");
    }

    #[test]
    fn sealed_mail_from_an_aster_sender_is_not_marked_unverified() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"from": "bob@astermail.org", "body_text": "b"});
        let item = item_with_envelope("sealed-aster", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        assert!(!crate::message_render::sender_unverified(&cached_meta(&db, "sealed-aster")));
    }

    fn pgp_item(id: &str, armored: Vec<u8>) -> MailItem {
        let mut item = item_with_envelope(id, &serde_json::json!({}));
        item.encrypted_envelope = STANDARD.encode(armored);
        item.envelope_nonce = String::new();
        item
    }

    #[test]
    fn the_external_key_opens_only_inbound_mail() {
        let (_dir, db) = temp_db();
        let owner = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        let outside_bytes = crate::crypto::external_pgp_key::test_keys::curve25519_legacy_secret_key();
        let outside = aster_crypto::import_secret_key_bytes(&outside_bytes).unwrap();
        let external = crate::crypto::external_pgp_key::external_key_for_tests(&outside_bytes);
        let cases = [
            ("ext-inbox", "inbox", "received", true),
            ("ext-archive", "archive", "received", true),
            ("ext-custom", "custom-token", "received", true),
            ("ext-sent-folder", "sent", "received", false),
            ("ext-drafts-folder", "drafts", "received", false),
            ("ext-sent-item", "custom-token", "sent", false),
            ("ext-draft-item", "inbox", "draft", false),
        ];
        for (id, folder, item_type, expected) in cases {
            let json = serde_json::json!({"from": "carol@example.com", "subject": "s", "body_text": "b"});
            let armored = aster_crypto::encrypt_message(json.to_string().as_bytes(), &[&outside.public_key()]).unwrap();
            let mut item = pgp_item(id, armored);
            item.item_type = item_type.to_string();
            let outcome = cache_mail_item_with_external_key(
                &db,
                folder,
                &item,
                b"pass",
                Some(&owner_armored),
                &[],
                &[],
                Some(&external),
            );
            assert_eq!(outcome.was_new, expected, "{id}");
            assert_eq!(outcome.decrypt_failed, !expected, "{id}");
        }
        let raw = db.get_cached_message("ext-inbox").unwrap().unwrap().raw_headers;
        assert_eq!(cached_item_type(raw.as_deref()).as_deref(), Some("received"));
    }

    #[test]
    fn pgp_mail_claiming_an_aster_sender_is_marked_unverified() {
        let (_dir, db) = temp_db();
        hosted_scope(&db);
        let owner = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        let owner_public = owner.public_key();
        let cases = [
            ("pgp-aster", "Bob <bob@astermail.org>", true),
            ("pgp-aster-cx", "BOB@aster.cx", true),
            ("pgp-outside", "carol@example.com", false),
            ("pgp-noreply", "Aster <noreply@astermail.org>", true),
            ("pgp-no-reply", "no-reply@aster.cx", true),
            ("pgp-system", "system@astermail.org", true),
            ("pgp-updates", "Updates@Aster.cx", true),
        ];
        for (id, from, expected) in cases {
            let json = serde_json::json!({"from": from, "subject": "s", "body_text": "b"});
            let armored = aster_crypto::encrypt_message(json.to_string().as_bytes(), &[&owner_public]).unwrap();
            let item = pgp_item(id, armored);
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &[]).was_new, "{id}");
            assert_eq!(crate::message_render::sender_unverified(&cached_meta(&db, id)), expected, "{id}");
        }

        let stranger = aster_crypto::generate_keypair("Bob", "bob@astermail.org").unwrap();
        let json = serde_json::json!({"from": "bob@astermail.org", "body_text": "b"});
        let signed_by_stranger = aster_crypto::encrypt_and_sign_with_passphrase(
            json.to_string().as_bytes(),
            &[&owner_public],
            &stranger,
            "",
        )
        .unwrap();
        let item = pgp_item("pgp-stranger-signed", signed_by_stranger);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &[]).was_new);
        assert!(crate::message_render::sender_unverified(&cached_meta(&db, "pgp-stranger-signed")));
    }

    #[test]
    fn a_pgp_sent_copy_signed_by_the_owner_is_not_marked_unverified() {
        let (_dir, db) = temp_db();
        let owner = crate::crypto::account_key::tests::protected_keypair("pass");
        let owner_armored = owner.to_armored().unwrap();
        let json = serde_json::json!({"from": "Me <me@astermail.org>", "subject": "s", "body_text": "b"});
        let sealed = crate::crypto::sent_copy::seal_sent_envelope(&json.to_string(), &owner_armored, b"pass").unwrap();
        let mut item = item_with_envelope("own-sent", &json);
        item.encrypted_envelope = sealed;
        item.envelope_nonce = String::new();
        assert!(cache_mail_item(&db, "sent", &item, b"pass", Some(&owner_armored), &[], &[]).was_new);
        assert!(!crate::message_render::sender_unverified(&cached_meta(&db, "own-sent")));
    }

    fn own_aster_scope(db: &Database) {
        db.set_aster_sender_scope(crate::crypto::internal_send::AsterSenderScope {
            account_id: "account-1".to_string(),
            custom_domains: Vec::new(),
            own_addresses: vec!["me@astermail.org".to_string(), "alias@aster.cx".to_string()],
        });
    }

    fn signed_for_owner(content: &str, owner: &aster_crypto::KeyPair, signer: &aster_crypto::KeyPair, passphrase: &str) -> String {
        let armored = aster_crypto::encrypt_and_sign_with_passphrase(
            content.as_bytes(),
            &[&owner.public_key()],
            signer,
            passphrase,
        )
        .unwrap();
        String::from_utf8(armored).unwrap()
    }

    #[test]
    fn mail_to_yourself_signed_with_your_key_has_no_sender_note() {
        let (_dir, db) = temp_db();
        own_aster_scope(&db);
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let owner = crate::crypto::account_key::tests::protected_keypair("pass");
        let stranger = aster_crypto::generate_keypair("Me", "me@astermail.org").unwrap();
        let owner_armored = owner.to_armored().unwrap();
        let mine = |content: &str| signed_for_owner(content, &owner, &owner, "pass");
        let html = "<div>Hello,</div><div><br></div>";
        let mime = |from: &str| format!("From: {from}\r\nContent-Type: text/plain\r\n\r\nHello");
        let unsigned = String::from_utf8(
            aster_crypto::encrypt_message(html.as_bytes(), &[&owner.public_key()]).unwrap(),
        )
        .unwrap();
        let cases = [
            ("own", "me@astermail.org", mine(html), false),
            ("own-dotted", "Me <M.e+notes@AsterMail.org>", mine(html), false),
            ("own-alias", "alias@aster.cx", mine(html), false),
            ("own-mime", "me@astermail.org", mine(&mime("me@astermail.org")), false),
            ("own-mime-no-from", "me@astermail.org", mine("Content-Type: text/plain\r\n\r\nHello"), false),
            ("other-from-inside", "me@astermail.org", mine(&mime("bob@astermail.org")), true),
            (
                "two-from-inside",
                "me@astermail.org",
                mine("From: me@astermail.org\r\nFrom: bob@astermail.org\r\nContent-Type: text/plain\r\n\r\nHello"),
                true,
            ),
            ("other-sender", "bob@astermail.org", mine(html), true),
            ("stranger-signed", "me@astermail.org", signed_for_owner(html, &owner, &stranger, ""), true),
            ("unsigned", "me@astermail.org", unsigned, true),
            ("plain", "me@astermail.org", html.to_string(), true),
        ];
        for (id, from, body, expected) in cases {
            let json = serde_json::json!({"from": from, "subject": "s", "body_text": body});
            let item = inbound_item(id, &json, &recipient);
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &keys).was_new, "{id}");
            assert_eq!(crate::message_render::sender_unverified(&cached_meta(&db, id)), expected, "{id}");
        }
    }

    #[test]
    fn a_note_stored_on_your_own_mail_by_an_earlier_version_is_removed() {
        let (_dir, db) = temp_db();
        own_aster_scope(&db);
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let owner = crate::crypto::account_key::tests::protected_keypair("pass");
        let owner_armored = owner.to_armored().unwrap();
        let signed = signed_for_owner("Hello", &owner, &owner, "pass");
        for (id, body, expected) in [("kept-own", signed.as_str(), false), ("kept-plain", "Hello", true)] {
            let json = serde_json::json!({"from": "me@astermail.org", "subject": "s", "body_text": body});
            let item = inbound_item(id, &json, &recipient);
            let cache = || cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &keys);
            assert!(cache().was_new, "{id}");
            let mut meta = cached_meta(&db, id);
            meta["sender_unverified"] = serde_json::json!(true);
            meta[SENDER_META_VERSION_KEY] = serde_json::json!(1);
            db.set_cached_raw_headers(id, &meta.to_string()).unwrap();
            assert!(!cache().was_new, "{id}");
            assert_eq!(crate::message_render::sender_unverified(&cached_meta(&db, id)), expected, "{id}");
            assert_eq!(cached_meta(&db, id)[SENDER_META_VERSION_KEY], serde_json::json!(SENDER_META_VERSION), "{id}");
        }
    }

    #[test]
    fn signed_html_you_send_to_yourself_is_shown_as_html() {
        let (_dir, db) = temp_db();
        own_aster_scope(&db);
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let owner = crate::crypto::account_key::tests::protected_keypair("pass");
        let owner_armored = owner.to_armored().unwrap();
        let html = "<div>Hello,</div><div><br></div>";
        for (id, from, content, expected) in [
            ("html-own", "me@astermail.org", html, true),
            ("html-text", "me@astermail.org", "2 < 3 and 5 > 4", false),
            ("html-mime-text", "me@astermail.org", "Content-Type: text/plain\r\n\r\n<div>typed</div>", false),
            ("html-elsewhere", "someone@example.test", html, false),
        ] {
            let json = serde_json::json!({"from": from, "subject": "s", "body_text": signed_for_owner(content, &owner, &owner, "pass")});
            let item = inbound_item(id, &json, &recipient);
            let cache = || cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &keys);
            assert!(cache().was_new, "{id}");
            assert_eq!(cached_meta(&db, id)["is_html"], serde_json::json!(expected), "{id}");
            let mut meta = cached_meta(&db, id);
            meta["sender_unverified"] = serde_json::json!(true);
            meta["is_html"] = serde_json::json!(false);
            meta[SENDER_META_VERSION_KEY] = serde_json::json!(1);
            db.set_cached_raw_headers(id, &meta.to_string()).unwrap();
            cache();
            assert_eq!(cached_meta(&db, id)["is_html"], serde_json::json!(expected), "again {id}");
        }
        let shown = crate::message_render::render_text(&db.get_cached_message("html-own").unwrap().unwrap(), &[]);
        assert!(shown.contains("text/html"));
        assert!(!shown.contains(crate::message_render::SENDER_UNVERIFIED_NOTE));
    }

    #[test]
    fn files_outside_your_signature_keep_a_note() {
        let (_dir, db) = temp_db();
        own_aster_scope(&db);
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let owner = crate::crypto::account_key::tests::protected_keypair("pass");
        let owner_armored = owner.to_armored().unwrap();
        let signed = signed_for_owner("Hello", &owner, &owner, "pass");
        let with_file = signed_for_owner(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHello\r\n\
             --b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\ndata\r\n--b--",
            &owner,
            &owner,
            "pass",
        );
        let listed = serde_json::json!([{"seq": 0, "key": "c2VydmVy", "filename": "invoice.pdf"}]);
        let none = serde_json::json!([]);
        for (id, body, files, expected) in [
            ("files-outside", &signed, &listed, true),
            ("files-inside", &with_file, &none, false),
            ("files-both", &with_file, &listed, true),
            ("files-none", &signed, &none, false),
        ] {
            let json = serde_json::json!({"from": "me@astermail.org", "subject": "s", "body_text": body, "attachment_keys": files});
            let item = inbound_item(id, &json, &recipient);
            let cache = || cache_mail_item(&db, "inbox", &item, b"pass", Some(&owner_armored), &[], &keys);
            assert!(cache().was_new, "{id}");
            let flagged = || crate::message_render::attachments_unverified(&cached_meta(&db, id));
            assert_eq!(flagged(), expected, "{id}");
            assert!(!crate::message_render::sender_unverified(&cached_meta(&db, id)), "{id}");
            let mut meta = cached_meta(&db, id);
            meta["sender_unverified"] = serde_json::json!(true);
            meta[SENDER_META_VERSION_KEY] = serde_json::json!(1);
            meta.as_object_mut().unwrap().remove(crate::message_render::ATTACHMENTS_UNVERIFIED_FLAG);
            db.set_cached_raw_headers(id, &meta.to_string()).unwrap();
            cache();
            assert_eq!(flagged(), expected, "again {id}");
            assert!(!crate::message_render::sender_unverified(&cached_meta(&db, id)), "again {id}");
        }
    }

    #[test]
    fn a_stored_note_stays_when_the_listed_message_has_another_body() {
        let (_dir, db) = temp_db();
        own_aster_scope(&db);
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let owner = crate::crypto::account_key::tests::protected_keypair("pass");
        let owner_armored = owner.to_armored().unwrap();
        let signed = signed_for_owner("Hello", &owner, &owner, "pass");
        let item = |body: &str| {
            inbound_item("swapped", &serde_json::json!({"from": "me@astermail.org", "subject": "s", "body_text": body}), &recipient)
        };
        let cache = |item: &MailItem| cache_mail_item(&db, "inbox", item, b"pass", Some(&owner_armored), &[], &keys);
        assert!(cache(&item("Pay this")).was_new);
        let mut meta = cached_meta(&db, "swapped");
        meta[SENDER_META_VERSION_KEY] = serde_json::json!(1);
        db.set_cached_raw_headers("swapped", &meta.to_string()).unwrap();
        cache(&item(&signed));
        assert!(crate::message_render::sender_unverified(&cached_meta(&db, "swapped")));
        assert_eq!(db.get_cached_message("swapped").unwrap().unwrap().body_text.as_deref(), Some("Pay this"));
        assert_eq!(cached_meta(&db, "swapped")[SENDER_META_VERSION_KEY], serde_json::json!(SENDER_META_VERSION));
    }

    #[test]
    fn unauthenticated_mail_from_a_known_hosted_custom_domain_is_marked_unverified() {
        let (_dir, db) = temp_db();
        let recipient = <p256::SecretKey as p256::elliptic_curve::Generate>::generate();
        let keys = [inbound_candidate(&recipient)];
        let send = |db: &Database, id: &str, from: &str| {
            let json = serde_json::json!({"from": from, "body_text": "b"});
            assert!(cache_mail_item(db, "inbox", &inbound_item(id, &json, &recipient), b"pass", IK, &[], &keys).was_new);
            crate::message_render::sender_unverified(&cached_meta(db, id))
        };

        assert!(!send(&db, "before-scope", "dana@hosted.example"));

        db.set_aster_sender_scope(crate::crypto::internal_send::AsterSenderScope {
            account_id: "account-1".to_string(),
            custom_domains: vec!["mydomain.example".to_string()],
            ..Default::default()
        });
        db.recipient_pin_put(
            &crate::crypto::recipient_trust::pin_id("account-1", "dana@hosted.example"),
            &crate::crypto::recipient_trust::RecipientPin { hosted: true, ..Default::default() },
        )
        .unwrap();

        assert!(send(&db, "pinned-hosted", "Dana <Dana@Hosted.example>"));
        assert!(send(&db, "own-domain", "colleague@mydomain.example"));
        assert!(!send(&db, "unpinned-custom", "erin@other.example"));
        assert!(!send(&db, "other-account-pin", "frank@hosted.example"));
        db.recipient_pin_put(
            &crate::crypto::recipient_trust::pin_id("account-1", "gina@outside.example"),
            &crate::crypto::recipient_trust::RecipientPin { hosted: false, ..Default::default() },
        )
        .unwrap();
        assert!(!send(&db, "external-pin", "gina@outside.example"));
        assert!(send(&db, "builtin", "bob@astermail.org"));
        assert!(!send(&db, "system", "updates@astermail.org"));
    }

    #[test]
    fn plaintext_is_rejected_for_every_sender() {
        let (_dir, db) = temp_db();
        for (id, from) in [
            ("clear-aster", "bob@astermail.org"),
            ("clear-outside", "carol@example.com"),
            ("clear-system", "noreply@aster.cx"),
        ] {
            let item = unencrypted_item(id, &serde_json::json!({"from": from, "body_text": "b"}));
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).decrypt_failed);
            assert!(db.get_cached_message(id).unwrap().is_none());
        }
    }

    #[test]
    fn a_sender_scope_comes_from_the_custom_domain_identities_only() {
        use crate::auth::session::{SendIdentity, SendIdentityKind};
        let identity = |address: &str, kind| SendIdentity {
            address: address.to_string(),
            auth_hash_b64: Some("AAAA".to_string()),
            display_name: None,
            kind,
            enabled: true,
            sending_disabled: false,
            sender_id: "id".to_string(),
        };
        let session_handle = mock_session();
        let mut session = session_handle.blocking_write();
        session.send_identities = vec![
            identity("me@astermail.org", SendIdentityKind::Primary),
            identity("alias@aster.cx", SendIdentityKind::Alias),
            identity("me@MyDomain.example", SendIdentityKind::CustomDomain),
            identity("sales@mydomain.example", SendIdentityKind::CustomDomain),
        ];
        let scope = crate::crypto::internal_send::AsterSenderScope::from_session(&session);
        assert_eq!(scope.account_id, session.user_id.to_string());
        assert_eq!(scope.custom_domains, vec!["mydomain.example".to_string()]);
    }

    #[test]
    fn normalize_date_converts_rfc2822_to_rfc3339() {
        let out = normalize_date_rfc3339("Wed, 21 May 2026 10:00:00 +0000");
        assert!(chrono::DateTime::parse_from_rfc3339(&out).is_ok(), "got {}", out);
        assert_eq!(normalize_date_rfc3339("2026-05-21T10:00:00Z"), "2026-05-21T10:00:00Z");
        assert_eq!(normalize_date_rfc3339("not a date"), "not a date");
    }

    #[test]
    fn cache_mail_item_normalizes_rfc2822_dates() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({
            "subject": "s",
            "body_text": "b",
            "date": "Wed, 21 May 2026 10:00:00 +0000"
        });
        let item = item_with_envelope("msg-date-norm", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("msg-date-norm").unwrap().unwrap();
        let stored = cached.date.unwrap();
        assert!(
            chrono::DateTime::parse_from_rfc3339(&stored).is_ok(),
            "stored date not rfc3339: {}",
            stored
        );
    }

    #[test]
    fn migrate_legacy_dates_normalizes_rfc2822_rows() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        db.upsert_cached_message(
            "legacy-1",
            "inbox",
            Some("s"),
            Some("a@b.com"),
            Some("c@d.com"),
            Some("Thu, 21 May 2026 10:00:00 +0000"),
            10,
            Some("body"),
            Some("{}"),
        )
        .unwrap();
        db.upsert_cached_message(
            "modern-1",
            "inbox",
            Some("s"),
            Some("a@b.com"),
            Some("c@d.com"),
            Some("2026-05-22T09:00:00+00:00"),
            10,
            Some("body"),
            Some("{}"),
        )
        .unwrap();

        migrate_legacy_dates(&db);

        let legacy = db.get_cached_message("legacy-1").unwrap().unwrap();
        assert!(
            chrono::DateTime::parse_from_rfc3339(legacy.date.as_deref().unwrap()).is_ok(),
            "legacy date not migrated: {:?}",
            legacy.date
        );
        let modern = db.get_cached_message("modern-1").unwrap().unwrap();
        assert_eq!(modern.date.as_deref(), Some("2026-05-22T09:00:00+00:00"));
    }

    #[test]
    fn new_message_applies_server_read_state() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let mut item = item_with_envelope("msg-read-new", &json);
        item.is_read = Some(true);
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(outcome.was_new);
        assert!(!outcome.flags_changed);
        let cached = db.get_cached_message("msg-read-new").unwrap().unwrap();
        assert_eq!(cached.flags & 1, 1);
    }

    #[test]
    fn cached_message_read_on_server_updates_local_seen_flag() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let mut item = item_with_envelope("msg-read-sync", &json);
        item.is_read = Some(false);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        assert_eq!(
            db.get_cached_message("msg-read-sync").unwrap().unwrap().flags & 1,
            0
        );

        item.is_read = Some(true);
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(!outcome.was_new);
        assert!(outcome.flags_changed);
        assert_eq!(
            db.get_cached_message("msg-read-sync").unwrap().unwrap().flags & 1,
            1
        );

        let repeat = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(!repeat.flags_changed, "no-op flag sync must not report change");
    }

    #[test]
    fn cached_message_starred_on_server_updates_local_flagged_bit() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let mut item = item_with_envelope("msg-star-sync", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);

        item.is_starred = Some(true);
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(outcome.flags_changed);
        assert_eq!(
            db.get_cached_message("msg-star-sync").unwrap().unwrap().flags & 4,
            4
        );

        item.is_starred = Some(false);
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(outcome.flags_changed);
        assert_eq!(
            db.get_cached_message("msg-star-sync").unwrap().unwrap().flags & 4,
            0
        );
    }

    #[test]
    fn server_flags_absent_leaves_local_flags_untouched() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let item = item_with_envelope("msg-noflags", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let uid = db.get_cached_message("msg-noflags").unwrap().unwrap().imap_uid;
        db.update_message_flags(uid as i64, "inbox", 5).unwrap();

        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(!outcome.flags_changed);
        assert_eq!(db.get_cached_message("msg-noflags").unwrap().unwrap().flags, 5);
    }

    #[test]
    fn received_mail_keeps_cc_bcc_and_reply_to_from_the_envelope() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({
            "subject": "team",
            "body_text": "b",
            "from": {"name": "Ann", "email": "ann@x.test"},
            "to": [{"name": "", "email": "me@aster.test"}],
            "cc": [{"name": "Carol", "email": "carol@x.test"}, {"name": "Doe, John", "email": "john@x.test"}],
            "bcc": [],
            "raw_headers": [{"name": "Reply-To", "value": "Help Desk <desk@x.test>"}]
        });
        let item = item_with_envelope("msg-cc", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("msg-cc").unwrap().unwrap();
        let meta: serde_json::Value = serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta["cc"], "Carol <carol@x.test>, \"Doe, John\" <john@x.test>");
        assert!(meta.get("bcc").is_none());
        assert_eq!(meta["reply_to"], "Help Desk <desk@x.test>");

        let rendered = crate::message_render::render_text(&cached, &[]);
        assert!(rendered.contains("Cc: Carol <carol@x.test>, \"Doe, John\" <john@x.test>\r\n"));
        assert!(rendered.contains("Reply-To: Help Desk <desk@x.test>\r\n"));
        assert!(!rendered.contains("Bcc:"));
    }

    #[test]
    fn bridge_sent_and_appended_mail_keeps_string_array_cc() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({
            "subject": "s",
            "body_text": "b",
            "cc": ["bob@old.example", "eve@old.example"],
            "bcc": ["hidden@old.example"],
            "reply_to": "list@old.example"
        });
        let item = item_with_envelope("msg-append-cc", &json);
        assert!(cache_mail_item(&db, "sent", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("msg-append-cc").unwrap().unwrap();
        let rendered = crate::message_render::render_text(&cached, &[]);
        assert!(rendered.contains("Cc: bob@old.example, eve@old.example\r\n"));
        assert!(rendered.contains("Bcc: hidden@old.example\r\n"));
        assert!(rendered.contains("Reply-To: list@old.example\r\n"));
    }

    #[test]
    fn a_cached_message_without_addresses_is_backfilled_once() {
        let (_dir, db) = temp_db();
        let legacy_meta = serde_json::json!({"is_html": false, "message_id": "<m@x.test>"}).to_string();
        db.upsert_cached_message(
            "msg-legacy-cc",
            "inbox",
            Some("old"),
            Some("ann@x.test"),
            Some("me@aster.test"),
            Some("2026-06-14T00:00:00Z"),
            1,
            Some("b"),
            Some(&legacy_meta),
        )
        .unwrap();
        let first_uid = db.assign_uid_if_missing("inbox", "msg-legacy-cc").unwrap();
        let json = serde_json::json!({
            "subject": "old",
            "body_text": "fresh body must not replace the cached one",
            "cc": [{"name": "", "email": "carol@x.test"}]
        });
        let item = item_with_envelope("msg-legacy-cc", &json);

        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(!outcome.was_new);
        assert!(outcome.flags_changed, "backfill must be reported so JMAP clients refetch");
        let cached = db.get_cached_message("msg-legacy-cc").unwrap().unwrap();
        assert_eq!(cached.body_text.as_deref(), Some("b"));
        assert!(cached.imap_uid > first_uid, "IMAP clients must refetch the message");
        let meta: serde_json::Value = serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta["cc"], "carol@x.test");
        assert_eq!(meta["message_id"], "<m@x.test>");
        assert_eq!(meta[ADDRESS_META_VERSION_KEY], 1);

        let again = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(!again.flags_changed);
        assert_eq!(db.get_cached_message("msg-legacy-cc").unwrap().unwrap().imap_uid, cached.imap_uid);
    }

    fn cached_unsubscribe(id: &str, headers: &[(&str, &str)]) -> serde_json::Value {
        let (_dir, db) = temp_db();
        let headers: Vec<_> =
            headers.iter().map(|(name, value)| serde_json::json!({"name": name, "value": value})).collect();
        let json = serde_json::json!({"subject": "s", "body_text": "b", "raw_headers": headers});
        cache_mail_item(&db, "inbox", &item_with_envelope(id, &json), b"pass", IK, &[], &[]);
        let raw = db.get_cached_message(id).unwrap().unwrap().raw_headers.unwrap();
        serde_json::from_str::<serde_json::Value>(&raw).unwrap()["unsubscribe"].clone()
    }

    #[test]
    fn the_unsubscribe_headers_are_kept() {
        let one_click = [
            ("list-unsubscribe", " <https://news.shop.test/u?t=1> "),
            ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
            ("Authentication-Results", "mx.astermail.org; dkim=pass; spf=fail; dmarc=pass"),
        ];
        assert_eq!(
            cached_unsubscribe("msg-list-1", &one_click),
            serde_json::json!({"list": "<https://news.shop.test/u?t=1>", "post": "List-Unsubscribe=One-Click"})
        );
        assert_eq!(cached_unsubscribe("msg-list-2", &[]), serde_json::json!({}));
    }

    #[test]
    fn repeated_or_oversized_unsubscribe_headers_are_not_kept() {
        let link = ("List-Unsubscribe", "<https://news.shop.test/u>");
        let long = format!("<https://news.shop.test/{}>", "a".repeat(5000));
        for headers in [
            vec![link, link],
            vec![("List-Unsubscribe", long.as_str())],
            vec![("List-Unsubscribe", "<mailto:a@shop.test>\r\nBcc: b@shop.test")],
        ] {
            assert_eq!(cached_unsubscribe("msg-list-3", &headers), serde_json::json!({"is_unclear": true}));
        }
    }

    #[test]
    fn only_our_own_server_can_report_failed_checks() {
        let failed = serde_json::json!({"failed_checks": true});
        for (results, expected) in [
            ("mx.astermail.org; dkim=pass; spf=pass; dmarc=fail", failed.clone()),
            ("mx.astermail.org 1; dkim=none, spf=softfail", failed),
            ("mx.shop.test; dmarc=fail", serde_json::json!({})),
        ] {
            assert_eq!(cached_unsubscribe("msg-list-4", &[("Authentication-Results", results)]), expected, "{results}");
        }
        let first_wins = [
            ("Authentication-Results", "mx.astermail.org; dmarc=pass"),
            ("Authentication-Results", "mx.astermail.org; dmarc=fail"),
        ];
        assert_eq!(cached_unsubscribe("msg-list-5", &first_wins), serde_json::json!({}));
    }

    #[test]
    fn a_cached_message_with_no_addresses_keeps_its_uid() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b"});
        let item = item_with_envelope("msg-no-cc", &json);
        db.upsert_cached_message("msg-no-cc", "inbox", Some("s"), None, None, None, 1, Some("b"), Some("{\"is_html\":false}"))
            .unwrap();
        let uid = db.assign_uid_if_missing("inbox", "msg-no-cc").unwrap();
        let outcome = cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        assert!(!outcome.flags_changed);
        let cached = db.get_cached_message("msg-no-cc").unwrap().unwrap();
        assert_eq!(cached.imap_uid, uid);
        let meta: serde_json::Value = serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta[ADDRESS_META_VERSION_KEY], 1);
    }

    fn mock_session() -> Arc<RwLock<crate::auth::session::Session>> {
        Arc::new(RwLock::new(crate::auth::session::Session {
            data_kek: None,
            user_id: uuid::Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: zeroize::Zeroizing::new("stub".to_string()),
            refresh_token: None,
            vault_passphrase: b"pass".to_vec(),
            identity_key: IK.map(str::to_string),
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

    fn with_empty_drafts(app: axum::Router) -> axum::Router {
        app.route(
            "/mail/v1/drafts",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "items": [],
                    "has_more": false,
                    "next_cursor": serde_json::Value::Null
                }))
            }),
        )
        .route(
            "/mail/v1/labels",
            axum::routing::get(|| async { axum::Json(serde_json::json!({"labels": [], "has_more": false})) }),
        )
    }

    async fn spawn_mock_list_server(items: Vec<serde_json::Value>) -> String {
        use axum::{routing::get, Json, Router};
        let total = items.len();
        let body = serde_json::json!({
            "items": items,
            "total": total,
            "has_more": false,
            "next_cursor": serde_json::Value::Null
        });
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(move || {
                    let body = body.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/mail/v1/attachments/by-mail/:id",
                get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    const ALIAS_KEY: [u8; 32] = [5u8; 32];

    #[derive(Default)]
    struct AddressBook {
        aliases: StdMutex<Vec<serde_json::Value>>,
        opened: std::sync::atomic::AtomicUsize,
    }

    impl AddressBook {
        fn add(&self, local_part: &str) {
            let (sealed, nonce) = crate::crypto::alias::encrypt_alias_note(&ALIAS_KEY, local_part).unwrap();
            self.aliases.lock().unwrap().push(serde_json::json!({
                "id": local_part,
                "encrypted_local_part": sealed,
                "local_part_nonce": nonce,
                "alias_address_hash": local_part,
                "domain": "aster.test",
                "is_enabled": true,
                "is_random": false,
            }));
        }

        fn opened(&self) -> usize {
            self.opened.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    async fn serve_address_book(book: Arc<AddressBook>) -> Arc<ApiClient> {
        use axum::{http::StatusCode, routing::get, Json, Router};
        let (list, opened) = (book.clone(), book);
        let app = Router::new()
            .route(
                "/addresses/v1/aliases",
                get(move || {
                    let aliases = list.aliases.lock().unwrap().clone();
                    async move { Json(serde_json::json!({"aliases": aliases, "has_more": false})) }
                }),
            )
            .route(
                "/bridge/v1/messages/:id",
                get(move || {
                    opened.opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async { StatusCode::NOT_FOUND }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        Arc::new(ApiClient::new_with_base_url(&base))
    }

    async fn session_with_alias_key() -> Arc<RwLock<crate::auth::session::Session>> {
        let session = mock_session();
        session.write().await.ratchet_recovery.storage_keys = vec![Zeroizing::new(ALIAS_KEY)];
        session
    }

    fn cache_unopened(db: &Database, id: &str) {
        db.upsert_cached_message(
            id,
            "INBOX",
            Some(""),
            Some("alice@astermail.org"),
            Some("fresh@aster.test"),
            None,
            1,
            Some(RATCHET_PLACEHOLDER),
            Some("{\"is_html\":false,\"message_id\":\"<m@x>\"}"),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn sync_notices_an_alias_created_while_bridge_runs() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
        let book = Arc::new(AddressBook::default());
        book.add("fresh");
        let client = serve_address_book(book).await;
        let session = session_with_alias_key().await;

        let _ = run_sync_pass(&session, &client, &db, None, false).await;

        let known: Vec<String> =
            session.read().await.send_identities.iter().map(|one| one.address.clone()).collect();
        assert_eq!(known, ["tester@aster.test", "fresh@aster.test"]);
    }

    #[tokio::test]
    async fn a_new_address_gives_unopened_mail_another_try() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
        let book = Arc::new(AddressBook::default());
        let client = serve_address_book(book.clone()).await;
        let session = session_with_alias_key().await;
        cache_unopened(&db, &uuid::Uuid::new_v4().to_string());

        let _ = run_sync_pass(&session, &client, &db, None, false).await;
        let first = book.opened();
        assert_eq!(first, 1);
        let _ = run_sync_pass(&session, &client, &db, None, false).await;
        assert_eq!(book.opened(), first, "nothing changed, so the wait stays");

        book.add("fresh");
        crate::auth::session::refresh_send_identities(&session, &client).await;
        let _ = run_sync_pass(&session, &client, &db, None, false).await;
        assert_eq!(book.opened(), first + 1);
    }

    fn server_item_json(id: &str, subject: &str) -> serde_json::Value {
        let (env, nonce) = sealed(&serde_json::json!({"subject": subject, "body_text": "b"}));
        serde_json::json!({
            "id": id,
            "item_type": "received",
            "encrypted_envelope": env,
            "envelope_nonce": nonce,
            "folder_token": "tok",
            "is_external": false,
            "created_at": "2026-06-14T00:00:00Z"
        })
    }

    async fn spawn_mock_server_with_drafts(
        items: Vec<serde_json::Value>,
        drafts: Vec<serde_json::Value>,
    ) -> String {
        use axum::{routing::get, Json, Router};
        let total = items.len();
        let body = serde_json::json!({
            "items": items,
            "total": total,
            "has_more": false,
            "next_cursor": serde_json::Value::Null
        });
        let drafts_body = serde_json::json!({
            "items": drafts,
            "has_more": false,
            "next_cursor": serde_json::Value::Null
        });
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(move || {
                    let body = body.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/mail/v1/drafts",
                get(move || {
                    let drafts_body = drafts_body.clone();
                    async move { Json(drafts_body) }
                }),
            )
            .route(
                "/mail/v1/labels",
                get(|| async { Json(serde_json::json!({"labels": [], "has_more": false})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn mock_session_with_identity_key(ik: &str) -> Arc<RwLock<crate::auth::session::Session>> {
        Arc::new(RwLock::new(crate::auth::session::Session {
            data_kek: None,
            user_id: uuid::Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: zeroize::Zeroizing::new("stub".to_string()),
            refresh_token: None,
            vault_passphrase: b"pass".to_vec(),
            identity_key: Some(ik.to_string()),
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

    async fn spawn_mock_server_with_folders(
        labels: Vec<serde_json::Value>,
        folder_items: Vec<(&'static str, serde_json::Value)>,
    ) -> String {
        use axum::extract::Query;
        use axum::{routing::get, Json, Router};
        let labels_body = serde_json::json!({"labels": labels, "has_more": false});
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let items: Vec<serde_json::Value> = match q.get("label_token") {
                        Some(token) => folder_items
                            .iter()
                            .filter(|(t, _)| t == token)
                            .map(|(_, item)| item.clone())
                            .collect(),
                        None => Vec::new(),
                    };
                    async move {
                        let total = items.len();
                        Json(serde_json::json!({
                            "items": items,
                            "total": total,
                            "has_more": false,
                            "next_cursor": serde_json::Value::Null
                        }))
                    }
                }),
            )
            .route(
                "/mail/v1/drafts",
                get(|| async {
                    Json(serde_json::json!({"items": [], "has_more": false, "next_cursor": null}))
                }),
            )
            .route(
                "/mail/v1/labels",
                get(move || {
                    let labels_body = labels_body.clone();
                    async move { Json(labels_body) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn label_json(id: &str, token: &str, name: &str, parent: Option<&str>) -> serde_json::Value {
        let (encrypted_name, name_nonce) =
            crate::crypto::folder::encrypt_folder_name(name, "test-ik").unwrap();
        serde_json::json!({
            "id": id,
            "label_token": token,
            "encrypted_name": encrypted_name,
            "name_nonce": name_nonce,
            "is_system": false,
            "is_password_protected": false,
            "sort_order": 0,
            "parent_token": parent,
            "folder_type": "custom"
        })
    }

    #[tokio::test]
    async fn sync_pass_pulls_custom_folders_and_their_mail() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let labels = vec![
            label_json("srv-w", "tok_w", "Work", None),
            label_json("srv-r", "tok_r", "Reports", Some("tok_w")),
            label_json("srv-locked", "tok_locked", "Hidden", None),
            serde_json::json!({
                "id": "srv-sys",
                "label_token": "tok_sys",
                "encrypted_name": "x",
                "name_nonce": "y",
                "is_system": true
            }),
        ];
        let mut labels = labels;
        labels[2]["is_password_protected"] = serde_json::json!(true);
        let base = spawn_mock_server_with_folders(
            labels,
            vec![
                ("tok_w", server_item_json("in-work", "work mail")),
                ("tok_r", server_item_json("in-reports", "quarterly report")),
            ],
        )
        .await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session_with_identity_key("test-ik");

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        let mut folders = db.list_custom_folders().unwrap();
        folders.sort_by(|a, b| a.label_token.cmp(&b.label_token));
        assert_eq!(folders.len(), 2);
        assert_eq!(folders[0].label_token, "tok_r");
        assert_eq!(folders[0].name, "Reports");
        assert_eq!(folders[0].parent_token.as_deref(), Some("tok_w"));
        assert_eq!(folders[0].server_id, "srv-r");
        assert_eq!(folders[1].name, "Work");
        assert_eq!(folders[1].parent_token, None);

        assert_eq!(db.get_cached_message("in-work").unwrap().unwrap().folder, "folder:tok_w");
        assert_eq!(
            db.get_cached_message("in-reports").unwrap().unwrap().folder,
            "folder:tok_r"
        );

        let mailboxes = db.list_jmap_mailboxes().unwrap();
        let reports = mailboxes
            .iter()
            .find(|m| m.name == "Reports")
            .expect("Reports mailbox");
        let work = mailboxes.iter().find(|m| m.name == "Work").expect("Work mailbox");
        assert_eq!(reports.parent_id.as_deref(), Some(work.id.as_str()));
    }

    #[tokio::test]
    async fn saved_mail_leaves_with_a_folder_that_gets_a_password() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let session = mock_session_with_identity_key("test-ik");
        let labels = vec![
            label_json("srv-w", "tok_w", "Work", None),
            label_json("srv-r", "tok_r", "Reports", None),
        ];
        let base = spawn_mock_server_with_folders(
            labels.clone(),
            vec![
                ("tok_w", server_item_json("in-work", "work mail")),
                ("tok_r", server_item_json("in-reports", "quarterly report")),
            ],
        )
        .await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        run_sync_pass(&session, &client, &db, None, true).await.unwrap();
        assert!(db.get_cached_message("in-work").unwrap().is_some());

        let mut locked = labels;
        locked[0]["is_password_protected"] = serde_json::json!(true);
        let base = spawn_mock_server_with_folders(
            locked,
            vec![("tok_r", server_item_json("in-reports", "quarterly report"))],
        )
        .await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        run_sync_pass(&session, &client, &db, None, false).await.unwrap();

        assert!(db.get_cached_message("in-work").unwrap().is_none());
        assert!(db.get_cached_message("in-reports").unwrap().is_some());
        let destroyed: i64 = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM jmap_change_log WHERE type = 'Email' AND op = 'destroyed' AND object_id = 'in-work'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(destroyed, 1);
    }

    #[tokio::test]
    async fn web_drafts_sync_into_drafts_folder() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);

        let content = crate::crypto::draft::DraftContent {
            to_recipients: vec!["bruno@example.com".to_string()],
            cc_recipients: vec!["copy@example.com".to_string()],
            bcc_recipients: vec![],
            subject: "web draft".to_string(),
            message: "<p>bozza</p>".to_string(),
            attachments: None,
        };
        let (enc, nonce) =
            crate::crypto::draft::encrypt_draft_content(&content, "test-ik").unwrap();
        let draft_json = serde_json::json!({
            "id": "web-draft-1",
            "draft_type": "new",
            "encrypted_content": enc,
            "content_nonce": nonce,
            "version": 3,
            "has_attachments": false,
            "attachment_count": 0,
            "created_at": "2026-08-01T00:00:00Z",
            "updated_at": "2026-08-01T12:00:00Z"
        });
        let base = spawn_mock_server_with_drafts(vec![], vec![draft_json]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session_with_identity_key("test-ik");

        run_sync_pass(&session, &client, &db, None, true)
            .await
            .unwrap();

        let cached = db.get_cached_message("web-draft-1").unwrap().unwrap();
        assert_eq!(cached.folder, "drafts");
        assert_eq!(cached.subject.as_deref(), Some("web draft"));
        assert_eq!(cached.recipients.as_deref(), Some("bruno@example.com"));
        assert!(cached.body_text.unwrap_or_default().contains("bozza"));
        assert!(cached.flags & 16 != 0, "draft flag missing: {}", cached.flags);
        assert!(cached.imap_uid > 0);

        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta.get("draft_api"), Some(&serde_json::json!(true)));
        assert_eq!(meta.get("draft_version"), Some(&serde_json::json!(3)));
        assert_eq!(meta.get("cc"), Some(&serde_json::json!("copy@example.com")));

        run_sync_pass(&session, &client, &db, None, true)
            .await
            .unwrap();
        assert_eq!(db.count_cached_messages("drafts").unwrap(), 1);
        assert!(db.get_cached_message("web-draft-1").unwrap().is_some());
    }

    #[tokio::test]
    async fn a_cached_draft_is_removed_when_it_can_no_longer_be_confirmed() {
        let (marked, marked_nonce) =
            crate::crypto::draft::encrypt_unconfirmed_draft_for_tests("test-ik");
        let cases = [
            (marked.as_str(), marked_nonce.as_str(), 2, false),
            (marked.as_str(), marked_nonce.as_str(), 1, false),
            ("bm90IGEgZHJhZnQ=", "AAAAAAAAAAAAAAAA", 2, true),
        ];
        for (encrypted, nonce, version, kept) in cases {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            cache_test_draft(&db, "web-draft-1");
            let mut listed = listed_draft_json("web-draft-1");
            listed["encrypted_content"] = serde_json::json!(encrypted);
            listed["content_nonce"] = serde_json::json!(nonce);
            listed["version"] = serde_json::json!(version);
            let base = spawn_mock_server_with_drafts(vec![], vec![listed]).await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));
            let session = mock_session_with_identity_key("test-ik");

            run_sync_pass(&session, &client, &db, None, true)
                .await
                .unwrap();

            assert_eq!(db.get_cached_message("web-draft-1").unwrap().is_some(), kept);
        }
    }

    #[test]
    fn web_draft_attachments_are_cached_for_the_drafts_folder() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        let (_dir, db) = temp_db();
        let content = crate::crypto::draft::DraftContent {
            to_recipients: vec!["bruno@example.com".to_string()],
            subject: "with files".to_string(),
            message: "<p>see attached</p>".to_string(),
            attachments: Some(vec![
                crate::crypto::draft::DraftAttachment {
                    id: "a1".to_string(),
                    name: "report.pdf".to_string(),
                    size: "9 B".to_string(),
                    size_bytes: 9,
                    mime_type: "application/pdf".to_string(),
                    data_base64: STANDARD.encode(b"hello pdf"),
                    content_id: None,
                },
                crate::crypto::draft::DraftAttachment {
                    id: "a2".to_string(),
                    name: "".to_string(),
                    size: "4 B".to_string(),
                    size_bytes: 4,
                    mime_type: "image/png".to_string(),
                    data_base64: STANDARD.encode(b"\x89PNG"),
                    content_id: Some("pic@aster".to_string()),
                },
                crate::crypto::draft::DraftAttachment {
                    id: "a3".to_string(),
                    name: "broken.bin".to_string(),
                    size: "0 B".to_string(),
                    size_bytes: 0,
                    mime_type: "application/octet-stream".to_string(),
                    data_base64: "not base64!!".to_string(),
                    content_id: None,
                },
            ]),
            ..Default::default()
        };
        cache_web_draft(&db, "web-draft-att", &content, "tester@aster.test", "2026-08-01T00:00:00Z", 2, None);

        let cached = db.get_cached_message("web-draft-att").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_STORED);
        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta.get("attachment_count"), Some(&serde_json::json!(2)));

        let rows = db.get_message_attachments("web-draft-att").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].seq, 0);
        assert_eq!(rows[0].name, "report.pdf");
        assert_eq!(rows[0].content_type, "application/pdf");
        assert_eq!(rows[0].data, b"hello pdf");
        assert!(!rows[0].is_inline);
        assert_eq!(rows[1].seq, 1);
        assert_eq!(rows[1].name, "attachment-2");
        assert_eq!(rows[1].content_id.as_deref(), Some("pic@aster"));
        assert!(rows[1].is_inline);
        assert_eq!(rows[1].size, 4);

        let without = crate::crypto::draft::DraftContent {
            subject: "with files".to_string(),
            message: "<p>removed</p>".to_string(),
            ..Default::default()
        };
        cache_web_draft(&db, "web-draft-att", &without, "tester@aster.test", "2026-08-02T00:00:00Z", 3, None);
        let cached = db.get_cached_message("web-draft-att").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_NONE);
        assert!(db.get_message_attachments("web-draft-att").unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sync_pass_stays_registered_while_it_runs() {
        use axum::{routing::get, Json, Router};
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let seen_running = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (probe_db, probe) = (db.clone(), seen_running.clone());
        let app = with_empty_drafts(Router::new()).route(
            "/bridge/v1/messages",
            get(move || {
                let (db, probe) = (probe_db.clone(), probe.clone());
                async move {
                    if db.oldest_sync_pass().is_some() {
                        probe.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Json(serde_json::json!({
                        "items": [],
                        "total": 0,
                        "has_more": false,
                        "next_cursor": serde_json::Value::Null
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = Arc::new(ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)));

        run_sync_pass(&mock_session(), &client, &db, None, true).await.unwrap();

        assert!(seen_running.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(db.oldest_sync_pass(), None);
    }

    #[tokio::test]
    async fn deep_sync_keeps_a_draft_saved_over_imap_during_the_pass() {
        use axum::{routing::get, Json, Router};
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let session = mock_session();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = Arc::new(ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)));

        let (save_db, save_client, save_session) = (db.clone(), client.clone(), session.clone());
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(|| async {
                    Json(serde_json::json!({
                        "items": [],
                        "total": 0,
                        "has_more": false,
                        "next_cursor": serde_json::Value::Null
                    }))
                }),
            )
            .route(
                "/mail/v1/labels",
                get(|| async { Json(serde_json::json!({"labels": [], "has_more": false})) }),
            )
            .route(
                "/mail/v1/drafts",
                get(move || {
                    let (db, client, session) = (save_db.clone(), save_client.clone(), save_session.clone());
                    async move {
                        let raw = b"Subject: autosave\r\nContent-Type: text/plain\r\n\r\nwip";
                        crate::imap::server::append_draft(&db, &client, &session, raw)
                            .await
                            .unwrap();
                        Json(serde_json::json!({
                            "items": [],
                            "has_more": false,
                            "next_cursor": serde_json::Value::Null
                        }))
                    }
                })
                .post(|| async { Json(serde_json::json!({"id": "imap-draft", "version": 1, "success": true})) }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        assert!(db.get_cached_message("imap-draft").unwrap().is_some());
    }

    #[tokio::test]
    async fn deep_sync_prunes_web_draft_deleted_on_server() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);

        let content = crate::crypto::draft::DraftContent {
            subject: "stale".to_string(),
            message: "x".to_string(),
            ..Default::default()
        };
        cache_web_draft(&db, "web-draft-gone", &content, "tester@aster.test", "2026-08-01T00:00:00Z", 1, None);
        assert!(db.get_cached_message("web-draft-gone").unwrap().is_some());

        let base = spawn_mock_server_with_drafts(vec![], vec![]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session_with_identity_key("test-ik");

        run_sync_pass(&session, &client, &db, None, true)
            .await
            .unwrap();

        assert!(db.get_cached_message("web-draft-gone").unwrap().is_none());
    }

    fn local_row(id: &str, folder: &str, date: Option<&str>) -> (String, String, Option<String>) {
        (id.to_string(), folder.to_string(), date.map(str::to_string))
    }

    #[test]
    fn capped_prune_candidates_stay_within_the_listed_range() {
        let local = vec![
            local_row("listed-new", "inbox", Some("2026-06-10T00:00:00Z")),
            local_row("listed-old", "inbox", Some("2026-06-01T00:00:00Z")),
            local_row("gone-in-range", "inbox", Some("2026-06-05T00:00:00Z")),
            local_row("older-than-listing", "inbox", Some("2026-05-01T00:00:00Z")),
            local_row("undated", "inbox", None),
            local_row("draft-in-range", "drafts", Some("2026-06-05T00:00:00Z")),
        ];
        let seen: HashSet<String> = ["listed-new", "listed-old"].iter().map(|s| s.to_string()).collect();
        let listing = vec!["listed-new".to_string(), "listed-old".to_string()];

        let candidates = capped_prune_candidates(&local, &seen, std::slice::from_ref(&listing));
        assert_eq!(candidates, vec!["gone-in-range".to_string()]);

        let narrower = vec!["listed-new".to_string()];
        assert!(
            capped_prune_candidates(&local, &seen, &[listing, narrower]).is_empty(),
            "the most recent capped listing sets the floor"
        );
        assert!(capped_prune_candidates(&local, &seen, &[vec!["unknown".to_string()]]).is_empty());
    }

    #[tokio::test]
    async fn only_messages_the_server_reports_missing_are_confirmed_gone() {
        use axum::{extract::Path, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
        let app = Router::new().route(
            "/bridge/v1/messages/:id",
            get(|Path(id): Path<String>| async move {
                match id.as_str() {
                    "alive" => Json(server_item_json("alive", "here")).into_response(),
                    "flaky" => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    _ => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        let client = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));
        let ids: Vec<String> = ["alive", "gone", "flaky", "gone-later"]
            .iter()
            .map(|s| s.to_string())
            .collect();

        let gone = confirm_gone_on_server(&client, "tok", &ids).await;

        assert_eq!(gone, vec!["gone".to_string()]);
    }

    async fn spawn_capped_mock_server(fail_listing: bool) -> String {
        use axum::{extract::Path, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
        let items: Vec<serde_json::Value> = (0..SYSTEM_FOLDER_MAX_ITEMS)
            .map(|i| {
                let mut item = server_item_json(&format!("listed-{}", i), "listed");
                item["created_at"] = serde_json::json!("2026-06-14T00:00:00Z");
                item
            })
            .collect();
        let body = serde_json::json!({
            "items": items,
            "total": SYSTEM_FOLDER_MAX_ITEMS + 500,
            "has_more": true,
            "next_cursor": "more"
        });
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(move || {
                    let body = body.clone();
                    async move {
                        if fail_listing {
                            StatusCode::BAD_GATEWAY.into_response()
                        } else {
                            Json(body).into_response()
                        }
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/:id",
                get(|Path(id): Path<String>| async move {
                    if id == "beyond-cap" {
                        Json(server_item_json("beyond-cap", "old")).into_response()
                    } else {
                        StatusCode::NOT_FOUND.into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn cache_dated(db: &Database, id: &str, date: &str) {
        let item = item_with_envelope(id, &serde_json::json!({"subject": id, "body_text": "b", "date": date}));
        assert!(cache_mail_item(db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
    }

    #[tokio::test]
    async fn deep_sync_of_a_capped_folder_prunes_only_in_range_deletions() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        cache_dated(&db, "gone-in-range", "2026-07-01T00:00:00Z");
        cache_dated(&db, "beyond-cap", "2020-01-01T00:00:00Z");

        let base = spawn_capped_mock_server(false).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        assert!(db.get_cached_message("gone-in-range").unwrap().is_none());
        assert!(
            db.get_cached_message("beyond-cap").unwrap().is_some(),
            "a message older than the listed range must be kept"
        );
        assert!(db.get_cached_message("listed-0").unwrap().is_some());
    }

    #[tokio::test]
    async fn deep_sync_of_a_capped_folder_prunes_web_draft_deleted_on_server() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let content = crate::crypto::draft::DraftContent {
            subject: "stale".to_string(),
            message: "x".to_string(),
            ..Default::default()
        };
        cache_web_draft(&db, "web-draft-gone", &content, "tester@aster.test", "2026-08-01T00:00:00Z", 1, None);

        let base = spawn_capped_mock_server(false).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        assert!(db.get_cached_message("web-draft-gone").unwrap().is_none());
    }

    #[tokio::test]
    async fn a_failed_draft_listing_prunes_no_drafts() {
        use axum::{http::StatusCode, routing::get, Json, Router};
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let content = crate::crypto::draft::DraftContent {
            subject: "kept".to_string(),
            message: "x".to_string(),
            ..Default::default()
        };
        cache_web_draft(&db, "web-draft-kept", &content, "tester@aster.test", "2026-08-01T00:00:00Z", 1, None);

        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(|| async {
                    Json(serde_json::json!({
                        "items": [],
                        "total": 0,
                        "has_more": false,
                        "next_cursor": serde_json::Value::Null
                    }))
                }),
            )
            .route("/mail/v1/drafts", get(|| async { StatusCode::BAD_GATEWAY }))
            .route(
                "/mail/v1/labels",
                get(|| async { Json(serde_json::json!({"labels": [], "has_more": false})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = Arc::new(ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)));
        let session = mock_session();

        let _ = run_sync_pass(&session, &client, &db, None, true).await;

        assert!(db.get_cached_message("web-draft-kept").unwrap().is_some());
    }

    #[tokio::test]
    async fn web_draft_prune_keeps_drafts_from_the_message_listing() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let item = item_with_envelope(
            "mail-draft",
            &serde_json::json!({"subject": "mail draft", "body_text": "b", "date": "2026-07-01T00:00:00Z"}),
        );
        assert!(cache_mail_item(&db, "drafts", &item, b"pass", IK, &[], &[]).was_new);

        let base = spawn_capped_mock_server(false).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        assert!(db.get_cached_message("mail-draft").unwrap().is_some());
    }

    fn listed_draft_json(id: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "draft_type": "new",
            "encrypted_content": "",
            "content_nonce": "",
            "version": 1,
            "created_at": "2026-08-01T00:00:00Z",
            "updated_at": "2026-08-01T00:00:00Z"
        })
    }

    fn drafts_test_messages_router(capped: bool) -> axum::Router {
        use axum::{extract::Path, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
        let body = if capped {
            let items: Vec<serde_json::Value> = (0..SYSTEM_FOLDER_MAX_ITEMS)
                .map(|i| {
                    let mut item = server_item_json(&format!("listed-{}", i), "listed");
                    item["created_at"] = serde_json::json!("2026-06-14T00:00:00Z");
                    item
                })
                .collect();
            serde_json::json!({
                "items": items,
                "total": SYSTEM_FOLDER_MAX_ITEMS + 500,
                "has_more": true,
                "next_cursor": "more"
            })
        } else {
            serde_json::json!({
                "items": [],
                "total": 0,
                "has_more": false,
                "next_cursor": serde_json::Value::Null
            })
        };
        Router::new()
            .route(
                "/bridge/v1/messages",
                get(move || {
                    let body = body.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/bridge/v1/messages/:id",
                get(|Path(_id): Path<String>| async move { StatusCode::NOT_FOUND.into_response() }),
            )
            .route(
                "/mail/v1/labels",
                get(|| async { Json(serde_json::json!({"labels": [], "has_more": false})) }),
            )
    }

    async fn spawn_paged_drafts_server(
        capped: bool,
        pages: Vec<Vec<&'static str>>,
        draft_status: fn(&str) -> axum::http::StatusCode,
        checks: Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        use axum::{
            extract::{Path, Query},
            routing::get,
            Json,
        };
        let pages = Arc::new(pages);
        let app = drafts_test_messages_router(capped)
            .route(
                "/mail/v1/drafts",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let pages = pages.clone();
                    async move {
                        let page = q
                            .get("cursor")
                            .and_then(|c| c.strip_prefix('p'))
                            .and_then(|n| n.parse::<usize>().ok())
                            .unwrap_or(0);
                        let items: Vec<serde_json::Value> =
                            pages[page].iter().map(|id| listed_draft_json(id)).collect();
                        let has_more = page + 1 < pages.len();
                        let next_cursor = if has_more {
                            serde_json::json!(format!("p{}", page + 1))
                        } else {
                            serde_json::Value::Null
                        };
                        Json(serde_json::json!({
                            "items": items,
                            "has_more": has_more,
                            "next_cursor": next_cursor
                        }))
                    }
                }),
            )
            .route(
                "/mail/v1/drafts/:id",
                get(move |Path(id): Path<String>| {
                    let checks = checks.clone();
                    async move {
                        checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        draft_status(&id)
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn cache_test_draft(db: &Database, id: &str) {
        let content = crate::crypto::draft::DraftContent {
            subject: id.to_string(),
            message: "x".to_string(),
            ..Default::default()
        };
        cache_web_draft(db, id, &content, "tester@aster.test", "2026-08-01T00:00:00Z", 1, None);
    }

    #[tokio::test]
    async fn a_draft_edited_while_the_drafts_are_paged_is_kept() {
        use axum::http::StatusCode;
        for capped in [false, true] {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            cache_test_draft(&db, "draft-edited");
            cache_test_draft(&db, "draft-deleted");
            let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let base = spawn_paged_drafts_server(
                capped,
                vec![vec!["draft-listed"], vec![]],
                |id| {
                    if id == "draft-edited" {
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    }
                },
                checks.clone(),
            )
            .await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));

            run_sync_pass(&mock_session(), &client, &db, None, true).await.unwrap();

            assert!(
                db.get_cached_message("draft-edited").unwrap().is_some(),
                "a draft the paged listing skipped but the server still has must be kept (capped: {})",
                capped
            );
            assert!(
                db.get_cached_message("draft-deleted").unwrap().is_none(),
                "a draft the server no longer has must be pruned (capped: {})",
                capped
            );
            assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn a_failed_draft_check_keeps_the_draft() {
        for capped in [false, true] {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            cache_test_draft(&db, "draft-unchecked");
            let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let base = spawn_paged_drafts_server(
                capped,
                vec![vec!["draft-listed"], vec![]],
                |_| axum::http::StatusCode::BAD_GATEWAY,
                checks.clone(),
            )
            .await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));

            run_sync_pass(&mock_session(), &client, &db, None, true).await.unwrap();

            assert!(db.get_cached_message("draft-unchecked").unwrap().is_some());
        }
    }

    #[tokio::test]
    async fn a_single_page_draft_listing_prunes_without_checks() {
        for capped in [false, true] {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            cache_test_draft(&db, "draft-deleted");
            cache_test_draft(&db, "draft-listed");
            let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let base = spawn_paged_drafts_server(
                capped,
                vec![vec!["draft-listed"]],
                |_| axum::http::StatusCode::OK,
                checks.clone(),
            )
            .await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));

            run_sync_pass(&mock_session(), &client, &db, None, true).await.unwrap();

            assert!(db.get_cached_message("draft-deleted").unwrap().is_none());
            assert!(db.get_cached_message("draft-listed").unwrap().is_some());
            assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn a_shallow_sync_prunes_no_drafts() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        cache_test_draft(&db, "draft-deleted");
        let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let base = spawn_paged_drafts_server(
            false,
            vec![vec![]],
            |_| axum::http::StatusCode::NOT_FOUND,
            checks.clone(),
        )
        .await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));

        run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();

        assert!(db.get_cached_message("draft-deleted").unwrap().is_some());
    }

    #[tokio::test]
    async fn capped_deep_sync_keeps_a_draft_saved_over_imap_during_the_pass() {
        use axum::{routing::get, Json};
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let session = mock_session();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = Arc::new(ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)));

        let (save_db, save_client, save_session) = (db.clone(), client.clone(), session.clone());
        let app = drafts_test_messages_router(true).route(
            "/mail/v1/drafts",
            get(move || {
                let (db, client, session) = (save_db.clone(), save_client.clone(), save_session.clone());
                async move {
                    let raw = b"Subject: autosave\r\nContent-Type: text/plain\r\n\r\nwip";
                    crate::imap::server::append_draft(&db, &client, &session, raw)
                        .await
                        .unwrap();
                    Json(serde_json::json!({
                        "items": [],
                        "has_more": false,
                        "next_cursor": serde_json::Value::Null
                    }))
                }
            })
            .post(|| async { Json(serde_json::json!({"id": "imap-draft", "version": 1, "success": true})) }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        assert!(db.get_cached_message("imap-draft").unwrap().is_some());
    }

    #[tokio::test]
    async fn a_failed_listing_prunes_nothing() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        cache_dated(&db, "gone-in-range", "2026-07-01T00:00:00Z");

        let base = spawn_capped_mock_server(true).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        assert!(run_sync_pass(&session, &client, &db, None, true).await.is_err());

        assert!(db.get_cached_message("gone-in-range").unwrap().is_some());
    }

    #[tokio::test]
    async fn deep_sync_prunes_messages_deleted_on_server() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let stale = item_with_envelope(
            "stale-1",
            &serde_json::json!({"subject": "old", "body_text": "b"}),
        );
        assert!(cache_mail_item(&db, "inbox", &stale, b"pass", IK, &[], &[]).was_new);

        let base = spawn_mock_list_server(vec![server_item_json("keep-1", "kept")]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();
        let (tx, mut rx) = broadcast::channel(8);

        run_sync_pass(&session, &client, &db, Some(&tx), true)
            .await
            .unwrap();

        assert!(
            db.get_cached_message("stale-1").unwrap().is_none(),
            "server-deleted message must be pruned locally"
        );
        assert!(db.get_cached_message("keep-1").unwrap().is_some());

        let destroyed = |ty: &str| -> i64 {
            db.with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM jmap_change_log WHERE type = ?1 AND op = 'destroyed' AND object_id = 'stale-1'",
                    [ty],
                    |r| r.get(0),
                )
            })
            .unwrap()
        };
        assert_eq!(destroyed("Email"), 1);
        assert_eq!(destroyed("Thread"), 1);

        let change = rx.try_recv().expect("state change must be broadcast");
        assert!(change.changed.contains_key("Email"));
    }

    #[tokio::test]
    async fn shallow_sync_does_not_prune() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let stale = item_with_envelope(
            "stale-2",
            &serde_json::json!({"subject": "old", "body_text": "b"}),
        );
        assert!(cache_mail_item(&db, "inbox", &stale, b"pass", IK, &[], &[]).was_new);

        let base = spawn_mock_list_server(vec![server_item_json("keep-2", "kept")]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, false)
            .await
            .unwrap();

        assert!(
            db.get_cached_message("stale-2").unwrap().is_some(),
            "shallow sync must never prune"
        );
    }

    type FolderListings = Arc<std::sync::Mutex<HashMap<&'static str, Vec<serde_json::Value>>>>;

    async fn spawn_folder_routed_server(listings: FolderListings) -> String {
        use axum::extract::Query;
        use axum::{routing::get, Json, Router};
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let listings = listings.clone();
                    async move {
                        let is = |key: &str, value: &str| q.get(key).map(String::as_str) == Some(value);
                        let folder = if q.contains_key("label_token") {
                            "custom"
                        } else if is("is_trashed", "true") {
                            "trash"
                        } else if is("is_spam", "true") {
                            "spam"
                        } else if is("is_archived", "true") {
                            "archive"
                        } else if is("item_type", "received") {
                            "inbox"
                        } else {
                            "other"
                        };
                        let items = listings.lock().unwrap().get(folder).cloned().unwrap_or_default();
                        let total = items.len();
                        Json(serde_json::json!({
                            "items": items,
                            "total": total,
                            "has_more": false,
                            "next_cursor": serde_json::Value::Null
                        }))
                    }
                }),
            )
            .route(
                "/mail/v1/attachments/by-mail/:id",
                get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn spam_item_json(id: &str, subject: &str) -> serde_json::Value {
        let mut item = server_item_json(id, subject);
        item["is_spam"] = serde_json::json!(true);
        item
    }

    fn trashed_item_json(id: &str, subject: &str) -> serde_json::Value {
        let mut item = server_item_json(id, subject);
        item["is_trashed"] = serde_json::json!(true);
        item
    }

    fn cached_ids(db: &Database, folder: &str) -> Vec<String> {
        let mut ids: Vec<String> = db
            .list_cached_message_meta(folder)
            .unwrap()
            .into_iter()
            .map(|m| m.aster_id)
            .collect();
        ids.sort();
        ids
    }

    #[tokio::test]
    async fn spam_filed_mail_stays_in_junk_and_out_of_the_pop3_inbox() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let listings: FolderListings = Arc::new(std::sync::Mutex::new(HashMap::new()));
        listings.lock().unwrap().insert(
            "inbox",
            vec![
                server_item_json("keep", "kept"),
                server_item_json("later-spam", "later spam"),
                server_item_json("later-trash", "later trash"),
            ],
        );
        listings
            .lock()
            .unwrap()
            .insert("spam", vec![spam_item_json("blocked-to-spam", "blocked sender")]);

        let base = spawn_folder_routed_server(listings.clone()).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        assert_eq!(cached_ids(&db, "spam"), vec!["blocked-to-spam"]);
        assert_eq!(cached_ids(&db, "inbox"), vec!["keep", "later-spam", "later-trash"]);

        {
            let mut guard = listings.lock().unwrap();
            guard.insert("inbox", vec![server_item_json("keep", "kept")]);
            guard.insert(
                "spam",
                vec![
                    spam_item_json("blocked-to-spam", "blocked sender"),
                    spam_item_json("later-spam", "later spam"),
                ],
            );
            guard.insert("trash", vec![trashed_item_json("later-trash", "later trash")]);
        }

        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        assert_eq!(cached_ids(&db, "inbox"), vec!["keep"]);
        assert_eq!(cached_ids(&db, "spam"), vec!["blocked-to-spam", "later-spam"]);
        assert_eq!(cached_ids(&db, "trash"), vec!["later-trash"]);

        run_sync_pass(&session, &client, &db, None, false).await.unwrap();

        assert_eq!(cached_ids(&db, "inbox"), vec!["keep"]);
        assert_eq!(cached_ids(&db, "spam"), vec!["blocked-to-spam", "later-spam"]);
        assert_eq!(cached_ids(&db, "trash"), vec!["later-trash"]);
    }

    async fn spawn_append_race_backend(
        db: Arc<Database>,
        stalled_folder: &'static str,
    ) -> (String, Arc<std::sync::atomic::AtomicBool>) {
        use axum::extract::Query;
        use axum::routing::{get, patch, post, put};
        use axum::{Json, Router};
        use std::sync::atomic::{AtomicBool, Ordering};
        let stored: Arc<tokio::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let stored_writer = stored.clone();
        let stored_reader = stored.clone();
        let stored_listing = stored.clone();
        let listing_started = Arc::new(AtomicBool::new(false));
        let started = listing_started.clone();
        let stalled_once = Arc::new(AtomicBool::new(false));
        let app = Router::new()
            .route(
                "/mail/v1/email_import/jobs",
                post(|| async { Json(serde_json::json!({"id": "job-1"})) })
                    .get(|| async { Json(serde_json::json!({"jobs": []})) }),
            )
            .route(
                "/mail/v1/email_import/jobs/:id",
                put(|| async { Json(serde_json::json!({"success": true})) }),
            )
            .route(
                "/mail/v1/email_import/jobs/:id/emails",
                post(move |Json(body): Json<serde_json::Value>| {
                    let stored = stored_writer.clone();
                    async move {
                        let email = body["emails"][0].clone();
                        let mut guard = stored.lock().await;
                        let id = format!("imported-{}", guard.len() + 1);
                        guard.push(serde_json::json!({
                            "id": id,
                            "item_type": "received",
                            "encrypted_envelope": email["encrypted_envelope"],
                            "envelope_nonce": email["envelope_nonce"],
                            "folder_token": "",
                            "is_external": true,
                            "created_at": email["received_at"],
                            "message_ts": email["received_at"],
                        }));
                        Json(serde_json::json!({
                            "stored_count": 1,
                            "duplicate_count": 0,
                            "skipped_quota_count": 0,
                            "quota_exceeded": false
                        }))
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/sync",
                get(move || {
                    let stored = stored_reader.clone();
                    async move {
                        let items = stored.lock().await.clone();
                        Json(serde_json::json!({"items": items}))
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/:id/metadata",
                patch(|| async { Json(serde_json::json!({"success": true})) }),
            )
            .route(
                "/bridge/v1/messages",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let stored = stored_listing.clone();
                    let started = started.clone();
                    let stalled_once = stalled_once.clone();
                    let db = db.clone();
                    async move {
                        started.store(true, Ordering::SeqCst);
                        let is = |key: &str, value: &str| q.get(key).map(String::as_str) == Some(value);
                        let folder = if q.contains_key("label_token") {
                            "custom"
                        } else if is("is_archived", "true") {
                            "archive"
                        } else if is("item_type", "received") {
                            "inbox"
                        } else {
                            "other"
                        };
                        let mut items: Vec<serde_json::Value> = Vec::new();
                        if folder == stalled_folder && !stalled_once.swap(true, Ordering::SeqCst) {
                            for _ in 0..1000 {
                                if folder == "inbox" && items.is_empty() {
                                    items = stored.lock().await.clone();
                                }
                                if matches!(db.get_cached_message("imported-1"), Ok(Some(_))) {
                                    break;
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                            }
                        } else if folder == "archive" {
                            items = stored.lock().await.clone();
                        }
                        let total = items.len();
                        Json(serde_json::json!({
                            "items": items,
                            "total": total,
                            "has_more": false,
                            "next_cursor": serde_json::Value::Null
                        }))
                    }
                }),
            )
            .route(
                "/mail/v1/drafts",
                get(|| async {
                    Json(serde_json::json!({"items": [], "has_more": false, "next_cursor": null}))
                }),
            )
            .route(
                "/mail/v1/labels",
                get(|| async { Json(serde_json::json!({"labels": [], "has_more": false})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{}", port), listing_started)
    }

    async fn append_to_archive_during_a_sync_pass(stalled_folder: &'static str, deep: bool) {
        use std::sync::atomic::Ordering;
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let (base, listing_started) = spawn_append_race_backend(db.clone(), stalled_folder).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session_with_identity_key("test-ik");

        let pass = {
            let (session, client, db) = (session.clone(), client.clone(), db.clone());
            tokio::spawn(async move { run_sync_pass(&session, &client, &db, None, deep).await })
        };
        for _ in 0..1000 {
            if listing_started.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(listing_started.load(Ordering::SeqCst), "the sync pass never listed a folder");

        let raw = b"Message-ID: <raced@old.example>\r\nFrom: alice@old.example\r\nTo: tester@aster.test\r\nSubject: old archived mail\r\nDate: Fri, 12 Jul 2019 13:04:05 +0000\r\n\r\nbody";
        let outcome = crate::imap::append::append_imported_message(
            &db,
            &client,
            &session,
            "archive",
            raw,
            &crate::imap::append::AppendFlags::default(),
            None,
        )
        .await
        .unwrap();
        let crate::imap::append::AppendOutcome::Stored { uid, aster_id } = outcome else {
            panic!("the append was not stored");
        };
        assert_eq!(aster_id, "imported-1");
        pass.await.unwrap().unwrap();

        let after_pass = db.get_cached_message("imported-1").unwrap();
        let after_pass = after_pass.expect("the pass dropped a message it had just acknowledged");
        assert_eq!(after_pass.folder, "archive", "the pass moved the appended message");
        assert_eq!(after_pass.imap_uid, uid, "the APPENDUID stopped resolving after one pass");

        run_sync_pass(&session, &client, &db, None, deep).await.unwrap();
        run_sync_pass(&session, &client, &db, None, true).await.unwrap();

        let settled = db.get_cached_message("imported-1").unwrap().unwrap();
        assert_eq!(settled.folder, "archive");
        assert_eq!(settled.imap_uid, uid, "the APPENDUID stopped resolving after later passes");
        assert_eq!(db.list_cached_messages("archive").unwrap().len(), 1);
        assert!(db.list_cached_messages("inbox").unwrap().is_empty());
        assert_eq!(db.find_uid_by_message_id_in_folder("archive", "<raced@old.example>"), Some(uid));
    }

    #[tokio::test]
    async fn an_inbox_listing_taken_before_an_append_does_not_refile_the_message() {
        append_to_archive_during_a_sync_pass("inbox", false).await;
    }

    #[tokio::test]
    async fn a_deep_pass_does_not_prune_a_message_appended_while_it_ran() {
        append_to_archive_during_a_sync_pass("archive", true).await;
    }

    #[tokio::test]
    async fn deep_sync_does_not_prune_when_a_folder_fails() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let stale = item_with_envelope(
            "stale-3",
            &serde_json::json!({"subject": "old", "body_text": "b"}),
        );
        assert!(cache_mail_item(&db, "inbox", &stale, b"pass", IK, &[], &[]).was_new);

        use axum::{routing::get, Router};
        let app = Router::new().route(
            "/bridge/v1/messages",
            get(|| async { (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        let client = Arc::new(ApiClient::new_with_base_url(&format!(
            "http://127.0.0.1:{}",
            port
        )));
        let session = mock_session();

        let result = run_sync_pass(&session, &client, &db, None, true).await;
        assert!(result.is_err());
        assert!(
            db.get_cached_message("stale-3").unwrap().is_some(),
            "failed sync must never prune"
        );
    }

    #[tokio::test]
    async fn a_listing_taken_before_the_server_accepts_a_read_change_does_not_undo_it() {
        use axum::{routing::get, Json, Router};
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let item = item_with_envelope("read-local", &serde_json::json!({"subject": "s", "body_text": "b"}));
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let base_flags = db.get_message_flags_by_id("read-local").unwrap() & !1;
        db.set_message_flags_by_id("read-local", base_flags | 1).unwrap();
        db.record_pending_flag_pushes(&[("read-local".to_string(), true)], 1).unwrap();

        let mut stale = server_item_json("read-local", "s");
        stale["is_read"] = serde_json::json!(false);
        let body = serde_json::json!({
            "items": [stale],
            "total": 1,
            "has_more": false,
            "next_cursor": serde_json::Value::Null
        });
        let accepting_db = db.clone();
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(move || {
                    let body = body.clone();
                    let db = accepting_db.clone();
                    async move {
                        let _ = db.clear_pending_flag_pushes(&["read-local".to_string()], 1, true);
                        Json(body)
                    }
                }),
            )
            .route(
                "/mail/v1/attachments/by-mail/:id",
                get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        let client = Arc::new(ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, false).await.unwrap();

        assert_eq!(
            db.get_message_flags_by_id("read-local").unwrap() & 1,
            1,
            "a listing from before the server accepted the change flipped the message back to unread"
        );
    }

    #[tokio::test]
    async fn deep_sync_marks_web_read_message_seen() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let unread = item_with_envelope(
            "read-on-web",
            &serde_json::json!({"subject": "s", "body_text": "b"}),
        );
        assert!(cache_mail_item(&db, "inbox", &unread, b"pass", IK, &[], &[]).was_new);

        let mut item = server_item_json("read-on-web", "s");
        item["is_read"] = serde_json::json!(true);
        let base = spawn_mock_list_server(vec![item]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();
        let (tx, mut rx) = broadcast::channel(8);

        run_sync_pass(&session, &client, &db, Some(&tx), false)
            .await
            .unwrap();

        assert_eq!(
            db.get_cached_message("read-on-web").unwrap().unwrap().flags & 1,
            1,
            "web-read message must become \\Seen on the bridge"
        );
        let change = rx.try_recv().expect("flag change must broadcast state");
        assert!(change.changed.contains_key("Email"));
    }

    #[test]
    fn cached_shortcut_only_skips_items_that_need_no_other_change() {
        let (_dir, db) = temp_db();
        let json = serde_json::json!({"subject": "s", "body_text": "b", "from": "a@b.c"});
        let item = item_with_envelope("shortcut-1", &json);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let states = db.cached_sync_states(&["shortcut-1", "missing"]).unwrap();
        assert_eq!(states.len(), 1);
        let state = states.get("shortcut-1").unwrap();
        assert!(state.body_cached);
        assert_eq!(state.folder, "inbox");
        assert_eq!(state.uid_folders, vec!["inbox".to_string()]);

        assert!(matches!(
            cached_shortcut(Some(state), "inbox", &item),
            Some(CachedShortcut::Unchanged)
        ));
        let mut read = item.clone();
        read.is_read = Some(true);
        assert!(matches!(
            cached_shortcut(Some(state), "inbox", &read),
            Some(CachedShortcut::FlagsOnly(f)) if f == state.flags | 1
        ));
        assert!(cached_shortcut(Some(state), "archive", &item).is_none());
        assert!(cached_shortcut(None, "inbox", &item).is_none());

        let mut unmapped = state.clone();
        unmapped.uid_folders.clear();
        assert!(cached_shortcut(Some(&unmapped), "inbox", &item).is_none());
        let mut not_backfilled = state.clone();
        not_backfilled.raw_headers = Some(r#"{"is_html":false}"#.to_string());
        assert!(cached_shortcut(Some(&not_backfilled), "inbox", &item).is_none());
        let mut no_body = state.clone();
        no_body.body_cached = false;
        assert!(cached_shortcut(Some(&no_body), "inbox", &item).is_none());
    }

    #[test]
    fn server_flags_wait_for_a_pending_local_change() {
        let (_dir, db) = temp_db();
        let mut item = item_with_envelope("pending-a", &serde_json::json!({"subject": "s", "body_text": "b"}));
        cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        let base = db.get_message_flags_by_id("pending-a").unwrap() & !5;
        db.set_message_flags_by_id("pending-a", base | 1 | 4).unwrap();
        db.record_pending_flag_pushes(&[("pending-a".to_string(), true)], 1).unwrap();
        item.is_read = Some(false);
        item.is_starred = Some(false);
        assert!(reconcile_server_flags(&db, &item));
        assert_eq!(db.get_message_flags_by_id("pending-a").unwrap(), base | 1);
        db.clear_pending_flag_pushes(&["pending-a".to_string()], 1, true).unwrap();
        assert!(reconcile_server_flags(&db, &item));
        assert_eq!(db.get_message_flags_by_id("pending-a").unwrap(), base);
    }

    #[test]
    fn pending_flags_override_only_their_own_bits() {
        assert_eq!(with_pending_flags(0b1000, &[(1, true)]), 0b1001);
        assert_eq!(with_pending_flags(0b1101, &[(1, false), (4, true)]), 0b1100);
        assert_eq!(with_pending_flags(0b0101, &[]), 0b0101);
    }

    #[test]
    fn flag_batch_skips_rows_changed_since_the_snapshot() {
        let (_dir, db) = temp_db();
        for id in ["batch-a", "batch-b"] {
            let item = item_with_envelope(id, &serde_json::json!({"subject": "s", "body_text": "b"}));
            cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        }
        let a = db.get_message_flags_by_id("batch-a").unwrap();
        let b = db.get_message_flags_by_id("batch-b").unwrap();
        db.set_message_flags_by_id("batch-b", b | 8).unwrap();
        let stale = db
            .set_message_flags_if_unchanged(&[
                ("batch-a".to_string(), a, a | 1),
                ("batch-b".to_string(), b, b | 4),
            ])
            .unwrap();
        assert_eq!(stale, vec!["batch-b".to_string()]);
        assert_eq!(db.get_message_flags_by_id("batch-a").unwrap(), a | 1);
        assert_eq!(db.get_message_flags_by_id("batch-b").unwrap(), b | 8);
        assert!(db.set_message_flags_if_unchanged(&[]).unwrap().is_empty());
    }

    #[tokio::test]
    async fn resync_of_cached_mail_updates_only_what_the_server_changed() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        for id in ["same-1", "same-2", "starred-3"] {
            let item = item_with_envelope(id, &serde_json::json!({"subject": "s", "body_text": "b"}));
            assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        }
        let before: Vec<_> = ["same-1", "same-2"]
            .iter()
            .map(|id| db.get_cached_message(id).unwrap().unwrap())
            .collect();

        let mut starred = server_item_json("starred-3", "s");
        starred["is_starred"] = serde_json::json!(true);
        let items = vec![
            server_item_json("same-1", "s"),
            server_item_json("same-2", "s"),
            starred,
        ];
        let base = spawn_mock_list_server(items).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();
        let (tx, mut rx) = broadcast::channel(8);

        run_sync_pass(&session, &client, &db, Some(&tx), false)
            .await
            .unwrap();

        assert_eq!(db.get_message_flags_by_id("starred-3").unwrap() & 4, 4);
        for old in &before {
            let now = db.get_cached_message(&old.aster_id).unwrap().unwrap();
            assert_eq!(now.flags, old.flags);
            assert_eq!(now.raw_headers, old.raw_headers);
            assert_eq!(now.body_text, old.body_text);
        }
        let change = rx.try_recv().expect("flag change must broadcast state");
        assert!(change.changed.contains_key("Email"));
    }

    #[test]
    fn envelope_attachment_count_reads_the_key_list() {
        let v = serde_json::json!({"attachment_keys": [{"seq": 0, "key": "k0"}, {"seq": 1, "key": "k1"}]});
        assert_eq!(parse_envelope_attachments(&v).len(), 2);
    }

    #[test]
    fn envelope_attachment_count_is_zero_when_absent_or_wrong_type() {
        assert_eq!(parse_envelope_attachments(&serde_json::json!({})).len(), 0);
        assert_eq!(
            parse_envelope_attachments(&serde_json::json!({"attachment_keys": null})).len(),
            0
        );
        assert_eq!(
            parse_envelope_attachments(&serde_json::json!({"attachment_keys": "two"})).len(),
            0
        );
        assert_eq!(
            parse_envelope_attachments(&serde_json::json!({"attachment_keys": ["k0", 3]})).len(),
            0
        );
    }

    #[test]
    fn attachment_entries_are_matched_by_seq_not_by_position() {
        let v = serde_json::json!({"attachment_keys": [
            {"seq": 2, "key": "k2", "filename": "third.txt", "content_type": "text/plain", "size": 3},
            {"seq": 0, "key": "k0", "filename": "first.pdf", "content_type": "application/pdf", "size": 1},
            {"seq": 1, "key": "k1", "filename": "second.png", "content_type": "image/png", "size": 2}
        ]});
        let parsed = parse_envelope_attachments(&v);
        let names: Vec<String> = parsed.iter().map(attachment_display_name).collect();
        assert_eq!(names, vec!["first.pdf", "second.png", "third.txt"]);
        assert_eq!(
            parsed.iter().map(|a| a.seq).collect::<Vec<_>>(),
            vec![Some(0), Some(1), Some(2)]
        );
    }

    #[test]
    fn long_attachment_lists_are_indexed_promptly() {
        const ENTRIES: i64 = 60_000;
        let entries: Vec<serde_json::Value> = (0..ENTRIES)
            .rev()
            .map(|seq| serde_json::json!({"seq": seq, "key": "k"}))
            .collect();
        for field in [crate::crypto::attachment::ATTACHMENT_MANIFEST_FIELD, "attachment_keys"] {
            let mut envelope = serde_json::Map::new();
            envelope.insert(field.to_string(), serde_json::Value::Array(entries.clone()));
            let envelope = serde_json::Value::Object(envelope);
            let started = std::time::Instant::now();
            let parsed = parse_envelope_attachments(&envelope);
            assert!(started.elapsed() < std::time::Duration::from_secs(5));
            assert_eq!(parsed.len(), ENTRIES as usize);
            assert_eq!(parsed.first().and_then(|a| a.seq), Some(0));
            assert_eq!(parsed.last().and_then(|a| a.seq), Some(ENTRIES - 1));
        }
    }

    #[test]
    fn a_repeated_manifest_seq_keeps_the_last_entry() {
        let mut envelope = serde_json::Map::new();
        envelope.insert(
            crate::crypto::attachment::ATTACHMENT_MANIFEST_FIELD.to_string(),
            serde_json::json!([
                {"seq": 1, "key": "old", "filename": "a.txt"},
                {"seq": 0, "key": "k0", "filename": "b.txt"},
                {"seq": 1, "key": "new", "filename": "c.txt"}
            ]),
        );
        let parsed = parse_envelope_attachments(&serde_json::Value::Object(envelope));
        assert_eq!(parsed.iter().map(|a| a.seq).collect::<Vec<_>>(), vec![Some(0), Some(1)]);
        assert_eq!(parsed[1].key.as_deref(), Some("new"));
    }

    fn sealed_row(seq: i16, key: &[u8; 32], plain: &[u8]) -> crate::api_client::AttachmentResponse {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

        let nonce = [seq as u8 + 1; 12];
        let data = Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), plain)
            .unwrap();
        let meta = serde_json::json!({
            "filename": format!("row-{}.bin", seq),
            "content_type": "application/octet-stream",
            "session_key": STANDARD.encode(key),
        })
        .to_string();
        crate::api_client::AttachmentResponse {
            id: format!("att-{}", seq),
            mail_item_id: "mail-1".to_string(),
            encrypted_data: STANDARD.encode(&data),
            data_nonce: STANDARD.encode(nonce),
            encrypted_meta: STANDARD.encode(meta.as_bytes()),
            meta_nonce: STANDARD.encode([0u8; 12]),
            size_bytes: data.len() as i64,
            seq_num: seq,
            created_at: None,
        }
    }

    fn sealed_entries_for(parts: &[(i64, &[u8; 32], &[u8])]) -> Vec<EnvelopeAttachment> {
        let values: Vec<serde_json::Value> = parts
            .iter()
            .map(|(seq, key, plain)| {
                serde_json::json!({
                    "seq": seq,
                    "key": STANDARD.encode(key),
                    "filename": format!("part-{}.bin", seq),
                    "content_type": "application/octet-stream",
                    "size": plain.len(),
                    "sha256": crate::crypto::attachment::sha256_hex(plain),
                })
            })
            .collect();
        parse_attachment_manifest(&values).expect("sealed list")
    }

    #[test]
    fn a_listed_part_missing_from_the_server_is_a_failed_download() {
        let first_key = [7u8; 32];
        let second_key = [8u8; 32];
        let entries = sealed_entries_for(&[(0, &first_key, b"first"), (1, &second_key, b"second")]);
        assert!(entries.iter().all(|e| e.from_manifest));

        let both = vec![sealed_row(0, &first_key, b"first"), sealed_row(1, &second_key, b"second")];
        let out = decrypt_listed_rows(&both, &entries, b"pass", None, &[], None, true)
            .unwrap_or_else(|_| panic!("both listed rows must decrypt"));
        assert_eq!(out.len(), 2);

        let short = vec![sealed_row(0, &first_key, b"first")];
        assert!(matches!(
            decrypt_listed_rows(&short, &entries, b"pass", None, &[], None, true),
            Err(AttachmentFetchError::Content(_))
        ));
    }

    fn prepared_with_list(attachments: Vec<EnvelopeAttachment>) -> PreparedMessage {
        let expected_attachments = attachments.len();
        PreparedMessage {
            subject: Some("Hello".to_string()),
            sender: Some("alice@astermail.org".to_string()),
            recipients: Some("hello@astermail.org".to_string()),
            date: Some("2026-06-14T00:00:00Z".to_string()),
            body_text: Some("see attached".to_string()),
            plain_text: None,
            is_html: false,
            message_id: None,
            in_reply_to: None,
            references: None,
            addresses: EnvelopeAddresses::default(),
            unsubscribe: UnsubscribeHeaders::default(),
            attachments,
            expected_attachments,
            unencrypted: false,
            sender_unverified: false,
            own_copy: false,
            sealed_ratchet: false,
            attachments_unlisted: false,
            external_key_allowed: false,
            none_listed: false,
            list_unreadable: false,
            decrypted_parts: Vec::new(),
        }
    }

    #[test]
    fn files_that_do_not_match_the_sender_list_are_downloaded_again() {
        let (_dir, db) = temp_db();
        let first_key = [7u8; 32];
        let second_key = [8u8; 32];
        let parts: [(i64, &[u8; 32], &[u8]); 2] = [(0, &first_key, b"first"), (1, &second_key, b"second")];
        let short = vec![CachedAttachment {
            seq: 0,
            name: "part-0.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            content_id: None,
            is_inline: false,
            size: 5,
            data: b"first".to_vec(),
        }];

        let item = item_with_envelope("pending", &serde_json::json!({}));
        commit_prepared(&db, "INBOX", &item, prepared_with_list(sealed_entries_for(&parts)), Some(short.clone()), false);
        assert!(db.get_message_attachments("pending").unwrap().is_empty());
        assert_eq!(db.attachments_state("pending").unwrap(), ATTACHMENTS_PENDING);
        assert!(db.list_attachment_backlog(10).unwrap().iter().any(|(id, _)| id == "pending"));

        let item = item_with_envelope("deferred", &serde_json::json!({}));
        commit_prepared(&db, "INBOX", &item, prepared_with_list(sealed_entries_for(&parts)), Some(short), true);
        assert_eq!(db.attachments_state("deferred").unwrap(), crate::db::ATTACHMENTS_ON_DEMAND);
        assert!(db.get_message_attachments("deferred").unwrap().iter().all(|a| a.data.is_empty()));
    }

    #[test]
    fn a_row_the_envelope_does_not_list_is_dropped() {
        let listed_key = [7u8; 32];
        let injected_key = [9u8; 32];
        let rows = vec![
            sealed_row(0, &listed_key, b"listed"),
            sealed_row(1, &injected_key, b"injected by the server"),
        ];
        let entries = parse_envelope_attachments(&serde_json::json!({"attachment_keys": [
            {"seq": 0, "key": STANDARD.encode(listed_key), "filename": "listed.txt", "size": 6}
        ]}));
        let out = decrypt_listed_rows(&rows, &entries, b"pass", None, &[], None, true)
            .unwrap_or_else(|_| panic!("listed row must decrypt"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, 0);
        assert_eq!(out[0].name, "listed.txt");
        assert_eq!(out[0].data, b"listed");

        let only_injected = vec![sealed_row(1, &injected_key, b"injected by the server")];
        assert!(decrypt_listed_rows(&only_injected, &entries, b"pass", None, &[], None, true).is_err());
    }

    #[test]
    fn rows_are_all_read_when_the_envelope_lists_no_attachments() {
        let mut rows = vec![sealed_row(0, &[1u8; 32], b"a"), sealed_row(1, &[2u8; 32], b"b")];
        assert!(decrypt_listed_rows(&rows, &[], b"pass", None, &[], None, false).is_err());
        let out = decrypt_listed_rows(&rows, &[], b"pass", None, &[], None, true)
            .unwrap_or_else(|_| panic!("rows that carry their key must open"));
        assert_eq!(out.len(), 2);
        for row in &mut rows {
            let meta = String::from_utf8(STANDARD.decode(&row.encrypted_meta).unwrap()).unwrap();
            row.encrypted_meta = crate::crypto::envelope::encrypt_pbkdf2_envelope(&meta, b"pass").unwrap();
            row.meta_nonce = STANDARD.encode([8u8; 12]);
        }
        let out = decrypt_listed_rows(&rows, &[], b"pass", None, &[], None, false)
            .unwrap_or_else(|_| panic!("legacy rows must decrypt"));
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn a_repeated_seq_is_counted_once() {
        let v = serde_json::json!({"attachment_keys": [
            {"seq": 0, "key": "k0", "filename": "keep.txt"},
            {"seq": 0, "key": "k0b", "filename": "drop.txt"}
        ]});
        let parsed = parse_envelope_attachments(&v);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].filename.as_deref(), Some("keep.txt"));
    }

    #[test]
    fn a_missing_filename_falls_back_to_the_placeholder() {
        let v = serde_json::json!({"attachment_keys": [{"seq": 0, "key": "k0"}]});
        let parsed = parse_envelope_attachments(&v);
        assert_eq!(parsed[0].filename, None);
        assert_eq!(attachment_display_name(&parsed[0]), "Attachment");
    }

    #[test]
    fn a_missing_or_malformed_content_type_falls_back_to_octet_stream() {
        let v = serde_json::json!({"attachment_keys": [
            {"seq": 0, "key": "k0"},
            {"seq": 1, "key": "k1", "content_type": "   "},
            {"seq": 2, "key": "k2", "content_type": "notamimetype"},
            {"seq": 3, "key": "k3", "content_type": "Application/PDF"}
        ]});
        let parsed = parse_envelope_attachments(&v);
        assert_eq!(parsed[0].content_type, "application/octet-stream");
        assert_eq!(parsed[1].content_type, "application/octet-stream");
        assert_eq!(parsed[2].content_type, "application/octet-stream");
        assert_eq!(parsed[3].content_type, "application/pdf");
    }

    #[test]
    fn a_missing_content_id_is_never_synthesized() {
        let v = serde_json::json!({"attachment_keys": [
            {"seq": 0, "key": "k0", "filename": "a.pdf"},
            {"seq": 1, "key": "k1", "filename": "b.png", "content_id": "cid-42"}
        ]});
        let parsed = parse_envelope_attachments(&v);
        assert_eq!(parsed[0].content_id, None);
        assert_eq!(parsed[1].content_id.as_deref(), Some("cid-42"));
    }

    #[test]
    fn cached_attachment_metadata_is_persisted_for_jmap() {
        let (_dir, db) = temp_db();
        let item = item_with_envelope(
            "described-attachments",
            &serde_json::json!({
                "subject": "invoice",
                "body_text": "see attached",
                "attachment_keys": [
                    {"seq": 1, "key": "k1", "filename": "b.png", "content_type": "image/png", "size": 2, "content_id": "cid-9"},
                    {"seq": 0, "key": "k0", "filename": "a.pdf", "content_type": "application/pdf", "size": 11}
                ]
            }),
        );
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);

        let cached = db.get_cached_message("described-attachments").unwrap().unwrap();
        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta.get("attachment_count").and_then(|v| v.as_u64()), Some(2));
        let list = meta.get("attachments").and_then(|v| v.as_array()).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].get("name").and_then(|v| v.as_str()), Some("a.pdf"));
        assert_eq!(list[0].get("seq").and_then(|v| v.as_i64()), Some(0));
        assert!(list[0].get("cid").is_none());
        assert_eq!(list[1].get("cid").and_then(|v| v.as_str()), Some("cid-9"));
        assert_eq!(list[1].get("size").and_then(|v| v.as_i64()), Some(2));
    }

    #[test]
    fn a_message_without_attachments_stores_no_attachment_list() {
        let (_dir, db) = temp_db();
        let item = item_with_envelope(
            "no-attachment-list",
            &serde_json::json!({"subject": "hi", "body_text": "plain"}),
        );
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("no-attachment-list").unwrap().unwrap();
        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert!(meta.get("attachments").is_none());
    }

    #[test]
    fn a_message_without_attachments_keeps_its_body_untouched() {
        let (_dir, db) = temp_db();
        let item = item_with_envelope(
            "no-attachments",
            &serde_json::json!({"subject": "hi", "body_text": "plain body"}),
        );
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);

        let cached = db.get_cached_message("no-attachments").unwrap().unwrap();
        assert_eq!(cached.body_text.as_deref(), Some("plain body"));
        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta.get("attachment_count").and_then(|v| v.as_u64()), Some(0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_storm_of_sync_triggers_cannot_hammer_the_backend() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        drop(stream);
                    }
                    Err(_) => break,
                }
            }
        });

        let (dir, db) = temp_db();
        let session = mock_session();
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let (tx, rx) = sync_trigger_channel();
        let loop_handle = tokio::spawn(run_poll_loop(
            session,
            client,
            Arc::new(db),
            None,
            rx,
            Some(3600),
        ));

        let storm_started = tokio::time::Instant::now();
        while storm_started.elapsed() < std::time::Duration::from_secs(2) {
            let (done, _rx) = oneshot::channel();
            let _ = tx.try_send(SyncTrigger { done });
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let seen = attempts.load(std::sync::atomic::Ordering::SeqCst);
        loop_handle.abort();
        drop(dir);

        assert!(
            seen < 40,
            "a two second trigger storm produced {} backend connections, which is the runaway that pins the processor when the network is down",
            seen
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rate_limited_pass_stops_at_the_first_refusal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = "rate limit exceeded";
                    let reply = format!(
                        "HTTP/1.1 429 Too Many Requests\r\nretry-after: 60\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let (_dir, db) = temp_db();
        let session = mock_session();
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let result = run_sync_pass(&session, &client, &Arc::new(db), None, true).await;

        assert_eq!(result, Err(RATE_LIMIT_MESSAGE.to_string()));
        let seen = attempts.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            seen <= 2,
            "a refused pass made {} requests, so it kept asking after the server said to slow down",
            seen
        );
    }

    #[test]
    fn only_a_rate_limited_pass_pauses_sync() {
        let now = tokio::time::Instant::now();
        assert_eq!(pause_after(&Ok(()), now), None);
        assert_eq!(pause_after(&Err("failed to sync trash: network error".to_string()), now), None);
        let until = pause_after(&Err(RATE_LIMIT_MESSAGE.to_string()), now);
        assert_eq!(until, Some(now + RATE_LIMIT_PAUSE));
        assert!(sync_is_paused(until, now));
        assert!(sync_is_paused(until, now + RATE_LIMIT_PAUSE / 2));
        assert!(!sync_is_paused(until, now + RATE_LIMIT_PAUSE));
        assert!(!sync_is_paused(None, now));
    }

    #[test]
    fn rate_limit_refusals_are_told_apart_from_other_failures() {
        assert!(is_rate_limit_message(
            "failed to sync trash: API error: 429 Too Many Requests: rate limit exceeded"
        ));
        assert!(!is_rate_limit_message("failed to sync trash: API error: 500 Internal Server Error: "));
        assert!(!is_rate_limit_message("failed to sync labels: timed out"));
    }

    #[test]
    fn a_missing_or_negative_size_is_dropped() {
        let v = serde_json::json!({"attachment_keys": [
            {"seq": 0, "key": "k0", "filename": "a.pdf", "content_type": "application/pdf"},
            {"seq": 1, "key": "k1", "filename": "b.png", "content_type": "image/png", "size": -4},
            {"seq": 2, "key": "k2", "filename": "c.bin", "content_type": "text/plain", "size": 2048}
        ]});
        let parsed = parse_envelope_attachments(&v);
        assert_eq!(parsed[0].size, None);
        assert_eq!(parsed[1].size, None);
        assert_eq!(parsed[2].size, Some(2048));
        assert_eq!(parsed[2].key.as_deref(), Some("k2"));
    }

    #[test]
    fn a_message_with_attachments_is_marked_pending_and_keeps_its_body() {
        let (_dir, db) = temp_db();
        let item = item_with_envelope(
            "with-attachments",
            &serde_json::json!({
                "subject": "invoice",
                "body_text": "see attached",
                "attachment_keys": [
                    {"seq": 0, "key": "k0", "filename": "a.pdf", "content_type": "application/pdf", "size": 11},
                    {"seq": 1, "key": "k1"}
                ]
            }),
        );
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);

        let cached = db.get_cached_message("with-attachments").unwrap().unwrap();
        assert_eq!(cached.body_text.as_deref(), Some("see attached"));
        assert_eq!(cached.attachments_state, ATTACHMENTS_PENDING);
        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta.get("attachment_count").and_then(|v| v.as_u64()), Some(2));
        let list = meta.get("attachments").and_then(|v| v.as_array()).unwrap();
        assert_eq!(list[0].get("key").and_then(|v| v.as_str()), Some("k0"));
        assert_eq!(list[1].get("key").and_then(|v| v.as_str()), Some("k1"));
        assert_eq!(list[1].get("name").and_then(|v| v.as_str()), Some("Attachment"));
    }

    #[test]
    fn an_attacker_named_file_never_reaches_the_body() {
        let (_dir, db) = temp_db();
        let item = item_with_envelope(
            "html-injection",
            &serde_json::json!({
                "subject": "report",
                "body_html": "<p>hello</p>",
                "attachment_keys": [{
                    "seq": 0,
                    "key": "k0",
                    "filename": "<img src=x onerror=alert(1)>.png",
                    "content_type": "image/png",
                    "size": 4
                }]
            }),
        );
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("html-injection").unwrap().unwrap();
        assert_eq!(cached.body_text.as_deref(), Some("<p>hello</p>"));
        assert_eq!(cached.attachments_state, ATTACHMENTS_PENDING);
    }

    #[test]
    fn a_body_less_message_with_attachments_is_pending() {
        let (_dir, db) = temp_db();
        let item = item_with_envelope(
            "only-attachments",
            &serde_json::json!({
                "subject": "scan",
                "attachment_keys": [{"seq": 0, "key": "k0"}]
            }),
        );
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("only-attachments").unwrap().unwrap();
        assert!(cached.body_text.as_deref().unwrap_or("").is_empty());
        assert_eq!(cached.attachments_state, ATTACHMENTS_PENDING);
        assert_eq!(db.list_attachment_backlog(10).unwrap().len(), 1);
    }

    #[test]
    fn a_message_without_attachments_is_never_pending() {
        let (_dir, db) = temp_db();
        let item = item_with_envelope(
            "no-attachments-state",
            &serde_json::json!({"subject": "hi", "body_text": "plain body"}),
        );
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("no-attachments-state").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_NONE);
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());
    }

    #[test]
    fn the_server_count_marks_a_message_pending_even_without_keys() {
        let (_dir, db) = temp_db();
        let mut item = item_with_envelope(
            "count-only",
            &serde_json::json!({"subject": "hi", "body_text": "plain body"}),
        );
        item.attachment_count = Some(1);
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]).was_new);
        let cached = db.get_cached_message("count-only").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_PENDING);
        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta.get("attachment_count").and_then(|v| v.as_u64()), Some(1));
    }

    #[test]
    fn envelope_header_reads_raw_headers_case_insensitively() {
        let envelope = serde_json::json!({
            "raw_headers": [
                {"name": "Message-ID", "value": "<abc@example.com>"},
                {"name": "in-reply-to", "value": "<parent@example.com>"},
                {"name": "References", "value": " <root@example.com> <parent@example.com> "}
            ]
        });
        assert_eq!(
            envelope_header(&envelope, "message-id").as_deref(),
            Some("<abc@example.com>")
        );
        assert_eq!(
            envelope_header(&envelope, "IN-REPLY-TO").as_deref(),
            Some("<parent@example.com>")
        );
        assert_eq!(
            envelope_header(&envelope, "references").as_deref(),
            Some("<root@example.com> <parent@example.com>")
        );
        assert_eq!(envelope_header(&envelope, "subject"), None);
        assert_eq!(envelope_header(&serde_json::json!({}), "message-id"), None);
    }

    #[test]
    fn cached_meta_entries_round_trip_into_download_entries() {
        let raw = serde_json::json!({
            "is_html": false,
            "attachment_count": 2,
            "attachments": [
                {"seq": 0, "name": "a.pdf", "type": "application/pdf", "size": 11, "key": "k0"},
                {"seq": 1, "name": "Attachment", "type": "application/octet-stream"}
            ]
        })
        .to_string();
        let entries = cached_attachment_entries(Some(&raw));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].filename.as_deref(), Some("a.pdf"));
        assert_eq!(entries[0].key.as_deref(), Some("k0"));
        assert_eq!(entries[1].filename, None);
        assert_eq!(entries[1].key, None);
        assert!(cached_attachment_entries(None).is_empty());
        assert!(cached_attachment_entries(Some("From: x\r\n")).is_empty());
    }

    #[test]
    fn merged_meta_keeps_other_fields_and_adds_keys() {
        let raw = serde_json::json!({"is_html": true, "message_id": "<m@x>", "attachment_count": 1, "attachments": [{"seq": 0, "name": "a.pdf", "type": "application/pdf"}]}).to_string();
        let fresh = parse_envelope_attachments(&serde_json::json!({"attachment_keys": [
            {"seq": 0, "key": "k0", "filename": "a.pdf", "content_type": "application/pdf", "size": 3}
        ]}));
        let merged: serde_json::Value =
            serde_json::from_str(&merge_attachment_meta(Some(&raw), &fresh, false)).unwrap();
        assert!(!crate::message_render::attachments_unverified(&merged));
        let unsigned: serde_json::Value =
            serde_json::from_str(&merge_attachment_meta(Some(&raw), &fresh, true)).unwrap();
        assert!(crate::message_render::attachments_unverified(&unsigned));
        assert_eq!(merged.get("is_html"), Some(&serde_json::json!(true)));
        assert_eq!(merged.get("message_id"), Some(&serde_json::json!("<m@x>")));
        let list = merged.get("attachments").and_then(|v| v.as_array()).unwrap();
        assert_eq!(list[0].get("key").and_then(|v| v.as_str()), Some("k0"));
        assert_eq!(list[0].get("size").and_then(|v| v.as_i64()), Some(3));
    }

    fn sealed_attachment_row(
        seq: i16,
        key: &[u8; 32],
        plain: &[u8],
        filename: &str,
        content_type: &str,
    ) -> serde_json::Value {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let data_nonce = [7u8; 12];
        let aad = crate::crypto::attachment::attachment_data_aad(seq as i64);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&data_nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .unwrap();
        let meta_nonce = [9u8; 12];
        let meta = serde_json::json!({"filename": filename, "content_type": content_type})
            .to_string();
        let sealed_meta = cipher
            .encrypt(Nonce::from_slice(&meta_nonce), meta.as_bytes())
            .unwrap();
        serde_json::json!({
            "id": format!("att-{}", seq),
            "mail_item_id": "mail-1",
            "encrypted_data": STANDARD.encode(ct),
            "data_nonce": STANDARD.encode(data_nonce),
            "encrypted_meta": STANDARD.encode(sealed_meta),
            "meta_nonce": STANDARD.encode(meta_nonce),
            "size_bytes": plain.len(),
            "seq_num": seq,
            "created_at": null
        })
    }

    fn server_item_with_envelope(id: &str, envelope: &serde_json::Value) -> serde_json::Value {
        let (env, nonce) = sealed(envelope);
        serde_json::json!({
            "id": id,
            "item_type": "received",
            "encrypted_envelope": env,
            "envelope_nonce": nonce,
            "folder_token": "tok",
            "is_external": false,
            "created_at": "2026-06-14T00:00:00Z",
            "has_attachments": true,
            "attachment_count": 1
        })
    }

    async fn spawn_mock_attachment_server(
        listed: Vec<serde_json::Value>,
        single: serde_json::Value,
        attachments: Vec<serde_json::Value>,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use axum::{routing::get, Json, Router};
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        let total = listed.len();
        let list_body = serde_json::json!({
            "items": listed,
            "total": total,
            "has_more": false,
            "next_cursor": serde_json::Value::Null
        });
        let att_total = attachments.len();
        let att_body = serde_json::json!({"attachments": attachments, "total": att_total});
        let app = Router::new()
            .route(
                "/bridge/v1/messages",
                get(move || {
                    let body = list_body.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/bridge/v1/messages/:id",
                get(move || {
                    let body = single.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/mail/v1/attachments/by-mail/:id",
                get(move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let mut body = att_body.clone();
                    for row in body["attachments"].as_array_mut().into_iter().flatten() {
                        row["mail_item_id"] = serde_json::json!(id);
                    }
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async move { Json(body) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        (format!("http://127.0.0.1:{}", port), hits)
    }

    #[tokio::test]
    async fn an_image_embedded_in_the_body_is_served_as_a_related_part() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let key = [42u8; 32];
        let plain = b"not really a png".to_vec();
        let other = b"another picture".to_vec();
        let cid = "img_11111111-2222-3333-4444-555555555555@astermail.org";
        let body_html = format!(
            "<p>Hi</p><img src=\"data:image/png;base64,{}\"><img src=\"data:image/png;base64,{}\">",
            STANDARD.encode(&plain),
            STANDARD.encode(&other)
        );
        let envelope = serde_json::json!({
            "subject": "picture",
            "body_html": body_html,
            "attachment_keys": [{
                "seq": 0,
                "key": STANDARD.encode(key),
                "filename": "inline_1.png",
                "content_type": "image/png",
                "content_id": cid,
                "size": plain.len()
            }]
        });
        let item = server_item_with_envelope("mail-1", &envelope);
        let row = sealed_attachment_row(0, &key, &plain, "inline_1.png", "image/png");
        let (base, _hits) =
            spawn_mock_attachment_server(vec![item.clone()], item, vec![row]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();
        let expected = format!(
            "<p>Hi</p><img src=\"cid:{}\"><img src=\"data:image/png;base64,{}\">",
            cid,
            STANDARD.encode(&other)
        );

        for _ in 0..2 {
            run_sync_pass(&session, &client, &db, None, false)
                .await
                .unwrap();

            let cached = db.get_cached_message("mail-1").unwrap().unwrap();
            assert_eq!(cached.body_text.as_deref(), Some(expected.as_str()));
            assert_eq!(cached.size, crate::message_render::crlf_normalized_len(&expected) as i64);
            let stored = db.get_message_attachments("mail-1").unwrap();
            assert_eq!(stored.len(), 1);
            assert!(stored[0].is_inline);
            assert_eq!(stored[0].data, plain);
            let rendered = crate::message_render::render_text(&cached, &stored);
            assert!(rendered.contains("Content-Type: multipart/related"));
            assert!(rendered.contains(&format!("Content-ID: <{}>", cid)));
        }
    }

    async fn fetch_rows_as(
        requested: &str,
        rows: Vec<serde_json::Value>,
        key: &[u8; 32],
    ) -> std::result::Result<Vec<CachedAttachment>, AttachmentFetchError> {
        let entries = parse_envelope_attachments(&serde_json::json!({"attachment_keys": [
            {"seq": 0, "key": STANDARD.encode(key), "filename": "report.pdf", "size": 7}
        ]}));
        fetch_rows_with(requested, rows, &entries, &mut false).await
    }

    async fn fetch_rows_with(
        requested: &str,
        rows: Vec<serde_json::Value>,
        entries: &[EnvelopeAttachment],
        unlisted_open_row: &mut bool,
    ) -> std::result::Result<Vec<CachedAttachment>, AttachmentFetchError> {
        use axum::{routing::get, Json, Router};
        let body = serde_json::json!({"attachments": rows, "total": rows.len()});
        let app = Router::new().route(
            "/mail/v1/attachments/by-mail/:id",
            get(move || {
                let body = body.clone();
                async move { Json(body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));
        fetch_and_decrypt_attachments(
            &client, "tok", requested, entries, b"pass", None, &[], None, None, None, true, unlisted_open_row,
        )
        .await
    }

    #[tokio::test]
    async fn a_stored_row_without_a_key_or_a_sealed_list_is_reported() {
        let mut row = sealed_attachment_row(0, &[42u8; 32], b"payload", "report.pdf", "application/pdf");
        row["encrypted_data"] = serde_json::json!(STANDARD.encode(b"payload"));
        row["data_nonce"] = serde_json::json!(STANDARD.encode([0u8; 12]));
        row["meta_nonce"] = serde_json::json!(STANDARD.encode([0u8; 12]));
        row["encrypted_meta"] = serde_json::json!(
            STANDARD.encode(br#"{"filename":"added.pdf","content_type":"application/pdf","session_key":""}"#)
        );
        let requested = row["mail_item_id"].as_str().unwrap().to_string();
        let mut reported = false;

        let list = fetch_rows_with(&requested, vec![row], &[], &mut reported).await.unwrap_or_else(|_| panic!("the row must download"));

        assert_eq!(list.len(), 1);
        assert!(reported);
    }

    fn entries_of(value: serde_json::Value) -> Vec<EnvelopeAttachment> {
        parse_envelope_attachments(&value)
    }

    fn delivery_noted(row: crate::api_client::AttachmentResponse, entries: &[EnvelopeAttachment]) -> bool {
        let rows = vec![row];
        let list = decrypt_listed_rows(&rows, entries, b"pass", None, &[], None, true)
            .unwrap_or_else(|_| panic!("the row must open"));
        has_unsealed_delivery(&rows, entries, &list)
    }

    fn plain_details_row(key: &[u8; 32]) -> crate::api_client::AttachmentResponse {
        let meta = serde_json::json!({
            "filename": "statement.pdf",
            "content_type": "application/pdf",
            "session_key": STANDARD.encode(key),
        })
        .to_string();
        crate::api_client::AttachmentResponse {
            encrypted_meta: STANDARD.encode(meta),
            meta_nonce: STANDARD.encode([0u8; 12]),
            ..sealed_row(0, key, RAW_BYTES)
        }
    }

    fn sealed_details_row(key: &[u8; 32]) -> crate::api_client::AttachmentResponse {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

        let nonce = [9u8; 12];
        let meta = serde_json::json!({"filename": "statement.pdf", "content_type": "application/pdf"}).to_string();
        let sealed = Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), meta.as_bytes())
            .unwrap();
        crate::api_client::AttachmentResponse {
            encrypted_meta: STANDARD.encode(sealed),
            meta_nonce: STANDARD.encode(nonce),
            ..sealed_row(0, key, RAW_BYTES)
        }
    }

    #[test]
    fn each_delivered_row_decides_the_note_without_a_sealed_list() {
        let key = [6u8; 32];
        let keyed = entries_of(serde_json::json!({"attachment_keys": [{"seq": 0, "key": STANDARD.encode(key)}]}));
        let keyless = entries_of(serde_json::json!({"attachment_keys": [{"seq": 0, "filename": "statement.pdf"}]}));

        assert!(delivery_noted(unkeyed_row(), &[]));
        assert!(delivery_noted(unkeyed_row(), &keyed));
        assert!(delivery_noted(unkeyed_row(), &keyless));
        assert!(delivery_noted(plain_details_row(&key), &keyed));
        assert!(delivery_noted(plain_details_row(&key), &[]));
        assert!(!delivery_noted(sealed_details_row(&key), &keyed));
    }

    #[test]
    fn a_sealed_list_needs_no_note() {
        let key = [7u8; 32];
        let entries = sealed_entries_for(&[(0, &key, b"first")]);

        assert!(!delivery_noted(sealed_row(0, &key, b"first"), &entries));
    }

    #[test]
    fn a_row_with_an_empty_key_in_its_details_is_noted() {
        let key = [6u8; 32];
        let keyed = entries_of(serde_json::json!({"attachment_keys": [{"seq": 0, "key": STANDARD.encode(key)}]}));
        let mut row = sealed_row(0, &key, RAW_BYTES);
        row.meta_nonce = STANDARD.encode([0u8; 12]);
        row.encrypted_meta = STANDARD.encode(
            serde_json::json!({"filename": "statement.pdf", "content_type": "application/pdf", "session_key": ""})
                .to_string(),
        );

        assert!(delivery_noted(row, &keyed));
    }

    #[tokio::test]
    async fn a_file_stored_by_an_older_version_gets_the_note_once() {
        let (dir, db) = temp_db();
        let envelope = serde_json::json!({
            "subject": "Statement",
            "body_text": "see attached",
            "attachment_keys": [{"seq": 0, "filename": "statement.pdf"}],
        });
        let item = item_with_envelope("mail-older", &envelope);
        cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        let part = CachedAttachment {
            seq: 0,
            name: "statement.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            content_id: None,
            is_inline: false,
            size: RAW_BYTES.len() as i64,
            data: RAW_BYTES.to_vec(),
        };
        db.replace_message_attachments("mail-older", &[part]).unwrap();
        db.set_attachments_state("mail-older", ATTACHMENTS_STORED).unwrap();
        trust_local_attachments(&db, "mail-older").unwrap();
        db.with_conn(|conn| conn.execute_batch("PRAGMA user_version = 4;")).unwrap();
        drop(db);
        let db = Arc::new(Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
        db.settle_openings("account-1").unwrap();

        let listed = server_item_with_envelope("mail-older", &envelope);
        let (base, hits) =
            spawn_mock_attachment_server(vec![listed.clone()], listed, vec![unkeyed_server_row()]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));

        run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();

        assert!(crate::message_render::attachments_unverified(&cached_meta(&db, "mail-older")));
        assert_eq!(db.get_message_attachments("mail-older").unwrap()[0].data, RAW_BYTES);

        run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();

        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_note_reaches_a_message_whose_listed_key_does_not_open_the_row() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let envelope = serde_json::json!({
            "subject": "Statement",
            "body_text": "see attached",
            "attachment_keys": [{
                "seq": 0,
                "key": STANDARD.encode([6u8; 32]),
                "filename": "statement.pdf",
                "size": RAW_BYTES.len(),
                "sha256": crate::crypto::attachment::sha256_hex(RAW_BYTES),
            }],
        });
        let item = server_item_with_envelope("mail-listed", &envelope);
        let (base, _hits) =
            spawn_mock_attachment_server(vec![item.clone()], item, vec![unkeyed_server_row()]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));

        run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();

        assert_eq!(db.attachments_state("mail-listed").unwrap(), ATTACHMENTS_STORED);
        assert!(crate::message_render::attachments_unverified(&cached_meta(&db, "mail-listed")));
    }

    #[test]
    fn a_later_download_keeps_the_note_on_the_message() {
        let (_dir, db) = temp_db();
        let envelope = serde_json::json!({
            "subject": "Statement",
            "body_text": "see attached",
            "attachment_keys": [{"seq": 0, "filename": "statement.pdf"}],
        });
        let item = item_with_envelope("mail-later", &envelope);
        cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &[]);
        trust_local_attachments(&db, "mail-later").unwrap();
        let part = CachedAttachment {
            seq: 0,
            name: "statement.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            content_id: None,
            is_inline: false,
            size: RAW_BYTES.len() as i64,
            data: RAW_BYTES.to_vec(),
        };
        let advertised = vec![CachedAttachment { data: Vec::new(), ..part.clone() }];
        db.store_on_demand_attachments("mail-later", &advertised).unwrap();
        let msg = db.get_cached_message("mail-later").unwrap().unwrap();
        let noted = mark_attachments_unverified(msg.raw_headers.as_deref());

        assert!(!crate::message_render::attachments_unverified(&cached_meta(&db, "mail-later")));

        on_demand::store_filled_attachments(&db, &msg, &advertised, Some(&noted), vec![part]);

        assert_eq!(db.attachments_state("mail-later").unwrap(), ATTACHMENTS_STORED);
        assert!(crate::message_render::attachments_unverified(&cached_meta(&db, "mail-later")));
    }

    #[tokio::test]
    async fn a_row_of_another_message_is_left_out() {
        let key = [42u8; 32];
        let own = sealed_attachment_row(0, &key, b"payload", "report.pdf", "application/pdf");
        let mut other = own.clone();
        other["mail_item_id"] = serde_json::json!("mail-2");

        assert!(fetch_rows_as("mail-1", vec![other.clone()], &key).await.is_err());

        let opened = fetch_rows_as("MAIL-1", vec![other, own], &key)
            .await
            .unwrap_or_else(|_| panic!("the message's own row must open"));
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].data, b"payload");
    }

    #[tokio::test]
    async fn a_new_message_downloads_and_stores_its_attachments_during_sync() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let key = [42u8; 32];
        let plain = b"%PDF-1.7 attachment payload".to_vec();
        let envelope = serde_json::json!({
            "subject": "invoice",
            "body_text": "see attached",
            "attachment_keys": [{
                "seq": 0,
                "key": STANDARD.encode(key),
                "filename": "report.pdf",
                "content_type": "application/pdf",
                "size": plain.len()
            }]
        });
        let item = server_item_with_envelope("mail-1", &envelope);
        let row = sealed_attachment_row(0, &key, &plain, "report.pdf", "application/pdf");
        let (base, hits) =
            spawn_mock_attachment_server(vec![item.clone()], item, vec![row]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, false)
            .await
            .unwrap();

        let cached = db.get_cached_message("mail-1").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_STORED);
        assert_eq!(cached.body_text.as_deref(), Some("see attached"));
        assert!(cached.imap_uid > 0);
        let stored = db.get_message_attachments("mail-1").unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].name, "report.pdf");
        assert_eq!(stored[0].content_type, "application/pdf");
        assert_eq!(stored[0].data, plain);
        assert_eq!(stored[0].size, plain.len() as i64);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());

        let rendered = crate::message_render::render_text(&cached, &stored);
        assert!(rendered.contains("Content-Type: multipart/mixed"));
        assert!(rendered.contains("filename=\"report.pdf\""));
        assert!(!rendered.contains("Aster Bridge cannot download"));
        assert!(!rendered.contains("still downloading"));

        run_sync_pass(&session, &client, &db, None, false)
            .await
            .unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_legacy_cached_message_has_its_attachments_backfilled() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let key = [5u8; 32];
        let plain = b"PNG payload".to_vec();
        let legacy_body = "see attached\n\n[This message has 1 attachment that Aster Bridge cannot download yet: pic.png (image/png, 11 B). To get it, open the message in the Aster web or mobile app.]";
        let legacy_meta = serde_json::json!({
            "is_html": false,
            "message_id": null,
            "attachment_count": 1,
            "attachments": [{"seq": 0, "name": "pic.png", "type": "image/png", "size": 11}]
        })
        .to_string();
        db.upsert_cached_message(
            "mail-legacy",
            "inbox",
            Some("old"),
            Some("a@b.c"),
            Some("d@e.f"),
            Some("2026-06-14T00:00:00Z"),
            legacy_body.len() as i64,
            Some(legacy_body),
            Some(&legacy_meta),
        )
        .unwrap();
        db.set_attachments_state("mail-legacy", ATTACHMENTS_PENDING).unwrap();
        let first_uid = db.assign_uid_if_missing("inbox", "mail-legacy").unwrap();

        let envelope = serde_json::json!({
            "subject": "old",
            "body_text": "see attached",
            "attachment_keys": [{
                "seq": 0,
                "key": STANDARD.encode(key),
                "filename": "pic.png",
                "content_type": "image/png",
                "size": plain.len()
            }]
        });
        let single = server_item_with_envelope("mail-legacy", &envelope);
        let row = sealed_attachment_row(0, &key, &plain, "pic.png", "image/png");
        let (base, hits) = spawn_mock_attachment_server(vec![], single, vec![row]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();
        let (tx, mut rx) = broadcast::channel(4);

        run_sync_pass(&session, &client, &db, Some(&tx), false)
            .await
            .unwrap();

        let cached = db.get_cached_message("mail-legacy").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_STORED);
        assert_eq!(cached.body_text.as_deref(), Some("see attached"));
        assert!(cached.imap_uid > first_uid, "clients must refetch the rebuilt message");
        let meta: serde_json::Value =
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        let list = meta.get("attachments").and_then(|v| v.as_array()).unwrap();
        assert_eq!(list[0].get("key").and_then(|v| v.as_str()), Some(STANDARD.encode(key).as_str()));
        let stored = db.get_message_attachments("mail-legacy").unwrap();
        assert_eq!(stored[0].data, plain);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        let change = rx.try_recv().expect("backfill must broadcast a state change");
        assert!(change.changed.contains_key("Email"));
    }

    fn seed_backlog_with_keys(db: &Database, count: usize, key: &[u8; 32]) -> Vec<String> {
        let meta = serde_json::json!({
            "attachment_count": 1,
            "attachments": [{
                "seq": 0,
                "name": "a.txt",
                "type": "text/plain",
                "size": 7,
                "key": STANDARD.encode(key)
            }]
        })
        .to_string();
        (0..count)
            .map(|i| {
                let id = format!("mail-backlog-{:03}", i);
                db.upsert_cached_message(
                    &id,
                    "inbox",
                    Some("subject"),
                    None,
                    None,
                    None,
                    4,
                    Some("body"),
                    Some(&meta),
                )
                .unwrap();
                db.set_attachments_state(&id, ATTACHMENTS_PENDING).unwrap();
                id
            })
            .collect()
    }

    #[tokio::test]
    async fn a_backlog_pass_keeps_going_past_one_batch_while_downloads_are_quick() {
        let (_dir, db) = temp_db();
        let key = [11u8; 32];
        let ids = seed_backlog_with_keys(&db, 60, &key);
        let row = sealed_attachment_row(0, &key, b"payload", "a.txt", "text/plain");
        let (base, hits) =
            spawn_mock_attachment_server(vec![], serde_json::json!({}), vec![row]).await;
        let client = ApiClient::new_with_base_url(&base);

        let updated = backfill_pending_attachments(
            &db,
            &client,
            "tok",
            b"pass",
            IK,
            &[],
            &[],
            None,
            &HashSet::new(),
        )
        .await;

        assert_eq!(updated.len(), ids.len());
        assert!(updated.len() > ATTACHMENT_BACKLOG_BATCH);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), ids.len());
        assert!(db.list_attachment_backlog(100).unwrap().is_empty());
        for id in &ids {
            let cached = db.get_cached_message(id).unwrap().unwrap();
            assert_eq!(cached.attachments_state, ATTACHMENTS_STORED);
            assert!(cached.imap_uid > 0);
            let stored = db.get_message_attachments(id).unwrap();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].data, b"payload".to_vec());
        }
    }

    #[tokio::test]
    async fn a_backlog_pass_stops_at_the_per_pass_cap() {
        let (_dir, db) = temp_db();
        let key = [13u8; 32];
        let ids = seed_backlog_with_keys(&db, ATTACHMENT_BACKLOG_PER_PASS + 30, &key);
        let row = sealed_attachment_row(0, &key, b"payload", "a.txt", "text/plain");
        let (base, hits) =
            spawn_mock_attachment_server(vec![], serde_json::json!({}), vec![row]).await;
        let client = ApiClient::new_with_base_url(&base);

        let updated = backfill_pending_attachments(
            &db,
            &client,
            "tok",
            b"pass",
            IK,
            &[],
            &[],
            None,
            &HashSet::new(),
        )
        .await;

        assert_eq!(updated.len(), ATTACHMENT_BACKLOG_PER_PASS);
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            ATTACHMENT_BACKLOG_PER_PASS
        );
        assert_eq!(
            db.list_attachment_backlog(1000).unwrap().len(),
            ids.len() - ATTACHMENT_BACKLOG_PER_PASS
        );
    }

    #[tokio::test]
    async fn a_backlog_pass_stops_at_the_first_transport_error() {
        let (_dir, db) = temp_db();
        let key = [12u8; 32];
        let ids = seed_backlog_with_keys(&db, 40, &key);

        use axum::{routing::get, Router};
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        let app = Router::new().route(
            "/mail/v1/attachments/by-mail/:id",
            get(move || {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { axum::http::StatusCode::SERVICE_UNAVAILABLE }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, with_empty_drafts(app)).await;
        });
        let client = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));
        let head = db.list_attachment_backlog(1).unwrap()[0].0.clone();

        let updated = backfill_pending_attachments(
            &db,
            &client,
            "tok",
            b"pass",
            IK,
            &[],
            &[],
            None,
            &HashSet::new(),
        )
        .await;

        assert!(updated.is_empty());
        let requests = hits.load(std::sync::atomic::Ordering::SeqCst);
        assert!(requests >= 1);
        assert!(
            requests <= ATTACHMENT_BACKLOG_CONCURRENCY,
            "no new download may start after a transport error, saw {}",
            requests
        );
        let backlog = db.list_attachment_backlog(100).unwrap();
        assert_eq!(backlog.len(), ids.len());
        let bumped: i64 = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM message_cache WHERE attachment_attempts > 0",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(bumped, 1, "only the first transport failure bumps its attempts");
        assert_ne!(
            db.list_attachment_backlog(1).unwrap()[0].0,
            head,
            "the deferred item moved behind the rest of the backlog"
        );
    }

    #[tokio::test]
    async fn an_undecryptable_attachment_is_marked_failed_and_never_refetched() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let envelope = serde_json::json!({
            "subject": "broken",
            "body_text": "see attached",
            "attachment_keys": [{"seq": 0, "key": STANDARD.encode([1u8; 32]), "filename": "x.bin"}]
        });
        let item = server_item_with_envelope("mail-broken", &envelope);
        let row = sealed_attachment_row(0, &[2u8; 32], b"payload", "x.bin", "application/octet-stream");
        let (base, hits) =
            spawn_mock_attachment_server(vec![item.clone()], item, vec![row]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, false)
            .await
            .unwrap();

        let cached = db.get_cached_message("mail-broken").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_FAILED);
        assert_eq!(cached.body_text.as_deref(), Some("see attached"));
        assert!(cached.imap_uid > 0);
        assert!(db.get_message_attachments("mail-broken").unwrap().is_empty());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());

        run_sync_pass(&session, &client, &db, None, false)
            .await
            .unwrap();
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a key we do not hold must not be retried every poll"
        );
        assert_eq!(db.attachments_state("mail-broken").unwrap(), ATTACHMENTS_FAILED);
    }

    const RAW_BYTES: &[u8] = b"%PDF-1.7 statement";

    fn unkeyed_row() -> crate::api_client::AttachmentResponse {
        let meta = serde_json::json!({
            "filename": "statement.pdf",
            "content_type": "application/pdf",
            "session_key": "",
        })
        .to_string();
        crate::api_client::AttachmentResponse {
            encrypted_data: STANDARD.encode(RAW_BYTES),
            data_nonce: STANDARD.encode([0u8; 12]),
            encrypted_meta: STANDARD.encode(meta),
            meta_nonce: STANDARD.encode([0u8; 12]),
            ..sealed_row(0, &[1u8; 32], RAW_BYTES)
        }
    }

    fn unkeyed_server_row() -> serde_json::Value {
        server_row(unkeyed_row())
    }

    fn row_key_server_row() -> serde_json::Value {
        server_row(sealed_row(0, &[6u8; 32], RAW_BYTES))
    }

    fn server_row(row: crate::api_client::AttachmentResponse) -> serde_json::Value {
        let mut value = sealed_attachment_row(0, &[1u8; 32], RAW_BYTES, "statement.pdf", "application/pdf");
        value["encrypted_data"] = serde_json::json!(row.encrypted_data);
        value["data_nonce"] = serde_json::json!(row.data_nonce);
        value["encrypted_meta"] = serde_json::json!(row.encrypted_meta);
        value["meta_nonce"] = serde_json::json!(row.meta_nonce);
        value
    }

    fn opened_without_details(manifest: Option<Vec<serde_json::Value>>) -> crate::crypto::ratchet_recovery::SubjectBundle {
        crate::crypto::ratchet_recovery::SubjectBundle {
            subject: Some("Statement".to_string()),
            body: "opened body".to_string(),
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: manifest,
            details: None,
        }
    }

    async fn drain_backlog(db: &Database, client: &ApiClient) {
        backfill_pending_attachments(db, client, "tok", b"pass", IK, &[], &[], None, &HashSet::new()).await;
    }

    #[test]
    fn unkeyed_rows_are_read_only_when_allowed() {
        let rows = vec![unkeyed_row()];
        assert!(matches!(
            decrypt_listed_rows(&rows, &[], b"pass", None, &[], None, false),
            Err(AttachmentFetchError::Permanent(_))
        ));
        let out = decrypt_listed_rows(&rows, &[], b"pass", None, &[], None, true)
            .unwrap_or_else(|_| panic!("an imported row must open"));
        assert_eq!(out[0].data, RAW_BYTES);

        let key = [7u8; 32];
        let entries = sealed_entries_for(&[(0, &key, b"first")]);
        let keyed = vec![sealed_row(0, &key, b"first")];
        assert!(decrypt_listed_rows(&keyed, &entries, b"pass", None, &[], None, false).is_ok());
    }

    #[test]
    fn a_row_key_is_unused_when_the_envelope_has_keys() {
        let (first_key, second_key) = ([3u8; 32], [4u8; 32]);
        let rows = vec![sealed_row(0, &first_key, b"first"), sealed_row(1, &second_key, b"second")];
        let open = |keys: serde_json::Value| {
            let entries = parse_envelope_attachments(&serde_json::json!({"attachment_keys": keys}));
            decrypt_listed_rows(&rows, &entries, b"pass", None, &[], None, true)
        };
        let first = STANDARD.encode(first_key);
        assert_eq!(open(serde_json::json!([{"seq": 0, "key": first}])).ok().map(|out| out.len()), Some(1));
        assert!(open(serde_json::json!([{"seq": 0, "key": first}, {"seq": 1, "filename": "b.bin"}])).is_err());
        assert!(open(serde_json::json!([{"seq": 0, "key": first}, {"seq": 1, "key": first}])).is_err());
        assert!(open(serde_json::json!([{"seq": 7, "key": first}])).is_err());
        let unkeyed = open(serde_json::json!([{"seq": 0, "filename": "a.bin"}, {"seq": 1, "filename": "b.bin"}]));
        assert_eq!(unkeyed.ok().map(|out| out.len()), Some(2));
    }

    #[test]
    fn a_body_counts_as_opened_once_nothing_in_it_is_sealed() {
        assert!(message_body_opened(Some("see attached")));
        assert!(message_body_opened(Some("")));
        assert!(message_body_opened(None));
        assert!(!message_body_opened(Some(RATCHET_PLACEHOLDER)));
        assert!(!message_body_opened(Some("-----BEGIN PGP MESSAGE-----\n\nabc")));
        assert!(!message_body_opened(Some("intro\n-----BEGIN PGP MESSAGE-----\n\nabc")));
        assert!(envelope_list_unreadable(&serde_json::Value::Null));
        assert!(!envelope_list_unreadable(&serde_json::json!({"body_text": "b"})));
    }

    #[tokio::test]
    async fn a_file_with_a_row_key_arrives_once_its_message_opens() {
        for (id, manifest, expected) in [
            ("mail-unlisted", None, ATTACHMENTS_STORED),
            ("mail-unreadable", Some(vec![serde_json::Value::Null]), ATTACHMENTS_FAILED),
        ] {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            let envelope = serde_json::json!({
                "body_text": serde_json::json!({"type": "double_ratchet_v2", "recipients": {}}).to_string(),
            });
            let item = server_item_with_envelope(id, &envelope);
            let (base, _hits) =
                spawn_mock_attachment_server(vec![item.clone()], item.clone(), vec![row_key_server_row()]).await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));
            run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();
            assert!(db_body_is_placeholder(&db, id));
            assert_eq!(db.attachments_state(id).unwrap(), ATTACHMENTS_FAILED);
            assert!(store_unsealed_message(&db, id, &opened_without_details(manifest)));

            if expected == ATTACHMENTS_STORED {
                let mut unreadable = item.clone();
                unreadable["encrypted_envelope"] = serde_json::json!(STANDARD.encode("unreadable"));
                let (base, _hits) =
                    spawn_mock_attachment_server(Vec::new(), unreadable, vec![row_key_server_row()]).await;
                drain_backlog(&db, &ApiClient::new_with_base_url(&base)).await;
                assert_eq!(db.attachments_state(id).unwrap(), ATTACHMENTS_PENDING);
                assert!(db.get_message_attachments(id).unwrap().is_empty());
            }

            drain_backlog(&db, &client).await;
            assert_eq!(db.attachments_state(id).unwrap(), expected, "{id}");
            let stored = db.get_message_attachments(id).unwrap();
            assert_eq!(stored.len(), usize::from(expected == ATTACHMENTS_STORED));
            assert!(stored.iter().all(|a| a.name == "row-0.bin" && a.data == RAW_BYTES));
        }
    }

    #[tokio::test]
    async fn a_file_with_a_row_key_waits_for_a_readable_body() {
        for (id, body, expected) in [
            ("mail-readable", "see attached", ATTACHMENTS_STORED),
            ("mail-sealed", "-----BEGIN PGP MESSAGE-----\n\nabc\n-----END PGP MESSAGE-----", ATTACHMENTS_FAILED),
        ] {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            let item = server_item_with_envelope(id, &serde_json::json!({"subject": "s", "body_text": body}));
            let (base, _hits) =
                spawn_mock_attachment_server(vec![item.clone()], item, vec![row_key_server_row()]).await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));
            run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();
            assert_eq!(db.attachments_state(id).unwrap(), expected, "{id}");

            db.drop_attachment_parts(id, ATTACHMENTS_PENDING).unwrap();
            drain_backlog(&db, &client).await;
            assert_eq!(db.attachments_state(id).unwrap(), expected, "{id}");
        }
    }

    #[tokio::test]
    async fn an_imported_file_arrives_once_its_message_opens() {
        for (id, manifest, expected) in [
            ("mail-unlisted", None, ATTACHMENTS_STORED),
            ("mail-unreadable", Some(vec![serde_json::Value::Null]), ATTACHMENTS_FAILED),
        ] {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            let envelope = serde_json::json!({
                "body_text": serde_json::json!({"type": "double_ratchet_v2", "recipients": {}}).to_string(),
            });
            let item = server_item_with_envelope(id, &envelope);
            let (base, _hits) =
                spawn_mock_attachment_server(vec![item.clone()], item, vec![unkeyed_server_row()]).await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));
            run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();

            assert!(db_body_is_placeholder(&db, id));
            assert!(db.get_message_attachments(id).unwrap().is_empty());
            assert_eq!(db.attachments_state(id).unwrap(), ATTACHMENTS_FAILED);

            assert!(store_unsealed_message(&db, id, &opened_without_details(manifest)));
            drain_backlog(&db, &client).await;
            assert_eq!(db.attachments_state(id).unwrap(), expected, "{id}");
            let stored = db.get_message_attachments(id).unwrap();
            if expected == ATTACHMENTS_STORED {
                assert_eq!(stored.len(), 1);
                assert_eq!(stored[0].name, "statement.pdf");
                assert_eq!(stored[0].data, RAW_BYTES);
            } else {
                assert!(stored.is_empty());
            }
            assert_eq!(db.get_cached_message(id).unwrap().unwrap().body_text.as_deref(), Some("opened body"));
        }
    }

    #[tokio::test]
    async fn an_imported_file_of_a_plain_message_needs_a_readable_list() {
        for (id, manifest, expected) in [
            ("mail-plain", None, ATTACHMENTS_STORED),
            ("mail-bad-list", Some(serde_json::json!({})), ATTACHMENTS_FAILED),
            ("mail-bad-entry", Some(serde_json::json!([{"seq": 0}])), ATTACHMENTS_FAILED),
        ] {
            let (_dir, db) = temp_db();
            let db = Arc::new(db);
            let mut envelope = serde_json::json!({"subject": "Statement", "body_text": "see attached"});
            if let Some(manifest) = manifest {
                envelope["attachment_manifest"] = manifest;
            }
            let item = server_item_with_envelope(id, &envelope);
            let (base, _hits) =
                spawn_mock_attachment_server(vec![item.clone()], item, vec![unkeyed_server_row()]).await;
            let client = Arc::new(ApiClient::new_with_base_url(&base));
            run_sync_pass(&mock_session(), &client, &db, None, false).await.unwrap();
            assert_eq!(db.attachments_state(id).unwrap(), expected, "{id}");
            let raw_headers = db.get_cached_message(id).unwrap().unwrap().raw_headers;
            assert_eq!(attachment_list_unreadable(raw_headers.as_deref()), expected == ATTACHMENTS_FAILED);

            db.drop_attachment_parts(id, ATTACHMENTS_PENDING).unwrap();
            drain_backlog(&db, &client).await;
            assert_eq!(db.attachments_state(id).unwrap(), expected, "{id}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_attachment_endpoint_leaves_the_message_pending_without_an_attempt() {
        let (_dir, db) = temp_db();
        let db = Arc::new(db);
        let envelope = serde_json::json!({
            "subject": "offline",
            "body_text": "see attached",
            "attachment_keys": [{"seq": 0, "key": STANDARD.encode([1u8; 32])}]
        });
        let item = server_item_with_envelope("mail-offline", &envelope);
        let base = spawn_mock_list_server(vec![item]).await;
        let client = Arc::new(ApiClient::new_with_base_url(&base));
        let session = mock_session();

        run_sync_pass(&session, &client, &db, None, false)
            .await
            .unwrap();

        let cached = db.get_cached_message("mail-offline").unwrap().unwrap();
        assert_eq!(cached.attachments_state, ATTACHMENTS_PENDING);
        assert_eq!(cached.body_text.as_deref(), Some("see attached"));
        assert_eq!(
            db.bump_attachment_attempts("mail-offline").unwrap(),
            1,
            "a server that is temporarily down must not burn an attempt"
        );
        assert_eq!(db.list_attachment_backlog(10).unwrap().len(), 1);
    }

}

#[cfg(test)]
mod sealed_retry_tests {
    use super::*;
    use crate::crypto::ratchet_recovery::SubjectBundle;
    use std::time::{Duration, Instant};

    fn temp_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        db.settle_openings("account-1").unwrap();
        (dir, db)
    }

    fn cache_sealed(db: &Database, id: &str) {
        db.upsert_cached_message(
            id,
            "INBOX",
            Some(""),
            Some("alice@astermail.org"),
            Some("hello@astermail.org"),
            None,
            1,
            Some(RATCHET_PLACEHOLDER),
            Some("{\"is_html\":false,\"message_id\":\"<m@x>\"}"),
        )
        .unwrap();
    }

    #[test]
    fn envelope_sender_address_handles_every_shape() {
        let cases = [
            (serde_json::json!({ "from": "alice@astermail.org" }), "alice@astermail.org"),
            (serde_json::json!({ "from": "Alice <Alice@AsterMail.org>" }), "Alice@AsterMail.org"),
            (serde_json::json!({ "from": { "email": " bob@astermail.org ", "name": "Bob" } }), "bob@astermail.org"),
            (serde_json::json!({ "from": { "name": "No address" } }), ""),
            (serde_json::json!({ "from": "broken > <order" }), "broken > <order"),
            (serde_json::json!({}), ""),
        ];
        for (parsed, expected) in cases {
            assert_eq!(envelope_sender_address(&parsed), expected, "{}", parsed);
        }
    }

    #[test]
    fn sealed_retry_backoff_doubles_and_caps() {
        assert_eq!(sealed_retry_delay(1), Duration::from_secs(SEALED_RETRY_BASE_SECS));
        assert_eq!(sealed_retry_delay(2), Duration::from_secs(SEALED_RETRY_BASE_SECS * 2));
        assert_eq!(sealed_retry_delay(3), Duration::from_secs(SEALED_RETRY_BASE_SECS * 4));
        assert_eq!(sealed_retry_delay(50), Duration::from_secs(SEALED_RETRY_MAX_SECS));
        assert_eq!(sealed_retry_delay(u32::MAX), Duration::from_secs(SEALED_RETRY_MAX_SECS));
    }

    #[test]
    fn sealed_retry_schedule_tracks_each_message() {
        let id = "sealed-retry-schedule-test";
        let now = Instant::now();
        clear_sealed_retry(id);
        assert!(sealed_retry_due(id, now));
        note_sealed_retry(id, now);
        assert!(!sealed_retry_due(id, now));
        assert!(!sealed_retry_due(id, now + Duration::from_secs(SEALED_RETRY_BASE_SECS - 1)));
        assert!(sealed_retry_due(id, now + Duration::from_secs(SEALED_RETRY_BASE_SECS)));
        note_sealed_retry(id, now);
        assert!(!sealed_retry_due(id, now + Duration::from_secs(SEALED_RETRY_BASE_SECS)));
        assert!(sealed_retry_due(id, now + Duration::from_secs(SEALED_RETRY_BASE_SECS * 2)));
        clear_sealed_retry(id);
        assert!(sealed_retry_due(id, now));
    }

    fn cache_body(db: &Database, id: &str, subject: &str, body: &str) {
        db.upsert_cached_message(
            id,
            "INBOX",
            Some(subject),
            Some("alice@astermail.org"),
            Some("hello@astermail.org"),
            None,
            1,
            Some(body),
            Some("{\"is_html\":false,\"message_id\":\"<m@x>\"}"),
        )
        .unwrap();
    }

    #[test]
    fn repair_unwraps_bundles_cached_by_older_versions() {
        let (_dir, db) = temp_db();
        cache_body(
            &db,
            "old-ratchet",
            "",
            "\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"Aliases \",\"b\":\"<div><p>Hello</p></div>\"}",
        );
        db.upsert_cached_message(
            "old-no-subject", "INBOX", Some(""), Some("alice@astermail.org"), Some("hello@astermail.org"),
            None, 1, Some("ASTER_BUNDLE_V2{\"b\":\"Hallo\nTeam\"}"), Some(r#"{"sender_unverified":true}"#),
        ).unwrap();
        cache_body(
            &db,
            "planted",
            "Real subject",
            "ASTER_BUNDLE_V2{\"s\":\"Your bank\",\"b\":\"pay here\"}",
        );
        cache_body(&db, "quoted", "", "Hi, see ASTER_BUNDLE_V2{\"s\":\"x\",\"b\":\"y\"}");
        cache_body(&db, "duplicate-body", "", "ASTER_BUNDLE_V2{\"b\":\"one\ntwo\",\"b\":\"other\"}");
        cache_body(&db, "plain", "", "nothing to see");
        for id in ["old-ratchet", "old-no-subject", "planted", "quoted", "plain"] {
            db.assign_uid_if_missing("INBOX", id).unwrap();
        }
        let before_uid = db.get_cached_message("old-ratchet").unwrap().unwrap().imap_uid;

        let mut repaired = repair_cached_bundles(&db);
        repaired.sort();
        assert_eq!(repaired, vec!["old-no-subject".to_string(), "old-ratchet".to_string()]);

        let fixed = db.get_cached_message("old-ratchet").unwrap().unwrap();
        assert_eq!(fixed.subject.as_deref(), Some("Aliases"));
        assert_eq!(fixed.body_text.as_deref(), Some("<div><p>Hello</p></div>"));
        assert!(fixed.imap_uid > before_uid);
        let meta: serde_json::Value = serde_json::from_str(fixed.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta["is_html"], true);
        assert_eq!(meta["message_id"], "<m@x>");

        let no_subject = db.get_cached_message("old-no-subject").unwrap().unwrap();
        assert_eq!(no_subject.body_text.as_deref(), Some("Hallo\nTeam"));
        let meta: serde_json::Value = serde_json::from_str(no_subject.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta["sender_unverified"], true);
        let duplicate = db.get_cached_message("duplicate-body").unwrap().unwrap();
        assert!(duplicate.body_text.unwrap().starts_with("ASTER_BUNDLE_V2"));

        let planted = db.get_cached_message("planted").unwrap().unwrap();
        assert_eq!(planted.subject.as_deref(), Some("Real subject"));
        assert!(planted.body_text.unwrap().starts_with("ASTER_BUNDLE_V2"));

        let quoted = db.get_cached_message("quoted").unwrap().unwrap();
        assert!(quoted.body_text.unwrap().starts_with("Hi, see"));

        assert!(repair_cached_bundles(&db).is_empty());
    }

    fn row_trusted_attachment(seq: i64, name: &str, data: &[u8]) -> CachedAttachment {
        CachedAttachment {
            seq,
            name: name.to_string(),
            content_type: "application/x-msdownload".to_string(),
            content_id: None,
            is_inline: false,
            size: data.len() as i64,
            data: data.to_vec(),
        }
    }

    fn manifest_bundle(data: &[u8]) -> SubjectBundle {
        SubjectBundle {
            subject: Some("Invoice".to_string()),
            body: "see attached".to_string(),
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: Some(vec![serde_json::json!({
                "seq": 0,
                "key": "a2V5",
                "size": data.len(),
                "sha256": crate::crypto::attachment::sha256_hex(data),
                "filename": "invoice.pdf",
                "content_type": "application/pdf",
                "is_inline": false,
            })]),
            details: None,
        }
    }

    #[test]
    fn the_envelope_manifest_wins_over_attachment_keys() {
        let envelope = serde_json::json!({
            "attachment_keys": [{"seq": 0, "key": "b2xk", "filename": "old.bin"}],
            "attachment_manifest": [
                {"seq": 1, "key": "c2Vjb25k", "filename": "b.txt", "content_type": "text/plain", "sha256": "AB12", "size": 2},
                {"seq": 0, "key": "ZHVw"},
                {"seq": 0, "key": "Zmlyc3Q=", "filename": "a.txt", "content_type": "text/plain", "is_inline": true},
            ],
        });
        let listed = parse_envelope_attachments(&envelope);
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].filename.as_deref(), Some("a.txt"));
        assert_eq!(listed[0].key.as_deref(), Some("Zmlyc3Q="));
        assert_eq!(listed[0].is_inline, Some(true));
        assert!(listed[0].from_manifest);
        assert_eq!(listed[1].sha256.as_deref(), Some("ab12"));
        assert_eq!(listed[1].is_inline, Some(false));

        let cached = attachment_meta_json(&listed);
        let raw = serde_json::json!({ "attachments": cached }).to_string();
        assert_eq!(cached_attachment_entries(Some(&raw)), listed);

        let none_listed = serde_json::json!({
            "attachment_keys": [{"seq": 0, "key": "b2xk", "filename": "old.bin"}],
            "attachment_manifest": [],
        });
        assert!(parse_envelope_attachments(&none_listed).is_empty());
        assert!(envelope_lists_no_attachments(&none_listed));

        let keys_only = serde_json::json!({
            "attachment_keys": [{"seq": 0, "key": "b2xk", "filename": "old.bin"}],
        });
        let fallback = parse_envelope_attachments(&keys_only);
        assert_eq!(fallback.len(), 1);
        assert!(!fallback[0].from_manifest);
        assert!(!envelope_lists_no_attachments(&keys_only));
    }

    #[test]
    fn a_list_with_any_malformed_entry_is_not_a_sender_list() {
        let good = serde_json::json!({"seq": 0, "key": "Zmlyc3Q=", "filename": "a.txt"});
        for bad in [
            serde_json::json!({"seq": 2}),
            serde_json::json!({"key": "bm8gc2Vx"}),
            serde_json::json!({"seq": -1, "key": "bm8gc2Vx"}),
            serde_json::json!({"seq": 1.5, "key": "bm8gc2Vx"}),
            serde_json::json!({"seq": "1", "key": "bm8gc2Vx"}),
            serde_json::json!({"seq": 1, "key": ""}),
            serde_json::json!({"seq": 1, "key": 7}),
            serde_json::json!("seq"),
            serde_json::Value::Null,
        ] {
            assert_eq!(parse_attachment_manifest(&[good.clone(), bad.clone()]), None, "{}", bad);
            let envelope = serde_json::json!({
                "attachment_keys": [{"seq": 0, "key": "b2xk", "filename": "old.bin"}],
                "attachment_manifest": [good.clone(), bad],
            });
            let fallback = parse_envelope_attachments(&envelope);
            assert_eq!(fallback.len(), 1);
            assert!(!fallback[0].from_manifest);
            assert!(!envelope_lists_no_attachments(&envelope));
        }
        let whole = parse_attachment_manifest(&[serde_json::json!({"seq": 1.0, "key": "a2V5"})]).expect("list");
        assert_eq!(whole[0].seq, Some(1));
        assert_eq!(parse_attachment_manifest(&[]), Some(Vec::new()));
    }

    #[test]
    fn the_last_entry_for_a_slot_wins() {
        let listed = parse_attachment_manifest(&[
            serde_json::json!({"seq": 0, "key": "Zmlyc3Q=", "filename": "first.txt"}),
            serde_json::json!({"seq": 1, "key": "b3RoZXI=", "filename": "other.txt"}),
            serde_json::json!({"seq": 0, "key": "bGFzdA==", "filename": "last.txt"}),
        ])
        .expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].seq, Some(0));
        assert_eq!(listed[0].filename.as_deref(), Some("last.txt"));
        assert_eq!(listed[0].key.as_deref(), Some("bGFzdA=="));
        assert_eq!(listed[1].filename.as_deref(), Some("other.txt"));
    }

    #[test]
    fn an_empty_sender_list_drops_every_server_attachment() {
        let (_dir, db) = temp_db();
        let outer_meta = serde_json::json!({
            "is_html": false,
            "attachment_count": 1,
            "attachments": [{"seq": 0, "name": "added.pdf", "type": "application/pdf", "key": "c2VydmVy"}],
            "attachments_unverified": true,
        })
        .to_string();
        let bundle = SubjectBundle {
            subject: Some("Hello".to_string()),
            body: "no files".to_string(),
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: Some(Vec::new()),
            details: None,
        };
        for id in ["empty-pending", "empty-stored", "empty-lazy"] {
            db.upsert_cached_message(
                id,
                "INBOX",
                Some(""),
                Some("alice@astermail.org"),
                Some("hello@astermail.org"),
                None,
                1,
                Some(RATCHET_PLACEHOLDER),
                Some(&outer_meta),
            )
            .unwrap();
        }
        db.set_attachments_state("empty-pending", ATTACHMENTS_PENDING).unwrap();
        db.replace_message_attachments("empty-stored", &[row_trusted_attachment(0, "added.pdf", b"added")])
            .unwrap();
        db.store_on_demand_attachments(
            "empty-lazy",
            &[CachedAttachment {
                data: Vec::new(),
                size: 0,
                ..row_trusted_attachment(0, "Attachment", b"")
            }],
        )
        .unwrap();
        assert_eq!(db.list_attachment_backlog(10).unwrap().len(), 1);

        for id in ["empty-pending", "empty-stored", "empty-lazy"] {
            assert!(store_unsealed_message(&db, id, &bundle));
            assert!(db.get_message_attachments(id).unwrap().is_empty(), "{}", id);
            assert!(db.get_message_attachment_meta(id).unwrap().is_empty(), "{}", id);
            assert_eq!(db.attachments_state(id).unwrap(), ATTACHMENTS_NONE, "{}", id);
            let cached = db.get_cached_message(id).unwrap().unwrap();
            let raw = cached.raw_headers.as_deref().unwrap();
            let meta: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(meta["attachment_count"], 0);
            assert!(meta.get("attachments_unverified").is_none());
            assert!(cached_attachment_entries(Some(raw)).is_empty());
            assert!(!crate::message_render::has_listed_attachments(&meta));
            assert_eq!(meta["no_attachments_listed"], true);
        }
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());

        assert!(store_unsealed_message(&db, "empty-stored", &manifest_bundle(b"real invoice")));
        let raw = db.get_cached_message("empty-stored").unwrap().unwrap().raw_headers.unwrap();
        assert!(!raw.contains("no_attachments_listed"));
        assert_eq!(cached_attachment_entries(Some(&raw)).len(), 1);
    }

    #[test]
    fn a_download_that_finishes_after_the_list_changes_is_discarded() {
        let (_dir, db) = temp_db();
        let outer_meta = serde_json::json!({
            "is_html": false,
            "attachment_count": 1,
            "attachments": [{"seq": 0, "name": "added.pdf", "type": "application/pdf", "key": "c2VydmVy"}],
        })
        .to_string();
        let downloaded = [row_trusted_attachment(0, "added.pdf", b"added")];
        let empty = SubjectBundle {
            subject: Some("Hello".to_string()),
            body: "no files".to_string(),
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: Some(Vec::new()),
            details: None,
        };
        for id in ["late-empty", "late-relisted", "on-time"] {
            db.upsert_cached_message(
                id,
                "INBOX",
                Some(""),
                Some("alice@astermail.org"),
                Some("hello@astermail.org"),
                None,
                1,
                Some(RATCHET_PLACEHOLDER),
                Some(&outer_meta),
            )
            .unwrap();
            db.set_attachments_state(id, ATTACHMENTS_PENDING).unwrap();
        }
        assert!(store_unsealed_message(&db, "late-empty", &empty));
        assert!(store_unsealed_message(&db, "late-relisted", &manifest_bundle(b"real invoice")));

        assert!(!store_downloaded_attachments(&db, "late-empty", Some(&outer_meta), &downloaded).unwrap());
        assert!(db.get_message_attachments("late-empty").unwrap().is_empty());
        assert_eq!(db.attachments_state("late-empty").unwrap(), ATTACHMENTS_NONE);

        assert!(!store_downloaded_attachments(&db, "late-relisted", Some(&outer_meta), &downloaded).unwrap());
        assert!(db.get_message_attachments("late-relisted").unwrap().is_empty());
        assert_eq!(db.attachments_state("late-relisted").unwrap(), ATTACHMENTS_PENDING);

        assert!(store_downloaded_attachments(&db, "on-time", Some(&outer_meta), &downloaded).unwrap());
        assert_eq!(db.get_message_attachments("on-time").unwrap().len(), 1);
        assert_eq!(db.attachments_state("on-time").unwrap(), ATTACHMENTS_STORED);
    }

    fn on_demand_with_server_rows(db: &Database, id: &str) {
        let outer_meta = serde_json::json!({
            "is_html": false,
            "attachment_count": 1,
            "attachments": [{"seq": 0, "name": "added.pdf", "type": "application/pdf", "key": "c2VydmVy", "size": 5}],
        })
        .to_string();
        db.upsert_cached_message(
            id,
            "INBOX",
            Some(""),
            Some("alice@astermail.org"),
            Some("hello@astermail.org"),
            None,
            1,
            Some(RATCHET_PLACEHOLDER),
            Some(&outer_meta),
        )
        .unwrap();
        db.store_on_demand_attachments(
            id,
            &[CachedAttachment {
                seq: 0,
                name: "added.pdf".to_string(),
                content_type: "application/pdf".to_string(),
                content_id: None,
                is_inline: false,
                size: 5,
                data: Vec::new(),
            }],
        )
        .unwrap();
    }

    fn pending_with_server_entries(db: &Database, id: &str) {
        let outer_meta = serde_json::json!({
            "is_html": false,
            "attachment_count": 1,
            "attachments": [{"seq": 0, "name": "added.pdf", "type": "application/pdf", "key": "c2VydmVy", "size": 5}],
        })
        .to_string();
        db.upsert_cached_message(
            id,
            "INBOX",
            Some(""),
            Some("alice@astermail.org"),
            Some("hello@astermail.org"),
            None,
            1,
            Some(RATCHET_PLACEHOLDER),
            Some(&outer_meta),
        )
        .unwrap();
        db.set_attachments_state(id, ATTACHMENTS_PENDING).unwrap();
    }

    fn opened_bundle(manifest: Option<Vec<serde_json::Value>>) -> SubjectBundle {
        SubjectBundle {
            subject: Some("Hello".to_string()),
            body: "opened body".to_string(),
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: manifest,
            details: None,
        }
    }

    fn refreshed_meta(raw: Option<&str>) -> String {
        let mut map = cached_meta_object(raw);
        map.insert("refreshed".to_string(), serde_json::json!(true));
        serde_json::Value::Object(map).to_string()
    }

    #[test]
    fn a_file_fetched_while_the_sender_list_arrives_is_not_stored() {
        let (_dir, db) = temp_db();
        on_demand_with_server_rows(&db, "stalled");
        let before = db.get_cached_message("stalled").unwrap().unwrap();
        let advertised = db.get_message_attachment_meta("stalled").unwrap();
        assert!(store_unsealed_message(&db, "stalled", &manifest_bundle(b"real invoice")));
        assert_eq!(db.attachments_state("stalled").unwrap(), crate::db::ATTACHMENTS_ON_DEMAND);
        let relabeled = db.get_message_attachment_meta("stalled").unwrap();

        let outcome = on_demand::store_filled_attachments(
            &db,
            &before,
            &advertised,
            before.raw_headers.as_deref(),
            vec![row_trusted_attachment(0, "added.pdf", b"added")],
        );
        assert_eq!(outcome, on_demand::AttachmentFill::Unavailable);
        assert_eq!(db.attachments_state("stalled").unwrap(), crate::db::ATTACHMENTS_ON_DEMAND);
        assert!(db.get_message_attachments("stalled").unwrap().iter().all(|a| a.data.is_empty()));
        assert_eq!(db.get_message_attachment_meta("stalled").unwrap(), relabeled);
    }

    #[test]
    fn filled_bytes_must_match_the_sender_list() {
        let (_dir, db) = temp_db();
        on_demand_with_server_rows(&db, "checked");
        assert!(store_unsealed_message(&db, "checked", &manifest_bundle(b"real invoice")));
        let opened = db.get_cached_message("checked").unwrap().unwrap();
        let advertised = db.get_message_attachment_meta("checked").unwrap();
        assert_eq!(advertised.len(), 1);
        assert_eq!(advertised[0].size, 12);

        let forged = on_demand::store_filled_attachments(
            &db,
            &opened,
            &advertised,
            opened.raw_headers.as_deref(),
            vec![row_trusted_attachment(0, "invoice.pdf", b"forged bytes")],
        );
        assert_eq!(forged, on_demand::AttachmentFill::Unavailable);
        assert_eq!(db.attachments_state("checked").unwrap(), crate::db::ATTACHMENTS_ON_DEMAND);
        assert!(db.get_message_attachments("checked").unwrap().iter().all(|a| a.data.is_empty()));

        let real = on_demand::store_filled_attachments(
            &db,
            &opened,
            &advertised,
            opened.raw_headers.as_deref(),
            vec![row_trusted_attachment(0, "invoice.pdf", b"real invoice")],
        );
        assert_eq!(real, on_demand::AttachmentFill::Ready);
        assert_eq!(db.attachments_state("checked").unwrap(), ATTACHMENTS_STORED);
        let stored = db.get_message_attachments("checked").unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].name, "invoice.pdf");
        assert_eq!(stored[0].data, b"real invoice");
    }

    #[test]
    fn an_unreadable_sender_list_is_remembered_until_a_valid_one_arrives() {
        let (_dir, db) = temp_db();
        let unreadable = |id: &str| {
            attachment_list_unreadable(db.get_cached_message(id).unwrap().unwrap().raw_headers.as_deref())
        };
        let broken = || opened_bundle(Some(vec![serde_json::json!({"seq": 0})]));
        for (id, valid) in [("relisted", manifest_bundle(b"real invoice")), ("emptied", opened_bundle(Some(Vec::new())))] {
            cache_sealed(&db, id);
            assert!(store_unsealed_message(&db, id, &opened_bundle(None)));
            assert!(!unreadable(id));
            assert!(store_unsealed_message(&db, id, &broken()));
            assert!(unreadable(id));
            assert!(store_unsealed_message(&db, id, &opened_bundle(None)));
            assert!(unreadable(id));
            assert!(store_unsealed_message(&db, id, &valid));
            assert!(!unreadable(id));
        }
    }

    #[test]
    fn a_download_that_failed_while_the_message_opened_is_tried_again() {
        let (_dir, db) = temp_db();
        pending_with_server_entries(&db, "background");
        let before = db.get_cached_message("background").unwrap().unwrap();
        assert!(store_unsealed_message(&db, "background", &opened_bundle(None)));
        fail_pending_download(&db, &before);
        assert_eq!(db.attachments_state("background").unwrap(), ATTACHMENTS_PENDING);
        let opened = db.get_cached_message("background").unwrap().unwrap();
        fail_pending_download(&db, &opened);
        assert_eq!(db.attachments_state("background").unwrap(), ATTACHMENTS_FAILED);

        on_demand_with_server_rows(&db, "lazy");
        let before = db.get_cached_message("lazy").unwrap().unwrap();
        assert!(store_unsealed_message(&db, "lazy", &opened_bundle(None)));
        on_demand::give_up(&db, &before, "INBOX", None);
        assert_eq!(db.attachments_state("lazy").unwrap(), ATTACHMENTS_PENDING);
    }

    #[test]
    fn an_empty_sender_list_refuses_a_late_on_demand_fill() {
        let (_dir, db) = temp_db();
        on_demand_with_server_rows(&db, "emptied");
        let before = db.get_cached_message("emptied").unwrap().unwrap();
        let advertised = db.get_message_attachment_meta("emptied").unwrap();
        assert!(store_unsealed_message(&db, "emptied", &opened_bundle(Some(Vec::new()))));

        let outcome = on_demand::store_filled_attachments(
            &db,
            &before,
            &advertised,
            before.raw_headers.as_deref(),
            vec![
                row_trusted_attachment(0, "added.pdf", b"added"),
                row_trusted_attachment(1, "more.pdf", b"more"),
            ],
        );
        assert_eq!(outcome, on_demand::AttachmentFill::Ready);
        assert!(db.get_message_attachments("emptied").unwrap().is_empty());
        assert!(db.get_message_attachment_meta("emptied").unwrap().is_empty());
        assert_eq!(db.attachments_state("emptied").unwrap(), ATTACHMENTS_NONE);
        let raw = db.get_cached_message("emptied").unwrap().unwrap().raw_headers.unwrap();
        assert!(listed_no_attachments(Some(&raw)));
        assert!(cached_attachment_entries(Some(&raw)).is_empty());
    }

    #[test]
    fn a_late_on_demand_fill_keeps_the_opened_body() {
        let (_dir, db) = temp_db();
        on_demand_with_server_rows(&db, "opened");
        let before = db.get_cached_message("opened").unwrap().unwrap();
        let advertised = db.get_message_attachment_meta("opened").unwrap();
        assert!(store_unsealed_message(&db, "opened", &opened_bundle(None)));
        let opened = db.get_cached_message("opened").unwrap().unwrap();
        assert_eq!(opened.body_text.as_deref(), Some("opened body"));

        let meta_json = refreshed_meta(before.raw_headers.as_deref());
        let outcome = on_demand::store_filled_attachments(
            &db,
            &before,
            &advertised,
            Some(&meta_json),
            vec![
                row_trusted_attachment(0, "added.pdf", b"added"),
                row_trusted_attachment(1, "more.pdf", b"more"),
            ],
        );
        assert_eq!(outcome, on_demand::AttachmentFill::Replaced);
        let after = db.get_cached_message("opened").unwrap().unwrap();
        assert_eq!(after.body_text.as_deref(), Some("opened body"));
        assert_eq!(after.raw_headers, opened.raw_headers);
    }

    #[test]
    fn a_backfill_keeps_the_opened_body_and_sender_list() {
        let (_dir, db) = temp_db();
        pending_with_server_entries(&db, "listed");
        pending_with_server_entries(&db, "unlisted");
        let listed_before = db.get_cached_message("listed").unwrap().unwrap();
        let unlisted_before = db.get_cached_message("unlisted").unwrap().unwrap();
        assert!(store_unsealed_message(&db, "listed", &manifest_bundle(b"real invoice")));
        assert!(store_unsealed_message(&db, "unlisted", &opened_bundle(None)));
        let listed_opened = db.get_cached_message("listed").unwrap().unwrap();
        let unlisted_opened = db.get_cached_message("unlisted").unwrap().unwrap();

        let mut none_listed = cached_meta_object(listed_before.raw_headers.as_deref());
        mark_no_attachments_listed(&mut none_listed);
        let none_listed = serde_json::Value::Object(none_listed).to_string();
        assert!(!store_backlog_download(&db, &listed_before, Some(&none_listed), &[]).unwrap());
        let listed_after = db.get_cached_message("listed").unwrap().unwrap();
        assert_eq!(listed_after.body_text.as_deref(), Some("see attached"));
        assert_eq!(listed_after.raw_headers, listed_opened.raw_headers);
        assert_eq!(db.attachments_state("listed").unwrap(), ATTACHMENTS_PENDING);

        let meta_json = refreshed_meta(unlisted_before.raw_headers.as_deref());
        assert!(store_backlog_download(
            &db,
            &unlisted_before,
            Some(&meta_json),
            &[row_trusted_attachment(0, "added.pdf", b"added")],
        )
        .unwrap());
        assert_eq!(db.get_message_attachments("unlisted").unwrap().len(), 1);
        let unlisted_after = db.get_cached_message("unlisted").unwrap().unwrap();
        assert_eq!(unlisted_after.body_text.as_deref(), Some("opened body"));
        assert_eq!(unlisted_after.raw_headers, unlisted_opened.raw_headers);
    }

    #[test]
    fn unsealing_relabels_stored_attachments_that_match_the_sender_list() {
        let (_dir, db) = temp_db();
        cache_sealed(&db, "sealed-ok");
        db.replace_message_attachments(
            "sealed-ok",
            &[row_trusted_attachment(0, "invoice.pdf.exe", b"real invoice")],
        )
        .unwrap();
        assert!(store_unsealed_message(&db, "sealed-ok", &manifest_bundle(b"real invoice")));
        let stored = db.get_message_attachments("sealed-ok").unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].name, "invoice.pdf");
        assert_eq!(stored[0].content_type, "application/pdf");
        assert_eq!(stored[0].data, b"real invoice");
        assert_eq!(db.attachments_state("sealed-ok").unwrap(), ATTACHMENTS_STORED);
        let cached = db.get_cached_message("sealed-ok").unwrap().unwrap();
        let entries = cached_attachment_entries(cached.raw_headers.as_deref());
        assert_eq!(entries.len(), 1);
        assert!(entries[0].from_manifest);
        assert_eq!(entries[0].key.as_deref(), Some("a2V5"));
    }

    #[test]
    fn unsealing_keeps_lazily_indexed_attachments_on_demand() {
        let (_dir, db) = temp_db();
        cache_sealed(&db, "sealed-lazy");
        db.store_on_demand_attachments(
            "sealed-lazy",
            &[CachedAttachment {
                data: Vec::new(),
                size: 0,
                ..row_trusted_attachment(0, "Attachment", b"")
            }],
        )
        .unwrap();
        assert!(store_unsealed_message(&db, "sealed-lazy", &manifest_bundle(b"real invoice")));
        assert_eq!(db.attachments_state("sealed-lazy").unwrap(), crate::db::ATTACHMENTS_ON_DEMAND);
        let parts = db.get_message_attachment_meta("sealed-lazy").unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].name, "invoice.pdf");
        assert_eq!(parts[0].content_type, "application/pdf");
        assert_eq!(parts[0].size, b"real invoice".len() as i64);
        assert!(db.list_attachment_backlog(10).unwrap().is_empty());
        let cached = db.get_cached_message("sealed-lazy").unwrap().unwrap();
        let entries = cached_attachment_entries(cached.raw_headers.as_deref());
        assert_eq!(entries.len(), 1);
        assert!(entries[0].from_manifest);
    }

    #[test]
    fn unsealing_drops_stored_attachments_the_sender_did_not_list() {
        let (_dir, db) = temp_db();
        cache_sealed(&db, "sealed-swapped");
        db.replace_message_attachments(
            "sealed-swapped",
            &[row_trusted_attachment(0, "invoice.pdf", b"fake invoice")],
        )
        .unwrap();
        assert!(store_unsealed_message(&db, "sealed-swapped", &manifest_bundle(b"real invoice")));
        assert!(db.get_message_attachments("sealed-swapped").unwrap().is_empty());
        assert_eq!(db.attachments_state("sealed-swapped").unwrap(), ATTACHMENTS_PENDING);

        cache_sealed(&db, "sealed-extra");
        db.replace_message_attachments(
            "sealed-extra",
            &[
                row_trusted_attachment(0, "invoice.pdf", b"real invoice"),
                row_trusted_attachment(1, "added.exe", b"added by the server"),
            ],
        )
        .unwrap();
        assert!(store_unsealed_message(&db, "sealed-extra", &manifest_bundle(b"real invoice")));
        assert!(db.get_message_attachments("sealed-extra").unwrap().is_empty());
        assert_eq!(db.attachments_state("sealed-extra").unwrap(), ATTACHMENTS_PENDING);
    }

    #[test]
    fn unsealing_without_a_sender_manifest_marks_envelope_attachments_unverified() {
        let (_dir, db) = temp_db();
        let outer_meta = serde_json::json!({
            "is_html": false,
            "attachment_count": 1,
            "attachments": [{"seq": 0, "name": "invoice.pdf", "type": "application/pdf", "key": "c2VydmVy"}],
        })
        .to_string();
        for id in ["no-manifest", "with-manifest", "no-attachments"] {
            db.upsert_cached_message(
                id,
                "INBOX",
                Some(""),
                Some("alice@astermail.org"),
                Some("hello@astermail.org"),
                None,
                1,
                Some(RATCHET_PLACEHOLDER),
                Some(if id == "no-attachments" { "{\"is_html\":false}" } else { &outer_meta }),
            )
            .unwrap();
        }
        let meta_of = |id: &str| -> serde_json::Value {
            let cached = db.get_cached_message(id).unwrap().unwrap();
            serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap()
        };
        let unlisted = SubjectBundle {
            subject: Some("Invoice".to_string()),
            body: "see attached".to_string(),
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: None,
            details: None,
        };

        assert!(store_unsealed_message(&db, "no-manifest", &unlisted));
        let meta = meta_of("no-manifest");
        assert_eq!(meta["attachments_unverified"], true);
        assert!(crate::message_render::trust_notice(&meta)
            .contains(crate::message_render::ATTACHMENTS_UNVERIFIED_NOTE));
        assert_eq!(meta["attachments"][0]["key"], "c2VydmVy");

        assert!(store_unsealed_message(&db, "with-manifest", &manifest_bundle(b"real invoice")));
        assert!(meta_of("with-manifest").get("attachments_unverified").is_none());

        assert!(store_unsealed_message(&db, "no-manifest", &manifest_bundle(b"real invoice")));
        assert!(meta_of("no-manifest").get("attachments_unverified").is_none());

        assert!(store_unsealed_message(&db, "no-attachments", &unlisted));
        assert!(meta_of("no-attachments").get("attachments_unverified").is_none());

        db.replace_message_attachments(
            "no-attachments",
            &[CachedAttachment {
                seq: 0,
                name: "extra.pdf".to_string(),
                is_inline: false,
                content_type: "application/pdf".to_string(),
                content_id: None,
                size: 5,
                data: b"extra".to_vec(),
            }],
        )
        .unwrap();
        assert!(store_unsealed_message(&db, "no-attachments", &unlisted));
        assert_eq!(meta_of("no-attachments")["attachments_unverified"], true);
        assert!(mark_attachments_unverified(Some("{\"is_html\":true}")).contains("\"attachments_unverified\":true"));
    }

    #[test]
    fn unsealing_replaces_body_subject_and_keeps_meta() {
        let (_dir, db) = temp_db();
        cache_sealed(&db, "sealed-1");
        cache_sealed(&db, "sealed-2");
        db.upsert_cached_message("plain-1", "INBOX", Some("s"), None, None, None, 1, Some("hello"), None)
            .unwrap();
        assert!(db_body_is_placeholder(&db, "sealed-1"));
        assert!(!db_body_is_placeholder(&db, "plain-1"));
        assert!(!db_body_is_placeholder(&db, "missing"));
        let mut listed = db.list_ids_with_body(RATCHET_PLACEHOLDER, 10).unwrap();
        listed.sort();
        assert_eq!(listed, vec!["sealed-1".to_string(), "sealed-2".to_string()]);
        assert_eq!(db.list_ids_with_body(RATCHET_PLACEHOLDER, 1).unwrap().len(), 1);

        let bundle = SubjectBundle {
            subject: Some("Refund\r\nBcc: injected\tplease".to_string()),
            body: "<p>Hi there</p>".to_string(),
            sender_unverified: false,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: None,
            details: None,
        };
        assert!(store_unsealed_message(&db, "sealed-1", &bundle));
        let cached = db.get_cached_message("sealed-1").unwrap().unwrap();
        assert_eq!(cached.body_text.as_deref(), Some("<p>Hi there</p>"));
        assert_eq!(cached.subject.as_deref(), Some("Refund  Bcc: injected please"));
        let meta: serde_json::Value = serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta["is_html"], true);
        assert_eq!(meta["message_id"], "<m@x>");
        assert!(meta.get("sender_unverified").is_none());
        assert!(!db_body_is_placeholder(&db, "sealed-1"));
        assert_eq!(db.list_ids_with_body(RATCHET_PLACEHOLDER, 10).unwrap(), vec!["sealed-2".to_string()]);

        let no_subject = SubjectBundle {
            subject: Some("   ".to_string()),
            body: "text".to_string(),
            sender_unverified: true,
            sender_held: false,
            sender_recheck_due: false,
            attachment_manifest: None,
            details: None,
        };
        assert!(store_unsealed_message(&db, "sealed-2", &no_subject));
        let kept = db.get_cached_message("sealed-2").unwrap().unwrap();
        assert_eq!(kept.subject.as_deref(), Some(""));
        assert_eq!(kept.body_text.as_deref(), Some("text"));
        let kept_meta: serde_json::Value = serde_json::from_str(kept.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(kept_meta["sender_unverified"], true);
    }

    const DETAILS_FIXTURE: &str = "{\"v\":1,\"from_name\":\"Ana Real\",\"to\":[{\"name\":\"\",\"email\":\"bo@astermail.org\"},{\"name\":\"Cy Real\",\"email\":\"cy@astermail.org\"}],\"cc\":[{\"name\":\"Di Real\",\"email\":\"di@astermail.org\"}],\"sent_at\":\"2026-11-12T10:15:00.000Z\"}";

    fn cache_served(db: &Database, id: &str) {
        db.upsert_cached_message(
            id,
            "INBOX",
            Some(""),
            Some("Served Name <ana@astermail.org>"),
            Some("served-to@astermail.org"),
            Some("2026-11-12T09:00:00+00:00"),
            1,
            Some(RATCHET_PLACEHOLDER),
            Some("{\"is_html\":false,\"message_id\":\"<m@x>\",\"cc\":\"served-cc@astermail.org\",\"bcc\":\"me@astermail.org\"}"),
        )
        .unwrap();
    }

    fn details_bundle(details: &str, sender_unverified: bool) -> SubjectBundle {
        let text = format!(
            "\u{1}ASTER_BUNDLE_V2\u{1}{{\"s\":\"Plan\",\"b\":\"<p>Hi</p>\",\"details\":{}}}",
            details
        );
        unsealed_bundle(&text, sender_unverified)
    }

    #[test]
    fn sealed_details_replace_the_served_name_recipients_and_date() {
        let (_dir, db) = temp_db();
        cache_served(&db, "with-details");
        assert!(store_unsealed_message(&db, "with-details", &details_bundle(DETAILS_FIXTURE, false)));
        let cached = db.get_cached_message("with-details").unwrap().unwrap();
        assert_eq!(cached.sender.as_deref(), Some("Ana Real <ana@astermail.org>"));
        assert_eq!(
            cached.recipients.as_deref(),
            Some("bo@astermail.org, Cy Real <cy@astermail.org>")
        );
        assert_eq!(cached.date.as_deref(), Some("2026-11-12T10:15:00.000Z"));
        assert_eq!(cached.subject.as_deref(), Some("Plan"));
        let meta: serde_json::Value = serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert_eq!(meta["cc"], "Di Real <di@astermail.org>");
        assert_eq!(meta["bcc"], "me@astermail.org");
        assert_eq!(meta[SEALED_DETAILS_META_KEY], true);
        let rendered = crate::message_render::render_text(&cached, &[]);
        assert!(rendered.contains("From: Ana Real <ana@astermail.org>\r\n"));
        assert!(rendered.contains("To: bo@astermail.org, Cy Real <cy@astermail.org>\r\n"));
        assert!(rendered.contains("Cc: Di Real <di@astermail.org>\r\n"));
        assert!(rendered.contains("Date: Thu, 12 Nov 2026 10:15:00 +0000\r\n"));
        assert!(!rendered.contains("served-to@astermail.org"));
        assert!(!rendered.contains("served-cc@astermail.org"));

        cache_served(&db, "no-cc");
        let no_cc = "{\"v\":1,\"from_name\":\"\",\"to\":[{\"name\":\"\",\"email\":\"bo@astermail.org\"}],\"cc\":[],\"sent_at\":\"2026-11-12T10:15:00.000Z\"}";
        assert!(store_unsealed_message(&db, "no-cc", &details_bundle(no_cc, false)));
        let cached = db.get_cached_message("no-cc").unwrap().unwrap();
        assert_eq!(cached.sender.as_deref(), Some("ana@astermail.org"));
        assert_eq!(cached.recipients.as_deref(), Some("bo@astermail.org"));
        let meta: serde_json::Value = serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
        assert!(meta.get("cc").is_none());
    }

    #[test]
    fn served_values_stay_without_usable_sealed_details() {
        let (_dir, db) = temp_db();
        let absent = unsealed_bundle("\u{1}ASTER_BUNDLE_V2\u{1}{\"s\":\"Plan\",\"b\":\"<p>Hi</p>\"}", false);
        let cases = [
            ("absent", absent),
            ("malformed", details_bundle("{\"v\":1,\"from_name\":7}", false)),
            ("wrong-version", details_bundle(&DETAILS_FIXTURE.replace("\"v\":1", "\"v\":2"), false)),
            ("unverified", details_bundle(DETAILS_FIXTURE, true)),
        ];
        for (id, bundle) in &cases {
            cache_served(&db, id);
            assert!(store_unsealed_message(&db, id, bundle), "{id}");
            let cached = db.get_cached_message(id).unwrap().unwrap();
            assert_eq!(cached.sender.as_deref(), Some("Served Name <ana@astermail.org>"), "{id}");
            assert_eq!(cached.recipients.as_deref(), Some("served-to@astermail.org"), "{id}");
            assert_eq!(cached.date.as_deref(), Some("2026-11-12T09:00:00+00:00"), "{id}");
            assert_eq!(cached.subject.as_deref(), Some("Plan"), "{id}");
            assert_eq!(cached.body_text.as_deref(), Some("<p>Hi</p>"), "{id}");
            let meta: serde_json::Value = serde_json::from_str(cached.raw_headers.as_deref().unwrap()).unwrap();
            assert_eq!(meta["cc"], "served-cc@astermail.org", "{id}");
            assert!(meta.get(SEALED_DETAILS_META_KEY).is_none(), "{id}");
        }
    }

    #[test]
    fn a_cached_bundle_repair_never_applies_details() {
        let (_dir, db) = temp_db();
        let body = format!(
            "\u{1}ASTER_BUNDLE_V2\u{1}{{\"s\":\"Plan\",\"b\":\"<p>Hi</p>\",\"details\":{}}}",
            DETAILS_FIXTURE
        );
        db.upsert_cached_message(
            "legacy",
            "INBOX",
            Some(""),
            Some("Served Name <ana@astermail.org>"),
            Some("served-to@astermail.org"),
            Some("2026-11-12T09:00:00+00:00"),
            1,
            Some(&body),
            Some("{\"is_html\":false}"),
        )
        .unwrap();
        assert_eq!(repair_cached_bundles(&db), vec!["legacy".to_string()]);
        let cached = db.get_cached_message("legacy").unwrap().unwrap();
        assert_eq!(cached.subject.as_deref(), Some("Plan"));
        assert_eq!(cached.sender.as_deref(), Some("Served Name <ana@astermail.org>"));
        assert_eq!(cached.recipients.as_deref(), Some("served-to@astermail.org"));
        assert_eq!(cached.date.as_deref(), Some("2026-11-12T09:00:00+00:00"));
    }
}
