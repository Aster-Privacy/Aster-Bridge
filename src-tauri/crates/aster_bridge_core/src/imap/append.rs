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
use std::sync::{Arc, OnceLock};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::api_client::{
    ApiClient, CreateAttachmentBody, CreateImportJobBody, ImportedEmail, StoreImportedEmailsBody,
    UpdateImportJobBody,
};
use crate::auth::session::Session;
use crate::db::Database;

pub const IMPORT_SOURCE: &str = "eml";
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
const IMPORT_DEDUPE_KEY_VERSION: &str = "astermail-import-dedupe-v1";
const MAX_ENVELOPE_CHARS: usize = 10 * 1024 * 1024;
const SYNC_LOOKUP_LIMIT: i64 = 200;
const SCOPED_LOOKUP_LIMIT: i64 = 25;
const SCOPED_LOOKUP_SKEW_SECS: i64 = 120;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AppendFlags {
    pub seen: bool,
    pub flagged: bool,
    pub answered: bool,
    pub draft: bool,
    pub deleted: bool,
}

impl AppendFlags {
    fn from_list(list: &str) -> Self {
        let mut flags = Self::default();
        for token in list.split_whitespace() {
            let token = token.trim();
            if token.eq_ignore_ascii_case("\\Seen") {
                flags.seen = true;
            } else if token.eq_ignore_ascii_case("\\Flagged") {
                flags.flagged = true;
            } else if token.eq_ignore_ascii_case("\\Answered") {
                flags.answered = true;
            } else if token.eq_ignore_ascii_case("\\Draft") {
                flags.draft = true;
            } else if token.eq_ignore_ascii_case("\\Deleted") {
                flags.deleted = true;
            }
        }
        flags
    }

    pub fn local_bits(&self) -> i64 {
        let mut bits = 0i64;
        if self.seen {
            bits |= 1;
        }
        if self.answered {
            bits |= 2;
        }
        if self.flagged {
            bits |= 4;
        }
        if self.deleted {
            bits |= 8;
        }
        if self.draft {
            bits |= 16;
        }
        bits
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendCommand {
    pub mailbox: String,
    pub flags: AppendFlags,
    pub keywords: Vec<String>,
    pub internal_date: Option<DateTime<Utc>>,
    pub literal_len: usize,
    pub non_sync: bool,
}

fn keywords_from_list(list: &str) -> Vec<String> {
    let mut keywords: Vec<String> = Vec::new();
    for token in list.split_whitespace() {
        if token.starts_with('\\') || !super::server::is_keyword(token) {
            continue;
        }
        if !keywords.iter().any(|k| k.eq_ignore_ascii_case(token)) {
            keywords.push(token.to_string());
        }
    }
    keywords
}

pub fn parse_append_command(args: &str) -> Option<AppendCommand> {
    let (mailbox, rest) = super::server::parse_imap_atom_or_quoted(args);
    if mailbox.is_empty() {
        return None;
    }

    let literal_start = rest.rfind('{')?;
    let literal_inner = {
        let after = &rest[literal_start + 1..];
        let end = after.find('}')?;
        &after[..end]
    };
    let non_sync = literal_inner.ends_with('+');
    let literal_len = literal_inner.trim_end_matches('+').trim().parse::<usize>().ok()?;

    let head = &rest[..literal_start];
    let flag_list = match (head.find('('), head.rfind(')')) {
        (Some(open), Some(close)) if close > open => &head[open + 1..close],
        _ => "",
    };
    let flags = AppendFlags::from_list(flag_list);
    let keywords = keywords_from_list(flag_list);

    let internal_date = head
        .rfind(')')
        .map(|close| &head[close + 1..])
        .unwrap_or(head)
        .find('"')
        .and_then(|open_rel| {
            let after_flags = head
                .rfind(')')
                .map(|close| &head[close + 1..])
                .unwrap_or(head);
            let after = &after_flags[open_rel + 1..];
            let close = after.find('"')?;
            parse_imap_internal_date(&after[..close])
        });

    Some(AppendCommand {
        mailbox,
        flags,
        keywords,
        internal_date,
        literal_len,
        non_sync,
    })
}

pub fn parse_imap_internal_date(value: &str) -> Option<DateTime<Utc>> {
    let trimmed = value.trim();
    for format in ["%d-%b-%Y %H:%M:%S %z", "%e-%b-%Y %H:%M:%S %z"] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, format) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

pub type ParsedAttachment = crate::crypto::attachment::OutgoingAttachment;

#[derive(Debug, Clone)]
pub struct ImportedMessage {
    pub message_id: String,
    pub message_id_hash: String,
    pub content_hash: String,
    pub envelope_json: String,
    pub received_at: DateTime<Utc>,
    pub item_type: &'static str,
    pub attachments: Vec<ParsedAttachment>,
}

fn iso_millis(ts: &DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn base64_sha256(input: &str) -> String {
    STANDARD.encode(Sha256::digest(input.as_bytes()))
}

fn received_day(ts: &DateTime<Utc>) -> String {
    format!("{}T12:00:00.000Z", ts.format("%Y-%m-%d"))
}

const ACCOUNT_KEYED_HASHES: i32 = 1;

fn import_dedupe_hash(identity_key: &str, domain: &str, value: &str) -> String {
    let material = Zeroizing::new(format!("{}{}", identity_key, IMPORT_DEDUPE_KEY_VERSION));
    let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(material.as_bytes())));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_slice())
        .expect("hmac accepts a key of any length");
    mac.update(domain.as_bytes());
    mac.update(b"\n");
    mac.update(value.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

pub fn compute_message_id_hash(message_id: &str, identity_key: &str) -> String {
    import_dedupe_hash(identity_key, "message_id", message_id)
}

pub fn compute_content_hash(
    identity_key: &str,
    from: &str,
    to: &[String],
    subject: &str,
    date_iso: Option<&str>,
    text_body: &str,
    html_body: &str,
) -> String {
    let canonical = [
        from.trim().to_lowercase(),
        to.join(",").trim().to_lowercase(),
        subject.trim().to_string(),
        date_iso.unwrap_or("").to_string(),
        text_body.trim().to_string(),
        html_body.trim().to_string(),
    ]
    .join("\n");

    import_dedupe_hash(identity_key, "content", &canonical)
}

const RATE_LIMIT_ATTEMPTS: u32 = 3;

pub fn is_rate_limited(error: &crate::error::BridgeError) -> bool {
    let text = error.to_string();
    text.contains("429") || text.to_lowercase().contains("rate limit")
}

const TRANSIENT_PHRASES: [&str; 5] = [
    "bad gateway",
    "service unavailable",
    "gateway timeout",
    "gateway time-out",
    "network error",
];

pub fn is_transient(error: &crate::error::BridgeError) -> bool {
    if matches!(error, crate::error::BridgeError::Network(_)) {
        return true;
    }
    let text = error.to_string().to_lowercase();
    TRANSIENT_PHRASES.iter().any(|phrase| text.contains(phrase))
}

pub fn is_retryable(error: &crate::error::BridgeError) -> bool {
    is_rate_limited(error) || is_transient(error)
}

pub fn no_response_code(message: &str) -> &'static str {
    let text = message.to_lowercase();
    let transient = TRANSIENT_PHRASES
        .iter()
        .chain(["too many requests", "rate limit"].iter())
        .any(|phrase| text.contains(phrase));
    if transient {
        "UNAVAILABLE"
    } else if text.contains("too large") {
        "TOOBIG"
    } else {
        "SERVERBUG"
    }
}

pub fn rate_limit_backoff(attempt: u32) -> u64 {
    match attempt {
        0 => 5,
        1 => 10,
        2 => 20,
        3 => 30,
        _ => 60,
    }
}

pub fn item_type_for_folder(folder: &str) -> &'static str {
    if folder == "sent" {
        "sent"
    } else {
        "received"
    }
}

pub(crate) fn header_address_list<'a>(
    parsed: &'a mail_parser::Message<'a>,
    name: mail_parser::HeaderName<'a>,
) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut list = Vec::new();
    for value in parsed.header_values(name) {
        let mail_parser::HeaderValue::Address(address) = value else {
            continue;
        };
        for entry in address.iter() {
            let email = entry
                .address()
                .map(|s| s.trim().to_string())
                .or_else(|| {
                    entry
                        .name()
                        .map(|s| s.trim().to_string())
                        .filter(|s| s.contains('@') && !s.contains(' '))
                })
                .filter(|s| !s.is_empty());
            if let Some(email) = email {
                if seen.insert(email.to_lowercase()) {
                    list.push(email);
                }
            }
        }
    }
    list
}

pub fn build_imported_message(
    raw_message: &[u8],
    folder: &str,
    internal_date: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    identity_key: &str,
) -> Option<ImportedMessage> {
    use crate::parsed_mail::{has_html_body, has_plain_body, joined_html, joined_text, parse_mail};


    fn header_text(parsed: &mail_parser::Message<'_>, name: &str) -> Option<String> {
        let header = parsed.header(name)?;
        let value = match header.as_text() {
            Some(text) => text.trim().to_string(),
            None => header
                .as_text_list()
                .map(|list| list.join(", "))
                .unwrap_or_default(),
        };

        if value.is_empty() {
            None
        } else {
            Some(value)
        }
    }

    let parsed = parse_mail(raw_message)?;

    let from = parsed
        .from()
        .and_then(|list| list.first().cloned())
        .map(|addr| match (addr.name(), addr.address()) {
            (Some(name), Some(email)) => format!("{} <{}>", name, email),
            (None, Some(email)) => email.to_string(),
            (Some(name), None) => name.to_string(),
            (None, None) => String::new(),
        })
        .unwrap_or_default();

    let to = header_address_list(&parsed, mail_parser::HeaderName::To);
    let cc = header_address_list(&parsed, mail_parser::HeaderName::Cc);
    let bcc = header_address_list(&parsed, mail_parser::HeaderName::Bcc);
    let subject = parsed.subject().unwrap_or("").to_string();

    let header_date = parsed
        .date()
        .and_then(|d| DateTime::parse_from_rfc3339(&d.to_rfc3339()).ok())
        .map(|d| d.with_timezone(&Utc));
    let (received_at, date_known) = match (header_date, internal_date) {
        (Some(d), _) => (d, true),
        (None, Some(d)) => (d, false),
        (None, None) => (now, false),
    };

    let html_body = joined_html(&parsed).filter(|_| has_html_body(&parsed));
    let text_body = joined_text(&parsed);
    let text_converted = !has_plain_body(&parsed);

    let attachments = crate::crypto::attachment::mime_attachments(&parsed, usize::MAX);

    let message_id = parsed
        .message_id()
        .map(|s| s.trim_matches(&['<', '>'][..]).to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}@append.bridge.aster", uuid::Uuid::new_v4()));

    let date_iso = iso_millis(&received_at);
    let content_hash = compute_content_hash(
        identity_key,
        &from,
        &to,
        &subject,
        if date_known { Some(&date_iso) } else { None },
        text_body.as_deref().filter(|_| !text_converted).unwrap_or(""),
        html_body.as_deref().unwrap_or(""),
    );

    let mut preserved_headers: Vec<serde_json::Value> = Vec::new();
    for name in [
        "Reply-To",
        "List-Unsubscribe",
        "List-Unsubscribe-Post",
        "In-Reply-To",
        "References",
        "X-Mailer",
        "Message-ID",
    ] {
        if let Some(value) = header_text(&parsed, name) {
            preserved_headers.push(serde_json::json!({"name": name, "value": value}));
        }
    }

    let mut envelope = serde_json::Map::new();
    envelope.insert("message_id".to_string(), serde_json::json!(message_id));
    envelope.insert("from".to_string(), serde_json::json!(from));
    envelope.insert("to".to_string(), serde_json::json!(to));
    envelope.insert("cc".to_string(), serde_json::json!(cc));
    envelope.insert("bcc".to_string(), serde_json::json!(bcc));
    envelope.insert("subject".to_string(), serde_json::json!(subject));
    envelope.insert("sent_at".to_string(), serde_json::json!(date_iso));
    envelope.insert("date".to_string(), serde_json::json!(date_iso));
    envelope.insert("body_html".to_string(), serde_json::json!(html_body));
    envelope.insert("body_text".to_string(), serde_json::json!(text_body));
    envelope.insert("html_body".to_string(), serde_json::json!(html_body));
    envelope.insert("text_body".to_string(), serde_json::json!(text_body));
    envelope.insert(
        "attachment_count".to_string(),
        serde_json::json!(attachments.len()),
    );
    envelope.insert("source".to_string(), serde_json::json!(IMPORT_SOURCE));
    envelope.insert("imported_at".to_string(), serde_json::json!(iso_millis(&now)));
    if let Some(reply_to) = header_text(&parsed, "Reply-To") {
        envelope.insert("reply_to".to_string(), serde_json::json!(reply_to));
    }
    if let Some(unsub) = header_text(&parsed, "List-Unsubscribe") {
        envelope.insert("list_unsubscribe".to_string(), serde_json::json!(unsub));
    }
    if let Some(unsub_post) = header_text(&parsed, "List-Unsubscribe-Post") {
        envelope.insert(
            "list_unsubscribe_post".to_string(),
            serde_json::json!(unsub_post),
        );
    }
    if !preserved_headers.is_empty() {
        envelope.insert("raw_headers".to_string(), serde_json::json!(preserved_headers));
    }

    Some(ImportedMessage {
        message_id_hash: compute_message_id_hash(&message_id, identity_key),
        message_id,
        content_hash,
        envelope_json: serde_json::Value::Object(envelope).to_string(),
        received_at,
        item_type: item_type_for_folder(folder),
        attachments,
    })
}

struct RecentSend {
    message_id: Option<String>,
    fingerprint: Option<String>,
    at: std::time::Instant,
}

static RECENT_SENDS: OnceLock<std::sync::Mutex<Vec<RecentSend>>> = OnceLock::new();

const RECENT_SEND_TTL_SECS: u64 = 3600;
const RECENT_SEND_CAP: usize = 500;

fn recent_sends() -> &'static std::sync::Mutex<Vec<RecentSend>> {
    RECENT_SENDS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn outgoing_identity(raw_message: &[u8]) -> Option<(Option<String>, Option<String>)> {
    use crate::parsed_mail::parse_mail;

    let parsed = parse_mail(raw_message)?;
    let message_id = parsed
        .message_id()
        .map(|s| s.trim().trim_matches(&['<', '>'][..]).trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let subject = parsed
        .subject()
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let fingerprint = parsed
        .date()
        .map(|d| format!("{}\n{}", d.to_timestamp(), subject));
    if message_id.is_none() && fingerprint.is_none() {
        return None;
    }
    Some((message_id, fingerprint))
}

fn same_outgoing_message(
    sent: &RecentSend,
    message_id: Option<&str>,
    fingerprint: Option<&str>,
) -> bool {
    match (sent.message_id.as_deref(), message_id) {
        (Some(a), Some(b)) => a == b,
        (None, None) => match (sent.fingerprint.as_deref(), fingerprint) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        },
        _ => false,
    }
}

pub fn note_outgoing_message(raw_message: &[u8]) {
    let Some((message_id, fingerprint)) = outgoing_identity(raw_message) else {
        return;
    };
    let Ok(mut guard) = recent_sends().lock() else {
        return;
    };
    let now = std::time::Instant::now();
    guard.retain(|sent| now.duration_since(sent.at).as_secs() < RECENT_SEND_TTL_SECS);
    guard.push(RecentSend {
        message_id,
        fingerprint,
        at: now,
    });
    let overflow = guard.len().saturating_sub(RECENT_SEND_CAP);
    if overflow > 0 {
        guard.drain(..overflow);
    }
}

pub fn was_recently_sent(raw_message: &[u8]) -> bool {
    let Some((message_id, fingerprint)) = outgoing_identity(raw_message) else {
        return false;
    };
    let Ok(guard) = recent_sends().lock() else {
        return false;
    };
    let now = std::time::Instant::now();
    guard.iter().any(|sent| {
        now.duration_since(sent.at).as_secs() < RECENT_SEND_TTL_SECS
            && same_outgoing_message(sent, message_id.as_deref(), fingerprint.as_deref())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentAppend {
    Store,
    Skip,
    Retry,
}

pub fn sent_append_for(saves_sent_copies: Option<bool>) -> SentAppend {
    match saves_sent_copies {
        Some(true) => SentAppend::Store,
        Some(false) => SentAppend::Skip,
        None => SentAppend::Retry,
    }
}

pub async fn sent_append_policy(client: &ApiClient, session: &Arc<RwLock<Session>>) -> SentAppend {
    let token = session.read().await.access_token.to_string();
    sent_append_for(client.get_sent_copies(&token).await.ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendOutcome {
    Stored { uid: u32, aster_id: String },
    Duplicate { uid: Option<u32>, aster_id: Option<String> },
}

static IMPORT_JOB: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static IMPORT_JOB_ACTIVITY: OnceLock<std::sync::Mutex<Option<std::time::Instant>>> = OnceLock::new();
static IMPORT_JOB_CLOSER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const IMPORT_JOB_IDLE_SECS: u64 = 120;
const IMPORT_JOB_POLL_SECS: u64 = 20;
const IMPORT_PROGRESS_EMIT_MS: u128 = 1000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportProgress {
    pub active: bool,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
    pub imported: u64,
    pub duplicates: u64,
}

static IMPORT_PROGRESS: OnceLock<std::sync::Mutex<Option<ImportProgress>>> = OnceLock::new();
static IMPORT_PROGRESS_EMIT: OnceLock<std::sync::Mutex<Option<std::time::Instant>>> = OnceLock::new();

fn import_progress_slot() -> &'static std::sync::Mutex<Option<ImportProgress>> {
    IMPORT_PROGRESS.get_or_init(|| std::sync::Mutex::new(None))
}

fn import_progress_emit_slot() -> &'static std::sync::Mutex<Option<std::time::Instant>> {
    IMPORT_PROGRESS_EMIT.get_or_init(|| std::sync::Mutex::new(None))
}

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn current_import_progress() -> Option<ImportProgress> {
    import_progress_slot().lock().ok()?.clone()
}

fn apply_import_outcome(slot: &mut Option<ImportProgress>, stored: bool, now: u64) -> ImportProgress {
    if !slot.as_ref().is_some_and(|p| p.active) {
        *slot = Some(ImportProgress {
            active: true,
            started_at_ms: now,
            updated_at_ms: now,
            imported: 0,
            duplicates: 0,
        });
    }
    let progress = slot.as_mut().expect("import progress slot was reset above");
    if stored {
        progress.imported += 1;
    } else {
        progress.duplicates += 1;
    }
    progress.updated_at_ms = now;
    progress.clone()
}

fn apply_import_finish(slot: &mut Option<ImportProgress>, now: u64) -> Option<ImportProgress> {
    let progress = slot.as_mut().filter(|p| p.active)?;
    progress.active = false;
    progress.updated_at_ms = now;
    Some(progress.clone())
}

fn record_import_outcome(stored: bool) {
    let snapshot = {
        let Ok(mut guard) = import_progress_slot().lock() else {
            return;
        };
        apply_import_outcome(&mut guard, stored, epoch_ms())
    };
    emit_import_progress_throttled(&snapshot, false);
}

fn finish_import_progress() {
    let snapshot = {
        let Ok(mut guard) = import_progress_slot().lock() else {
            return;
        };
        apply_import_finish(&mut guard, epoch_ms())
    };
    if let Some(snapshot) = snapshot {
        emit_import_progress_throttled(&snapshot, true);
    }
}

fn emit_import_progress_throttled(progress: &ImportProgress, force: bool) {
    if !force {
        let Ok(mut guard) = import_progress_emit_slot().lock() else {
            return;
        };
        if let Some(last) = *guard {
            if last.elapsed().as_millis() < IMPORT_PROGRESS_EMIT_MS {
                return;
            }
        }
        *guard = Some(std::time::Instant::now());
    }
    crate::sync::poller::emit_import_progress(progress);
}

fn import_job_slot() -> &'static Mutex<HashMap<String, String>> {
    IMPORT_JOB.get_or_init(|| Mutex::new(HashMap::new()))
}

fn import_job_activity() -> &'static std::sync::Mutex<Option<std::time::Instant>> {
    IMPORT_JOB_ACTIVITY.get_or_init(|| std::sync::Mutex::new(None))
}

fn note_import_activity() {
    if let Ok(mut guard) = import_job_activity().lock() {
        *guard = Some(std::time::Instant::now());
    }
}

fn import_job_idle_for() -> Option<u64> {
    let guard = import_job_activity().lock().ok()?;
    guard.map(|at| at.elapsed().as_secs())
}

struct ImportCloserSlot {
    flag: &'static std::sync::atomic::AtomicBool,
    base_url: String,
    finished: bool,
}

impl Drop for ImportCloserSlot {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut jobs) = import_job_slot().try_lock() {
                jobs.remove(&self.base_url);
            }
            finish_import_progress();
        }
        self.flag.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn spawn_closer<F>(flag: &'static std::sync::atomic::AtomicBool, base_url: String, run: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    use std::sync::atomic::Ordering;
    if flag
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return false;
    }
    let slot = ImportCloserSlot {
        flag,
        base_url,
        finished: false,
    };
    let shutdown = crate::shutdown::current();
    let Some(held) = shutdown.hold() else {
        drop(slot);
        return true;
    };
    tokio::spawn(async move {
        let _held = held;
        let mut slot = slot;
        let finished = shutdown.clone().scope(crate::shutdown::until_closed(shutdown, run)).await.is_some();
        if !finished {
            import_job_slot().lock().await.remove(&slot.base_url);
            finish_import_progress();
        }
        slot.finished = true;
        drop(slot);
    });
    true
}

fn spawn_import_job_closer(client: Arc<ApiClient>, session: Arc<RwLock<Session>>) {
    let base_url = client.base_url().to_string();
    spawn_closer(&IMPORT_JOB_CLOSER, base_url, async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(IMPORT_JOB_POLL_SECS)).await;
            let idle = import_job_idle_for().unwrap_or(0);
            if idle < IMPORT_JOB_IDLE_SECS {
                continue;
            }
            let job_id = {
                let mut guard = import_job_slot().lock().await;
                guard.remove(client.base_url())
            };
            if let Some(job_id) = job_id {
                let token = session.read().await.access_token.to_string();
                if let Err(e) = client
                    .update_import_job(
                        &token,
                        &job_id,
                        &UpdateImportJobBody {
                            status: "completed",
                        },
                    )
                    .await
                {
                    tracing::warn!(error = %e, "could not close the append import job");
                }
            }
            finish_import_progress();
            return;
        }
    });
}

async fn adoptable_import_job(client: &ApiClient, token: &str, same_source_only: bool) -> Option<String> {
    let listed = client.list_import_jobs(token).await.ok()?;
    let mut fallback = None;
    for job in listed.jobs {
        if job.status != "pending" && job.status != "processing" {
            continue;
        }
        if job.source == IMPORT_SOURCE {
            return Some(job.id);
        }
        if fallback.is_none() {
            fallback = Some(job.id);
        }
    }
    if same_source_only {
        None
    } else {
        fallback
    }
}

async fn start_import_job(client: &ApiClient, token: &str, job_id: &str) -> std::result::Result<(), String> {
    let mut attempt = 0u32;
    loop {
        match client
            .update_import_job(
                token,
                job_id,
                &UpdateImportJobBody {
                    status: "processing",
                },
            )
            .await
        {
            Ok(()) => return Ok(()),
            Err(e) if is_retryable(&e) && attempt < RATE_LIMIT_ATTEMPTS => {
                let wait = rate_limit_backoff(attempt);
                attempt += 1;
                tracing::warn!(
                    error = %e,
                    seconds = wait,
                    "the server is temporarily unavailable, retrying the import job start"
                );
                tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                note_import_activity();
            }
            Err(e) => return Err(format!("could not start the import job: {}", e)),
        }
    }
}

async fn processing_import_job(client: &ApiClient, token: &str) -> std::result::Result<String, String> {
    let mut guard = import_job_slot().lock().await;
    let key = client.base_url().to_string();
    if let Some(existing) = guard.get(&key) {
        return Ok(existing.clone());
    }

    if let Some(adopted) = adoptable_import_job(client, token, true).await {
        start_import_job(client, token, &adopted).await?;
        guard.insert(key, adopted.clone());
        return Ok(adopted);
    }

    let mut attempt = 0u32;
    let job_id = loop {
        match client
            .create_import_job(
                token,
                &CreateImportJobBody {
                    source: IMPORT_SOURCE,
                    total_emails: 0,
                },
            )
            .await
        {
            Ok(created) => break created.id,
            Err(e) if is_retryable(&e) && attempt < RATE_LIMIT_ATTEMPTS => {
                let wait = rate_limit_backoff(attempt);
                attempt += 1;
                tracing::warn!(
                    error = %e,
                    seconds = wait,
                    "the server is temporarily unavailable, retrying the import job creation"
                );
                tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                note_import_activity();
                if let Some(adopted) = adoptable_import_job(client, token, true).await {
                    break adopted;
                }
            }
            Err(e) => match adoptable_import_job(client, token, false).await {
                Some(adopted) => break adopted,
                None => return Err(format!("could not create the import job: {}", e)),
            },
        }
    };

    start_import_job(client, token, &job_id).await?;
    guard.insert(key, job_id.clone());
    Ok(job_id)
}

async fn forget_import_job(client: &ApiClient) {
    let mut guard = import_job_slot().lock().await;
    guard.remove(client.base_url());
}

fn oversized_attachment(attachments: &[ParsedAttachment], max_bytes: usize) -> Option<&ParsedAttachment> {
    attachments.iter().find(|a| a.data.len() > max_bytes)
}

async fn upload_attachments(
    client: &ApiClient,
    token: &str,
    passphrase: &[u8],
    own_key: Option<&str>,
    mail_id: &str,
    attachments: &[ParsedAttachment],
) -> std::result::Result<(), String> {
    for (seq, attachment) in attachments.iter().enumerate() {
        let sealed = {
            let attachment = attachment.clone();
            let passphrase = passphrase.to_vec();
            let own_key = own_key.map(str::to_string);
            tokio::task::spawn_blocking(move || {
                crate::crypto::attachment::seal_attachment_with_own_key(
                    &attachment,
                    &passphrase,
                    own_key.as_deref(),
                    seq,
                )
            })
            .await
        };

        let sealed = match sealed {
            Ok(Ok(parts)) => parts,
            Ok(Err(e)) => {
                return Err(format!("could not encrypt the attachment {}: {}", attachment.name, e))
            }
            Err(e) => {
                return Err(format!("could not encrypt the attachment {}: {}", attachment.name, e))
            }
        };

        let body = CreateAttachmentBody {
            encrypted_data: &STANDARD.encode(&sealed.encrypted_data),
            data_nonce: &STANDARD.encode(sealed.data_nonce),
            encrypted_meta: &sealed.sender_meta,
            meta_nonce: &STANDARD.encode(sealed.sender_meta_nonce),
            seq_num: seq as i16,
        };

        if let Err(e) = client.create_attachment(token, mail_id, &body).await {
            return Err(format!("could not upload the attachment {}: {}", attachment.name, e));
        }
    }
    Ok(())
}

pub async fn append_imported_message(
    db: &Arc<Database>,
    client: &Arc<ApiClient>,
    session: &Arc<RwLock<Session>>,
    folder: &str,
    raw_message: &[u8],
    flags: &AppendFlags,
    internal_date: Option<DateTime<Utc>>,
) -> std::result::Result<AppendOutcome, String> {
    import_message(db, client, session, folder, raw_message, flags, internal_date, false).await
}

/// Stores a second copy of a message, for IMAP COPY. The import endpoint
/// keeps only the first of two messages with the same dedupe hashes, and a
/// copy always has its source's, so the copy is stored under hashes of its
/// own. Its headers, Message-ID included, stay as they are.
pub async fn store_copy(
    db: &Arc<Database>,
    client: &Arc<ApiClient>,
    session: &Arc<RwLock<Session>>,
    folder: &str,
    raw_message: &[u8],
    flags: &AppendFlags,
    internal_date: Option<DateTime<Utc>>,
) -> std::result::Result<AppendOutcome, String> {
    import_message(db, client, session, folder, raw_message, flags, internal_date, true).await
}

fn rekey_as_copy(message: &mut ImportedMessage) {
    let salt = uuid::Uuid::new_v4();
    message.message_id_hash = base64_sha256(&format!("{}\n{}", message.message_id_hash, salt));
    message.content_hash = base64_sha256(&format!("{}\n{}", message.content_hash, salt));
}

#[allow(clippy::too_many_arguments)]
async fn import_message(
    db: &Arc<Database>,
    client: &Arc<ApiClient>,
    session: &Arc<RwLock<Session>>,
    folder: &str,
    raw_message: &[u8],
    flags: &AppendFlags,
    internal_date: Option<DateTime<Utc>>,
    as_copy: bool,
) -> std::result::Result<AppendOutcome, String> {
    let (token, identity_key, passphrase, inbound_keys) = {
        let s = session.read().await;
        crate::crypto::internal_send::note_aster_sender_scope(db, &s);
        (
            s.access_token.to_string(),
            s.identity_key.clone(),
            s.vault_passphrase.clone(),
            s.inbound_keys.clone(),
        )
    };
    let identity_key = identity_key
        .filter(|key| !key.is_empty())
        .ok_or_else(|| "session has no identity key for envelope encryption".to_string())?;

    let (message, encrypted_envelope, envelope_nonce) = {
        let raw = raw_message.to_vec();
        let build_folder = folder.to_string();
        let build_key = identity_key.clone();
        let now = Utc::now();
        tokio::task::spawn_blocking(move || {
            let mut message = build_imported_message(&raw, &build_folder, internal_date, now, &build_key)
                .ok_or_else(|| "could not parse the appended message".to_string())?;
            if let Some(a) = oversized_attachment(&message.attachments, MAX_ATTACHMENT_BYTES) {
                return Err(format!("the attachment {} is too large to import", a.name));
            }
            if as_copy {
                rekey_as_copy(&mut message);
            }
            let (encrypted_envelope, envelope_nonce) =
                crate::crypto::envelope::encrypt_identity_key_envelope_with_version(
                    &message.envelope_json,
                    &build_key,
                    crate::crypto::envelope::ENVELOPE_VERSION_IMPORT,
                )
                .map_err(|e| format!("envelope encrypt failed: {}", e))?;
            Ok::<_, String>((message, encrypted_envelope, envelope_nonce))
        })
        .await
        .map_err(|e| format!("could not prepare the message: {}", e))??
    };

    if encrypted_envelope.len() > MAX_ENVELOPE_CHARS {
        return Err("the message body is too large to import".to_string());
    }

    let received_at = received_day(&message.received_at);
    let attachment_count = message.attachments.len();

    note_import_activity();
    let stored_after = Utc::now();
    let mut job_id = processing_import_job(client, &token).await?;
    spawn_import_job_closer(client.clone(), session.clone());

    let mut rate_limit_waits = 0u32;
    let mut job_retried = false;
    let response = loop {
        let response = client
            .store_imported_emails(
                &token,
                &job_id,
                &StoreImportedEmailsBody {
                    hash_scheme: ACCOUNT_KEYED_HASHES,
                    emails: vec![ImportedEmail {
                        message_id_hash: &message.message_id_hash,
                        encrypted_envelope: &encrypted_envelope,
                        envelope_nonce: &envelope_nonce,
                        content_hash: &message.content_hash,
                        item_type: message.item_type,
                        received_at: &received_at,
                        has_attachments: attachment_count > 0,
                        attachment_count: attachment_count.min(i16::MAX as usize) as i16,
                        thread_token: None,
                        folder_token: crate::folders::token_of_label(folder),
                        is_read: flags.seen,
                        is_starred: flags.flagged,
                        is_archived: folder == "archive",
                        is_spam: folder == "spam",
                        is_trashed: folder == "trash",
                    }],
                },
            )
            .await;

        let Err(e) = &response else { break response };

        if is_retryable(e) && rate_limit_waits < RATE_LIMIT_ATTEMPTS {
            let wait = rate_limit_backoff(rate_limit_waits);
            rate_limit_waits += 1;
            tracing::warn!(
                error = %e,
                seconds = wait,
                "the server is temporarily unavailable, waiting before retrying the import"
            );
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            note_import_activity();
            continue;
        }

        if job_retried {
            break response;
        }
        job_retried = true;
        forget_import_job(client).await;
        job_id = processing_import_job(client, &token).await?;
    };

    note_import_activity();
    let response = response.map_err(|e| format!("could not store the message: {}", e))?;

    if response.quota_exceeded || response.skipped_quota_count > 0 {
        return Err("your Aster storage is full".to_string());
    }

    if response.stored_count == 0 {
        if response.duplicate_count > 0 {
            record_import_outcome(false);
            crate::sync::poller::try_kick_sync();
            if as_copy {
                return Ok(AppendOutcome::Duplicate { uid: None, aster_id: None });
            }
            let (uid, aster_id) =
                match db.find_in_folder_by_message_id(folder, &message.message_id) {
                    Some((aster_id, uid)) => (Some(uid), Some(aster_id)),
                    None => (None, find_labelable_copy(db, &message.message_id)),
                };
            return Ok(AppendOutcome::Duplicate { uid, aster_id });
        }
        return Err("the server rejected the message".to_string());
    }

    let aster_id = locate_stored_item(client, &token, &encrypted_envelope, stored_after).await?;

    if attachment_count > 0 {
        let own_key = crate::crypto::sent_copy::format_writes_enabled(client, &token)
            .await
            .then_some(identity_key.as_str());
        if let Err(e) = upload_attachments(
            client,
            &token,
            &passphrase,
            own_key,
            &aster_id,
            &message.attachments,
        )
        .await
        {
            if let Err(cleanup) = client.delete_mail_item_permanent(&token, &aster_id).await {
                tracing::warn!(
                    "could not remove {} after a failed attachment upload: {}",
                    aster_id,
                    cleanup
                );
                return Err(format!("{}; a copy without attachments is left on the server", e));
            }
            return Err(e);
        }
    }

    if let Err(e) = apply_placement(client, &token, &aster_id, folder, flags).await {
        if !matches!(folder, "archive" | "trash" | "spam") {
            tracing::warn!("append flag update failed for {}: {}", aster_id, e);
        } else if let Err(cleanup) = client.delete_mail_item_permanent(&token, &aster_id).await {
            tracing::warn!(
                "could not remove {} after a failed placement in {}: {}",
                aster_id,
                folder,
                cleanup
            );
            return Err(format!(
                "could not file the message in {}: {}; a copy is left on the server",
                folder, e
            ));
        } else {
            return Err(format!("could not file the message in {}: {}", folder, e));
        }
    }
    db.pin_appended(&aster_id, folder);

    let item = crate::api_client::MailItem {
        id: aster_id.clone(),
        item_type: message.item_type.to_string(),
        encrypted_envelope: encrypted_envelope.clone(),
        envelope_nonce: envelope_nonce.clone(),
        ephemeral_key: None,
        ephemeral_pq_key: None,
        sender_sealed: None,
        folder_token: String::new(),
        is_external: true,
        system_origin: false,
        thread_token: None,
        thread_message_count: None,
        created_at: received_at.clone(),
        encrypted_metadata: None,
        metadata_nonce: None,
        metadata_version: None,
        scheduled_at: None,
        send_status: None,
        message_ts: Some(received_at.clone()),
        snoozed_until: None,
        expires_at: None,
        expiry_type: None,
        is_spam: Some(folder == "spam"),
        is_read: Some(flags.seen),
        is_starred: Some(flags.flagged),
        has_attachments: Some(attachment_count > 0),
        attachment_count: Some(attachment_count.min(i16::MAX as usize) as i16),
        labels: None,
        tag_tokens: None,
    };

    let local_attachments: Vec<crate::db::CachedAttachment> = message
        .attachments
        .iter()
        .enumerate()
        .map(|(seq, a)| crate::db::CachedAttachment {
            seq: seq as i64,
            name: a.name.clone(),
            content_type: a.mime_type.clone(),
            content_id: a.content_id.clone(),
            is_inline: a.is_inline,
            size: a.data.len() as i64,
            data: a.data.clone(),
        })
        .collect();

    let uid = {
        let cache_db = db.clone();
        let cache_folder = folder.to_string();
        let cache_id = aster_id.clone();
        let cache_bits = flags.local_bits() & !16;
        let work = crate::shutdown::current()
            .hold()
            .ok_or_else(|| "Aster Bridge stopped before the message was stored locally".to_string())?;
        tokio::task::spawn_blocking(move || {
            let _work = work;
            crate::sync::poller::cache_mail_item(
                &cache_db,
                &cache_folder,
                &item,
                &passphrase,
                Some(&identity_key),
                &[],
                &inbound_keys,
            );

            if !local_attachments.is_empty() {
                cache_db
                    .replace_message_attachments(&cache_id, &local_attachments)
                    .map_err(|e| format!("could not store attachments locally: {}", e))?;
                crate::sync::poller::trust_local_attachments(&cache_db, &cache_id)
                    .map_err(|e| format!("could not store attachments locally: {}", e))?;
            }

            let uid = cache_db
                .assign_uid_if_missing(&cache_folder, &cache_id)
                .map_err(|e| format!("could not assign a UID: {}", e))?;

            if cache_bits != 0 {
                let _ = cache_db.set_message_flags_by_id(&cache_id, cache_bits);
            }

            Ok::<_, String>(uid)
        })
        .await
        .map_err(|e| format!("could not store the message locally: {}", e))??
    };

    record_import_outcome(true);
    crate::sync::poller::try_kick_sync();

    Ok(AppendOutcome::Stored { uid, aster_id })
}

async fn lookup_stored_item(
    client: &ApiClient,
    token: &str,
    encrypted_envelope: &str,
    limit: i64,
    since: Option<&str>,
) -> std::result::Result<Option<String>, String> {
    let mut attempt = 0u32;
    let synced = loop {
        match client.sync_recent_items(token, limit, since).await {
            Ok(synced) => break synced,
            Err(e) if is_retryable(&e) && attempt < RATE_LIMIT_ATTEMPTS => {
                let wait = rate_limit_backoff(attempt);
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                note_import_activity();
            }
            Err(e) => {
                return Err(format!("could not confirm the stored message: {}", e));
            }
        }
    };

    Ok(synced
        .items
        .into_iter()
        .find(|item| item.encrypted_envelope == encrypted_envelope)
        .map(|item| item.id))
}

pub fn scoped_lookup_since(stored_after: DateTime<Utc>) -> String {
    iso_millis(&(stored_after - chrono::Duration::seconds(SCOPED_LOOKUP_SKEW_SECS)))
}

async fn locate_stored_item(
    client: &ApiClient,
    token: &str,
    encrypted_envelope: &str,
    stored_after: DateTime<Utc>,
) -> std::result::Result<String, String> {
    let since = scoped_lookup_since(stored_after);
    if let Some(id) = lookup_stored_item(
        client,
        token,
        encrypted_envelope,
        SCOPED_LOOKUP_LIMIT,
        Some(&since),
    )
    .await?
    {
        return Ok(id);
    }

    note_import_activity();
    lookup_stored_item(client, token, encrypted_envelope, SYNC_LOOKUP_LIMIT, None)
        .await?
        .ok_or_else(|| "the stored message was not found on the server".to_string())
}

fn find_labelable_copy(db: &Database, message_id: &str) -> Option<String> {
    let aster_id = db.find_aster_id_by_message_id(message_id)?;
    let cached = db.get_cached_message(&aster_id).ok().flatten()?;
    (cached.folder != "drafts").then_some(aster_id)
}

async fn apply_placement(
    client: &ApiClient,
    token: &str,
    aster_id: &str,
    folder: &str,
    flags: &AppendFlags,
) -> std::result::Result<(), crate::error::BridgeError> {
    let mut patch = serde_json::Map::new();
    match folder {
        "archive" => {
            patch.insert("is_archived".to_string(), serde_json::json!(true));
            patch.insert("is_trashed".to_string(), serde_json::json!(false));
            patch.insert("is_spam".to_string(), serde_json::json!(false));
        }
        "trash" => {
            patch.insert("is_trashed".to_string(), serde_json::json!(true));
            patch.insert("is_archived".to_string(), serde_json::json!(false));
        }
        "spam" => {
            patch.insert("is_spam".to_string(), serde_json::json!(true));
            patch.insert("is_archived".to_string(), serde_json::json!(false));
            patch.insert("is_trashed".to_string(), serde_json::json!(false));
        }
        _ => {}
    }

    if !flags.seen {
        patch.insert("is_read".to_string(), serde_json::json!(false));
    }
    if flags.flagged {
        patch.insert("is_starred".to_string(), serde_json::json!(true));
    }

    if patch.is_empty() {
        return Ok(());
    }

    let patch = serde_json::Value::Object(patch);
    let mut attempt = 0u32;
    loop {
        match client.set_mailbox_flags(token, aster_id, patch.clone()).await {
            Ok(_) => return Ok(()),
            Err(e) if is_retryable(&e) && attempt < RATE_LIMIT_ATTEMPTS => {
                let wait = rate_limit_backoff(attempt);
                attempt += 1;
                tracing::warn!(
                    error = %e,
                    seconds = wait,
                    "the server is temporarily unavailable, waiting before filing the appended message"
                );
                tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                note_import_activity();
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsed_mail::fixtures::{multipart, FIRST_TEXT, HTML, IMAGE, LAST_TEXT, NOTES, PDF};

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn plain_append_parses_mailbox_and_literal() {
        let cmd = parse_append_command("\"INBOX\" {42}").unwrap();
        assert_eq!(cmd.mailbox, "INBOX");
        assert_eq!(cmd.literal_len, 42);
        assert!(!cmd.non_sync);
        assert_eq!(cmd.flags, AppendFlags::default());
        assert!(cmd.internal_date.is_none());
        assert!(cmd.keywords.is_empty());
    }

    #[test]
    fn append_keeps_the_keywords_in_its_flag_list() {
        let cmd =
            parse_append_command("Archive (\\Seen Work $label1 work \\Recent $Forwarded) {5}")
                .unwrap();
        assert_eq!(cmd.mailbox, "Archive");
        assert!(cmd.flags.seen);
        assert!(!cmd.flags.flagged);
        assert_eq!(cmd.keywords, vec!["Work", "$label1", "$Forwarded"]);

        let cmd = parse_append_command("INBOX (\\Flagged) {5}").unwrap();
        assert!(cmd.flags.flagged);
        assert!(cmd.keywords.is_empty());
    }

    #[test]
    fn append_parses_flags_and_internal_date() {
        let cmd =
            parse_append_command("Archive (\\Seen \\Flagged) \"12-Jul-2024 13:04:05 +0200\" {17+}")
                .unwrap();
        assert_eq!(cmd.mailbox, "Archive");
        assert!(cmd.flags.seen);
        assert!(cmd.flags.flagged);
        assert!(!cmd.flags.draft);
        assert!(cmd.non_sync);
        assert_eq!(cmd.literal_len, 17);
        assert_eq!(cmd.internal_date, Some(ts("2024-07-12T11:04:05Z")));
    }

    #[test]
    fn append_parses_empty_flag_list() {
        let cmd = parse_append_command("INBOX () {5}").unwrap();
        assert_eq!(cmd.flags, AppendFlags::default());
        assert_eq!(cmd.literal_len, 5);
    }

    #[test]
    fn append_parses_date_without_flags() {
        let cmd = parse_append_command("INBOX \"01-Jan-2020 00:00:00 +0000\" {3}").unwrap();
        assert_eq!(cmd.internal_date, Some(ts("2020-01-01T00:00:00Z")));
        assert_eq!(cmd.literal_len, 3);
    }

    #[test]
    fn append_without_literal_is_rejected() {
        assert!(parse_append_command("INBOX (\\Seen)").is_none());
        assert!(parse_append_command("").is_none());
    }

    #[test]
    fn append_with_quoted_mailbox_containing_space_parses() {
        let cmd = parse_append_command("\"Junk\" (\\Seen) {9}").unwrap();
        assert_eq!(cmd.mailbox, "Junk");
        assert!(cmd.flags.seen);
    }

    #[test]
    fn internal_date_accepts_space_padded_day() {
        assert_eq!(
            parse_imap_internal_date(" 2-Feb-2021 08:09:10 -0500"),
            Some(ts("2021-02-02T13:09:10Z"))
        );
    }

    #[test]
    fn internal_date_rejects_garbage() {
        assert!(parse_imap_internal_date("not a date").is_none());
    }

    const TEST_IDENTITY: &str = "identity-key-for-append";

    fn sample_eml() -> &'static [u8] {
        concat!(
            "Message-ID: <abc123@old.example>\r\n",
            "From: Alice Example <alice@old.example>\r\n",
            "To: mark@astermail.org\r\n",
            "Cc: bob@old.example\r\n",
            "Subject: Quarterly report\r\n",
            "Date: Fri, 12 Jul 2024 13:04:05 +0000\r\n",
            "In-Reply-To: <prev@old.example>\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Here is the report.\r\n"
        )
        .as_bytes()
    }

    #[test]
    fn imported_message_preserves_headers_and_date() {
        let msg =
            build_imported_message(sample_eml(), "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_eq!(msg.message_id, "abc123@old.example");
        assert_eq!(msg.item_type, "received");
        assert_eq!(msg.received_at, ts("2024-07-12T13:04:05Z"));

        let envelope: serde_json::Value = serde_json::from_str(&msg.envelope_json).unwrap();
        assert_eq!(envelope["subject"], "Quarterly report");
        assert_eq!(envelope["from"], "Alice Example <alice@old.example>");
        assert_eq!(envelope["to"][0], "mark@astermail.org");
        assert_eq!(envelope["cc"][0], "bob@old.example");
        assert_eq!(envelope["date"], "2024-07-12T13:04:05.000Z");
        assert_eq!(envelope["sent_at"], "2024-07-12T13:04:05.000Z");
        assert_eq!(envelope["body_text"], "Here is the report.\r\n");
        assert_eq!(envelope["attachment_count"], 0);
        assert_eq!(envelope["source"], "eml");
        let headers = envelope["raw_headers"].as_array().unwrap();
        assert!(headers.iter().any(|h| h["name"] == "In-Reply-To"
            && h["value"]
                .as_str()
                .unwrap()
                .contains("prev@old.example")));
    }

    fn envelope_list(raw: &str, key: &str) -> Vec<String> {
        let msg = build_imported_message(raw.as_bytes(), "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY)
            .unwrap();
        let envelope: serde_json::Value = serde_json::from_str(&msg.envelope_json).unwrap();
        envelope[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    fn recipient_eml(to: &str, cc: &str) -> String {
        format!(
            "Message-ID: <four@old.example>
From: Ana Ruiz <ana@old.example>
{to}{cc}Subject: Plan
Date: Fri, 12 Jul 2024 13:04:05 +0000
Content-Type: text/plain; charset=utf-8

Hi
"
        )
    }

    #[test]
    fn append_keeps_four_addresses_across_to_and_cc() {
        let raw = recipient_eml(
            "To: shop@aster.cx, Ben Ode <ben@old.example>
",
            "Cc: \"Cal, Ray\" <cal@old.example>,
 =?UTF-8?B?RMOpYQ==?= <dea@old.example>
",
        );
        assert_eq!(envelope_list(&raw, "to"), vec!["shop@aster.cx", "ben@old.example"]);
        assert_eq!(envelope_list(&raw, "cc"), vec!["cal@old.example", "dea@old.example"]);
    }

    #[test]
    fn append_keeps_recipients_from_repeated_to_and_cc_lines() {
        let raw = recipient_eml(
            "To: shop@aster.cx
To: ben@old.example
",
            "Cc: cal@old.example
Cc: dea@old.example
",
        );
        assert_eq!(envelope_list(&raw, "to"), vec!["shop@aster.cx", "ben@old.example"]);
        assert_eq!(envelope_list(&raw, "cc"), vec!["cal@old.example", "dea@old.example"]);
    }

    #[test]
    fn append_keeps_recipients_inside_groups() {
        let raw = recipient_eml(
            "To: Team: shop@aster.cx, ben@old.example;
",
            "Cc: cal@old.example, Desk: dea@old.example;
",
        );
        assert_eq!(envelope_list(&raw, "to"), vec!["shop@aster.cx", "ben@old.example"]);
        assert_eq!(envelope_list(&raw, "cc"), vec!["cal@old.example", "dea@old.example"]);
    }

    #[test]
    fn imported_message_hash_is_stable_across_runs() {
        let a = build_imported_message(sample_eml(), "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        let b = build_imported_message(sample_eml(), "inbox", None, ts("2026-09-01T10:00:00Z"), TEST_IDENTITY).unwrap();
        assert_eq!(a.content_hash, b.content_hash);
        assert_eq!(a.message_id_hash, b.message_id_hash);
    }

    #[test]
    fn imported_message_hash_differs_for_different_content() {
        let a = build_imported_message(sample_eml(), "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        let other = sample_eml()
            .to_vec()
            .into_iter()
            .collect::<Vec<u8>>()
            .split(|b| *b == b'\n')
            .map(|line| String::from_utf8_lossy(line).to_string())
            .collect::<Vec<String>>()
            .join("\n")
            .replace("Quarterly report", "Annual report");
        let b =
            build_imported_message(other.as_bytes(), "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_ne!(a.content_hash, b.content_hash);
    }

    #[test]
    fn message_id_hash_matches_the_web_scheme() {
        assert_eq!(
            compute_message_id_hash("abc123@old.example", "key-a"),
            "25cOAMhA/fkxhmUqtqFXhLdESn6d2dmbZ4AK9krPMvU="
        );
    }

    #[test]
    fn content_hash_matches_the_web_canonical_string() {
        assert_eq!(
            compute_content_hash(
                "key-a",
                "  Alice@Old.Example  ",
                &["Mark@astermail.org".to_string()],
                " Subject ",
                Some("2024-07-12T13:04:05.000Z"),
                " text ",
                " <p>html</p> ",
            ),
            "jpUDpWwfXBFtfLkj3QvV5mzyruGwaPIgmKi7rOuIj8I="
        );
    }

    #[test]
    fn dedupe_hashes_belong_to_one_account() {
        let now = ts("2026-08-11T00:00:00Z");
        let mine = build_imported_message(sample_eml(), "inbox", None, now, "key-a").unwrap();
        let theirs = build_imported_message(sample_eml(), "inbox", None, now, "key-b").unwrap();
        assert_ne!(mine.message_id_hash, theirs.message_id_hash);
        assert_ne!(mine.content_hash, theirs.content_hash);
        assert_ne!(
            compute_message_id_hash("same", "key-a"),
            import_dedupe_hash("key-a", "content", "same")
        );
    }

    #[test]
    fn upload_carries_the_day_and_the_envelope_the_exact_time() {
        let msg =
            build_imported_message(sample_eml(), "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY)
                .unwrap();
        assert_eq!(received_day(&msg.received_at), "2024-07-12T12:00:00.000Z");
        assert_eq!(received_day(&ts("2021-11-02T23:59:10Z")), "2021-11-02T12:00:00.000Z");
        let envelope: serde_json::Value = serde_json::from_str(&msg.envelope_json).unwrap();
        assert_eq!(envelope["sent_at"], "2024-07-12T13:04:05.000Z");
        assert_eq!(envelope["date"], "2024-07-12T13:04:05.000Z");
    }

    #[test]
    fn html_only_message_hashes_the_html_without_a_text_body() {
        let raw = concat!(
            "From: a@b.c\r\n",
            "Subject: html\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<p>hello</p>\r\n"
        )
        .as_bytes();
        let msg =
            build_imported_message(raw, "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_eq!(
            msg.content_hash,
            compute_content_hash(TEST_IDENTITY, "a@b.c", &[], "html", None, "", "<p>hello</p>")
        );
    }

    #[test]
    fn missing_date_header_falls_back_to_internal_date() {
        let raw = concat!(
            "From: alice@old.example\r\n",
            "To: mark@astermail.org\r\n",
            "Subject: No date\r\n",
            "\r\n",
            "body\r\n"
        )
        .as_bytes();
        let msg = build_imported_message(
            raw,
            "inbox",
            Some(ts("2019-03-04T05:06:07Z")),
            ts("2026-08-11T00:00:00Z"),
            TEST_IDENTITY,
        )
        .unwrap();
        assert_eq!(msg.received_at, ts("2019-03-04T05:06:07Z"));

        let other_internal_date = build_imported_message(
            raw,
            "inbox",
            Some(ts("2021-06-07T08:09:10Z")),
            ts("2026-08-11T00:00:00Z"),
            TEST_IDENTITY,
        )
        .unwrap();
        assert_eq!(
            msg.content_hash, other_internal_date.content_hash,
            "the web importer leaves the date out of the hash when the source has no Date header, so the internal date must not enter it either"
        );
    }

    #[test]
    fn missing_date_everywhere_uses_now_and_omits_date_from_the_hash() {
        let raw = b"From: alice@old.example\r\nSubject: s\r\n\r\nbody\r\n";
        let now = ts("2026-08-11T00:00:00Z");
        let msg = build_imported_message(raw, "inbox", None, now, TEST_IDENTITY).unwrap();
        assert_eq!(msg.received_at, now);
        let later = build_imported_message(raw, "inbox", None, ts("2027-01-01T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_eq!(msg.content_hash, later.content_hash);
    }

    #[test]
    fn sent_folder_marks_the_item_as_sent() {
        let msg = build_imported_message(sample_eml(), "sent", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_eq!(msg.item_type, "sent");
        let inbox =
            build_imported_message(sample_eml(), "archive", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_eq!(inbox.item_type, "received");
    }

    #[test]
    fn missing_message_id_is_synthesized_uniquely() {
        let raw = b"From: a@b.c\r\nSubject: s\r\n\r\nbody\r\n";
        let a = build_imported_message(raw, "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        let b = build_imported_message(raw, "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_ne!(a.message_id, b.message_id);
        assert!(a.message_id.ends_with("@append.bridge.aster"));
        assert_eq!(a.content_hash, b.content_hash);
    }

    #[test]
    fn attachments_are_extracted_with_names_and_bytes() {
        let raw = concat!(
            "From: a@b.c\r\n",
            "To: mark@astermail.org\r\n",
            "Subject: with attachment\r\n",
            "Date: Fri, 12 Jul 2024 13:04:05 +0000\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n",
            "\r\n",
            "--BOUND\r\n",
            "Content-Type: text/plain\r\n",
            "\r\n",
            "see attached\r\n",
            "--BOUND\r\n",
            "Content-Type: application/pdf; name=\"report.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"report.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "aGVsbG8gcGRm\r\n",
            "--BOUND--\r\n"
        )
        .as_bytes();
        let msg = build_imported_message(raw, "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        assert_eq!(msg.attachments.len(), 1);
        assert_eq!(msg.attachments[0].name, "report.pdf");
        assert_eq!(msg.attachments[0].mime_type, "application/pdf");
        assert_eq!(msg.attachments[0].data, b"hello pdf");
        let envelope: serde_json::Value = serde_json::from_str(&msg.envelope_json).unwrap();
        assert_eq!(envelope["attachment_count"], 1);
    }

    #[test]
    fn plain_text_message_is_not_stored_as_html() {
        let raw = sample_eml();
        let msg = build_imported_message(raw, "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        let envelope: serde_json::Value = serde_json::from_str(&msg.envelope_json).unwrap();
        assert_eq!(envelope["body_text"], "Here is the report.\r\n");
        assert!(envelope["body_html"].is_null(), "{}", envelope["body_html"]);
        assert!(envelope["html_body"].is_null(), "{}", envelope["html_body"]);

        assert_eq!(
            msg.content_hash,
            compute_content_hash(
                TEST_IDENTITY,
                "Alice Example <alice@old.example>",
                &["mark@astermail.org".to_string()],
                "Quarterly report",
                Some("2024-07-12T13:04:05.000Z"),
                "Here is the report.\r\n",
                "",
            ),
            "the web importer hashes a plain text message without an HTML body"
        );
    }

    #[test]
    fn a_copy_gets_dedupe_hashes_of_its_own_and_keeps_its_headers() {
        let now = ts("2026-08-11T00:00:00Z");
        let original = build_imported_message(sample_eml(), "inbox", None, now, TEST_IDENTITY).unwrap();
        let mut first = original.clone();
        let mut second = original.clone();
        rekey_as_copy(&mut first);
        rekey_as_copy(&mut second);
        assert_ne!(first.message_id_hash, original.message_id_hash);
        assert_ne!(first.content_hash, original.content_hash);
        assert_ne!(first.message_id_hash, second.message_id_hash);
        assert_ne!(first.content_hash, second.content_hash);
        assert_eq!(first.message_id, original.message_id);
        assert_eq!(first.envelope_json, original.envelope_json);
    }

    #[test]
    fn html_only_message_keeps_the_html_body() {
        let raw = concat!(
            "From: a@b.c\r\n",
            "Subject: html\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<p>hello</p>\r\n"
        )
        .as_bytes();
        let msg = build_imported_message(raw, "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        let envelope: serde_json::Value = serde_json::from_str(&msg.envelope_json).unwrap();
        assert_eq!(envelope["body_html"], "<p>hello</p>\r\n");
        assert_eq!(envelope["html_body"], "<p>hello</p>\r\n");
    }

    fn imported(raw: &[u8]) -> (ImportedMessage, serde_json::Value) {
        let message = build_imported_message(raw, "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        let envelope = serde_json::from_str(&message.envelope_json).unwrap();
        (message, envelope)
    }

    #[test]
    fn appended_mail_keeps_the_text_on_both_sides_of_an_attachment() {
        let (message, envelope) = imported(&multipart("mixed", &[FIRST_TEXT, PDF, LAST_TEXT]));
        assert_eq!(envelope["body_text"], "Before the file.\r\nAfter the file.");
        assert!(envelope["body_html"].is_null());
        assert_eq!(message.attachments.len(), 1);
        assert_eq!(message.attachments[0].name, "report.pdf");
        assert_eq!(message.attachments[0].data, b"hello pdf");
    }

    #[test]
    fn appended_mail_keeps_the_body_after_a_leading_image() {
        let (message, envelope) = imported(&multipart("mixed", &[IMAGE, LAST_TEXT]));
        assert_eq!(envelope["body_text"], "After the file.");
        assert!(envelope["body_html"].is_null());
        assert_eq!(message.attachments.len(), 1);
        let (message, envelope) = imported(&multipart("mixed", &[IMAGE, HTML]));
        assert_eq!(envelope["body_html"], "<p>Styled words.</p>");
        assert_eq!(message.attachments.len(), 1);
        assert_eq!(
            message.content_hash,
            compute_content_hash(
                TEST_IDENTITY,
                "sender@aster.test",
                &["rcpt@example.com".to_string()],
                "parts",
                None,
                "",
                "<p>Styled words.</p>",
            )
        );
    }

    #[test]
    fn a_named_text_attachment_stays_out_of_the_appended_body() {
        let (message, envelope) = imported(&multipart("mixed", &[FIRST_TEXT, NOTES]));
        assert_eq!(envelope["body_text"], "Before the file.");
        assert_eq!(message.attachments.len(), 1);
        assert_eq!(message.attachments[0].name, "notes.txt");
        assert_eq!(message.attachments[0].data, b"Private notes.");
    }

    #[test]
    fn alternative_mail_still_keeps_one_text_and_one_html_body() {
        let (message, envelope) = imported(&multipart("alternative", &[FIRST_TEXT, HTML]));
        assert_eq!(envelope["body_text"], "Before the file.");
        assert_eq!(envelope["body_html"], "<p>Styled words.</p>");
        assert!(message.attachments.is_empty());
    }


    #[test]
    fn flag_bits_map_to_the_local_cache_layout() {
        let flags = AppendFlags {
            seen: true,
            flagged: true,
            answered: true,
            draft: false,
            deleted: false,
        };
        assert_eq!(flags.local_bits(), 1 | 2 | 4);
        assert_eq!(AppendFlags::default().local_bits(), 0);
    }

    #[test]
    fn rate_limited_errors_are_recognized() {
        use crate::error::BridgeError;

        assert!(is_rate_limited(&BridgeError::Api(
            "429 Too Many Requests: rate limit exceeded".to_string()
        )));
        assert!(is_rate_limited(&BridgeError::Api(
            "Rate Limit hit".to_string()
        )));
        assert!(!is_rate_limited(&BridgeError::Api(
            "409 Conflict: too many active import jobs".to_string()
        )));
        assert!(!is_rate_limited(&BridgeError::Api(
            "500 Internal Server Error".to_string()
        )));
    }

    #[test]
    fn transient_gateway_errors_are_recognized() {
        use crate::error::BridgeError;

        assert!(is_transient(&BridgeError::Api(
            "502 Bad Gateway: error code: 502".to_string()
        )));
        assert!(is_transient(&BridgeError::Api(
            "503 Service Unavailable: upstream connect error".to_string()
        )));
        assert!(is_transient(&BridgeError::Api(
            "504 Gateway Timeout: upstream timed out".to_string()
        )));
        assert!(!is_transient(&BridgeError::Api(
            "409 Conflict: too many active import jobs".to_string()
        )));
        assert!(!is_transient(&BridgeError::Api(
            "500 Internal Server Error: unexpected".to_string()
        )));
        assert!(!is_transient(&BridgeError::Api(
            "400 Bad Request: invalid payload".to_string()
        )));
    }

    #[test]
    fn retryable_covers_rate_limits_and_gateway_blips() {
        use crate::error::BridgeError;

        assert!(is_retryable(&BridgeError::Api(
            "429 Too Many Requests: rate limit exceeded".to_string()
        )));
        assert!(is_retryable(&BridgeError::Api(
            "502 Bad Gateway: error code: 502".to_string()
        )));
        assert!(!is_retryable(&BridgeError::Api(
            "422 Unprocessable Entity: bad envelope".to_string()
        )));
    }

    #[test]
    fn no_response_code_marks_transient_failures_unavailable() {
        assert_eq!(
            no_response_code(
                "could not create the import job: API error: 502 Bad Gateway: error code: 502"
            ),
            "UNAVAILABLE"
        );
        assert_eq!(
            no_response_code("could not store the message: network error: connection reset"),
            "UNAVAILABLE"
        );
        assert_eq!(
            no_response_code("could not store the message: API error: 429 Too Many Requests: slow down"),
            "UNAVAILABLE"
        );
        assert_eq!(
            no_response_code("could not parse the appended message"),
            "SERVERBUG"
        );
        assert_eq!(
            no_response_code("the server rejected the message"),
            "SERVERBUG"
        );
    }

    #[test]
    fn import_progress_counts_and_finishes_across_sessions() {
        let mut slot: Option<ImportProgress> = None;

        apply_import_outcome(&mut slot, true, 1000);
        apply_import_outcome(&mut slot, true, 2000);
        let live = apply_import_outcome(&mut slot, false, 3000);
        assert!(live.active);
        assert_eq!(live.imported, 2);
        assert_eq!(live.duplicates, 1);
        assert_eq!(live.started_at_ms, 1000);
        assert_eq!(live.updated_at_ms, 3000);

        let done = apply_import_finish(&mut slot, 4000).unwrap();
        assert!(!done.active);
        assert_eq!(done.imported, 2);
        assert_eq!(done.duplicates, 1);
        assert_eq!(done.updated_at_ms, 4000);

        assert!(apply_import_finish(&mut slot, 5000).is_none());
        assert!(!slot.as_ref().unwrap().active);

        let fresh = apply_import_outcome(&mut slot, true, 6000);
        assert!(fresh.active);
        assert_eq!(fresh.imported, 1);
        assert_eq!(fresh.duplicates, 0);
        assert_eq!(fresh.started_at_ms, 6000);
    }

    #[test]
    fn rate_limit_backoff_grows_and_stays_under_a_client_timeout() {
        let total: u64 = (0..RATE_LIMIT_ATTEMPTS).map(rate_limit_backoff).sum();
        assert!(total < 60, "cumulative backoff {} is too long", total);
        assert!(rate_limit_backoff(0) < rate_limit_backoff(1));
        assert!(rate_limit_backoff(1) < rate_limit_backoff(2));
    }

    async fn spawn_mock(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn attachment(name: &str, size: usize) -> ParsedAttachment {
        ParsedAttachment {
            name: name.to_string(),
            mime_type: "application/octet-stream".to_string(),
            content_id: None,
            is_inline: false,
            data: vec![7u8; size],
        }
    }

    #[test]
    fn an_oversized_attachment_is_reported_not_dropped() {
        let list = vec![attachment("small.bin", 4), attachment("big.bin", 10)];
        assert_eq!(oversized_attachment(&list, 8).map(|a| a.name.as_str()), Some("big.bin"));
        assert!(oversized_attachment(&list, 10).is_none());
        assert_eq!(
            no_response_code("the attachment big.bin is too large to import"),
            "TOOBIG"
        );
    }

    #[tokio::test]
    async fn a_failed_attachment_upload_fails_the_import() {
        use axum::http::StatusCode;
        use axum::routing::post;

        let app = axum::Router::new().route(
            "/mail/v1/attachments/by-mail/:id",
            post(|| async { (StatusCode::BAD_REQUEST, "rejected") }),
        );
        let base = spawn_mock(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = upload_attachments(&client, "tok", b"pass", None, "mail-1", &[attachment("a.bin", 4)])
            .await
            .unwrap_err();
        assert!(err.contains("a.bin"), "{}", err);
    }

    async fn captured_attachment_upload(own_key: Option<&str>) -> serde_json::Value {
        use axum::extract::State;
        use axum::routing::post;
        use std::sync::{Arc as StdArc, Mutex as StdMutex};

        let seen: StdArc<StdMutex<Vec<serde_json::Value>>> = StdArc::default();
        let app = axum::Router::new()
            .route(
                "/mail/v1/attachments/by-mail/:id",
                post(
                    |State(seen): State<StdArc<StdMutex<Vec<serde_json::Value>>>>,
                     axum::Json(body): axum::Json<serde_json::Value>| async move {
                        seen.lock().unwrap().push(body);
                        axum::http::StatusCode::OK
                    },
                ),
            )
            .with_state(seen.clone());
        let base = spawn_mock(app).await;
        let client = ApiClient::new_with_base_url(&base);
        upload_attachments(
            &client,
            "tok",
            APPEND_PASS.as_bytes(),
            own_key,
            "mail-1",
            &[attachment("a.bin", 4)],
        )
        .await
        .unwrap();
        let body = seen.lock().unwrap().pop();
        body.unwrap()
    }

    const APPEND_PASS: &str = "correct horse battery staple";

    #[tokio::test]
    async fn appended_attachment_meta_is_sealed_to_the_own_key_when_available() {
        let key = crate::crypto::account_key::tests::protected_keypair(APPEND_PASS)
            .to_armored()
            .unwrap();
        let body = captured_attachment_upload(Some(&key)).await;
        let meta = STANDARD.decode(body["encrypted_meta"].as_str().unwrap()).unwrap();
        assert!(String::from_utf8_lossy(&meta).starts_with("-----BEGIN PGP MESSAGE-----"));
        assert_eq!(
            STANDARD.decode(body["meta_nonce"].as_str().unwrap()).unwrap(),
            vec![0u8; 12]
        );
    }

    #[tokio::test]
    async fn appended_attachment_meta_keeps_the_passphrase_envelope_without_an_own_key() {
        let body = captured_attachment_upload(None).await;
        let meta = STANDARD.decode(body["encrypted_meta"].as_str().unwrap()).unwrap();
        assert!(!String::from_utf8_lossy(&meta).contains("BEGIN PGP"));
        let opened = crate::crypto::envelope::decrypt_pbkdf2_envelope(
            body["encrypted_meta"].as_str().unwrap(),
            APPEND_PASS.as_bytes(),
        )
        .unwrap();
        assert!(opened.contains("a.bin"));
    }

    #[test]
    fn scoped_lookup_since_reaches_back_before_the_store() {
        let stored_after = ts("2026-08-20T12:00:00Z");
        assert_eq!(
            scoped_lookup_since(stored_after),
            iso_millis(&ts("2026-08-20T11:58:00Z"))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stored_item_lookup_asks_for_a_narrow_window_first() {
        use axum::extract::Query;
        use axum::routing::get;
        use std::collections::HashMap;

        let queries: Arc<tokio::sync::Mutex<Vec<HashMap<String, String>>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seen = queries.clone();
        let app = axum::Router::new().route(
            "/bridge/v1/messages/sync",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let seen = seen.clone();
                async move {
                    seen.lock().await.push(q);
                    axum::Json(serde_json::json!({"items": [{
                        "id": "mail-1",
                        "item_type": "received",
                        "encrypted_envelope": "sealed",
                        "envelope_nonce": "n",
                        "folder_token": "",
                        "is_external": true,
                        "created_at": "2026-08-20T12:00:00.000Z",
                    }]}))
                }
            }),
        );

        let base = spawn_mock(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let id = locate_stored_item(&client, "tok", "sealed", ts("2026-08-20T12:00:00Z"))
            .await
            .unwrap();

        assert_eq!(id, "mail-1");
        let asked = queries.lock().await.clone();
        assert_eq!(asked.len(), 1, "a narrow hit must not trigger a wide sweep");
        assert_eq!(
            asked[0].get("limit").map(String::as_str),
            Some(SCOPED_LOOKUP_LIMIT.to_string().as_str())
        );
        assert!(asked[0].contains_key("since"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stored_item_lookup_falls_back_to_a_wide_sweep() {
        use axum::extract::Query;
        use axum::routing::get;
        use std::collections::HashMap;

        let queries: Arc<tokio::sync::Mutex<Vec<HashMap<String, String>>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seen = queries.clone();
        let app = axum::Router::new().route(
            "/bridge/v1/messages/sync",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let seen = seen.clone();
                async move {
                    let scoped = q.contains_key("since");
                    seen.lock().await.push(q);
                    if scoped {
                        return axum::Json(serde_json::json!({"items": []}));
                    }
                    axum::Json(serde_json::json!({"items": [{
                        "id": "mail-9",
                        "item_type": "received",
                        "encrypted_envelope": "sealed",
                        "envelope_nonce": "n",
                        "folder_token": "",
                        "is_external": true,
                        "created_at": "2026-08-20T12:00:00.000Z",
                    }]}))
                }
            }),
        );

        let base = spawn_mock(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let id = locate_stored_item(&client, "tok", "sealed", ts("2026-08-20T12:00:00Z"))
            .await
            .unwrap();

        assert_eq!(id, "mail-9");
        let asked = queries.lock().await.clone();
        assert_eq!(asked.len(), 2);
        assert!(!asked[1].contains_key("since"));
        assert_eq!(
            asked[1].get("limit").map(String::as_str),
            Some(SYNC_LOOKUP_LIMIT.to_string().as_str())
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn import_job_creation_survives_a_gateway_blip() {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::{get, put};
        use std::sync::atomic::{AtomicU32, Ordering};

        let create_calls = Arc::new(AtomicU32::new(0));
        let create_counter = create_calls.clone();
        let app = axum::Router::new()
            .route(
                "/mail/v1/email_import/jobs",
                get(|| async { axum::Json(serde_json::json!({"jobs": []})) }).post(move || {
                    let calls = create_counter.clone();
                    async move {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            (StatusCode::BAD_GATEWAY, "error code: 502").into_response()
                        } else {
                            axum::Json(serde_json::json!({"id": "job-created"})).into_response()
                        }
                    }
                }),
            )
            .route(
                "/mail/v1/email_import/jobs/:id",
                put(|| async { StatusCode::OK }),
            );

        let base = spawn_mock(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let job_id = processing_import_job(&client, "tok").await.unwrap();
        assert_eq!(job_id, "job-created");
        assert_eq!(create_calls.load(Ordering::SeqCst), 2);
        forget_import_job(&client).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn import_job_adopts_an_existing_job_when_creation_keeps_failing() {
        use axum::http::StatusCode;
        use axum::routing::{get, put};
        use std::sync::atomic::{AtomicU32, Ordering};

        let list_calls = Arc::new(AtomicU32::new(0));
        let list_counter = list_calls.clone();
        let app = axum::Router::new()
            .route(
                "/mail/v1/email_import/jobs",
                get(move || {
                    let calls = list_counter.clone();
                    async move {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            axum::Json(serde_json::json!({"jobs": []}))
                        } else {
                            axum::Json(serde_json::json!({
                                "jobs": [{"id": "job-live", "source": "eml", "status": "pending"}]
                            }))
                        }
                    }
                })
                .post(|| async { (StatusCode::BAD_GATEWAY, "error code: 502") }),
            )
            .route(
                "/mail/v1/email_import/jobs/:id",
                put(|| async { StatusCode::OK }),
            );

        let base = spawn_mock(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let job_id = processing_import_job(&client, "tok").await.unwrap();
        assert_eq!(job_id, "job-live");
        assert!(list_calls.load(Ordering::SeqCst) >= 2);
        forget_import_job(&client).await;
    }

    #[test]
    fn envelope_encrypts_with_the_import_version() {
        let msg = build_imported_message(sample_eml(), "inbox", None, ts("2026-08-11T00:00:00Z"), TEST_IDENTITY).unwrap();
        let ik = "identity-key-for-append";
        let (data, nonce) = crate::crypto::envelope::encrypt_identity_key_envelope_with_version(
            &msg.envelope_json,
            ik,
            crate::crypto::envelope::ENVELOPE_VERSION_IMPORT,
        )
        .unwrap();
        let out = crate::crypto::envelope::decrypt_envelope(&data, Some(&nonce), b"", Some(ik), &[])
            .unwrap();
        assert_eq!(out, msg.envelope_json);
    }

    static TEST_CLOSER_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static TEST_CLOSER_BEFORE_CLOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static TEST_CLOSER_FINISHES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    #[tokio::test]
    async fn sign_out_cancels_the_import_job_closer_and_forgets_its_job() {
        use std::sync::atomic::Ordering;
        let base_url = "test://closer-cancelled".to_string();
        import_job_slot().lock().await.insert(base_url.clone(), "job-1".to_string());
        let (trigger, shutdown) = crate::shutdown::channel();
        let spawned = shutdown
            .scope(async {
                spawn_closer(&TEST_CLOSER_RUNNING, base_url.clone(), async {
                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                })
            })
            .await;
        assert!(spawned);
        assert!(TEST_CLOSER_RUNNING.load(Ordering::SeqCst));
        tokio::time::timeout(std::time::Duration::from_secs(60), trigger.close_and_wait())
            .await
            .unwrap();
        assert!(!TEST_CLOSER_RUNNING.load(Ordering::SeqCst));
        assert!(import_job_slot().lock().await.get(&base_url).is_none());
    }

    #[tokio::test]
    async fn a_closer_never_starts_after_sign_out_and_can_start_again_later() {
        use std::sync::atomic::Ordering;
        let (trigger, shutdown) = crate::shutdown::channel();
        trigger.close_and_wait().await;
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = ran.clone();
        shutdown
            .scope(async {
                spawn_closer(&TEST_CLOSER_BEFORE_CLOSE, "test://closer-closed".to_string(), async move {
                    seen.store(true, Ordering::SeqCst);
                })
            })
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!ran.load(Ordering::SeqCst));
        assert!(!TEST_CLOSER_BEFORE_CLOSE.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_closer_that_finishes_keeps_other_jobs_and_frees_its_slot() {
        use std::sync::atomic::Ordering;
        let base_url = "test://closer-finished".to_string();
        import_job_slot().lock().await.insert(base_url.clone(), "job-2".to_string());
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        assert!(spawn_closer(&TEST_CLOSER_FINISHES, base_url.clone(), async move {
            let _ = done_tx.send(());
        }));
        done_rx.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while TEST_CLOSER_FINISHES.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(import_job_slot().lock().await.get(&base_url).map(String::as_str), Some("job-2"));
    }

    fn sent_copy_session() -> Arc<RwLock<Session>> {
        Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: uuid::Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: zeroize::Zeroizing::new("stub".to_string()),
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
        }))
    }

    async fn sent_copies_policy_with(status: u16, body: &'static str) -> SentAppend {
        use axum::http::StatusCode;
        use axum::routing::get;

        let app = axum::Router::new().route(
            "/settings/v1/preferences/sent-copies",
            get(move || async move {
                (
                    StatusCode::from_u16(status).unwrap(),
                    [("content-type", "application/json")],
                    body,
                )
            }),
        );
        let base = spawn_mock(app).await;
        let client = ApiClient::new_with_base_url(&base);
        sent_append_policy(&client, &sent_copy_session()).await
    }

    #[tokio::test]
    async fn an_append_to_sent_is_skipped_when_sent_copies_are_off() {
        assert_eq!(
            sent_copies_policy_with(200, r#"{"save_sent_copies":false}"#).await,
            SentAppend::Skip
        );
    }

    #[tokio::test]
    async fn an_append_to_sent_is_stored_when_sent_copies_are_on() {
        assert_eq!(
            sent_copies_policy_with(200, r#"{"save_sent_copies":true}"#).await,
            SentAppend::Store
        );
    }

    #[tokio::test]
    async fn an_append_to_sent_waits_when_the_setting_cannot_be_read() {
        assert_eq!(
            sent_copies_policy_with(503, r#"{"error":"unavailable"}"#).await,
            SentAppend::Retry
        );
    }

    #[tokio::test]
    async fn a_server_without_the_setting_keeps_sent_copies() {
        assert_eq!(sent_copies_policy_with(404, "{}").await, SentAppend::Store);
    }
}
