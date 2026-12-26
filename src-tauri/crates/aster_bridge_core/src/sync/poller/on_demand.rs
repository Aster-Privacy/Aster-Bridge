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
use super::*;
use crate::db::ATTACHMENTS_ON_DEMAND;

const FILL_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentFill {
    Ready,
    Replaced,
    Unavailable,
}

fn fill_locks() -> &'static StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static LOCKS: OnceLock<StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn fill_permits() -> &'static tokio::sync::Semaphore {
    static PERMITS: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    PERMITS.get_or_init(|| tokio::sync::Semaphore::new(FILL_CONCURRENCY))
}

fn rate_limited_until() -> &'static StdMutex<Option<std::time::Instant>> {
    static UNTIL: OnceLock<StdMutex<Option<std::time::Instant>>> = OnceLock::new();
    UNTIL.get_or_init(|| StdMutex::new(None))
}

fn rate_limited() -> bool {
    let guard = rate_limited_until().lock().unwrap_or_else(|e| e.into_inner());
    guard.is_some_and(|until| std::time::Instant::now() < until)
}

fn note_rate_limit() {
    let mut guard = rate_limited_until().lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(std::time::Instant::now() + RATE_LIMIT_PAUSE);
}

fn lock_for(aster_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = fill_locks().lock().unwrap_or_else(|e| e.into_inner());
    locks.entry(aster_id.to_string()).or_default().clone()
}

fn release_lock(aster_id: &str, lock: Arc<tokio::sync::Mutex<()>>) {
    let mut locks = fill_locks().lock().unwrap_or_else(|e| e.into_inner());
    drop(lock);
    if locks.get(aster_id).is_some_and(|l| Arc::strong_count(l) == 1) {
        locks.remove(aster_id);
    }
}

pub fn is_on_demand(db: &Database, aster_id: &str) -> bool {
    db.attachments_state(aster_id).ok() == Some(ATTACHMENTS_ON_DEMAND)
}

pub async fn ensure_attachments(
    db: &Database,
    client: &ApiClient,
    session: &Arc<RwLock<Session>>,
    aster_id: &str,
    notify: Option<&broadcast::Sender<StateChange>>,
) -> AttachmentFill {
    if !is_on_demand(db, aster_id) {
        return AttachmentFill::Ready;
    }
    let lock = lock_for(aster_id);
    let outcome = {
        let _guard = lock.lock().await;
        if is_on_demand(db, aster_id) {
            fill(db, client, session, aster_id, notify).await
        } else {
            AttachmentFill::Ready
        }
    };
    release_lock(aster_id, lock);
    outcome
}

fn same_shape(advertised: &[CachedAttachment], fetched: &[CachedAttachment]) -> bool {
    advertised.len() == fetched.len()
        && advertised
            .iter()
            .zip(fetched)
            .all(|(a, f)| a.seq == f.seq && a.size == f.data.len() as i64)
}

async fn fill(
    db: &Database,
    client: &ApiClient,
    session: &Arc<RwLock<Session>>,
    aster_id: &str,
    notify: Option<&broadcast::Sender<StateChange>>,
) -> AttachmentFill {
    if rate_limited() {
        return AttachmentFill::Unavailable;
    }
    let Ok(_permit) = fill_permits().acquire().await else {
        return AttachmentFill::Unavailable;
    };
    let Ok(Some(msg)) = db.get_cached_message(aster_id) else {
        return AttachmentFill::Unavailable;
    };
    let advertised = match db.get_message_attachment_meta(aster_id) {
        Ok(parts) => parts,
        Err(_) => return AttachmentFill::Unavailable,
    };
    let keys = history::Keys::of(session).await;
    let download = download_backlog_item(
        client,
        &keys.access_token,
        aster_id.to_string(),
        msg.folder.clone(),
        msg,
        &keys.passphrase,
        keys.identity_key.as_deref(),
        &keys.previous_keys,
        &keys.inbound_keys,
        keys.external_key.as_ref(),
    )
    .await;
    let BacklogDownload {
        aster_id,
        folder,
        msg,
        meta_json,
        result,
    } = download;
    match result {
        Ok(list) => {
            let outcome = store_filled_attachments(db, &msg, &advertised, meta_json.as_deref(), list);
            if outcome == AttachmentFill::Replaced {
                renumber(db, &msg, &folder, notify);
            }
            outcome
        }
        Err(AttachmentFetchError::Transport(e)) => {
            if is_rate_limit_message(&e) {
                note_rate_limit();
            }
            AttachmentFill::Unavailable
        }
        Err(AttachmentFetchError::Permanent(_)) => give_up(db, &msg, &folder, notify),
        Err(AttachmentFetchError::Content(_)) => {
            let attempts = db.bump_attachment_attempts(&aster_id).unwrap_or(0);
            if attempts >= ATTACHMENT_MAX_ATTEMPTS {
                give_up(db, &msg, &folder, notify)
            } else {
                AttachmentFill::Unavailable
            }
        }
    }
}

fn settled(db: &Database, aster_id: &str) -> AttachmentFill {
    if is_on_demand(db, aster_id) {
        AttachmentFill::Unavailable
    } else {
        AttachmentFill::Ready
    }
}

fn adds_attachment_note(before: Option<&str>, after: Option<&str>) -> bool {
    let noted = |raw: Option<&str>| {
        raw.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .is_some_and(|meta| crate::message_render::attachments_unverified(&meta))
    };
    !noted(before) && noted(after)
}

pub(super) fn store_filled_attachments(
    db: &Database,
    msg: &CachedMessage,
    advertised: &[CachedAttachment],
    meta_json: Option<&str>,
    list: Vec<CachedAttachment>,
) -> AttachmentFill {
    let snapshot = msg.raw_headers.as_deref();
    if same_shape(advertised, &list) && !adds_attachment_note(snapshot, meta_json) {
        let contents: Vec<(i64, Vec<u8>)> = list.into_iter().map(|a| (a.seq, a.data)).collect();
        let written: Vec<(i64, &[u8])> = contents.iter().map(|(seq, data)| (*seq, data.as_slice())).collect();
        return match db.write_attachments_checked(
            &msg.aster_id,
            Some(ATTACHMENTS_ON_DEMAND),
            AttachmentWrite::Fill {
                advertised,
                contents: &contents,
            },
            None,
            |current| attachment_write_allowed(current, snapshot, &written),
        ) {
            Ok(true) => AttachmentFill::Ready,
            _ => settled(db, &msg.aster_id),
        };
    }
    let rewrite = (meta_json != snapshot).then(|| BodyRewrite {
        seen_raw_headers: snapshot,
        seen_body: msg.body_text.as_deref(),
        body: msg.body_text.as_deref().unwrap_or_default(),
        raw_headers: meta_json,
    });
    match store_checked_download(db, &msg.aster_id, Some(ATTACHMENTS_ON_DEMAND), snapshot, &list, rewrite) {
        Ok(true) => AttachmentFill::Replaced,
        Ok(false) => settled(db, &msg.aster_id),
        Err(_) => AttachmentFill::Unavailable,
    }
}

pub(super) fn give_up(
    db: &Database,
    msg: &CachedMessage,
    folder: &str,
    notify: Option<&broadcast::Sender<StateChange>>,
) -> AttachmentFill {
    match db.write_attachments_checked(
        &msg.aster_id,
        Some(ATTACHMENTS_ON_DEMAND),
        AttachmentWrite::Clear(ATTACHMENTS_FAILED),
        None,
        |_| true,
    ) {
        Ok(true) => {
            requeue_if_opened_since(db, msg);
            renumber(db, msg, folder, notify);
            AttachmentFill::Replaced
        }
        Ok(false) => settled(db, &msg.aster_id),
        Err(_) => AttachmentFill::Unavailable,
    }
}

fn renumber(
    db: &Database,
    msg: &CachedMessage,
    folder: &str,
    notify: Option<&broadcast::Sender<StateChange>>,
) {
    if msg.imap_uid > 0 {
        let _ = db.remove_uid_mapping(msg.imap_uid as i64, folder);
    }
    let _ = db.assign_uid_if_missing(folder, &msg.aster_id);
    let _ = db.jmap_record_updated_batch("Email", &[msg.aster_id.as_str()]);
    history::broadcast(db, notify);
}
