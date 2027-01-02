//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::api::{BatchOp, BatchResult, CalendarApiError, CalendarWrite, MAX_BATCH_OPERATIONS};
use super::cache::{
    derived_name, format_sync_token, render_job, CachedCalendar, CachedRow, CalendarSync, GroupEntry, RenderJob,
    RowDecode, SyncFailure,
};
use super::codec::{
    blob_revision, encode_payload, now_ms, stamp_revision, BlobMap, CalendarCodec, CodecError, ParsedComponent,
    RowStamps, SecretBlob, REV_AT_KEY,
};
use super::crypto::{blob_format, encrypt_blob, Binding, CalendarCryptoError, EncryptedBlob};
use super::keys::{load_calendar_keyring, CalendarKeyring};
use crate::api_client::ApiClient;
use crate::auth::session::Session;
use crate::dav::store::Preconditions;

pub const MAX_OBJECT_BYTES: usize = 524_288;
pub const MAX_RESOURCE_COMPONENTS: usize = 50;
pub const DEFAULT_CALENDAR_NAME: &str = "Calendar";
const UNAVAILABLE_RECHECK: Duration = Duration::from_secs(120);
const KEYRING_RETRY: Duration = Duration::from_secs(120);
const SYNC_WAIT: Duration = Duration::from_secs(40);
const SYNC_BUSY_RETRY_SECS: u64 = 15;
const KEY_RELOAD_INTERVAL: Duration = Duration::from_secs(600);
pub const UNREADABLE_RETRY_SECS: u64 = 30;
pub const MATCH_CHUNK_GROUPS: usize = 64;
const MATCH_REQUEST_BUDGET: Duration = Duration::from_secs(3);

fn match_lanes() -> &'static Arc<tokio::sync::Semaphore> {
    static LANES: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    LANES.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Arc::new(tokio::sync::Semaphore::new((cores / 2).max(1)))
    })
}

#[derive(Debug)]
pub enum StoreError {
    Unavailable,
    Revoked,
    NoWriteKey,
    Retry { retry_after: Option<u64> },
    Quota,
    Backend,
    Conflict,
    Precondition,
    Codec(CodecError),
    UidConflict(Option<String>),
    Location,
    NotFound,
    TooLarge,
    InvalidToken,
    TooMany,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarView {
    pub id: Uuid,
    pub name: String,
    pub color: Option<String>,
    pub readable: bool,
    pub writable: bool,
    pub ctag: String,
    pub sync_token: String,
    pub order: usize,
}

pub struct Rendered {
    pub href: String,
    pub etag: String,
    pub ics: Zeroizing<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutOutcome {
    pub created: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CalendarPatch {
    pub name: Option<String>,
    pub color: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncChanges {
    pub token: String,
    pub changed: Vec<(String, String)>,
    pub removed: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    pub before: Option<BlobMap>,
    pub after: Option<BlobMap>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskWrite {
    Add { id: Uuid, blob: BlobMap },
    Change { id: Uuid, version: i64, blob: BlobMap },
    Trash { id: Uuid, version: i64 },
}

struct Pending {
    op: BatchOp,
    row: Option<CachedRow>,
}

pub fn preconditions_hold(pre: &Preconditions, current: Option<&str>) -> bool {
    let hit = |tags: &Vec<String>| {
        tags.iter()
            .any(|tag| (tag == "*" && current.is_some()) || Some(tag.as_str()) == current)
    };
    if let Some(tags) = &pre.if_match {
        if !hit(tags) {
            return false;
        }
    }
    if let Some(tags) = &pre.if_none_match {
        if hit(tags) {
            return false;
        }
    }
    true
}

fn has_preconditions(pre: &Preconditions) -> bool {
    pre.if_match.is_some() || pre.if_none_match.is_some()
}

fn crypto_error(error: CalendarCryptoError) -> StoreError {
    match error {
        CalendarCryptoError::NoWriteKey | CalendarCryptoError::Downgrade => StoreError::NoWriteKey,
        CalendarCryptoError::TooLarge => StoreError::TooLarge,
        _ => StoreError::Backend,
    }
}

fn api_error(error: CalendarApiError) -> StoreError {
    match error {
        CalendarApiError::Unavailable => StoreError::Unavailable,
        CalendarApiError::Revoked => StoreError::Revoked,
        CalendarApiError::Retryable { retry_after } => StoreError::Retry { retry_after },
        CalendarApiError::TooLarge => StoreError::TooLarge,
        CalendarApiError::Conflict(_) | CalendarApiError::NotFound | CalendarApiError::Status(409) => {
            StoreError::Conflict
        }
        CalendarApiError::Invalid { code: Some(code) }
            if code.to_ascii_uppercase().contains("QUOTA") || code.to_ascii_uppercase().contains("LIMIT") =>
        {
            StoreError::Quota
        }
        _ => StoreError::Backend,
    }
}

fn sync_error(error: SyncFailure) -> StoreError {
    match error {
        SyncFailure::Unavailable => StoreError::Unavailable,
        SyncFailure::Revoked => StoreError::Revoked,
        SyncFailure::Retryable { retry_after } => StoreError::Retry { retry_after },
        SyncFailure::Api(error) => api_error(error),
        SyncFailure::Stopped => StoreError::Retry { retry_after: None },
    }
}

fn seal(ring: &CalendarKeyring, blob: &BlobMap, binding: &Binding, existing: Option<&str>) -> Result<EncryptedBlob, StoreError> {
    let payload = encode_payload(blob);
    encrypt_blob(ring, &payload, binding, existing.and_then(blob_format)).map_err(crypto_error)
}

fn trash_stamp() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn open_all(ring: &CalendarKeyring, rows: &[CachedRow]) -> Result<Vec<SecretBlob>, StoreError> {
    rows.iter()
        .map(|row| {
            row.open(ring).map_err(|_| StoreError::Retry {
                retry_after: Some(UNREADABLE_RETRY_SECS),
            })
        })
        .collect()
}

fn stored_recurrence(row: &CachedRow) -> Option<&str> {
    row.entry().and_then(|e| e.recurrence_id.as_deref())
}

fn same_content(a: &BlobMap, b: &BlobMap) -> bool {
    let left = a.iter().filter(|(key, _)| key.as_str() != REV_AT_KEY);
    let right_len = b.keys().filter(|key| key.as_str() != REV_AT_KEY).count();
    let mut count = 0;
    for (key, value) in left {
        count += 1;
        if b.get(key) != Some(value) {
            return false;
        }
    }
    count == right_len
}

pub struct CalendarStore {
    client: Arc<ApiClient>,
    session: Arc<RwLock<Session>>,
    codec: Arc<dyn CalendarCodec>,
    sync: Arc<CalendarSync>,
    keyring: RwLock<Option<(Arc<CalendarKeyring>, Instant)>>,
    fixed: Option<Arc<CalendarKeyring>>,
    locks: StdMutex<HashMap<Uuid, Arc<Mutex<()>>>>,
    down_until: StdMutex<Option<Instant>>,
    keyring_retry_at: StdMutex<Option<Instant>>,
    served: AtomicBool,
    tasks: StdMutex<Vec<tokio::task::AbortHandle>>,
}

fn match_chunk<T>(
    ring: &CalendarKeyring,
    chunk: Vec<(String, String, Vec<CachedRow>)>,
    test: &T,
    deadline: Instant,
) -> Vec<(String, String)>
where
    T: Fn(&[&BlobMap]) -> bool + ?Sized,
{
    chunk
        .into_iter()
        .filter_map(|(href, etag, rows)| {
            if Instant::now() >= deadline {
                return Some((href, etag));
            }
            let opened: Result<Vec<SecretBlob>, _> = rows.iter().map(|row| row.open(ring)).collect();
            let Ok(blobs) = opened else {
                return Some((href, etag));
            };
            let refs: Vec<&BlobMap> = blobs.iter().map(|b| &**b).collect();
            test(&refs).then_some((href, etag))
        })
        .collect()
}

pub struct OpenedResource {
    pub href: String,
    pub etag: String,
    pub uid_override: Option<String>,
    pub members: Vec<SecretBlob>,
    pub stamps: Vec<(i64, i64)>,
}

struct SealedResource {
    href: String,
    etag: String,
    uid_override: Option<String>,
    rows: Vec<CachedRow>,
}

fn open_chunk(ring: &CalendarKeyring, chunk: Vec<SealedResource>) -> (Vec<OpenedResource>, bool) {
    let mut lost_some = false;
    let opened = chunk
        .into_iter()
        .filter_map(|SealedResource { href, etag, uid_override, rows }| {
            let Ok(members) = rows.iter().map(|row| row.open(ring)).collect::<Result<Vec<SecretBlob>, _>>() else {
                lost_some = true;
                return None;
            };
            let stamps = rows
                .iter()
                .map(|row| row.stamps())
                .map(|stamps| (stamps.created_ms, stamps.updated_ms))
                .collect();
            (!members.is_empty()).then_some(OpenedResource { href, etag, uid_override, members, stamps })
        })
        .collect();
    (opened, lost_some)
}

fn claim_lock(locks: &mut HashMap<Uuid, Arc<Mutex<()>>>, calendar_id: Uuid) -> Arc<Mutex<()>> {
    locks.retain(|id, lock| *id == calendar_id || Arc::strong_count(lock) > 1);
    locks.entry(calendar_id).or_default().clone()
}

impl CalendarStore {
    pub fn new(client: Arc<ApiClient>, session: Arc<RwLock<Session>>, codec: Arc<dyn CalendarCodec>) -> Self {
        Self {
            client,
            session,
            codec,
            sync: Arc::new(CalendarSync::new()),
            keyring: RwLock::new(None),
            fixed: None,
            locks: StdMutex::new(HashMap::new()),
            down_until: StdMutex::new(None),
            keyring_retry_at: StdMutex::new(None),
            served: AtomicBool::new(false),
            tasks: StdMutex::new(Vec::new()),
        }
    }

    pub fn with_keyring(
        client: Arc<ApiClient>,
        session: Arc<RwLock<Session>>,
        codec: Arc<dyn CalendarCodec>,
        ring: CalendarKeyring,
    ) -> Self {
        let mut store = Self::new(client, session, codec);
        store.fixed = Some(Arc::new(ring));
        store
    }

    pub fn codec(&self) -> &Arc<dyn CalendarCodec> {
        &self.codec
    }

    pub async fn mark_stale(&self) {
        self.sync.freshness.invalidate().await;
    }

    #[cfg(test)]
    pub(crate) async fn absorb_with(&self, ring: CalendarKeyring, rows: Vec<super::api::EventRow>) {
        let rows: Vec<CachedRow> = rows.into_iter().filter_map(CachedRow::from_event).collect();
        let _ = self
            .sync
            .apply_local(Arc::new(ring), self.codec.clone(), rows, Vec::new(), Vec::new())
            .await;
    }

    #[cfg(test)]
    pub(crate) async fn forget_renders(&self) {
        self.sync.cache.write().await.forget_renders();
    }

    pub async fn wipe(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        self.sync.wipe().await;
        *self.keyring.write().await = None;
        if let Ok(mut down) = self.down_until.lock() {
            *down = None;
        }
        if let Ok(mut retry) = self.keyring_retry_at.lock() {
            *retry = None;
        }
        self.served.store(false, Ordering::Relaxed);
    }

    fn is_down(&self) -> bool {
        self.down_until
            .lock()
            .map(|down| down.map(|until| Instant::now() < until).unwrap_or(false))
            .unwrap_or(false)
    }

    fn mark_down(&self) {
        if let Ok(mut down) = self.down_until.lock() {
            *down = Some(Instant::now() + UNAVAILABLE_RECHECK);
        }
    }

    fn lock_for(&self, calendar_id: Uuid) -> Arc<Mutex<()>> {
        let mut locks = match self.locks.lock() {
            Ok(locks) => locks,
            Err(poisoned) => poisoned.into_inner(),
        };
        claim_lock(&mut locks, calendar_id)
    }

    async fn token(&self) -> Zeroizing<String> {
        Zeroizing::new(self.session.read().await.access_token.to_string())
    }

    async fn load_keyring(&self, force: bool) -> Result<Arc<CalendarKeyring>, StoreError> {
        if let Some(fixed) = &self.fixed {
            return Ok(fixed.clone());
        }
        let mut slot = self.keyring.write().await;
        if let Some((ring, at)) = slot.as_ref() {
            if !force || at.elapsed() < KEY_RELOAD_INTERVAL {
                return Ok(ring.clone());
            }
        }
        if slot.is_none() {
            if let Some(wait) = self.keyring_wait() {
                return Err(StoreError::Retry {
                    retry_after: Some(wait.as_secs().max(1)),
                });
            }
        }
        match load_calendar_keyring(&self.client, &self.session).await {
            Ok(ring) => {
                let ring = match slot.as_ref() {
                    Some((cached, _)) if !ring.covers(cached) => ring.keeping(cached),
                    _ => ring,
                };
                let ring = Arc::new(ring);
                *slot = Some((ring.clone(), Instant::now()));
                Ok(ring)
            }
            Err(error) => match slot.as_mut() {
                Some((ring, at)) => {
                    *at = Instant::now();
                    Ok(ring.clone())
                }
                None if matches!(error, crate::error::BridgeError::Crypto(_)) => {
                    tracing::warn!("calendar keys could not be opened, retrying later: {}", error);
                    if let Ok(mut retry) = self.keyring_retry_at.lock() {
                        *retry = Some(Instant::now() + KEYRING_RETRY);
                    }
                    Err(StoreError::Retry {
                        retry_after: Some(KEYRING_RETRY.as_secs()),
                    })
                }
                None => Err(StoreError::Retry {
                    retry_after: Some(UNREADABLE_RETRY_SECS),
                }),
            },
        }
    }

    fn keyring_wait(&self) -> Option<Duration> {
        let retry = self.keyring_retry_at.lock().ok()?;
        retry.and_then(|at| at.checked_duration_since(Instant::now()))
    }

    fn fail(&self, error: StoreError) -> StoreError {
        if matches!(error, StoreError::Unavailable) {
            if self.served.load(Ordering::Relaxed) {
                return StoreError::Retry {
                    retry_after: Some(UNREADABLE_RETRY_SECS),
                };
            }
            self.mark_down();
        }
        error
    }

    async fn not_confirmed(&self, error: StoreError) -> StoreError {
        self.mark_stale().await;
        self.fail(error)
    }

    async fn drive_sync(&self, ring: Arc<CalendarKeyring>, force: bool) -> Result<bool, SyncFailure> {
        let sync = self.sync.clone();
        let client = self.client.clone();
        let codec = self.codec.clone();
        let token = self.token().await;
        let task = tokio::spawn(async move {
            if force {
                sync.refresh_now(&client, &token, ring, codec).await
            } else {
                sync.ensure_fresh(&client, &token, ring, codec).await
            }
        });
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|t| !t.is_finished());
            tasks.push(task.abort_handle());
        }
        match tokio::time::timeout(SYNC_WAIT, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(SyncFailure::Stopped),
            Err(_) => Err(SyncFailure::Retryable {
                retry_after: Some(SYNC_BUSY_RETRY_SECS),
            }),
        }
    }

    pub async fn ready(&self) -> Result<Arc<CalendarKeyring>, StoreError> {
        if self.is_down() {
            return Err(StoreError::Unavailable);
        }
        let ring = self.load_keyring(false).await.map_err(|e| self.fail(e))?;
        if let Err(failure) = self.drive_sync(ring.clone(), false).await {
            let error = sync_error(failure);
            let stale_ok = matches!(error, StoreError::Retry { .. } | StoreError::Backend)
                && self.sync.cache.read().await.last_sync_ms().is_some();
            if !stale_ok {
                return Err(self.fail(error));
            }
        }
        if self.sync.cache.read().await.last_sync_ms().is_some() {
            self.served.store(true, Ordering::Relaxed);
        }
        if self.fixed.is_none() && self.sync.cache.read().await.undecryptable_count() > 0 {
            if let Ok(fresh) = self.load_keyring(true).await {
                if !Arc::ptr_eq(&fresh, &ring) {
                    let _ = self.sync.retry_undecryptable(fresh.clone(), self.codec.clone()).await;
                    return Ok(self.hold_pq_floor(fresh).await);
                }
            }
        }
        Ok(self.hold_pq_floor(ring).await)
    }

    async fn hold_pq_floor(&self, ring: Arc<CalendarKeyring>) -> Arc<CalendarKeyring> {
        if ring.has_pq() || !self.sync.cache.read().await.pq_seen() {
            return ring;
        }
        if self.fixed.is_none() {
            let user_id = self.session.read().await.user_id;
            if let Err(e) = crate::auth::vault_floor::record_pq(&user_id) {
                tracing::warn!("the saved record of this account's keys could not be updated: {}", e);
            }
        }
        let guarded = Arc::new(ring.refusing_classical_writes());
        let mut slot = self.keyring.write().await;
        if let Some((cached, _)) = slot.as_mut() {
            if Arc::ptr_eq(cached, &ring) {
                *cached = guarded.clone();
            }
        }
        guarded
    }

    async fn floored(&self, ring: Arc<CalendarKeyring>) -> Result<Arc<CalendarKeyring>, StoreError> {
        let ring = self.hold_pq_floor(ring).await;
        if !ring.can_write() {
            return Err(StoreError::NoWriteKey);
        }
        Ok(ring)
    }

    async fn refresh(&self, ring: &Arc<CalendarKeyring>) -> Result<(), StoreError> {
        self.sync.freshness.invalidate().await;
        self.drive_sync(ring.clone(), true)
            .await
            .map(|_| ())
            .map_err(|e| self.fail(sync_error(e)))
    }

    async fn resync(&self, ring: &Arc<CalendarKeyring>) {
        let token = self.token().await;
        let _ = self
            .sync
            .sync_round(&self.client, &token, ring.clone(), self.codec.clone())
            .await;
        self.sync.freshness.invalidate().await;
    }

    pub async fn calendars(&self, ring: &CalendarKeyring) -> Vec<CalendarView> {
        let cache = self.sync.cache.read().await;
        let mut ids = cache.calendar_ids();
        ids.sort_by_key(|id| (!cache.calendar(id).map(|c| c.is_default).unwrap_or(false), *id));
        ids.iter()
            .enumerate()
            .filter_map(|(order, id)| {
                let calendar = cache.calendar(id)?;
                Some(CalendarView {
                    id: *id,
                    name: calendar
                        .name
                        .as_ref()
                        .map(|n| n.to_string())
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_CALENDAR_NAME.to_string()),
                    color: calendar.color.clone(),
                    readable: calendar.readable,
                    writable: calendar.readable && ring.can_write(),
                    ctag: cache.ctag(id).unwrap_or_default(),
                    sync_token: cache.sync_token(id).unwrap_or_default(),
                    order,
                })
            })
            .collect()
    }

    pub async fn calendar(&self, ring: &CalendarKeyring, calendar_id: Uuid) -> Option<CalendarView> {
        self.calendars(ring).await.into_iter().find(|view| view.id == calendar_id)
    }

    pub async fn contains(&self, calendar_id: Uuid, href: &str) -> bool {
        self.sync.cache.read().await.group(&calendar_id, href).is_some()
    }

    pub async fn members(&self, calendar_id: Uuid) -> Vec<(String, String)> {
        let cache = self.sync.cache.read().await;
        cache
            .index(&calendar_id)
            .map(|index| {
                index
                    .groups
                    .values()
                    .map(|g| (g.href.clone(), g.etag.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub async fn etag(&self, calendar_id: Uuid, href: &str) -> Option<String> {
        self.sync
            .cache
            .read()
            .await
            .group(&calendar_id, href)
            .map(|g| g.etag.clone())
    }

    pub async fn get(&self, ring: &CalendarKeyring, calendar_id: Uuid, href: &str) -> Option<Rendered> {
        let job = {
            let cache = self.sync.cache.read().await;
            let group = cache.group(&calendar_id, href)?.clone();
            let rows = group.members.iter().filter_map(|id| cache.row(id).cloned()).collect();
            RenderJob {
                calendar_id,
                group,
                rows,
            }
        };
        let etag = job.group.etag.clone();
        if let Some(ics) = self.sync.cache.write().await.cached_render(calendar_id, href, &etag) {
            return Some(Rendered {
                href: href.to_string(),
                etag,
                ics,
            });
        }
        let ics = render_job(ring, self.codec.as_ref(), &job).rendered?;
        self.sync
            .cache
            .write()
            .await
            .store_render(calendar_id, href, &etag, ics.clone());
        Some(Rendered {
            href: href.to_string(),
            etag,
            ics,
        })
    }

    pub async fn matching<W, T>(
        &self,
        ring: &Arc<CalendarKeyring>,
        calendar_id: Uuid,
        wanted: W,
        test: T,
    ) -> Result<Vec<(String, String)>, StoreError>
    where
        W: Fn(&GroupEntry) -> bool,
        T: Fn(&[&BlobMap]) -> bool + Send + Sync + 'static,
    {
        let jobs: Vec<(String, String, Vec<CachedRow>)> = {
            let cache = self.sync.cache.read().await;
            let Some(index) = cache.index(&calendar_id) else {
                return Ok(Vec::new());
            };
            index
                .groups
                .values()
                .filter(|group| wanted(group))
                .map(|group| {
                    let rows = group.members.iter().filter_map(|id| cache.row(id).cloned()).collect();
                    (group.href.clone(), group.etag.clone(), rows)
                })
                .collect()
        };
        let test = Arc::new(test);
        let deadline = Instant::now() + MATCH_REQUEST_BUDGET;
        let mut out = Vec::new();
        let mut rest = jobs;
        while !rest.is_empty() {
            let tail = rest.split_off(rest.len().min(MATCH_CHUNK_GROUPS));
            let chunk = std::mem::replace(&mut rest, tail);
            let ring = ring.clone();
            let test = test.clone();
            let lane = match_lanes().clone().acquire_owned().await.map_err(|_| StoreError::Retry {
                retry_after: Some(UNREADABLE_RETRY_SECS),
            })?;
            let hits = tokio::task::spawn_blocking(move || {
                let _lane = lane;
                match_chunk(&ring, chunk, test.as_ref(), deadline)
            })
            .await
            .map_err(|_| StoreError::Retry {
                retry_after: Some(UNREADABLE_RETRY_SECS),
            })?;
            out.extend(hits);
        }
        Ok(out)
    }

    pub async fn open_all(
        &self,
        ring: &Arc<CalendarKeyring>,
        calendar_id: Uuid,
    ) -> Result<(Vec<OpenedResource>, bool), StoreError> {
        let (mut rest, mut lost_some) = {
            let cache = self.sync.cache.read().await;
            let lost_some = cache.has_unreadable_events(&calendar_id);
            let Some(index) = cache.index(&calendar_id) else {
                return Ok((Vec::new(), lost_some));
            };
            let groups: Vec<SealedResource> = index
                .groups
                .values()
                .map(|group| SealedResource {
                    href: group.href.clone(),
                    etag: group.etag.clone(),
                    uid_override: group.uid_override.clone(),
                    rows: group.members.iter().filter_map(|id| cache.row(id).cloned()).collect(),
                })
                .collect();
            (groups, lost_some)
        };
        let busy = || StoreError::Retry {
            retry_after: Some(UNREADABLE_RETRY_SECS),
        };
        let mut out = Vec::new();
        while !rest.is_empty() {
            let tail = rest.split_off(rest.len().min(MATCH_CHUNK_GROUPS));
            let chunk = std::mem::replace(&mut rest, tail);
            let ring = ring.clone();
            let lane = match_lanes().clone().acquire_owned().await.map_err(|_| busy())?;
            let (opened, failed) = tokio::task::spawn_blocking(move || {
                let _lane = lane;
                open_chunk(&ring, chunk)
            })
            .await
            .map_err(|_| busy())?;
            out.extend(opened);
            lost_some |= failed;
        }
        Ok((out, lost_some))
    }

    pub async fn open_tasks(
        &self,
        ring: &Arc<CalendarKeyring>,
        calendar_id: Uuid,
    ) -> Result<(Vec<OpenedResource>, bool), StoreError> {
        let tasks: Vec<SealedResource> = self
            .sync
            .cache
            .read()
            .await
            .task_rows(&calendar_id)
            .into_iter()
            .map(|row| SealedResource {
                href: row.id.to_string(),
                etag: row.version.to_string(),
                uid_override: None,
                rows: vec![row],
            })
            .collect();
        if tasks.is_empty() {
            return Ok((Vec::new(), false));
        }
        let busy = || StoreError::Retry {
            retry_after: Some(UNREADABLE_RETRY_SECS),
        };
        let ring = ring.clone();
        let lane = match_lanes().clone().acquire_owned().await.map_err(|_| busy())?;
        tokio::task::spawn_blocking(move || {
            let _lane = lane;
            open_chunk(&ring, tasks)
        })
        .await
        .map_err(|_| busy())
    }

    async fn plan_tasks(
        &self,
        ring: &CalendarKeyring,
        calendar_id: Uuid,
        writes: &[TaskWrite],
    ) -> Result<Vec<Pending>, StoreError> {
        let now = now_ms();
        let stamp = trash_stamp();
        let cache = self.sync.cache.read().await;
        let current = |id: &Uuid, version: i64| {
            let row = cache.row(id).filter(|row| row.calendar_id == calendar_id).ok_or(StoreError::NotFound)?;
            let is_same = row.version == version && row.entry().is_some_and(|entry| entry.is_task && !entry.trashed);
            if !is_same {
                return Err(StoreError::Precondition);
            }
            let blob = row.open(ring).map_err(|_| StoreError::Retry {
                retry_after: Some(UNREADABLE_RETRY_SECS),
            })?;
            Ok((row, blob))
        };
        writes
            .iter()
            .map(|write| match write {
                TaskWrite::Add { id, blob } => {
                    let mut blob = SecretBlob::new(blob.clone());
                    stamp_revision(&mut blob, now, 0);
                    Self::create_op_as(ring, calendar_id, *id, &blob)
                }
                TaskWrite::Change { id, version, blob } => {
                    let (row, before) = current(id, *version)?;
                    let mut blob = SecretBlob::new(blob.clone());
                    stamp_revision(&mut blob, now, blob_revision(&before));
                    Self::update_op(ring, row, &blob)
                }
                TaskWrite::Trash { id, version } => {
                    let (row, before) = current(id, *version)?;
                    Self::trash_op(ring, row, &before, &stamp, now)
                }
            })
            .collect()
    }

    pub async fn write_tasks(&self, calendar_id: Uuid, writes: &[TaskWrite]) -> Result<(), StoreError> {
        let mut ring = self.ready().await?;
        if !self.sync.cache.read().await.calendar(&calendar_id).is_some_and(|c| c.readable) {
            return Err(StoreError::NotFound);
        }
        if !ring.can_write() {
            return Err(StoreError::NoWriteKey);
        }
        let lock = self.lock_for(calendar_id);
        let _guard = lock.lock().await;
        self.refresh(&ring).await?;
        ring = self.floored(ring).await?;
        let pending = self.plan_tasks(&ring, calendar_id, writes).await?;
        let ops: Vec<BatchOp> = pending.iter().map(|p| p.op.clone()).collect();
        match self.send(&ops).await {
            Ok(results) => {
                tracing::debug!(kind = "calendar_tasks", operations = ops.len(), "calendar tasks written");
                self.write_through(&ring, pending, results).await;
                Ok(())
            }
            Err(StoreError::Conflict) => {
                self.resync(&ring).await;
                Err(StoreError::Precondition)
            }
            Err(error) => Err(self.not_confirmed(error).await),
        }
    }

    pub async fn changes(&self, calendar_id: Uuid, token: Option<&str>, limit: Option<usize>) -> Result<SyncChanges, StoreError> {
        let limit = limit.map(|limit| limit.max(1));
        let cache = self.sync.cache.read().await;
        let index = cache.index(&calendar_id).ok_or(StoreError::NotFound)?;
        let epoch = cache.calendar_epoch(&calendar_id);
        let current = format_sync_token(&epoch, index.seq());
        let token = token.map(str::trim).filter(|t| !t.is_empty());
        let Some(token) = token else {
            let Some(limit) = limit.filter(|limit| index.groups.len() > *limit) else {
                let all = cache
                    .changes_since(&calendar_id, None)
                    .map_err(|_| StoreError::InvalidToken)?;
                return Ok(SyncChanges {
                    token: all.token,
                    changed: all.changed,
                    removed: Vec::new(),
                    truncated: false,
                });
            };
            let page = cache
                .first_page(&calendar_id, limit)
                .map_err(|_| StoreError::InvalidToken)?
                .ok_or(StoreError::TooMany)?;
            return Ok(SyncChanges {
                token: page.token,
                changed: page.changed,
                removed: Vec::new(),
                truncated: true,
            });
        };
        let log = cache
            .change_log(&calendar_id, token)
            .map_err(|_| StoreError::InvalidToken)?;
        let mut latest: HashMap<String, u64> = HashMap::new();
        for (seq, href) in log {
            let slot = latest.entry(href).or_insert(seq);
            if seq > *slot {
                *slot = seq;
            }
        }
        let mut ordered: Vec<(u64, String)> = latest.into_iter().map(|(href, seq)| (seq, href)).collect();
        ordered.sort();
        let cap = limit.unwrap_or(usize::MAX);
        let truncated = ordered.len() > cap;
        let next = if truncated {
            ordered.truncate(cap);
            ordered
                .last()
                .map(|(seq, _)| format_sync_token(&epoch, *seq))
                .unwrap_or_else(|| token.to_string())
        } else {
            current
        };
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        for (_, href) in ordered {
            match index.groups.get(&href) {
                Some(group) => changed.push((href, group.etag.clone())),
                None => removed.push(href),
            }
        }
        Ok(SyncChanges {
            token: next,
            changed,
            removed,
            truncated,
        })
    }

    async fn send(&self, ops: &[BatchOp]) -> Result<Vec<BatchResult>, StoreError> {
        let token = self.token().await;
        self.client
            .calendar_batch_events(&token, ops)
            .await
            .map_err(api_error)
    }

    async fn write_through(&self, ring: &Arc<CalendarKeyring>, pending: Vec<Pending>, results: Vec<BatchResult>) {
        let mut upserts = Vec::new();
        let mut deletes = Vec::new();
        for (item, result) in pending.into_iter().zip(results) {
            match (item.op, item.row) {
                (BatchOp::Delete { event_id, .. }, _) => deletes.push((event_id, i64::MAX)),
                (_, Some(mut row)) => {
                    row.id = result.event_id;
                    row.version = result.version;
                    if row.created_at.is_none() {
                        row.created_at = Some(result.updated_at.clone());
                    }
                    row.updated_at = result.updated_at;
                    upserts.push(row);
                }
                _ => {}
            }
        }
        let _ = self
            .sync
            .apply_local(ring.clone(), self.codec.clone(), upserts, deletes, Vec::new())
            .await;
    }

    fn update_op(ring: &CalendarKeyring, row: &CachedRow, blob: &BlobMap) -> Result<Pending, StoreError> {
        let sealed = seal(ring, blob, &row.binding(), Some(&row.encrypted_blob))?;
        let next = CachedRow {
            encrypted_blob: sealed.encrypted_blob.clone(),
            blob_nonce: sealed.blob_nonce.clone(),
            decode: RowDecode::Pending,
            ..row.clone()
        };
        Ok(Pending {
            op: BatchOp::Update {
                event_id: row.id,
                calendar_id: None,
                encrypted_blob: sealed.encrypted_blob,
                blob_nonce: sealed.blob_nonce,
                expected_version: Some(row.version),
            },
            row: Some(next),
        })
    }

    fn trash_op(ring: &CalendarKeyring, row: &CachedRow, blob: &BlobMap, stamp: &str, now: i64) -> Result<Pending, StoreError> {
        let mut trashed = SecretBlob::new(blob.clone());
        trashed.insert("trashed_at".to_string(), Value::from(stamp));
        stamp_revision(&mut trashed, now, blob_revision(blob));
        Self::update_op(ring, row, &trashed)
    }

    fn create_op(ring: &CalendarKeyring, calendar_id: Uuid, blob: &BlobMap) -> Result<Pending, StoreError> {
        Self::create_op_as(ring, calendar_id, Uuid::new_v4(), blob)
    }

    fn create_op_as(ring: &CalendarKeyring, calendar_id: Uuid, id: Uuid, blob: &BlobMap) -> Result<Pending, StoreError> {
        let sealed = seal(ring, blob, &Binding::event(calendar_id, id), None)?;
        let row = CachedRow {
            id,
            calendar_id,
            version: 0,
            updated_at: String::new(),
            created_at: None,
            encrypted_blob: sealed.encrypted_blob.clone(),
            blob_nonce: sealed.blob_nonce.clone(),
            decode: RowDecode::Pending,
        };
        Ok(Pending {
            op: BatchOp::Create {
                client_ref: None,
                id: Some(id),
                calendar_id,
                encrypted_blob: sealed.encrypted_blob,
                blob_nonce: sealed.blob_nonce,
            },
            row: Some(row),
        })
    }

    async fn plan_put(
        &self,
        ring: &CalendarKeyring,
        calendar_id: Uuid,
        name: &str,
        components: &[ParsedComponent],
        uid: &str,
        pre: &Preconditions,
    ) -> Result<(Vec<Pending>, bool), StoreError> {
        let cache = self.sync.cache.read().await;
        let calendar = cache.calendar(&calendar_id).ok_or(StoreError::Location)?;
        if !calendar.readable {
            return Err(StoreError::NoWriteKey);
        }
        let group = cache.group(&calendar_id, name).cloned();
        if !preconditions_hold(pre, group.as_ref().map(|g| g.etag.as_str())) {
            return Err(StoreError::Precondition);
        }
        let index = cache.index(&calendar_id);
        match &group {
            Some(group) if group.uid != uid => {
                let other = index.and_then(|i| i.href_for_uid(uid)).unwrap_or(group.href.as_str());
                return Err(StoreError::UidConflict(Some(other.to_string())));
            }
            Some(_) => {}
            None => {
                if let Some(other) = index.and_then(|i| i.href_for_uid(uid)) {
                    return Err(StoreError::UidConflict(Some(other.to_string())));
                }
                if cache.uid_reserved(&calendar_id, uid) {
                    return Err(StoreError::UidConflict(None));
                }
            }
        }
        let existing: Vec<CachedRow> = group
            .as_ref()
            .map(|g| g.members.iter().filter_map(|id| cache.row(id).cloned()).collect())
            .unwrap_or_default();
        let uid_override = group.as_ref().and_then(|g| g.uid_override.clone());
        let hidden: Vec<CachedRow> = if group.is_some() && uid_override.is_none() {
            cache
                .uid_rows(&calendar_id, uid)
                .into_iter()
                .filter(|row| stored_recurrence(row).is_some() && !existing.iter().any(|r| r.id == row.id))
                .collect()
        } else {
            Vec::new()
        };
        drop(cache);
        let opened = open_all(ring, &existing)?;
        let opened_hidden = open_all(ring, &hidden)?;

        let keep_name = name != derived_name(uid);
        let now = now_ms();
        let mut pending = Vec::new();
        let mut used: HashSet<Uuid> = HashSet::new();
        let mut kept: Vec<(SecretBlob, RowStamps)> = Vec::new();
        for component in components {
            let incoming = component.recurrence_id.as_deref();
            let matched = existing
                .iter()
                .zip(opened.iter())
                .find(|(row, blob)| !used.contains(&row.id) && self.codec.same_recurrence(blob, incoming));
            match matched {
                Some((row, blob)) => {
                    used.insert(row.id);
                    let mut merged = SecretBlob::new(self.codec.merge(Some(&**blob), component).map_err(StoreError::Codec)?);
                    if incoming.is_some() {
                        if let Some(stored) = blob.get("recurrence_id") {
                            merged.insert("recurrence_id".to_string(), stored.clone());
                        }
                    }
                    if uid_override.is_some() {
                        match blob.get("uid") {
                            Some(stored) => {
                                merged.insert("uid".to_string(), stored.clone());
                            }
                            None => {
                                merged.remove("uid");
                            }
                        }
                    }
                    if keep_name {
                        merged.insert("dav_name".to_string(), Value::from(name));
                    }
                    if same_content(&merged, blob) {
                        kept.push((merged, row.stamps()));
                        continue;
                    }
                    stamp_revision(&mut merged, now, blob_revision(blob));
                    pending.push(Self::update_op(ring, row, &merged)?);
                    kept.push((merged, RowStamps { created_ms: row.stamps().created_ms, updated_ms: now }));
                }
                None => {
                    if uid_override.is_some() {
                        return Err(StoreError::Codec(CodecError::ValidObjectResource));
                    }
                    let mut merged = SecretBlob::new(self.codec.merge(None, component).map_err(StoreError::Codec)?);
                    if keep_name {
                        merged.insert("dav_name".to_string(), Value::from(name));
                    }
                    stamp_revision(&mut merged, now, 0);
                    pending.push(Self::create_op(ring, calendar_id, &merged)?);
                    kept.push((merged, RowStamps { created_ms: now, updated_ms: now }));
                }
            }
        }
        let refs: Vec<&BlobMap> = kept.iter().map(|(blob, _)| &**blob).collect();
        let stamps: Vec<RowStamps> = kept.iter().map(|(_, stamps)| *stamps).collect();
        self.codec
            .fits(&refs, uid_override.as_deref(), &stamps)
            .map_err(StoreError::Codec)?;
        let stamp = trash_stamp();
        let mut dropped: Vec<&SecretBlob> = Vec::new();
        for (row, blob) in existing.iter().zip(opened.iter()) {
            if used.contains(&row.id) {
                continue;
            }
            pending.push(Self::trash_op(ring, row, blob, &stamp, now)?);
            dropped.push(blob);
        }
        for (row, blob) in hidden.iter().zip(opened_hidden.iter()) {
            let id = stored_recurrence(row);
            if dropped
                .iter()
                .any(|gone| gone.get("recurrence_id").is_some() && self.codec.same_recurrence(gone, id))
            {
                pending.push(Self::trash_op(ring, row, blob, &stamp, now)?);
            }
        }
        if pending.len() > MAX_BATCH_OPERATIONS {
            return Err(StoreError::TooLarge);
        }
        Ok((pending, group.is_none()))
    }

    pub async fn put(&self, calendar_id: Uuid, name: &str, body: &[u8], pre: &Preconditions) -> Result<PutOutcome, StoreError> {
        let mut ring = self.ready().await?;
        if self.sync.cache.read().await.calendar(&calendar_id).is_none() {
            return Err(StoreError::Location);
        }
        if !ring.can_write() {
            return Err(StoreError::NoWriteKey);
        }
        if body.len() > MAX_OBJECT_BYTES {
            return Err(StoreError::TooLarge);
        }
        let parsed = self.codec.parse(body).map_err(StoreError::Codec)?;
        if parsed.components.len() > MAX_RESOURCE_COMPONENTS {
            return Err(StoreError::TooLarge);
        }
        let lock = self.lock_for(calendar_id);
        let _guard = lock.lock().await;
        self.refresh(&ring).await?;
        ring = self.floored(ring).await?;
        for attempt in 0..2 {
            let (pending, created) = self
                .plan_put(&ring, calendar_id, name, &parsed.components, &parsed.uid, pre)
                .await?;
            if pending.is_empty() {
                return Ok(PutOutcome { created });
            }
            let ops: Vec<BatchOp> = pending.iter().map(|p| p.op.clone()).collect();
            match self.send(&ops).await {
                Ok(results) => {
                    tracing::debug!(kind = "caldav_put", operations = ops.len(), "calendar object written");
                    self.write_through(&ring, pending, results).await;
                    return Ok(PutOutcome { created });
                }
                Err(StoreError::Conflict) => {
                    self.resync(&ring).await;
                    ring = self.floored(ring).await?;
                    if has_preconditions(pre) {
                        return Err(StoreError::Precondition);
                    }
                    if attempt == 1 {
                        return Err(StoreError::Conflict);
                    }
                }
                Err(error) => return Err(self.not_confirmed(error).await),
            }
        }
        Err(StoreError::Conflict)
    }

    pub async fn delete(&self, calendar_id: Uuid, name: &str, pre: &Preconditions) -> Result<(), StoreError> {
        let mut ring = self.ready().await?;
        if !self.sync.cache.read().await.calendar(&calendar_id).is_some_and(|c| c.readable) {
            return Err(StoreError::NotFound);
        }
        if !ring.can_write() {
            return Err(StoreError::NoWriteKey);
        }
        let lock = self.lock_for(calendar_id);
        let _guard = lock.lock().await;
        self.refresh(&ring).await?;
        ring = self.floored(ring).await?;
        for attempt in 0..2 {
            let rows = {
                let cache = self.sync.cache.read().await;
                let group = cache.group(&calendar_id, name).ok_or(StoreError::NotFound)?;
                if !preconditions_hold(pre, Some(group.etag.as_str())) {
                    return Err(StoreError::Precondition);
                }
                let mut rows: Vec<CachedRow> = group.members.iter().filter_map(|id| cache.row(id).cloned()).collect();
                if group.uid_override.is_none() {
                    for row in cache.uid_rows(&calendar_id, &group.uid) {
                        let is_override = row.entry().is_some_and(|e| e.recurrence_id.is_some());
                        if is_override && !rows.iter().any(|r| r.id == row.id) {
                            rows.push(row);
                        }
                    }
                }
                rows
            };
            if rows.is_empty() {
                return Err(StoreError::NotFound);
            }
            if rows.len() > MAX_BATCH_OPERATIONS {
                return Err(StoreError::TooLarge);
            }
            let opened = open_all(&ring, &rows)?;
            let stamp = trash_stamp();
            let now = now_ms();
            let pending = rows
                .iter()
                .zip(opened.iter())
                .map(|(row, blob)| Self::trash_op(&ring, row, blob, &stamp, now))
                .collect::<Result<Vec<Pending>, StoreError>>()?;
            let ops: Vec<BatchOp> = pending.iter().map(|p| p.op.clone()).collect();
            match self.send(&ops).await {
                Ok(results) => {
                    self.write_through(&ring, pending, results).await;
                    tracing::debug!(kind = "caldav_delete", rows = rows.len(), "calendar object moved to trash");
                    return Ok(());
                }
                Err(StoreError::Conflict) => {}
                Err(error) => return Err(self.not_confirmed(error).await),
            }
            self.resync(&ring).await;
            ring = self.floored(ring).await?;
            if has_preconditions(pre) {
                return Err(StoreError::Precondition);
            }
            if attempt == 1 {
                return Err(StoreError::Conflict);
            }
        }
        Err(StoreError::Conflict)
    }

    async fn plan_revision(
        &self,
        ring: &CalendarKeyring,
        calendar_id: Uuid,
        name: &str,
        revisions: &[Revision],
        pre: &Preconditions,
    ) -> Result<Vec<Pending>, StoreError> {
        let cache = self.sync.cache.read().await;
        let group = cache.group(&calendar_id, name).cloned().ok_or(StoreError::NotFound)?;
        if !preconditions_hold(pre, Some(group.etag.as_str())) {
            return Err(StoreError::Precondition);
        }
        let rows: Vec<CachedRow> = group.members.iter().filter_map(|id| cache.row(id).cloned()).collect();
        let hidden: Vec<CachedRow> = match group.uid_override {
            Some(_) => Vec::new(),
            None => cache
                .uid_rows(&calendar_id, &group.uid)
                .into_iter()
                .filter(|row| stored_recurrence(row).is_some() && !rows.iter().any(|shown| shown.id == row.id))
                .collect(),
        };
        drop(cache);
        let opened = open_all(ring, &rows)?;
        let opened_hidden = open_all(ring, &hidden)?;

        let now = now_ms();
        let stamp = trash_stamp();
        let mut pending = Vec::new();
        let mut used: HashSet<Uuid> = HashSet::new();
        let mut left: Vec<(SecretBlob, RowStamps)> = Vec::new();
        let mut apart: HashMap<String, Vec<(SecretBlob, RowStamps)>> = HashMap::new();
        for revision in revisions {
            let Some(before) = &revision.before else {
                continue;
            };
            let found = rows
                .iter()
                .zip(opened.iter())
                .find(|(row, blob)| !used.contains(&row.id) && ***blob == *before);
            let (row, blob) = found.ok_or(StoreError::Precondition)?;
            used.insert(row.id);
            let kept_place = revision.after.as_ref().is_some_and(|after| {
                after.get("uid") == before.get("uid") && after.get("recurrence_id") == before.get("recurrence_id")
            });
            if !kept_place && before.get("recurrence_id").is_some_and(|id| !id.is_null()) {
                for (row, twin) in hidden.iter().zip(opened_hidden.iter()) {
                    if !used.contains(&row.id) && self.codec.same_recurrence(before, stored_recurrence(row)) {
                        used.insert(row.id);
                        pending.push(Self::trash_op(ring, row, twin, &stamp, now)?);
                    }
                }
            }
            let Some(after) = &revision.after else {
                pending.push(Self::trash_op(ring, row, blob, &stamp, now)?);
                continue;
            };
            let mut after = SecretBlob::new(after.clone());
            stamp_revision(&mut after, now, blob_revision(blob));
            pending.push(Self::update_op(ring, row, &after)?);
            let stamps = RowStamps { created_ms: row.stamps().created_ms, updated_ms: now };
            match after.get("uid").and_then(Value::as_str).filter(|uid| !uid.is_empty()) {
                Some(uid) if after.get("uid") != before.get("uid") => {
                    apart.entry(uid.to_string()).or_default().push((after, stamps));
                }
                _ => left.push((after, stamps)),
            }
        }
        for (row, blob) in rows.iter().zip(opened.iter()) {
            if !used.contains(&row.id) {
                left.push((SecretBlob::new((**blob).clone()), row.stamps()));
            }
        }
        for created in revisions.iter().filter(|revision| revision.before.is_none()) {
            let Some(after) = &created.after else {
                continue;
            };
            let mut after = SecretBlob::new(after.clone());
            stamp_revision(&mut after, now, 0);
            pending.push(Self::create_op(ring, calendar_id, &after)?);
            let stamps = RowStamps { created_ms: now, updated_ms: now };
            match after.get("uid").and_then(Value::as_str).filter(|uid| !uid.is_empty()) {
                None => self
                    .codec
                    .fits(&[&*after], Some(&Uuid::new_v4().to_string()), &[stamps])
                    .map_err(StoreError::Codec)?,
                Some(uid) if opened.iter().any(|blob| blob.get("uid").and_then(Value::as_str) == Some(uid)) => {
                    if group.uid_override.is_some() {
                        return Err(StoreError::Codec(CodecError::ValidObjectResource));
                    }
                    left.push((after, stamps));
                }
                Some(uid) => apart.entry(uid.to_string()).or_default().push((after, stamps)),
            }
        }
        if left.len() > MAX_RESOURCE_COMPONENTS.max(rows.len()) || pending.len() > MAX_BATCH_OPERATIONS {
            return Err(StoreError::TooLarge);
        }
        let left = std::iter::once((group.uid_override.as_deref(), &left)).filter(|(_, blobs)| !blobs.is_empty());
        for (uid, blobs) in left.chain(apart.values().map(|blobs| (None, blobs))) {
            let refs: Vec<&BlobMap> = blobs.iter().map(|(blob, _)| &**blob).collect();
            let stamps: Vec<RowStamps> = blobs.iter().map(|(_, stamps)| *stamps).collect();
            self.codec.fits(&refs, uid, &stamps).map_err(StoreError::Codec)?;
        }
        Ok(pending)
    }

    pub async fn revise(
        &self,
        calendar_id: Uuid,
        name: &str,
        revisions: &[Revision],
        pre: &Preconditions,
    ) -> Result<(), StoreError> {
        let mut ring = self.ready().await?;
        if !self.sync.cache.read().await.calendar(&calendar_id).is_some_and(|c| c.readable) {
            return Err(StoreError::NotFound);
        }
        if !ring.can_write() {
            return Err(StoreError::NoWriteKey);
        }
        let lock = self.lock_for(calendar_id);
        let _guard = lock.lock().await;
        self.refresh(&ring).await?;
        ring = self.floored(ring).await?;
        let pending = self.plan_revision(&ring, calendar_id, name, revisions, pre).await?;
        let ops: Vec<BatchOp> = pending.iter().map(|p| p.op.clone()).collect();
        match self.send(&ops).await {
            Ok(results) => {
                tracing::debug!(kind = "calendar_revise", operations = ops.len(), "calendar object written");
                self.write_through(&ring, pending, results).await;
                Ok(())
            }
            Err(StoreError::Conflict) => {
                self.resync(&ring).await;
                Err(StoreError::Precondition)
            }
            Err(error) => Err(self.not_confirmed(error).await),
        }
    }

    pub async fn patch_calendar(&self, calendar_id: Uuid, patch: &CalendarPatch) -> Result<(), StoreError> {
        let mut ring = self.ready().await?;
        if self.sync.cache.read().await.calendar(&calendar_id).is_none() {
            return Err(StoreError::NotFound);
        }
        if !ring.can_write() {
            return Err(StoreError::NoWriteKey);
        }
        if patch.name.is_none() && patch.color.is_none() {
            return Ok(());
        }
        let lock = self.lock_for(calendar_id);
        let _guard = lock.lock().await;
        for attempt in 0..2 {
            let (blob, version, existing, is_visible, is_default) = {
                let cache = self.sync.cache.read().await;
                let calendar = cache.calendar(&calendar_id).ok_or(StoreError::NotFound)?;
                let blob = calendar.open(&ring).map_err(|_| StoreError::NoWriteKey)?;
                (
                    blob,
                    calendar.version,
                    calendar.encrypted_blob.clone(),
                    calendar.is_visible,
                    calendar.is_default,
                )
            };
            let mut next = SecretBlob::new((*blob).clone());
            if let Some(name) = &patch.name {
                next.insert("name".to_string(), Value::from(name.as_str()));
            }
            if let Some(color) = &patch.color {
                next.insert("color".to_string(), Value::from(color.as_str()));
            }
            let sealed = seal(&ring, &next, &Binding::calendar(calendar_id), Some(&existing))?;
            let write = CalendarWrite {
                encrypted_blob: sealed.encrypted_blob.clone(),
                blob_nonce: sealed.blob_nonce.clone(),
                expected_version: Some(version),
            };
            let token = self.token().await;
            match self
                .client
                .calendar_update_calendar(&token, calendar_id, &write)
                .await
                .map_err(api_error)
            {
                Ok(result) => {
                    let format = blob_format(&sealed.encrypted_blob);
                    let cached = CachedCalendar {
                        id: calendar_id,
                        version: result.version,
                        updated_at: result.updated_at,
                        is_visible,
                        is_default,
                        encrypted_blob: sealed.encrypted_blob,
                        blob_nonce: sealed.blob_nonce,
                        name: next
                            .get("name")
                            .and_then(Value::as_str)
                            .map(|n| Zeroizing::new(n.to_string())),
                        color: next.get("color").and_then(Value::as_str).map(str::to_string),
                        readable: true,
                        format,
                        revision: blob_revision(&next),
                    };
                    let _ = self
                        .sync
                        .apply_local(ring.clone(), self.codec.clone(), Vec::new(), Vec::new(), vec![cached])
                        .await;
                    return Ok(());
                }
                Err(StoreError::Conflict) => {
                    self.resync(&ring).await;
                    ring = self.floored(ring).await?;
                    if attempt == 1 {
                        return Err(StoreError::Conflict);
                    }
                }
                Err(error) => return Err(self.not_confirmed(error).await),
            }
        }
        Err(StoreError::Conflict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pre(if_match: Option<&[&str]>, if_none_match: Option<&[&str]>) -> Preconditions {
        Preconditions {
            if_match: if_match.map(|v| v.iter().map(|s| s.to_string()).collect()),
            if_none_match: if_none_match.map(|v| v.iter().map(|s| s.to_string()).collect()),
        }
    }

    #[test]
    fn preconditions_follow_strong_comparison() {
        assert!(preconditions_hold(&pre(None, None), None));
        assert!(preconditions_hold(&pre(None, Some(&["*"])), None));
        assert!(!preconditions_hold(&pre(None, Some(&["*"])), Some("\"a\"")));
        assert!(preconditions_hold(&pre(Some(&["*"]), None), Some("\"a\"")));
        assert!(!preconditions_hold(&pre(Some(&["*"]), None), None));
        assert!(preconditions_hold(&pre(Some(&["\"a\""]), None), Some("\"a\"")));
        assert!(!preconditions_hold(&pre(Some(&["\"b\""]), None), Some("\"a\"")));
        assert!(!preconditions_hold(&pre(Some(&["W/\"a\""]), None), Some("\"a\"")));
        assert!(!preconditions_hold(&pre(None, Some(&["\"a\""])), Some("\"a\"")));
    }

    #[test]
    fn idle_calendar_locks_are_released() {
        let mut locks = HashMap::new();
        for _ in 0..64 {
            drop(claim_lock(&mut locks, Uuid::new_v4()));
        }
        assert!(locks.len() <= 1);
        let held_id = Uuid::new_v4();
        let held = claim_lock(&mut locks, held_id);
        drop(claim_lock(&mut locks, Uuid::new_v4()));
        assert!(locks.contains_key(&held_id));
        let again = claim_lock(&mut locks, held_id);
        assert!(Arc::ptr_eq(&held, &again));
        drop((held, again));
        drop(claim_lock(&mut locks, Uuid::new_v4()));
        assert!(!locks.contains_key(&held_id));
    }

    #[tokio::test]
    async fn an_unreachable_backend_is_retried_and_not_hidden() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let session = Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: Zeroizing::new("stub".to_string()),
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
        let store = CalendarStore::new(
            Arc::new(ApiClient::new_with_base_url(&base)),
            Arc::new(RwLock::new(session)),
            Arc::new(super::super::codec_ics::IcsCodec),
        );
        for _ in 0..2 {
            assert!(matches!(store.ready().await, Err(StoreError::Retry { retry_after: Some(_) })));
        }
        assert!(!store.is_down());
    }

    #[tokio::test]
    async fn a_lost_calendar_route_after_a_sync_is_retried_not_hidden() {
        let session = Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: Zeroizing::new("stub".to_string()),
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
        let store = CalendarStore::new(
            Arc::new(ApiClient::new_with_base_url("http://127.0.0.1:9")),
            Arc::new(RwLock::new(session)),
            Arc::new(super::super::codec_ics::IcsCodec),
        );
        assert!(matches!(store.fail(StoreError::Unavailable), StoreError::Unavailable));
        assert!(store.is_down());
        store.wipe().await;
        assert!(!store.is_down());
        store.served.store(true, Ordering::Relaxed);
        assert!(matches!(
            store.fail(StoreError::Unavailable),
            StoreError::Retry { retry_after: Some(_) }
        ));
        assert!(!store.is_down());
        assert!(matches!(store.fail(StoreError::Revoked), StoreError::Revoked));
        store.wipe().await;
        assert!(!store.served.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn a_keyring_retry_window_skips_the_key_load() {
        let session = Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: Zeroizing::new("stub".to_string()),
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
        let store = CalendarStore::new(
            Arc::new(ApiClient::new_with_base_url("http://127.0.0.1:9")),
            Arc::new(RwLock::new(session)),
            Arc::new(super::super::codec_ics::IcsCodec),
        );
        *store.keyring_retry_at.lock().unwrap() = Some(Instant::now() + Duration::from_secs(60));
        assert!(matches!(
            store.load_keyring(false).await,
            Err(StoreError::Retry { retry_after: Some(secs) }) if (1..=60).contains(&secs)
        ));
        store.wipe().await;
        assert!(store.keyring_wait().is_none());
    }

    #[tokio::test]
    async fn a_write_after_post_quantum_rows_appear_is_refused_without_a_pq_key() {
        let session = Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: Zeroizing::new("stub".to_string()),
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
        let accounts = crate::crypto::account_key::AccountKeyring {
            current: Some(Zeroizing::new([4u8; 32])),
            all: vec![Zeroizing::new([4u8; 32])],
        };
        let classical = CalendarKeyring::from_parts(&accounts, &[]);
        let store = CalendarStore::with_keyring(
            Arc::new(ApiClient::new_with_base_url("http://127.0.0.1:9")),
            Arc::new(RwLock::new(session)),
            Arc::new(super::super::codec_ics::IcsCodec),
            classical,
        );
        let ring = store.fixed.clone().unwrap();
        assert!(store.floored(ring.clone()).await.is_ok());
        store.sync.cache.write().await.note_pq_for_test();
        assert!(matches!(store.floored(ring).await, Err(StoreError::NoWriteKey)));
    }

    #[test]
    fn the_event_limit_maps_to_insufficient_storage() {
        let limit = super::super::api::classify_failure(
            super::super::api::RouteKind::Events,
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"error":"event limit reached","code":"VALIDATION_ERROR"}"#,
            None,
        );
        assert!(matches!(api_error(limit), StoreError::Quota));
        let calendars = super::super::api::classify_failure(
            super::super::api::RouteKind::Calendars,
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"error":"Calendar limit reached","code":"VALIDATION_ERROR"}"#,
            None,
        );
        assert!(matches!(api_error(calendars), StoreError::Quota));
        let other = super::super::api::classify_failure(
            super::super::api::RouteKind::Events,
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"error":"title too long","code":"VALIDATION_ERROR"}"#,
            None,
        );
        assert!(matches!(api_error(other), StoreError::Backend));
    }

    #[test]
    fn quota_codes_map_to_insufficient_storage() {
        assert!(matches!(
            api_error(CalendarApiError::Invalid { code: Some("EVENT_QUOTA_EXCEEDED".into()) }),
            StoreError::Quota
        ));
        assert!(matches!(
            api_error(CalendarApiError::Invalid { code: Some("calendar_limit".into()) }),
            StoreError::Quota
        ));
        assert!(matches!(
            api_error(CalendarApiError::Invalid { code: Some("BAD_FIELD".into()) }),
            StoreError::Backend
        ));
        assert!(matches!(api_error(CalendarApiError::Status(409)), StoreError::Conflict));
        assert!(matches!(api_error(CalendarApiError::NotFound), StoreError::Conflict));
        assert!(matches!(
            api_error(CalendarApiError::Retryable { retry_after: Some(7) }),
            StoreError::Retry { retry_after: Some(7) }
        ));
    }
}
